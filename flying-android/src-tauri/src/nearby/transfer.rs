mod crypto;
mod dialog;
mod hotspot;
mod lan;
mod negotiation;
mod protocol;

pub(super) use hotspot::HotspotCredentials;
pub(super) use lan::LanCredentials;
pub(super) use protocol::TransferRequest;

use super::{NearbyState, ble::BtpSession, events::TransferReporter};
#[cfg(target_os = "android")]
use super::{overlay_granted, service::NearbyService};
use crypto::{
    DerivedSecrets, decrypt_hotspot_credentials, decrypt_lan_credentials, derive_session_secrets,
    encrypt_hotspot_credentials, encrypt_lan_credentials, generate_x25519_keypair,
};
use dialog::confirm_incoming_transfer;
use flying::metadata::{Metadata, Type};
use hotspot::{Endpoint, HOST_TIMEOUT, Host, PREPARE_TIMEOUT, WifiCapabilities, select_host};
use lan::{LAN_PROBE_TIMEOUT, LanListener, has_local_addrs, probe as probe_lan};
use negotiation::Negotiation;
use protocol::SignalMessage;
use std::path::PathBuf;
use std::time::Duration;
use tauri::AppHandle;
#[cfg(target_os = "android")]
use tauri::Manager;
#[cfg(target_os = "android")]
use tauri_plugin_android_fs::{AndroidFsExt, FsUri};
use tauri_plugin_os::platform;
use tokio::net::TcpStream;
use tokio::sync::{OwnedMutexGuard, mpsc, watch};
use uuid::Uuid;

const INCOMING_CONFIRM_TIMEOUT: Duration = Duration::from_secs(60);

enum Direction {
    Send { file_uri: String },
    Receive { output_dir: PathBuf },
}

struct WifiLink {
    endpoint: Endpoint,
    password: String,
}

pub(super) async fn send_to_peer(
    app: AppHandle,
    state: &NearbyState,
    ble_address: String,
    file_uri: String,
) -> Result<String, String> {
    if !state.discovery.is_running() {
        return Err("Nearby discovery is not running".into());
    }
    let permit = state
        .ble
        .try_acquire_transfer()
        .await
        .ok_or_else(|| "Another Nearby transfer is in progress".to_string())?;
    if !state.peers.lock().unwrap().contains(&ble_address) {
        return Err("Nearby peer not found".into());
    }
    let meta = get_file_metadata(&app, &file_uri).await?;
    let is_folder = meta.transfer_type == Type::Folder;
    let request_id = Uuid::new_v4();
    let request = TransferRequest {
        request_id,
        sender_name: state.discovery.config().device_name,
        sender_os: platform().into(),
        file_name: meta.relative_path,
        total_size: if is_folder { 0 } else { meta.size },
        is_folder,
    };
    let reporter = TransferReporter::sending(app.clone(), request_id, ble_address.clone());
    let running = state.discovery.subscribe();
    tauri::async_runtime::spawn(async move {
        let negotiation = Negotiation {
            app: &app,
            request: &request,
            reporter: &reporter,
        };
        match negotiate_send(negotiation, running, &ble_address).await {
            Ok(Some(link)) => {
                let direction = Direction::Send { file_uri };
                Transfer::new(app, reporter, link, direction, permit)
                    .run()
                    .await;
            }
            Ok(None) => (),
            Err(error) => {
                reporter.failed(&error);
                tracing::warn!("Nearby send negotiation failed: {error}");
            }
        }
    });
    Ok(request_id.to_string())
}

async fn negotiate_send(
    negotiation: Negotiation<'_>,
    mut running: watch::Receiver<bool>,
    address: &str,
) -> Result<Option<WifiLink>, String> {
    let Negotiation { app, reporter, .. } = negotiation;
    if !*running.borrow() {
        return Err("Nearby discovery stopped".into());
    }
    reporter.connecting("Connecting to device…");
    let exchange = async {
        let mut session = BtpSession::connect(app, address).await?;
        reporter.connecting("Sending transfer request…");
        let result = negotiation.offer(&mut session).await;
        if let Err(error) = session.close().await {
            tracing::warn!("Failed to close Nearby BLE connection: {error}");
        }
        result
    };
    tokio::select! {
        biased;
        _ = running.changed() => Err("Nearby discovery stopped".into()),
        result = exchange => result,
    }
}

// Discovery shutdown can cancel negotiation while the UI is still waiting.
struct PendingReceive<'a>(Option<&'a TransferReporter>);

impl Drop for PendingReceive<'_> {
    fn drop(&mut self) {
        if let Some(reporter) = self.0 {
            reporter.rejected(None);
        }
    }
}

pub(super) async fn receive_from_peer(
    app: &AppHandle,
    state: &NearbyState,
    session: &mut BtpSession<'_>,
) -> Result<Option<Transfer>, String> {
    let (request, public_key) = Negotiation::read_offer(session).await?;
    if !state.discovery.is_running() {
        return Ok(None);
    }
    let Some(permit) = state.ble.try_acquire_transfer().await else {
        Negotiation::decline(session, Some("Another Nearby transfer is in progress")).await;
        return Ok(None);
    };
    let reporter = TransferReporter::receiving(app.clone(), &request);
    let result = {
        let mut pending = PendingReceive(Some(&reporter));
        let result = async {
            reporter.waiting();
            let confirmation = tokio::time::timeout(
                INCOMING_CONFIRM_TIMEOUT,
                confirm_incoming_transfer(app, &request),
            );
            let accepted = session.wait(confirmation).await?.unwrap_or(false);
            if !accepted || !state.discovery.is_running() {
                Negotiation::decline(session, None).await;
                reporter.rejected(None);
                return Ok(None);
            }
            let output_dir = match crate::utils::get_default_folder(app.clone()) {
                Ok(path) => PathBuf::from(path),
                Err(error) => {
                    Negotiation::setup_failed(session).await;
                    return Err(error);
                }
            };
            let negotiation = Negotiation {
                app,
                request: &request,
                reporter: &reporter,
            };
            let link = negotiation.accept(session, &public_key).await?;
            Ok(Some((link, output_dir)))
        }
        .await;
        pending.0 = None;
        result
    };
    let accepted = result.inspect_err(|error| reporter.failed(error))?;
    Ok(accepted.map(|(link, output_dir)| {
        Transfer::new(
            app.clone(),
            reporter,
            link,
            Direction::Receive { output_dir },
            permit,
        )
    }))
}

pub(super) struct Transfer {
    app: AppHandle,
    reporter: TransferReporter,
    link: WifiLink,
    direction: Direction,
    // Keep the negotiation permit until the Wi-Fi session finishes cleanup.
    _permit: OwnedMutexGuard<()>,
}

impl Transfer {
    fn new(
        app: AppHandle,
        reporter: TransferReporter,
        link: WifiLink,
        direction: Direction,
        permit: OwnedMutexGuard<()>,
    ) -> Self {
        Self {
            app,
            reporter,
            link,
            direction,
            _permit: permit,
        }
    }

    pub(super) async fn run(self) {
        let WifiLink { endpoint, password } = self.link;
        self.reporter.connecting(match &endpoint {
            Endpoint::Lan(_) => "Connecting over local network…",
            Endpoint::Host(..) => "Waiting for peer to join hotspot…",
            Endpoint::Join(_) => "Joining temporary Wi-Fi hotspot…",
        });
        let (session, stream) = match endpoint.connect(&self.app).await {
            Ok(connected) => connected,
            Err(error) => return self.reporter.failed(&error),
        };
        let operation = self
            .direction
            .transfer_file(&self.app, stream, &password, &self.reporter);
        let result = session.while_connected(operation).await;
        session.close().await;
        match result {
            Ok(()) => {
                let message = match &self.direction {
                    Direction::Send { .. } => None,
                    Direction::Receive { output_dir } => {
                        Some(format!("Saved to {}", output_dir.display()))
                    }
                };
                self.reporter.completed(message);
            }
            Err(error) => self.reporter.failed(&error),
        }
    }
}

impl Direction {
    async fn transfer_file(
        &self,
        _app: &AppHandle,
        stream: TcpStream,
        password: &str,
        reporter: &TransferReporter,
    ) -> Result<(), String> {
        stream.set_nodelay(true).map_err(|e| e.to_string())?;
        #[cfg(target_os = "android")]
        let mut cancellation = _app.state::<NearbyService>().cancellation();
        reporter.progress(0);
        let (tx, mut rx) = mpsc::channel(32);
        let operation = async {
            match self {
                Self::Receive { output_dir } => {
                    flying::receive::run_receiver(Box::new(stream), password, output_dir, Some(tx))
                        .await
                        .map_err(|e| format!("Receive failed: {e}"))
                }
                Self::Send { file_uri } => {
                    #[cfg(target_os = "android")]
                    let result = {
                        let uri = FsUri::from_json_str(file_uri)
                            .map_err(|e| format!("Invalid Android file URI: {e}"))?;
                        crate::sender::run_send_android(
                            _app,
                            &uri,
                            password,
                            Some(tx),
                            Box::new(stream),
                        )
                        .await
                    };
                    #[cfg(not(target_os = "android"))]
                    let result = flying::send::run_sender(
                        Box::new(stream),
                        std::path::Path::new(file_uri),
                        password,
                        Some(tx),
                    )
                    .await;
                    result.map_err(|e| format!("Send failed: {e}"))
                }
            }
        };
        #[cfg(target_os = "android")]
        let operation = async {
            tokio::select! {
                result = operation => result,
                _ = cancellation.changed() => Err("Nearby transfer cancelled".into()),
            }
        };
        tokio::pin!(operation);
        loop {
            tokio::select! {
                result = &mut operation => return result,
                Some(pct) = rx.recv() => reporter.progress(pct),
            }
        }
    }
}

#[cfg(target_os = "android")]
async fn get_file_metadata(app: &AppHandle, file_uri: &str) -> Result<Metadata, String> {
    let uri =
        FsUri::from_json_str(file_uri).map_err(|e| format!("Invalid Android file URI: {e}"))?;
    let api = app.android_fs_async();
    let meta = api
        .get_metadata(&uri)
        .await
        .map_err(|e| format!("Failed to read file metadata: {e}"))?;
    let name = api
        .get_name(&uri)
        .await
        .map_err(|e| format!("Failed to read file name: {e}"))?;
    Ok(Metadata {
        relative_path: name,
        transfer_type: if meta.is_dir() {
            Type::Folder
        } else {
            Type::File
        },
        size: meta.file_len().unwrap_or(0),
    })
}

#[cfg(not(target_os = "android"))]
async fn get_file_metadata(_app: &AppHandle, file_uri: &str) -> Result<Metadata, String> {
    Metadata::from_path(std::path::Path::new(file_uri), None)
        .await
        .map_err(|e| format!("Failed to read file metadata: {e}"))
}
