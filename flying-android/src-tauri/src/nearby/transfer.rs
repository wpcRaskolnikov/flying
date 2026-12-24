#[cfg(target_os = "android")]
use super::android_service::NearbyService;
use super::{
    NearbyState,
    ble::BtpSession,
    dialog,
    events::TransferReporter,
    link::Endpoint,
    negotiation::{self, IncomingOffer, Link as NegotiatedLink, Outcome, TransferRequest},
};
use flying::metadata::{Metadata, Type};
use std::path::PathBuf;
use tauri::AppHandle;
#[cfg(target_os = "android")]
use tauri::Manager;
#[cfg(target_os = "android")]
use tauri_plugin_android_fs::{AndroidFsExt, FsUri};
use tauri_plugin_os::platform;
use tokio::net::TcpStream;
use tokio::sync::{OwnedMutexGuard, mpsc, watch};
use uuid::Uuid;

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
        .coordinator
        .try_acquire_transfer()
        .await
        .ok_or_else(|| "Another Nearby transfer is in progress".to_string())?;
    if !state.peers.lock().unwrap().contains(&ble_address) {
        return Err("Nearby peer not found".into());
    }
    let (source, meta) = SendSource::prepare(&app, file_uri).await?;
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
        match negotiate_send(&app, &ble_address, &request, &reporter, running).await {
            Ok(Outcome::Accepted(link)) => {
                Transfer::new(app, reporter, link, Payload::Send(source), permit)
                    .run()
                    .await;
            }
            Ok(Outcome::Rejected(reason)) => reporter.rejected(reason),
            Err(error) => {
                reporter.failed(&error);
                tracing::warn!("Nearby send negotiation failed: {error}");
            }
        }
    });
    Ok(request_id.to_string())
}

async fn negotiate_send(
    app: &AppHandle,
    address: &str,
    request: &TransferRequest,
    reporter: &TransferReporter,
    mut running: watch::Receiver<bool>,
) -> Result<Outcome, String> {
    if !*running.borrow() {
        return Err("Nearby discovery stopped".into());
    }
    reporter.connecting("Connecting to device…");
    let exchange = async {
        let mut session = BtpSession::connect(app, address).await?;
        reporter.connecting("Sending transfer request…");
        let result = negotiation::offer(app, &mut session, request, reporter).await;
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
    let mut offer = IncomingOffer::read(session).await?;
    if !state.discovery.is_running() {
        return Ok(None);
    }
    let Some(permit) = state.coordinator.try_acquire_transfer().await else {
        offer
            .decline(Some("Another Nearby transfer is in progress"))
            .await;
        return Ok(None);
    };
    let reporter = TransferReporter::receiving(app.clone(), offer.request());
    let result = {
        let mut pending = PendingReceive(Some(&reporter));
        let result = async {
            reporter.waiting();
            let accepted = offer.wait(dialog::confirm(app, offer.request())).await?;
            if !accepted || !state.discovery.is_running() {
                offer.decline(None).await;
                reporter.rejected(None);
                return Ok(None);
            }
            let output_dir = match default_output_dir(app) {
                Ok(dir) => dir,
                Err(error) => {
                    offer.setup_failed().await;
                    return Err(error);
                }
            };
            let link = offer.accept(app, &reporter).await?;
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
            Payload::Receive { output_dir },
            permit,
        )
    }))
}

fn default_output_dir(app: &AppHandle) -> Result<PathBuf, String> {
    crate::utils::get_default_folder(app.clone()).map(PathBuf::from)
}

pub(super) struct Transfer {
    app: AppHandle,
    reporter: TransferReporter,
    link: NegotiatedLink,
    payload: Payload,
    // Keep the negotiation permit until the Wi-Fi session finishes cleanup.
    _permit: OwnedMutexGuard<()>,
}

impl Transfer {
    fn new(
        app: AppHandle,
        reporter: TransferReporter,
        link: NegotiatedLink,
        payload: Payload,
        permit: OwnedMutexGuard<()>,
    ) -> Self {
        Self {
            app,
            reporter,
            link,
            payload,
            _permit: permit,
        }
    }

    pub(super) async fn run(self) {
        let Self {
            app,
            reporter,
            link: NegotiatedLink { endpoint, password },
            payload,
            _permit,
        } = self;
        reporter.connecting(match &endpoint {
            Endpoint::Lan(_) => "Connecting over local network…",
            Endpoint::Host(_) => "Waiting for peer to join hotspot…",
            Endpoint::Join(_) => "Joining temporary Wi-Fi hotspot…",
        });
        let (lease, stream) = match endpoint.connect(&app).await {
            Ok(connected) => connected,
            Err(error) => return reporter.failed(&error),
        };
        let result = lease
            .wait(payload.execute(&app, stream, &password, &reporter))
            .await;
        lease.close().await;
        match result {
            Ok(()) => reporter.completed(payload.completion_message()),
            Err(error) => reporter.failed(&error),
        }
    }
}

enum Payload {
    Send(SendSource),
    Receive { output_dir: PathBuf },
}

impl Payload {
    fn completion_message(&self) -> Option<String> {
        match self {
            Self::Send(_) => None,
            Self::Receive { output_dir } => Some(format!("Saved to {}", output_dir.display())),
        }
    }

    async fn execute(
        &self,
        app: &AppHandle,
        stream: TcpStream,
        password: &str,
        reporter: &TransferReporter,
    ) -> Result<(), String> {
        #[cfg(target_os = "android")]
        let mut cancellation = app.state::<NearbyService>().cancellation();
        reporter.progress(0);
        let (tx, mut rx) = mpsc::channel(32);
        let operation = async {
            match self {
                Self::Receive { output_dir } => {
                    flying::receive::run_receiver(Box::new(stream), password, output_dir, Some(tx))
                        .await
                        .map_err(|e| format!("Receive failed: {e}"))
                }
                Self::Send(source) => source.send(app, stream, password, tx).await,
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
struct SendSource(FsUri);

#[cfg(target_os = "android")]
impl SendSource {
    async fn prepare(app: &AppHandle, file_uri: String) -> Result<(Self, Metadata), String> {
        let uri = FsUri::from_json_str(&file_uri)
            .map_err(|e| format!("Invalid Android file URI: {e}"))?;
        let api = app.android_fs_async();
        let meta = api
            .get_metadata(&uri)
            .await
            .map_err(|e| format!("Failed to read file metadata: {e}"))?;
        let name = api
            .get_name(&uri)
            .await
            .map_err(|e| format!("Failed to read file name: {e}"))?;
        let metadata = Metadata {
            relative_path: name,
            transfer_type: if meta.is_dir() {
                Type::Folder
            } else {
                Type::File
            },
            size: meta.file_len().unwrap_or(0),
        };
        Ok((Self(uri), metadata))
    }

    async fn send(
        &self,
        app: &AppHandle,
        stream: TcpStream,
        password: &str,
        progress_tx: mpsc::Sender<u8>,
    ) -> Result<(), String> {
        crate::sender::run_send_android(app, &self.0, password, Some(progress_tx), Box::new(stream))
            .await
            .map_err(|e| format!("Send failed: {e}"))
    }
}

#[cfg(not(target_os = "android"))]
struct SendSource(PathBuf);

#[cfg(not(target_os = "android"))]
impl SendSource {
    async fn prepare(_app: &AppHandle, file_uri: String) -> Result<(Self, Metadata), String> {
        let path = PathBuf::from(file_uri);
        let metadata = Metadata::from_path(&path, None)
            .await
            .map_err(|e| format!("Failed to read file metadata: {e}"))?;
        Ok((Self(path), metadata))
    }

    async fn send(
        &self,
        _app: &AppHandle,
        stream: TcpStream,
        password: &str,
        progress_tx: mpsc::Sender<u8>,
    ) -> Result<(), String> {
        flying::send::run_sender(Box::new(stream), &self.0, password, Some(progress_tx))
            .await
            .map_err(|e| format!("Send failed: {e}"))
    }
}
