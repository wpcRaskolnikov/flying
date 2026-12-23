mod crypto;
mod dialog;
mod hotspot;
mod negotiation;
mod protocol;

pub(super) use hotspot::HotspotCredentials;
pub(super) use negotiation::{Negotiation, send_to_peer};
pub(super) use protocol::TransferRequest;

use super::{NearbyState, ble::BtpSession, coordinator::BleCoordinator, events::TransferReporter};
#[cfg(target_os = "android")]
use super::{overlay_granted, service::NearbyService};
use crypto::{
    DerivedSecrets, decrypt_hotspot_credentials, derive_session_secrets,
    encrypt_hotspot_credentials, generate_x25519_keypair,
};
use dialog::confirm_incoming_transfer;
use flying::metadata::Metadata;
#[cfg(target_os = "android")]
use flying::metadata::Type;
use hotspot::{Endpoint, HOST_TIMEOUT, Host, PREPARE_TIMEOUT, WifiRoles, select_host};
use protocol::SignalMessage;
use std::path::PathBuf;
use tauri::AppHandle;
#[cfg(target_os = "android")]
use tauri::Manager;
#[cfg(target_os = "android")]
use tauri_plugin_android_fs::{AndroidFsExt, FsUri};
use tokio::net::TcpStream;
use tokio::sync::{OwnedMutexGuard, mpsc};

enum Direction {
    Send { file_uri: String },
    Receive { output_dir: PathBuf },
}

struct WifiLink {
    endpoint: Endpoint,
    password: String,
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
        self.reporter.connecting(match endpoint {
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
