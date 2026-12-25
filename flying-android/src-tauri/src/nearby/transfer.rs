#[cfg(target_os = "android")]
use super::android_service::NearbyService;
use super::{events::TransferReporter, link::Endpoint, negotiation::Link};
use flying::metadata::Metadata;
#[cfg(target_os = "android")]
use flying::metadata::Type;
use std::path::PathBuf;
use tauri::AppHandle;
#[cfg(target_os = "android")]
use tauri::Manager;
#[cfg(target_os = "android")]
use tauri_plugin_android_fs::{AndroidFsExt, FsUri};
use tokio::net::TcpStream;
use tokio::sync::{OwnedMutexGuard, mpsc};

pub(super) struct Transfer {
    app: AppHandle,
    reporter: TransferReporter,
    link: Link,
    payload: Payload,
    // Keep the transfer permit until the Wi-Fi session finishes cleanup.
    _permit: OwnedMutexGuard<()>,
}

impl Transfer {
    pub(super) fn new(
        app: AppHandle,
        reporter: TransferReporter,
        link: Link,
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
            link: Link { endpoint, password },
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

pub(super) enum Payload {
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
pub(super) struct SendSource(FsUri);

#[cfg(target_os = "android")]
impl SendSource {
    pub(super) async fn prepare(
        app: &AppHandle,
        file_uri: String,
    ) -> Result<(Self, Metadata), String> {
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
pub(super) struct SendSource(PathBuf);

#[cfg(not(target_os = "android"))]
impl SendSource {
    pub(super) async fn prepare(
        _app: &AppHandle,
        file_uri: String,
    ) -> Result<(Self, Metadata), String> {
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
