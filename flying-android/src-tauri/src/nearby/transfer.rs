#[cfg(target_os = "android")]
use super::android_service::NearbyService;
use super::{
    NearbyState, TransferRequest,
    ble::BtpSession,
    events::{self, Status},
    link::Endpoint,
    models::Link,
    negotiation::{Decision, Receiver, Sender},
};
use flying::metadata::{Metadata, Type};
use std::path::PathBuf;
use std::sync::Arc;
use tauri::{AppHandle, Manager as _};
#[cfg(target_os = "android")]
use tauri_plugin_android_fs::{AndroidFsExt, FsUri};
use tauri_plugin_os::platform;
use tokio::net::TcpStream;
use tokio::sync::{OwnedMutexGuard, mpsc};
use tracing::warn;
use uuid::Uuid;

pub(super) async fn send(
    app: AppHandle,
    ble_address: String,
    file_uri: String,
) -> Result<String, String> {
    let state = Arc::clone(app.state::<Arc<NearbyState>>().inner());
    if !state.is_running() {
        return Err("Nearby discovery is not running".into());
    }
    let permit = state
        .coordinator
        .try_acquire_transfer()
        .ok_or_else(|| "Another Nearby transfer is in progress".to_string())?;
    if !state.has_peer(&ble_address) {
        return Err("Nearby peer not found".into());
    }

    let (source, request) = prepare_send(&app, file_uri, state.device_name()).await?;
    let request_id = request.id.to_string();
    let negotiation = state.coordinator.acquire_negotiation().await;

    tauri::async_runtime::spawn(run_send(
        app,
        state,
        permit,
        negotiation,
        ble_address,
        request,
        source,
    ));
    Ok(request_id)
}

async fn run_send(
    app: AppHandle,
    state: Arc<NearbyState>,
    permit: OwnedMutexGuard<()>,
    negotiation: OwnedMutexGuard<()>,
    ble_address: String,
    request: TransferRequest,
    source: SendSource,
) {
    let decision = negotiate_send(&app, &state, &ble_address, &request).await;
    drop(negotiation);

    match decision {
        Ok(Decision::Accepted(link)) => {
            let transfer = Transfer {
                app,
                request,
                payload: Payload::Send {
                    source,
                    ble_address,
                },
            };
            transfer.run(link, permit).await;
        }
        Ok(Decision::Declined) => {
            events::emit_send(
                &app,
                &request,
                &ble_address,
                Status::Rejected(Some("Declined by receiver")),
            );
        }
        Err(error) => {
            warn!("Nearby send negotiation failed: {error}");
            events::emit_send(&app, &request, &ble_address, Status::Failed(&error));
        }
    }
}

async fn negotiate_send(
    app: &AppHandle,
    state: &NearbyState,
    ble_address: &str,
    request: &TransferRequest,
) -> Result<Decision, String> {
    let mut sender = state
        .while_running(Sender::connect(app, ble_address, request))
        .await?;
    let result = state.while_running(sender.negotiate()).await;
    sender.close().await;
    result
}

pub(super) async fn receive(app: &AppHandle, session: BtpSession<'_>) -> Result<(), String> {
    let state = app.state::<Arc<NearbyState>>();
    let receiver = Receiver::accept(app, session).await?;

    let Some(permit) = state.coordinator.try_acquire_transfer() else {
        receiver
            .fail("Another Nearby transfer is in progress")
            .await;
        return Ok(());
    };
    let output_dir = match crate::utils::get_default_folder(app.clone()) {
        Ok(dir) => PathBuf::from(dir),
        Err(error) => {
            receiver
                .fail("Receiver could not prepare the transfer")
                .await;
            return Err(error);
        }
    };

    let negotiation = state.coordinator.acquire_negotiation().await;
    let request = receiver.request().clone();
    let decision = receiver.negotiate().await;
    drop(negotiation);

    match decision {
        Ok(Decision::Accepted(link)) => {
            let transfer = Transfer {
                app: app.clone(),
                request,
                payload: Payload::Receive { output_dir },
            };
            tauri::async_runtime::spawn(transfer.run(link, permit));
            Ok(())
        }
        Ok(Decision::Declined) => {
            events::emit_receive(app, &request, Status::Rejected(None));
            Ok(())
        }
        Err(error) => {
            events::emit_receive(app, &request, Status::Failed(&error));
            Err(error)
        }
    }
}

async fn prepare_send(
    app: &AppHandle,
    file_uri: String,
    sender_name: String,
) -> Result<(SendSource, TransferRequest), String> {
    let (source, meta) = SendSource::prepare(app, file_uri).await?;
    let is_folder = meta.transfer_type == Type::Folder;
    let request = TransferRequest {
        id: Uuid::new_v4(),
        sender_name,
        sender_os: platform().into(),
        file_name: meta.relative_path,
        total_size: if is_folder { 0 } else { meta.size },
        is_folder,
    };
    Ok((source, request))
}

struct Transfer {
    app: AppHandle,
    request: TransferRequest,
    payload: Payload,
}

enum Payload {
    Send {
        source: SendSource,
        ble_address: String,
    },
    Receive {
        output_dir: PathBuf,
    },
}

impl Transfer {
    async fn run(self, link: Link, _permit: OwnedMutexGuard<()>) {
        let Link { endpoint, password } = link;
        self.emit(Status::Connecting(match &endpoint {
            Endpoint::Lan(_) => "Connecting over local network…",
            Endpoint::Host(_) => "Waiting for peer to join hotspot…",
            Endpoint::Join(_) => "Joining temporary Wi-Fi hotspot…",
        }));
        let (lease, stream) = match endpoint.connect(&self.app).await {
            Ok(connected) => connected,
            Err(error) => return self.emit(Status::Failed(&error)),
        };
        let result = lease.wait(self.execute(stream, &password)).await;
        lease.close().await;
        match result {
            Ok(()) => {
                let message = self.completion_message();
                self.emit(Status::Completed(message.as_deref()));
            }
            Err(error) => self.emit(Status::Failed(&error)),
        }
    }

    fn emit(&self, status: Status<'_>) {
        match &self.payload {
            Payload::Send { ble_address, .. } => {
                events::emit_send(&self.app, &self.request, ble_address, status);
            }
            Payload::Receive { .. } => events::emit_receive(&self.app, &self.request, status),
        }
    }

    fn completion_message(&self) -> Option<String> {
        match &self.payload {
            Payload::Send { .. } => None,
            Payload::Receive { output_dir } => Some(format!("Saved to {}", output_dir.display())),
        }
    }

    async fn execute(&self, stream: TcpStream, password: &str) -> Result<(), String> {
        #[cfg(target_os = "android")]
        let mut cancellation = self.app.state::<NearbyService>().cancellation();
        self.emit(Status::Transferring(0));
        let (tx, mut rx) = mpsc::channel(32);
        let operation = async {
            match &self.payload {
                Payload::Receive { output_dir } => {
                    flying::receive::run_receiver(Box::new(stream), password, output_dir, Some(tx))
                        .await
                        .map_err(|e| format!("Receive failed: {e}"))
                }
                Payload::Send { source, .. } => source.send(&self.app, stream, password, tx).await,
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
                Some(pct) = rx.recv() => self.emit(Status::Transferring(pct)),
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
