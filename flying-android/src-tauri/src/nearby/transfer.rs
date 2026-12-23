#[cfg(target_os = "android")]
use super::service::NearbyService;
use crate::nearby::{
    NearbyState, ScanVisibility, btp,
    crypto::{
        DerivedSecrets, decrypt_hotspot_credentials, derive_session_secrets,
        encrypt_hotspot_credentials, generate_x25519_keypair,
    },
    dialog::confirm_incoming_transfer,
    events::{
        EVENT_RECEIVE_STATUS, EVENT_SEND_STATUS, NearbyReceiveStatusEvent, NearbySendStatusEvent,
    },
    hotspot::{self, Endpoint, Host, WifiRoles},
    protocol::{IncomingTransferRequest, SignalMessage},
};
use flying::metadata::{Metadata, Type};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tauri::{AppHandle, Emitter, Manager};
#[cfg(target_os = "android")]
use tauri_plugin_android_fs::{AndroidFsExt, FsUri};
use tauri_plugin_os::platform;
use tokio::net::TcpStream;
use tokio::sync::{OwnedMutexGuard, mpsc};
use uuid::Uuid;

const INCOMING_CONFIRM_TIMEOUT: Duration = Duration::from_secs(60);
const HOTSPOT_READY_WAIT_TIMEOUT: Duration =
    hotspot::HOST_TIMEOUT.saturating_add(Duration::from_secs(10));
// A receiver that hosts replies only after confirmation, Wi-Fi permission and AP startup.
const DECISION_TIMEOUT: Duration = INCOMING_CONFIRM_TIMEOUT
    .saturating_add(hotspot::PREPARE_TIMEOUT)
    .saturating_add(HOTSPOT_READY_WAIT_TIMEOUT);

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

pub(crate) async fn send_to_peer(
    app: AppHandle,
    state: &Arc<NearbyState>,
    device_id: String,
    file_uri: String,
) -> Result<String, String> {
    if !*state.running.borrow() {
        return Err("Nearby discovery is not running".into());
    }
    let permit = state
        .transfer_lock
        .clone()
        .try_lock_owned()
        .map_err(|_| "Another Nearby transfer is in progress".to_string())?;
    let peer = state
        .lookup_peer(&device_id)
        .ok_or_else(|| format!("Nearby peer not found: {device_id}"))?;

    let meta = get_file_metadata(&app, &file_uri).await?;
    let is_folder = meta.transfer_type == Type::Folder;
    let request_id = Uuid::new_v4();

    let sender_name = state.config.lock().unwrap().device_name.clone();

    let state_clone = state.clone();
    let peer_key = peer.device_id;
    *state_clone.active_outbound_peer.lock().unwrap() = Some(peer_key.clone());

    tauri::async_runtime::spawn(async move {
        let request = IncomingTransferRequest {
            request_id,
            sender_name,
            sender_os: platform().into(),
            file_name: meta.relative_path,
            total_size: if is_folder { 0 } else { meta.size },
            is_folder,
        };
        let transfer = Transfer {
            app,
            request,
            direction: Direction::Send {
                device_id: peer_key.clone(),
                file_uri,
            },
            _permit: permit,
        };
        match transfer
            .negotiate_send(&state_clone, &peer.ble_address)
            .await
        {
            Ok(Some(ready)) => transfer.run(ready).await,
            Ok(None) => (),
            Err(error) => transfer.status("error", None, Some(error)),
        }

        state_clone.refresh_peer(&peer_key);
        *state_clone.active_outbound_peer.lock().unwrap() = None;
    });

    Ok(request_id.to_string())
}

pub(super) async fn handle_inbound_signal(
    app: &AppHandle,
    state: &NearbyState,
    mut session: btp::Session<'_>,
) {
    let result = negotiate_inbound(app, state, &mut session).await;
    let _ = session.close().await;
    match result {
        Ok(Some((transfer, ready))) => {
            // BLE discovery may stop while the independent Wi-Fi transfer is running.
            tauri::async_runtime::spawn(async move { transfer.run(ready).await });
        }
        Ok(None) => (),
        Err(error) => tracing::warn!("Nearby BTP session ended: {error}"),
    }
}

async fn negotiate_inbound(
    app: &AppHandle,
    state: &NearbyState,
    session: &mut btp::Session<'_>,
) -> Result<Option<(Transfer, NegotiatedTransfer)>, String> {
    let SignalMessage::TransferOffer {
        request_id,
        sender_name,
        sender_os,
        wifi,
        file_name,
        total_size,
        is_folder,
        x25519_pubkey,
    } = session.recv().await?
    else {
        return Err("Expected a transfer offer".into());
    };
    if !*state.running.borrow() {
        return Ok(None);
    }
    let Ok(permit) = state.transfer_lock.clone().try_lock_owned() else {
        decline(session, Some("Another Nearby transfer is in progress")).await;
        return Ok(None);
    };
    let request = IncomingTransferRequest {
        request_id: Uuid::from_bytes(request_id),
        sender_name,
        sender_os,
        file_name,
        total_size,
        is_folder,
    };
    let transfer = Transfer {
        app: app.clone(),
        request,
        direction: Direction::Receive,
        _permit: permit,
    };
    let mut pending = PendingReceive(Some(&transfer));
    let result = transfer
        .negotiate_receive(state, session, wifi, &x25519_pubkey)
        .await;
    pending.0 = None;
    drop(pending);
    match result {
        Ok(Some(ready)) => Ok(Some((transfer, ready))),
        Ok(None) => Ok(None),
        Err(error) => {
            transfer.status("error", None, Some(error.clone()));
            Err(error)
        }
    }
}

// Discovery shutdown can cancel negotiation while the UI is still waiting.
struct PendingReceive<'a>(Option<&'a Transfer>);

impl Drop for PendingReceive<'_> {
    fn drop(&mut self) {
        if let Some(transfer) = self.0 {
            transfer.status("rejected", None, None);
        }
    }
}

enum Direction {
    Send { device_id: String, file_uri: String },
    Receive,
}

struct Transfer {
    app: AppHandle,
    request: IncomingTransferRequest,
    direction: Direction,
    // Held continuously from negotiation through Wi-Fi cleanup, even across task handoff.
    _permit: OwnedMutexGuard<()>,
}

struct NegotiatedTransfer {
    endpoint: Endpoint,
    password: String,
    output_dir: Option<PathBuf>,
}

impl Transfer {
    fn status(&self, status: &str, progress: Option<u8>, message: Option<String>) {
        let channel = (!matches!(status, "waiting" | "rejected")).then(|| "hotspot".to_string());
        self.emit_status(status, progress, message, channel);
    }

    fn preparing_request(&self, message: &str) {
        self.emit_status("connecting", None, Some(message.into()), None);
    }

    fn emit_status(
        &self,
        status: &str,
        progress: Option<u8>,
        message: Option<String>,
        channel: Option<String>,
    ) {
        let req = &self.request;
        #[cfg(target_os = "android")]
        self.app.state::<NearbyService>().update(
            &req.request_id.to_string(),
            matches!(self.direction, Direction::Receive),
            status,
            progress,
        );
        match &self.direction {
            Direction::Send { device_id, .. } => {
                let _ = self.app.emit(
                    EVENT_SEND_STATUS,
                    NearbySendStatusEvent {
                        device_id: device_id.clone(),
                        request_id: req.request_id.to_string(),
                        status: status.to_string(),
                        progress,
                        channel,
                        message,
                    },
                );
            }
            Direction::Receive => {
                let _ = self.app.emit(
                    EVENT_RECEIVE_STATUS,
                    NearbyReceiveStatusEvent {
                        request_id: req.request_id.to_string(),
                        sender_name: req.sender_name.to_string(),
                        file_name: req.file_name.to_string(),
                        status: status.to_string(),
                        progress,
                        channel,
                        message,
                    },
                );
            }
        }
    }

    fn connecting(&self, message: &str) {
        self.status("connecting", None, Some(message.into()));
    }

    async fn negotiate_send(
        &self,
        state: &NearbyState,
        address: &str,
    ) -> Result<Option<NegotiatedTransfer>, String> {
        self.preparing_request("Checking Wi-Fi access…");
        let mut running = state.running.subscribe();
        if !*running.borrow() {
            return Err("Nearby discovery stopped".into());
        }
        let wifi = WifiRoles::prepare(&self.app).await?;
        self.preparing_request("Connecting to device…");
        let scan = self.app.state::<ScanVisibility>();
        let exchange = async {
            let mut session = btp::Session::connect(&self.app, address).await?;
            self.preparing_request("Sending transfer request…");
            let result = self.offer(&mut session, wifi).await;
            if let Err(error) = session.close().await {
                tracing::warn!("Failed to close Nearby BLE connection: {error}");
            }
            result
        };
        tokio::select! {
            biased;
            _ = running.changed() => Err("Nearby discovery stopped".into()),
            result = scan.with_scan_paused(exchange) => result,
        }
    }

    async fn negotiate_receive(
        &self,
        state: &NearbyState,
        session: &mut btp::Session<'_>,
        sender_wifi: WifiRoles,
        public_key: &[u8; 32],
    ) -> Result<Option<NegotiatedTransfer>, String> {
        #[cfg(target_os = "android")]
        self.app.state::<NearbyService>().update(
            &self.request.request_id.to_string(),
            true,
            "waiting",
            None,
        );
        let confirmation = tokio::time::timeout(
            INCOMING_CONFIRM_TIMEOUT,
            confirm_incoming_transfer(&self.app, &self.request),
        );
        let accepted = session.wait(confirmation).await?.unwrap_or(false);
        if !accepted || !*state.running.borrow() {
            decline(session, None).await;
            self.status("rejected", None, None);
            return Ok(None);
        }
        self.connecting("Checking Wi-Fi access…");
        let setup = session
            .wait(self.prepare_receiver(sender_wifi, public_key))
            .await?;
        let (decision, host, secrets, output_dir) = match setup {
            Ok(setup) => setup,
            Err(error) => {
                decline(
                    session,
                    Some("Receiver could not prepare the Wi-Fi transfer"),
                )
                .await;
                return Err(error);
            }
        };
        session.send(&decision).await?;
        let endpoint = match host {
            Some(host) => host,
            None => {
                let enc = self.wait_for_sender(session).await?;
                Endpoint::Join(decrypt_hotspot_credentials(&secrets.hotspot_key, enc)?)
            }
        };
        Ok(Some(NegotiatedTransfer {
            endpoint,
            password: secrets.one_time_password,
            output_dir: Some(output_dir),
        }))
    }

    async fn run(&self, ready: NegotiatedTransfer) {
        let NegotiatedTransfer {
            endpoint,
            password,
            output_dir,
        } = ready;

        self.connecting(match endpoint {
            Endpoint::Host(..) => "Waiting for peer to join hotspot…",
            Endpoint::Join(_) => "Joining temporary Wi-Fi hotspot…",
        });
        let result = endpoint
            .transfer(&self.app, |stream| {
                self.transfer_file(stream, &password, output_dir.as_deref())
            })
            .await;
        match result {
            Ok(()) => {
                let message = output_dir.map(|path| format!("Saved to {}", path.display()));
                self.status("completed", Some(100), message);
            }
            Err(error) => self.status("error", None, Some(error)),
        }
    }

    async fn prepare_receiver(
        &self,
        sender_wifi: WifiRoles,
        public_key: &[u8; 32],
    ) -> Result<(SignalMessage, Option<Endpoint>, DerivedSecrets, PathBuf), String> {
        let req = &self.request;
        let (private, public) = generate_x25519_keypair()?;
        let secrets = derive_session_secrets(private, public_key, req.request_id)?;
        let output_dir = PathBuf::from(crate::utils::get_default_folder(self.app.clone())?);
        let wifi = WifiRoles::prepare(&self.app).await?;
        let host = hotspot::select_host(platform(), wifi, &req.sender_os, sender_wifi)?;
        let (endpoint, hotspot_enc) = match host {
            Host::Receiver => {
                let (endpoint, enc) = self.start_host(&secrets).await?;
                (Some(endpoint), Some(enc))
            }
            Host::Sender => (None, None),
        };
        let decision = SignalMessage::TransferDecision {
            accepted: true,
            sender_hosts: host == Host::Sender,
            x25519_pubkey: Some(public),
            hotspot_enc,
            reason: None,
            setup_failed: false,
        };
        Ok((decision, endpoint, secrets, output_dir))
    }

    async fn wait_for_sender(&self, session: &mut btp::Session<'_>) -> Result<Vec<u8>, String> {
        self.connecting("Waiting for sender's temporary hotspot…");
        let signal = tokio::time::timeout(HOTSPOT_READY_WAIT_TIMEOUT, session.recv())
            .await
            .map_err(|_| "Timed out waiting for sender hotspot credentials".to_string())??;
        let result = match signal {
            SignalMessage::HotspotReady { hotspot_enc } => Ok(hotspot_enc),
            SignalMessage::HotspotFailed => Err("Sender could not start the hotspot".into()),
            _ => return Err("Expected hotspot status".into()),
        };
        session.send(&SignalMessage::HotspotReceived).await?;
        result
    }

    async fn start_host(&self, secrets: &DerivedSecrets) -> Result<(Endpoint, Vec<u8>), String> {
        self.connecting("Starting temporary Wi-Fi hotspot…");
        let endpoint = Endpoint::host(&self.app).await?;
        let enc = encrypt_hotspot_credentials(&secrets.hotspot_key, &endpoint.credentials()?)?;
        Ok((endpoint, enc))
    }

    async fn offer(
        &self,
        session: &mut btp::Session<'_>,
        wifi: WifiRoles,
    ) -> Result<Option<NegotiatedTransfer>, String> {
        let req = &self.request;
        let (private, public) = generate_x25519_keypair()?;
        let offer = SignalMessage::TransferOffer {
            request_id: req.request_id.into_bytes(),
            sender_name: req.sender_name.clone(),
            sender_os: req.sender_os.clone(),
            wifi,
            file_name: req.file_name.clone(),
            total_size: req.total_size,
            is_folder: req.is_folder,
            x25519_pubkey: public,
        };
        session.send(&offer).await?;
        self.status("waiting", None, None);
        let response = tokio::time::timeout(DECISION_TIMEOUT, session.recv())
            .await
            .map_err(|_| "Timed out waiting for transfer decision".to_string())??;
        let SignalMessage::TransferDecision {
            accepted,
            sender_hosts,
            x25519_pubkey,
            hotspot_enc,
            reason,
            setup_failed,
        } = response
        else {
            return Err("Expected a transfer decision".into());
        };
        if !accepted {
            if setup_failed {
                return Err(reason.unwrap_or_else(|| "Receiver setup failed".into()));
            }
            self.status("rejected", None, reason);
            return Ok(None);
        }
        let public = x25519_pubkey.ok_or("Missing receiver public key")?;
        let secrets = derive_session_secrets(private, &public, req.request_id)?;
        let endpoint = if sender_hosts {
            let (endpoint, hotspot_enc) = match session.wait(self.start_host(&secrets)).await? {
                Ok(started) => started,
                Err(e) => {
                    let _ = self.follow_up(session, SignalMessage::HotspotFailed).await;
                    return Err(e);
                }
            };
            self.follow_up(session, SignalMessage::HotspotReady { hotspot_enc })
                .await?;
            endpoint
        } else {
            let enc = hotspot_enc.ok_or("Missing receiver hotspot credentials")?;
            Endpoint::Join(decrypt_hotspot_credentials(&secrets.hotspot_key, enc)?)
        };
        Ok(Some(NegotiatedTransfer {
            endpoint,
            password: secrets.one_time_password,
            output_dir: None,
        }))
    }

    async fn follow_up(
        &self,
        session: &mut btp::Session<'_>,
        message: SignalMessage,
    ) -> Result<(), String> {
        session.send(&message).await?;
        match tokio::time::timeout(Duration::from_secs(15), session.recv()).await {
            Ok(Ok(SignalMessage::HotspotReceived)) => Ok(()),
            Ok(Err(error)) => Err(error),
            _ => Err("Peer did not acknowledge hotspot status".into()),
        }
    }

    async fn transfer_file(
        &self,
        stream: TcpStream,
        password: &str,
        output_dir: Option<&std::path::Path>,
    ) -> Result<(), String> {
        stream.set_nodelay(true).map_err(|e| e.to_string())?;
        #[cfg(target_os = "android")]
        let mut cancellation = self.app.state::<NearbyService>().cancellation();
        self.status("transferring", Some(0), None);
        let (tx, mut rx) = mpsc::channel(32);
        let operation = async {
            match &self.direction {
                Direction::Receive => flying::receive::run_receiver(
                    Box::new(stream),
                    password,
                    output_dir.unwrap(),
                    Some(tx),
                )
                .await
                .map_err(|e| format!("Receive failed: {e}")),
                Direction::Send { file_uri, .. } => {
                    #[cfg(target_os = "android")]
                    let result = {
                        let uri = FsUri::from_json_str(file_uri)
                            .map_err(|e| format!("Invalid Android file URI: {e}"))?;
                        crate::sender::run_send_android(
                            &self.app,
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
                Some(pct) = rx.recv() => self.status("transferring", Some(pct), None),
            }
        }
    }
}

async fn decline(session: &mut btp::Session<'_>, setup_error: Option<&str>) {
    let decision = SignalMessage::TransferDecision {
        accepted: false,
        sender_hosts: false,
        x25519_pubkey: None,
        hotspot_enc: None,
        reason: Some(setup_error.unwrap_or("Declined by receiver").to_string()),
        setup_failed: setup_error.is_some(),
    };
    let _ = session.send(&decision).await;
}
