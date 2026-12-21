use crate::hotspot::{self, Endpoint, WifiRoles};
use crate::nearby::{
    EVENT_RECEIVE_STATUS, EVENT_SEND_STATUS, IncomingTransferRequest, NearbyPeerDto,
    NearbyReceiveStatusEvent, NearbySendStatusEvent, NearbyState, ScanVisibility, btp,
    config::local_os_name,
    crypto::{
        DerivedSecrets, decrypt_hotspot_credentials, derive_session_secrets,
        encrypt_hotspot_credentials, generate_x25519_keypair,
    },
    dialog::confirm_incoming_transfer,
    file::inspect_outbound_item,
};
#[cfg(target_os = "android")]
use crate::nearby_service::NearbyService;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tauri::{AppHandle, Emitter, Manager};
#[cfg(target_os = "android")]
use tauri_plugin_android_fs::FsUri;
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use uuid::Uuid;

const INCOMING_CONFIRM_TIMEOUT: Duration = Duration::from_secs(60);
const HOTSPOT_READY_WAIT_TIMEOUT: Duration =
    hotspot::HOST_TIMEOUT.saturating_add(Duration::from_secs(10));
// A receiver that hosts replies only after confirmation, Wi-Fi permission and AP startup.
const DECISION_TIMEOUT: Duration = INCOMING_CONFIRM_TIMEOUT
    .saturating_add(hotspot::PREPARE_TIMEOUT)
    .saturating_add(HOTSPOT_READY_WAIT_TIMEOUT);

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all_fields = "camelCase")]
pub(crate) enum SignalMessage {
    TransferOffer {
        request_id: String,
        sender_device_id: String,
        sender_name: String,
        sender_os: String,
        wifi: WifiRoles,
        file_name: String,
        total_size: u64,
        is_folder: bool,
        x25519_pubkey: String,
    },
    TransferDecision {
        accepted: bool,
        #[serde(default)]
        sender_hosts: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        x25519_pubkey: Option<String>,
        /// AES-256-GCM encrypted `HotspotCredentials` when receiver hosts the SoftAP.
        #[serde(skip_serializing_if = "Option::is_none")]
        hotspot_enc: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        setup_failed: bool,
    },
    HotspotReady {
        hotspot_enc: String,
    },
    HotspotFailed,
    // BTP send only queues a message. Keep the link alive until the receiver
    // has actually obtained the last signal, including all its fragments.
    HotspotReceived,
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

    let (file_name, total_size, is_folder) = inspect_outbound_item(&app, &file_uri).await?;
    let request_id = Uuid::new_v4().to_string();

    let (sender_device_id, sender_name) = {
        let cfg = state.config.lock().unwrap();
        (cfg.device_id.clone(), cfg.device_name.clone())
    };

    let req_id_ret = request_id.clone();
    let state_clone = state.clone();
    let peer_key = peer.device_id.clone();
    *state_clone.active_outbound_peer.lock().unwrap() = Some(peer_key.clone());

    tauri::async_runtime::spawn(async move {
        let request = IncomingTransferRequest {
            request_id: &request_id,
            sender_device_id: &sender_device_id,
            sender_name: &sender_name,
            sender_os: local_os_name(),
            file_name: &file_name,
            total_size,
            is_folder,
        };
        let mut transfer = Transfer {
            app: &app,
            request,
            direction: Direction::Send {
                peer: &peer,
                file_uri: &file_uri,
            },
        };
        transfer.run(&state_clone).await;

        state_clone.refresh_peer(&peer_key);
        *state_clone.active_outbound_peer.lock().unwrap() = None;
        drop(permit);
    });

    Ok(req_id_ret)
}

pub(crate) async fn handle_inbound_signal(
    app: AppHandle,
    state: Arc<NearbyState>,
    mut channel: btp::Channel,
) {
    let Ok(SignalMessage::TransferOffer {
        request_id,
        sender_device_id,
        sender_name,
        sender_os,
        wifi,
        file_name,
        total_size,
        is_folder,
        x25519_pubkey,
    }) = channel.recv().await
    else {
        return;
    };
    if !*state.running.borrow() {
        return;
    }
    let Ok(_permit) = state.transfer_lock.try_lock() else {
        decline(&channel, Some("Another Nearby transfer is in progress")).await;
        return;
    };
    let request = IncomingTransferRequest {
        request_id: &request_id,
        sender_device_id: &sender_device_id,
        sender_name: &sender_name,
        sender_os: &sender_os,
        file_name: &file_name,
        total_size,
        is_folder,
    };
    Transfer {
        app: &app,
        request,
        direction: Direction::Receive {
            sender_wifi: wifi,
            public_key: &x25519_pubkey,
            channel: &mut channel,
        },
    }
    .run(&state)
    .await;
}

enum Direction<'a> {
    Send {
        peer: &'a NearbyPeerDto,
        file_uri: &'a str,
    },
    Receive {
        sender_wifi: WifiRoles,
        public_key: &'a str,
        channel: &'a mut btp::Channel,
    },
}

struct Transfer<'a> {
    app: &'a AppHandle,
    request: IncomingTransferRequest<'a>,
    direction: Direction<'a>,
}

impl Transfer<'_> {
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
            req.request_id,
            matches!(self.direction, Direction::Receive { .. }),
            status,
            progress,
        );
        match &self.direction {
            Direction::Send { peer, .. } => {
                let _ = self.app.emit(
                    EVENT_SEND_STATUS,
                    NearbySendStatusEvent {
                        device_id: peer.device_id.clone(),
                        request_id: req.request_id.to_string(),
                        status: status.to_string(),
                        progress,
                        channel,
                        message,
                    },
                );
            }
            Direction::Receive { .. } => {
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

    async fn run(&mut self, state: &Arc<NearbyState>) {
        if let Err(error) = self.execute(state).await {
            self.status("error", None, Some(error));
        }
    }

    async fn execute(&mut self, state: &Arc<NearbyState>) -> Result<(), String> {
        let (endpoint, secrets, output_dir) = match &mut self.direction {
            Direction::Send { peer, .. } => {
                let peer_addr = peer.ble_address.clone();
                self.preparing_request("Checking Wi-Fi access…");
                let mut running = state.running.subscribe();
                if !*running.borrow() {
                    return Err("Nearby discovery stopped".into());
                }
                let wifi = WifiRoles::prepare(self.app).await?;
                self.preparing_request("Connecting to device…");
                let scan = self.app.state::<ScanVisibility>();
                let exchange = btp::connect(
                    self.app,
                    &peer_addr,
                    || self.status("waiting", None, None),
                    async |mut channel| {
                        self.preparing_request("Sending transfer request…");
                        self.offer(&mut channel, wifi).await
                    },
                );
                let result = tokio::select! {
                    biased;
                    _ = running.changed() => return Err("Nearby discovery stopped".into()),
                    result = scan.with_scan_paused(exchange) => result,
                };
                let Some((endpoint, secrets)) = result? else {
                    return Ok(());
                };
                (endpoint, secrets, None)
            }
            Direction::Receive {
                sender_wifi,
                public_key,
                channel,
            } => {
                let sender_wifi = *sender_wifi;
                let public_key = *public_key;
                let id = self.request.request_id;
                #[cfg(target_os = "android")]
                self.app
                    .state::<NearbyService>()
                    .update(id, true, "waiting", None);
                let accepted = tokio::select! {
                    result = tokio::time::timeout(
                        INCOMING_CONFIRM_TIMEOUT,
                        confirm_incoming_transfer(self.app, state, &self.request),
                    ) => result.unwrap_or(false),
                    _ = channel.closed() => false,
                };
                state.pending_incoming.lock().unwrap().remove(id);
                if !accepted || !*state.running.borrow() {
                    if let Direction::Receive { channel, .. } = &self.direction {
                        decline(channel, None).await;
                    }
                    self.status("rejected", None, None);
                    return Ok(());
                }
                self.connecting("Checking Wi-Fi access…");
                let (decision, host, secrets, output_dir) =
                    match self.prepare_receiver(sender_wifi, public_key).await {
                        Ok(setup) => setup,
                        Err(e) => {
                            if let Direction::Receive { channel, .. } = &self.direction {
                                decline(
                                    channel,
                                    Some("Receiver could not prepare the Wi-Fi transfer"),
                                )
                                .await;
                            }
                            return Err(e);
                        }
                    };
                let endpoint = if let Some(host) = host {
                    if let Direction::Receive { channel, .. } = &self.direction {
                        channel.send(&decision).await?;
                    }
                    host
                } else {
                    let enc = self.wait_for_sender(decision).await?;
                    Endpoint::Join(decrypt_hotspot_credentials(&secrets.hotspot_key, &enc)?)
                };
                (endpoint, secrets, Some(output_dir))
            }
        };

        self.connecting(match endpoint {
            Endpoint::Host(..) => "Waiting for peer to join hotspot…",
            Endpoint::Join(_) => "Joining temporary Wi-Fi hotspot…",
        });
        endpoint
            .transfer(self.app, |stream| {
                self.transfer_file(stream, &secrets.one_time_password, output_dir.as_deref())
            })
            .await?;
        let message = output_dir.map(|path| format!("Saved to {}", path.display()));
        self.status("completed", Some(100), message);
        Ok(())
    }

    async fn prepare_receiver(
        &self,
        sender_wifi: WifiRoles,
        public_key: &str,
    ) -> Result<(SignalMessage, Option<Endpoint>, DerivedSecrets, PathBuf), String> {
        let req = &self.request;
        let (private, public) = generate_x25519_keypair()?;
        let secrets = derive_session_secrets(private, public_key, req.request_id)?;
        let output_dir = PathBuf::from(crate::utils::get_default_folder(self.app.clone())?);
        let wifi = WifiRoles::prepare(self.app).await?;
        let host = hotspot::receiver_hosts(local_os_name(), wifi, req.sender_os, sender_wifi)?;
        let (endpoint, hotspot_enc) = if host {
            let (endpoint, enc) = self.start_host(&secrets).await?;
            (Some(endpoint), Some(enc))
        } else {
            (None, None)
        };
        let decision = SignalMessage::TransferDecision {
            accepted: true,
            sender_hosts: !host,
            x25519_pubkey: Some(public),
            hotspot_enc,
            reason: None,
            setup_failed: false,
        };
        Ok((decision, endpoint, secrets, output_dir))
    }

    async fn wait_for_sender(&mut self, decision: SignalMessage) -> Result<String, String> {
        if let Direction::Receive { channel, .. } = &self.direction {
            channel.send(&decision).await?;
        }
        self.connecting("Waiting for sender's temporary hotspot…");
        let Direction::Receive { channel, .. } = &mut self.direction else {
            unreachable!()
        };
        let signal = tokio::time::timeout(HOTSPOT_READY_WAIT_TIMEOUT, channel.recv())
            .await
            .map_err(|_| "Timed out waiting for sender hotspot credentials".to_string())??;
        let result = match signal {
            SignalMessage::HotspotReady { hotspot_enc } => Ok(hotspot_enc),
            SignalMessage::HotspotFailed => Err("Sender could not start the hotspot".into()),
            _ => return Err("Expected hotspot status".into()),
        };
        channel.send(&SignalMessage::HotspotReceived).await?;
        result
    }

    async fn start_host(&self, secrets: &DerivedSecrets) -> Result<(Endpoint, String), String> {
        self.connecting("Starting temporary Wi-Fi hotspot…");
        let (endpoint, creds) = Endpoint::host(self.app).await?;
        let enc = encrypt_hotspot_credentials(&secrets.hotspot_key, &creds)?;
        Ok((endpoint, enc))
    }

    async fn offer(
        &self,
        channel: &mut btp::Channel,
        wifi: WifiRoles,
    ) -> Result<Option<(Endpoint, DerivedSecrets)>, String> {
        let req = &self.request;
        let (private, public) = generate_x25519_keypair()?;
        let offer = SignalMessage::TransferOffer {
            request_id: req.request_id.into(),
            sender_device_id: req.sender_device_id.into(),
            sender_name: req.sender_name.into(),
            sender_os: req.sender_os.into(),
            wifi,
            file_name: req.file_name.into(),
            total_size: req.total_size,
            is_folder: req.is_folder,
            x25519_pubkey: public,
        };
        channel.send(&offer).await?;
        let response = tokio::time::timeout(DECISION_TIMEOUT, channel.recv())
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
            let (endpoint, hotspot_enc) = match self.start_host(&secrets).await {
                Ok(started) => started,
                Err(e) => {
                    let _ = self.follow_up(channel, SignalMessage::HotspotFailed).await;
                    return Err(e);
                }
            };
            self.follow_up(channel, SignalMessage::HotspotReady { hotspot_enc })
                .await?;
            endpoint
        } else {
            let enc = hotspot_enc.ok_or("Missing receiver hotspot credentials")?;
            Endpoint::Join(decrypt_hotspot_credentials(&secrets.hotspot_key, &enc)?)
        };
        Ok(Some((endpoint, secrets)))
    }

    async fn follow_up(
        &self,
        channel: &mut btp::Channel,
        message: SignalMessage,
    ) -> Result<(), String> {
        channel.send(&message).await?;
        match tokio::time::timeout(Duration::from_secs(15), channel.recv()).await {
            Ok(Ok(SignalMessage::HotspotReceived)) => Ok(()),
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
                Direction::Receive { .. } => flying::receive::run_receiver(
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
                            self.app,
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

async fn decline(channel: &btp::Channel, setup_error: Option<&str>) {
    let decision = SignalMessage::TransferDecision {
        accepted: false,
        sender_hosts: false,
        x25519_pubkey: None,
        hotspot_enc: None,
        reason: Some(setup_error.unwrap_or("Declined by receiver").to_string()),
        setup_failed: setup_error.is_some(),
    };
    let _ = channel.send(&decision).await;
}
