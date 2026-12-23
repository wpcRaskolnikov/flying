use super::{
    Direction, Transfer, WifiLink,
    crypto::{
        DerivedSecrets, decrypt_hotspot_credentials, derive_session_secrets,
        encrypt_hotspot_credentials, generate_x25519_keypair,
    },
    dialog::confirm_incoming_transfer,
    get_file_metadata,
    hotspot::{self, Endpoint, Host, WifiRoles},
    protocol::{SignalMessage, TransferRequest},
};
use crate::nearby::{
    NearbyState,
    ble::{BtpSession, DiscoveryManager},
    events::TransferReporter,
};
use flying::metadata::Type;
use std::path::PathBuf;
use std::time::Duration;
use tauri::AppHandle;
use tauri_plugin_os::platform;
use tokio::sync::{OwnedMutexGuard, watch};
use uuid::Uuid;

const INCOMING_CONFIRM_TIMEOUT: Duration = Duration::from_secs(60);
const HOTSPOT_READY_WAIT_TIMEOUT: Duration =
    hotspot::HOST_TIMEOUT.saturating_add(Duration::from_secs(10));
// A receiver that hosts replies only after confirmation, Wi-Fi permission and AP startup.
const DECISION_TIMEOUT: Duration = INCOMING_CONFIRM_TIMEOUT
    .saturating_add(hotspot::PREPARE_TIMEOUT)
    .saturating_add(HOTSPOT_READY_WAIT_TIMEOUT);

pub struct Negotiation {
    app: AppHandle,
    request: TransferRequest,
    reporter: TransferReporter,
    permit: OwnedMutexGuard<()>,
}

struct ReceiverSetup {
    decision: SignalMessage,
    endpoint: Option<Endpoint>,
    secrets: DerivedSecrets,
    output_dir: PathBuf,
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

pub async fn send_to_peer(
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
    if !state.peers.contains(&ble_address) {
        return Err("Nearby peer not found".into());
    }
    let meta = get_file_metadata(&app, &file_uri).await?;
    let is_folder = meta.transfer_type == Type::Folder;
    let request = TransferRequest {
        request_id: Uuid::new_v4(),
        sender_name: state.discovery.config().device_name,
        sender_os: platform().into(),
        file_name: meta.relative_path,
        total_size: if is_folder { 0 } else { meta.size },
        is_folder,
    };
    let request_id = request.request_id;
    let reporter = TransferReporter::sending(app.clone(), request_id, ble_address.clone());
    let negotiation = Negotiation {
        app,
        request,
        reporter,
        permit,
    };
    let running = state.discovery.subscribe();
    tauri::async_runtime::spawn(async move {
        match negotiation.send(running, &ble_address, file_uri).await {
            Ok(Some(transfer)) => transfer.run().await,
            Ok(None) => (),
            Err(error) => tracing::warn!("Nearby send negotiation failed: {error}"),
        }
    });
    Ok(request_id.to_string())
}

impl Negotiation {
    async fn send(
        self,
        running: watch::Receiver<bool>,
        ble_address: &str,
        file_uri: String,
    ) -> Result<Option<Transfer>, String> {
        let link = self
            .exchange(running, ble_address)
            .await
            .inspect_err(|error| self.reporter.failed(error))?;
        Ok(link.map(|link| self.ready(link, Direction::Send { file_uri })))
    }

    fn ready(self, link: WifiLink, direction: Direction) -> Transfer {
        Transfer::new(self.app, self.reporter, link, direction, self.permit)
    }

    async fn exchange(
        &self,
        mut running: watch::Receiver<bool>,
        address: &str,
    ) -> Result<Option<WifiLink>, String> {
        self.reporter.connecting("Checking Wi-Fi access…");
        if !*running.borrow() {
            return Err("Nearby discovery stopped".into());
        }
        let wifi = WifiRoles::prepare(&self.app).await?;
        self.reporter.connecting("Connecting to device…");
        let exchange = async {
            let mut session = BtpSession::connect(&self.app, address).await?;
            self.reporter.connecting("Sending transfer request…");
            let result = self.offer(&mut session, wifi).await;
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

    async fn offer(
        &self,
        session: &mut BtpSession<'_>,
        wifi: WifiRoles,
    ) -> Result<Option<WifiLink>, String> {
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
        send_signal(session, &offer).await?;
        self.reporter.waiting();
        let response = tokio::time::timeout(DECISION_TIMEOUT, recv_signal(session))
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
            self.reporter.rejected(reason);
            return Ok(None);
        }
        let public = x25519_pubkey.ok_or("Missing receiver public key")?;
        let secrets = derive_session_secrets(private, &public, req.request_id)?;
        let endpoint = if sender_hosts {
            let (endpoint, hotspot_enc) = match session.wait(self.start_host(&secrets)).await? {
                Ok(started) => started,
                Err(e) => {
                    let _ = send_hotspot_status(session, SignalMessage::HotspotFailed).await;
                    return Err(e);
                }
            };
            send_hotspot_status(session, SignalMessage::HotspotReady { hotspot_enc }).await?;
            endpoint
        } else {
            let enc = hotspot_enc.ok_or("Missing receiver hotspot credentials")?;
            Endpoint::Join(decrypt_hotspot_credentials(&secrets.hotspot_key, enc)?)
        };
        Ok(Some(WifiLink {
            endpoint,
            password: secrets.one_time_password,
        }))
    }

    pub async fn receive(
        app: &AppHandle,
        state: &NearbyState,
        session: &mut BtpSession<'_>,
    ) -> Result<Option<Transfer>, String> {
        let SignalMessage::TransferOffer {
            request_id,
            sender_name,
            sender_os,
            wifi,
            file_name,
            total_size,
            is_folder,
            x25519_pubkey,
        } = recv_signal(session).await?
        else {
            return Err("Expected a transfer offer".into());
        };
        if !state.discovery.is_running() {
            return Ok(None);
        }
        let Some(permit) = state.ble.try_acquire_transfer().await else {
            decline(session, Some("Another Nearby transfer is in progress")).await;
            return Ok(None);
        };
        let request = TransferRequest {
            request_id: Uuid::from_bytes(request_id),
            sender_name,
            sender_os,
            file_name,
            total_size,
            is_folder,
        };
        let reporter = TransferReporter::receiving(app.clone(), &request);
        let negotiation = Self {
            app: app.clone(),
            request,
            reporter,
            permit,
        };
        let result = {
            let mut pending = PendingReceive(Some(&negotiation.reporter));
            let result = negotiation
                .respond_to_offer(&state.discovery, session, wifi, &x25519_pubkey)
                .await;
            pending.0 = None;
            result
        };
        let accepted = result.inspect_err(|error| negotiation.reporter.failed(error))?;
        Ok(accepted
            .map(|(link, output_dir)| negotiation.ready(link, Direction::Receive { output_dir })))
    }

    async fn respond_to_offer(
        &self,
        discovery: &DiscoveryManager,
        session: &mut BtpSession<'_>,
        sender_wifi: WifiRoles,
        public_key: &[u8; 32],
    ) -> Result<Option<(WifiLink, PathBuf)>, String> {
        self.reporter.waiting();
        let confirmation = tokio::time::timeout(
            INCOMING_CONFIRM_TIMEOUT,
            confirm_incoming_transfer(&self.app, &self.request),
        );
        let accepted = session.wait(confirmation).await?.unwrap_or(false);
        if !accepted || !discovery.is_running() {
            decline(session, None).await;
            self.reporter.rejected(None);
            return Ok(None);
        }
        self.reporter.connecting("Checking Wi-Fi access…");
        let setup = session
            .wait(self.prepare_receiver(sender_wifi, public_key))
            .await?;
        let setup = match setup {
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
        send_signal(session, &setup.decision).await?;
        let endpoint = match setup.endpoint {
            Some(host) => host,
            None => {
                let enc = self.wait_for_sender(session).await?;
                Endpoint::Join(decrypt_hotspot_credentials(
                    &setup.secrets.hotspot_key,
                    enc,
                )?)
            }
        };
        let link = WifiLink {
            endpoint,
            password: setup.secrets.one_time_password,
        };
        Ok(Some((link, setup.output_dir)))
    }

    async fn prepare_receiver(
        &self,
        sender_wifi: WifiRoles,
        public_key: &[u8; 32],
    ) -> Result<ReceiverSetup, String> {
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
        Ok(ReceiverSetup {
            decision,
            endpoint,
            secrets,
            output_dir,
        })
    }

    async fn wait_for_sender(&self, session: &mut BtpSession<'_>) -> Result<Vec<u8>, String> {
        self.reporter
            .connecting("Waiting for sender's temporary hotspot…");
        let signal = tokio::time::timeout(HOTSPOT_READY_WAIT_TIMEOUT, recv_signal(session))
            .await
            .map_err(|_| "Timed out waiting for sender hotspot credentials".to_string())??;
        let result = match signal {
            SignalMessage::HotspotReady { hotspot_enc } => Ok(hotspot_enc),
            SignalMessage::HotspotFailed => Err("Sender could not start the hotspot".into()),
            _ => return Err("Expected hotspot status".into()),
        };
        send_signal(session, &SignalMessage::HotspotReceived).await?;
        result
    }

    async fn start_host(&self, secrets: &DerivedSecrets) -> Result<(Endpoint, Vec<u8>), String> {
        self.reporter
            .connecting("Starting temporary Wi-Fi hotspot…");
        let endpoint = Endpoint::host(&self.app).await?;
        let enc = encrypt_hotspot_credentials(&secrets.hotspot_key, &endpoint.credentials()?)?;
        Ok((endpoint, enc))
    }
}

async fn send_signal(session: &mut BtpSession<'_>, message: &SignalMessage) -> Result<(), String> {
    session.send(&message.encode()?).await
}

async fn recv_signal(session: &mut BtpSession<'_>) -> Result<SignalMessage, String> {
    SignalMessage::decode(&session.recv().await?)
}

async fn send_hotspot_status(
    session: &mut BtpSession<'_>,
    message: SignalMessage,
) -> Result<(), String> {
    send_signal(session, &message).await?;
    match tokio::time::timeout(Duration::from_secs(15), recv_signal(session)).await {
        Ok(Ok(SignalMessage::HotspotReceived)) => Ok(()),
        Ok(Err(error)) => Err(error),
        _ => Err("Peer did not acknowledge hotspot status".into()),
    }
}

async fn decline(session: &mut BtpSession<'_>, setup_error: Option<&str>) {
    let decision = SignalMessage::TransferDecision {
        accepted: false,
        sender_hosts: false,
        x25519_pubkey: None,
        hotspot_enc: None,
        reason: Some(setup_error.unwrap_or("Declined by receiver").to_string()),
        setup_failed: setup_error.is_some(),
    };
    let _ = send_signal(session, &decision).await;
}
