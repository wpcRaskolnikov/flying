use super::{
    BtpSession, DerivedSecrets, Endpoint, HOST_TIMEOUT, Host, INCOMING_CONFIRM_TIMEOUT,
    PREPARE_TIMEOUT, SignalMessage, TransferReporter, TransferRequest, WifiCapabilities, WifiLink,
    decrypt_hotspot_credentials, derive_session_secrets, encrypt_hotspot_credentials,
    generate_x25519_keypair, select_host,
};
use std::time::Duration;
use tauri::AppHandle;
use tauri_plugin_os::platform;
use uuid::Uuid;

const HOTSPOT_READY_WAIT_TIMEOUT: Duration = HOST_TIMEOUT.saturating_add(Duration::from_secs(10));
// A receiver that hosts replies only after confirmation, Wi-Fi permission and AP startup.
const DECISION_TIMEOUT: Duration = INCOMING_CONFIRM_TIMEOUT
    .saturating_add(PREPARE_TIMEOUT)
    .saturating_add(HOTSPOT_READY_WAIT_TIMEOUT);

pub(super) struct Negotiation<'a> {
    pub(super) app: &'a AppHandle,
    pub(super) request: &'a TransferRequest,
    pub(super) reporter: &'a TransferReporter,
}

struct ReceiverSetup {
    decision: SignalMessage,
    endpoint: Option<Endpoint>,
    secrets: DerivedSecrets,
}

impl Negotiation<'_> {
    pub(super) async fn offer(
        &self,
        session: &mut BtpSession<'_>,
        wifi: WifiCapabilities,
    ) -> Result<Option<WifiLink>, String> {
        let req = self.request;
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

    pub(super) async fn read_offer(
        session: &mut BtpSession<'_>,
    ) -> Result<(TransferRequest, WifiCapabilities, [u8; 32]), String> {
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
        let request = TransferRequest {
            request_id: Uuid::from_bytes(request_id),
            sender_name,
            sender_os,
            file_name,
            total_size,
            is_folder,
        };
        Ok((request, wifi, x25519_pubkey))
    }

    pub(super) async fn decline(session: &mut BtpSession<'_>, setup_error: Option<&str>) {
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

    pub(super) async fn setup_failed(session: &mut BtpSession<'_>) {
        Self::decline(
            session,
            Some("Receiver could not prepare the Wi-Fi transfer"),
        )
        .await;
    }

    pub(super) async fn accept(
        &self,
        session: &mut BtpSession<'_>,
        sender_wifi: WifiCapabilities,
        public_key: &[u8; 32],
    ) -> Result<WifiLink, String> {
        let setup = session
            .wait(self.prepare_receiver(sender_wifi, public_key))
            .await?;
        let setup = match setup {
            Ok(setup) => setup,
            Err(error) => {
                Self::setup_failed(session).await;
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
        Ok(WifiLink {
            endpoint,
            password: setup.secrets.one_time_password,
        })
    }

    async fn prepare_receiver(
        &self,
        sender_wifi: WifiCapabilities,
        public_key: &[u8; 32],
    ) -> Result<ReceiverSetup, String> {
        let req = self.request;
        let (private, public) = generate_x25519_keypair()?;
        let secrets = derive_session_secrets(private, public_key, req.request_id)?;
        let wifi = WifiCapabilities::prepare(self.app).await?;
        let host = select_host(platform(), wifi, &req.sender_os, sender_wifi)?;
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
        let endpoint = Endpoint::host(self.app).await?;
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
