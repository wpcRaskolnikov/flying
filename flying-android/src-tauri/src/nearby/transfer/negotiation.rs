use super::{
    BtpSession, DerivedSecrets, Endpoint, HOST_TIMEOUT, Host, INCOMING_CONFIRM_TIMEOUT,
    LAN_PROBE_TIMEOUT, LanListener, PREPARE_TIMEOUT, SignalMessage, TransferReporter,
    TransferRequest, WifiCapabilities, WifiLink, decrypt_hotspot_credentials,
    decrypt_lan_credentials, derive_session_secrets, encrypt_hotspot_credentials,
    encrypt_lan_credentials, generate_x25519_keypair, has_local_addrs, probe_lan, select_host,
};
use std::time::Duration;
use tauri::AppHandle;
use tauri_plugin_os::platform;
use tokio::net::TcpStream;
use uuid::Uuid;

const HOTSPOT_READY_WAIT_TIMEOUT: Duration = HOST_TIMEOUT.saturating_add(Duration::from_secs(10));
const ACCEPT_TIMEOUT: Duration = INCOMING_CONFIRM_TIMEOUT.saturating_add(Duration::from_secs(15));
// Sender may prompt for Wi-Fi permission right after the brief LAN probe fails.
const POST_LAN_TIMEOUT: Duration = LAN_PROBE_TIMEOUT
    .saturating_add(PREPARE_TIMEOUT)
    .saturating_add(Duration::from_secs(15));
const HOTSPOT_DECISION_TIMEOUT: Duration =
    PREPARE_TIMEOUT.saturating_add(HOTSPOT_READY_WAIT_TIMEOUT);

pub(super) struct Negotiation<'a> {
    pub(super) app: &'a AppHandle,
    pub(super) request: &'a TransferRequest,
    pub(super) reporter: &'a TransferReporter,
}

impl Negotiation<'_> {
    pub(super) async fn offer(
        &self,
        session: &mut BtpSession<'_>,
    ) -> Result<Option<WifiLink>, String> {
        let req = self.request;
        let (private, public) = generate_x25519_keypair()?;
        let offer = SignalMessage::TransferOffer {
            request_id: req.request_id.into_bytes(),
            sender_name: req.sender_name.clone(),
            sender_os: req.sender_os.clone(),
            file_name: req.file_name.clone(),
            total_size: req.total_size,
            is_folder: req.is_folder,
            x25519_pubkey: public,
        };
        send_signal(session, &offer).await?;
        self.reporter.waiting();

        let response = tokio::time::timeout(ACCEPT_TIMEOUT, recv_signal(session))
            .await
            .map_err(|_| "Timed out waiting for transfer decision".to_string())??;
        let (peer_public, lan_enc) = match response {
            SignalMessage::TransferDeclined {
                reason,
                setup_failed,
            } => {
                if setup_failed {
                    return Err(reason.unwrap_or_else(|| "Receiver setup failed".into()));
                }
                self.reporter.rejected(reason);
                return Ok(None);
            }
            SignalMessage::TransferAccepted {
                x25519_pubkey,
                lan_enc,
            } => (x25519_pubkey, lan_enc),
            _ => return Err("Expected a transfer decision".into()),
        };

        let secrets = derive_session_secrets(private, &peer_public, req.request_id)?;
        if let Some(stream) = self.try_lan(session, lan_enc, &secrets).await? {
            send_with_ack(session, SignalMessage::LanConnected).await?;
            return Ok(Some(WifiLink {
                endpoint: Endpoint::Lan(stream),
                password: secrets.one_time_password,
            }));
        }

        let endpoint = self.offer_hotspot_fallback(session, &secrets).await?;
        Ok(Some(WifiLink {
            endpoint,
            password: secrets.one_time_password,
        }))
    }

    async fn try_lan(
        &self,
        session: &mut BtpSession<'_>,
        lan_enc: Option<Vec<u8>>,
        secrets: &DerivedSecrets,
    ) -> Result<Option<TcpStream>, String> {
        let Some(enc) = lan_enc else {
            return Ok(None);
        };
        let creds = decrypt_lan_credentials(&secrets.lan_key, enc)?;
        if creds.addrs.is_empty() || !has_local_addrs() {
            return Ok(None);
        }
        self.reporter.connecting("Trying local network…");
        session.wait(probe_lan(&creds, secrets.lan_probe_key)).await
    }

    async fn offer_hotspot_fallback(
        &self,
        session: &mut BtpSession<'_>,
        secrets: &DerivedSecrets,
    ) -> Result<Endpoint, String> {
        self.reporter.connecting("Checking Wi-Fi access…");
        let wifi = match session.wait(WifiCapabilities::prepare(self.app)).await? {
            Ok(wifi) => wifi,
            Err(error) => {
                let _ = send_with_ack(
                    session,
                    SignalMessage::FallbackFailed {
                        reason: error.clone(),
                    },
                )
                .await;
                return Err(error);
            }
        };
        send_signal(session, &SignalMessage::FallbackHotspot { wifi }).await?;
        self.reporter
            .connecting("Waiting for temporary Wi-Fi hotspot…");

        let response = tokio::time::timeout(HOTSPOT_DECISION_TIMEOUT, recv_signal(session))
            .await
            .map_err(|_| "Timed out waiting for Wi-Fi hotspot negotiation".to_string())??;
        let (sender_hosts, hotspot_enc) = match response {
            SignalMessage::TransferDeclined { reason, .. } => {
                return Err(reason.unwrap_or_else(|| "Receiver setup failed".into()));
            }
            SignalMessage::HotspotDecision {
                sender_hosts,
                hotspot_enc,
            } => (sender_hosts, hotspot_enc),
            _ => return Err("Expected hotspot decision".into()),
        };

        if sender_hosts {
            let (endpoint, hotspot_enc) = match session.wait(self.start_host(secrets)).await? {
                Ok(started) => started,
                Err(e) => {
                    let _ = send_with_ack(session, SignalMessage::HotspotFailed).await;
                    return Err(e);
                }
            };
            send_with_ack(session, SignalMessage::HotspotReady { hotspot_enc }).await?;
            Ok(endpoint)
        } else {
            let enc = hotspot_enc.ok_or("Missing receiver hotspot credentials")?;
            Ok(Endpoint::Join(decrypt_hotspot_credentials(
                &secrets.hotspot_key,
                enc,
            )?))
        }
    }

    pub(super) async fn read_offer(
        session: &mut BtpSession<'_>,
    ) -> Result<(TransferRequest, [u8; 32]), String> {
        let SignalMessage::TransferOffer {
            request_id,
            sender_name,
            sender_os,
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
        Ok((request, x25519_pubkey))
    }

    pub(super) async fn decline(session: &mut BtpSession<'_>, setup_error: Option<&str>) {
        let decision = SignalMessage::TransferDeclined {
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
        public_key: &[u8; 32],
    ) -> Result<WifiLink, String> {
        let (private, public) = match generate_x25519_keypair() {
            Ok(pair) => pair,
            Err(error) => {
                Self::setup_failed(session).await;
                return Err(error);
            }
        };
        let secrets = match derive_session_secrets(private, public_key, self.request.request_id) {
            Ok(secrets) => secrets,
            Err(error) => {
                Self::setup_failed(session).await;
                return Err(error);
            }
        };

        let (lan_enc, lan_accept) = match LanListener::bind() {
            Some(listener) => {
                self.reporter.connecting("Trying local network…");
                let enc = match encrypt_lan_credentials(&secrets.lan_key, listener.credentials()) {
                    Ok(enc) => enc,
                    Err(error) => {
                        Self::setup_failed(session).await;
                        return Err(error);
                    }
                };
                let accept = listener.spawn_accept(secrets.lan_probe_key);
                (Some(enc), Some(accept))
            }
            None => (None, None),
        };

        send_signal(
            session,
            &SignalMessage::TransferAccepted {
                x25519_pubkey: public,
                lan_enc,
            },
        )
        .await?;

        let signal = tokio::time::timeout(POST_LAN_TIMEOUT, recv_signal(session))
            .await
            .map_err(|_| "Timed out waiting for local network probe result".to_string())??;

        let sender_wifi = match signal {
            SignalMessage::LanConnected => {
                let Some(accept) = lan_accept else {
                    Self::setup_failed(session).await;
                    return Err("Peer reported LAN connection without an active listener".into());
                };
                let stream = match accept.finish().await {
                    Ok(stream) => stream,
                    Err(error) => {
                        Self::setup_failed(session).await;
                        return Err(error);
                    }
                };
                send_signal(session, &SignalMessage::Ack).await?;
                return Ok(WifiLink {
                    endpoint: Endpoint::Lan(stream),
                    password: secrets.one_time_password,
                });
            }
            SignalMessage::FallbackFailed { reason } => {
                drop(lan_accept);
                let _ = send_signal(session, &SignalMessage::Ack).await;
                return Err(reason);
            }
            SignalMessage::FallbackHotspot { wifi } => {
                // Close the LAN listener before hotspot activation reconfigures Wi-Fi.
                drop(lan_accept);
                wifi
            }
            _ => return Err("Expected LAN probe outcome".into()),
        };

        let setup = session
            .wait(self.prepare_hotspot(sender_wifi, &secrets))
            .await?;
        let (decision, endpoint) = match setup {
            Ok(setup) => setup,
            Err(error) => {
                Self::setup_failed(session).await;
                return Err(error);
            }
        };
        send_signal(session, &decision).await?;
        let endpoint = match endpoint {
            Some(host) => host,
            None => {
                let enc = self.wait_for_sender(session).await?;
                Endpoint::Join(decrypt_hotspot_credentials(&secrets.hotspot_key, enc)?)
            }
        };
        Ok(WifiLink {
            endpoint,
            password: secrets.one_time_password,
        })
    }

    async fn prepare_hotspot(
        &self,
        sender_wifi: WifiCapabilities,
        secrets: &DerivedSecrets,
    ) -> Result<(SignalMessage, Option<Endpoint>), String> {
        self.reporter.connecting("Checking Wi-Fi access…");
        let wifi = WifiCapabilities::prepare(self.app).await?;
        let host = select_host(platform(), wifi, &self.request.sender_os, sender_wifi)?;
        let (endpoint, hotspot_enc) = match host {
            Host::Receiver => {
                let (endpoint, enc) = self.start_host(secrets).await?;
                (Some(endpoint), Some(enc))
            }
            Host::Sender => (None, None),
        };
        let decision = SignalMessage::HotspotDecision {
            sender_hosts: host == Host::Sender,
            hotspot_enc,
        };
        Ok((decision, endpoint))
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
        send_signal(session, &SignalMessage::Ack).await?;
        result
    }

    async fn start_host(&self, secrets: &DerivedSecrets) -> Result<(Endpoint, Vec<u8>), String> {
        self.reporter
            .connecting("Starting temporary Wi-Fi hotspot…");
        let (endpoint, creds) = Endpoint::host(self.app).await?;
        let enc = encrypt_hotspot_credentials(&secrets.hotspot_key, &creds)?;
        Ok((endpoint, enc))
    }
}

async fn send_signal(session: &mut BtpSession<'_>, message: &SignalMessage) -> Result<(), String> {
    session.send(&message.encode()?).await
}

async fn recv_signal(session: &mut BtpSession<'_>) -> Result<SignalMessage, String> {
    SignalMessage::decode(&session.recv().await?)
}

async fn send_with_ack(session: &mut BtpSession<'_>, message: SignalMessage) -> Result<(), String> {
    send_signal(session, &message).await?;
    match tokio::time::timeout(Duration::from_secs(15), recv_signal(session)).await {
        Ok(Ok(SignalMessage::Ack)) => Ok(()),
        Ok(Ok(SignalMessage::TransferDeclined { reason, .. })) => {
            Err(reason.unwrap_or_else(|| "Peer aborted transfer setup".into()))
        }
        Ok(Err(error)) => Err(error),
        _ => Err("Peer did not acknowledge transfer signal".into()),
    }
}
