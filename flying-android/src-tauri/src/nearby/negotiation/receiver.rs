use super::{
    BtpSession, CONFIRM_TIMEOUT, Channel, Endpoint, HOTSPOT_READY_WAIT_TIMEOUT, Host, KeyExchange,
    LanServer, Link, POST_LAN_TIMEOUT, Secrets, Signal, TransferReporter, TransferRequest,
    WifiCapabilities, select_host, start_host,
};
use tauri::AppHandle;
use tauri_plugin_os::platform;
use tracing::debug;
use uuid::Uuid;

pub struct Offer<'s, 'b> {
    channel: Channel<'s, 'b>,
    request: TransferRequest,
    peer_public: [u8; 32],
}

impl<'s, 'b> Offer<'s, 'b> {
    pub async fn read(session: &'s mut BtpSession<'b>) -> Result<Self, String> {
        let mut channel = Channel::new(session);
        let Signal::TransferOffer {
            request_id,
            sender_name,
            sender_os,
            file_name,
            total_size,
            is_folder,
            x25519_pubkey,
        } = channel.recv().await?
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
        Ok(Self {
            channel,
            request,
            peer_public: x25519_pubkey,
        })
    }

    pub fn request(&self) -> &TransferRequest {
        &self.request
    }

    pub async fn wait_for_confirmation(
        &mut self,
        confirmation: impl Future<Output = bool>,
    ) -> Result<bool, String> {
        let decision = self
            .channel
            .wait(tokio::time::timeout(CONFIRM_TIMEOUT, confirmation))
            .await?;
        Ok(decision.unwrap_or(false))
    }

    pub async fn decline(mut self, reason: Option<&str>) {
        self.channel.decline(reason).await;
    }

    pub async fn setup_failed(mut self) {
        self.channel.setup_failed().await;
    }

    pub async fn accept(
        mut self,
        app: &AppHandle,
        reporter: &TransferReporter,
    ) -> Result<Link, String> {
        let kx = self.try_setup(KeyExchange::generate()).await?;
        let public = kx.public_key();
        let secrets = self
            .try_setup(kx.derive(&self.peer_public, self.request.request_id))
            .await?;

        let (lan_enc, lan_server) = match LanServer::start(secrets.lan_probe_key()) {
            Ok((server, creds)) => {
                reporter.connecting("Trying local network…");
                let enc = self.try_setup(secrets.seal_lan(&creds)).await?;
                (Some(enc), Some(server))
            }
            Err(error) => {
                debug!("Nearby LAN unavailable, falling back to hotspot: {error}");
                (None, None)
            }
        };

        self.channel
            .send(&Signal::TransferAccepted {
                x25519_pubkey: public,
                lan_enc,
            })
            .await?;

        let signal = self
            .channel
            .recv_timeout(
                POST_LAN_TIMEOUT,
                "Timed out waiting for local network probe result",
            )
            .await?;

        let sender_wifi = match signal {
            Signal::LanConnected => {
                let server = self
                    .try_setup(lan_server.ok_or_else(|| {
                        "Peer reported LAN connection without an active listener".to_string()
                    }))
                    .await?;
                let stream = self.try_setup(server.accept().await).await?;
                self.channel.ack().await?;
                return Ok(Link {
                    endpoint: Endpoint::Lan(stream),
                    password: secrets.into_password(),
                });
            }
            Signal::FallbackFailed { reason } => {
                drop(lan_server);
                let _ = self.channel.ack().await;
                return Err(reason);
            }
            Signal::FallbackHotspot { wifi } => {
                // Cancel LAN acceptance before hotspot activation reconfigures Wi-Fi.
                drop(lan_server);
                wifi
            }
            _ => return Err("Expected LAN probe outcome".into()),
        };

        let setup = self
            .channel
            .wait(prepare_hotspot(
                app,
                reporter,
                &self.request.sender_os,
                sender_wifi,
                &secrets,
            ))
            .await?;
        let (decision, endpoint) = self.try_setup(setup).await?;
        self.channel.send(&decision).await?;
        let endpoint = match endpoint {
            Some(host) => host,
            None => {
                let enc = self.wait_for_sender(reporter).await?;
                Endpoint::Join(secrets.open_hotspot(enc)?)
            }
        };
        Ok(Link {
            endpoint,
            password: secrets.into_password(),
        })
    }

    async fn try_setup<T>(&mut self, result: Result<T, String>) -> Result<T, String> {
        if result.is_err() {
            self.channel.setup_failed().await;
        }
        result
    }

    async fn wait_for_sender(&mut self, reporter: &TransferReporter) -> Result<Vec<u8>, String> {
        reporter.connecting("Waiting for sender's temporary hotspot…");
        let signal = self
            .channel
            .recv_timeout(
                HOTSPOT_READY_WAIT_TIMEOUT,
                "Timed out waiting for sender hotspot credentials",
            )
            .await?;
        let result = match signal {
            Signal::HotspotReady { hotspot_enc } => Ok(hotspot_enc),
            Signal::HotspotFailed => Err("Sender could not start the hotspot".into()),
            _ => return Err("Expected hotspot status".into()),
        };
        self.channel.ack().await?;
        result
    }
}

async fn prepare_hotspot(
    app: &AppHandle,
    reporter: &TransferReporter,
    sender_os: &str,
    sender_wifi: WifiCapabilities,
    secrets: &Secrets,
) -> Result<(Signal, Option<Endpoint>), String> {
    reporter.connecting("Checking Wi-Fi access…");
    let wifi = WifiCapabilities::prepare(app).await?;
    let host = select_host(platform(), wifi, sender_os, sender_wifi)?;
    let (endpoint, hotspot_enc) = match host {
        Host::Receiver => {
            let (endpoint, enc) = start_host(app, reporter, secrets).await?;
            (Some(endpoint), Some(enc))
        }
        Host::Sender => (None, None),
    };
    let decision = Signal::HotspotDecision {
        sender_hosts: host == Host::Sender,
        hotspot_enc,
    };
    Ok((decision, endpoint))
}
