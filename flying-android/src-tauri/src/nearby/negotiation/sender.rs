use super::{
    ACCEPT_TIMEOUT, BtpSession, Channel, Endpoint, HOTSPOT_DECISION_TIMEOUT, KeyExchange, Link,
    Secrets, Signal, TransferReporter, TransferRequest, WifiCapabilities, probe_lan, start_host,
};
use tauri::AppHandle;
use tokio::net::TcpStream;

pub enum Outcome {
    Accepted(Link),
    Rejected(Option<String>),
}

pub async fn offer(
    app: &AppHandle,
    session: &mut BtpSession<'_>,
    request: &TransferRequest,
    reporter: &TransferReporter,
) -> Result<Outcome, String> {
    let mut channel = Channel::new(session);
    Sender {
        app,
        request,
        reporter,
    }
    .run(&mut channel)
    .await
}

struct Sender<'a> {
    app: &'a AppHandle,
    request: &'a TransferRequest,
    reporter: &'a TransferReporter,
}

impl Sender<'_> {
    async fn run(&self, channel: &mut Channel<'_, '_>) -> Result<Outcome, String> {
        let kx = KeyExchange::generate()?;
        channel
            .send(&Signal::transfer_offer(self.request, kx.public_key()))
            .await?;
        self.reporter.waiting();

        let response = channel
            .recv_timeout(ACCEPT_TIMEOUT, "Timed out waiting for transfer decision")
            .await?;
        let (peer_public, lan_enc) = match response {
            Signal::TransferDeclined {
                reason,
                setup_failed,
            } => {
                if setup_failed {
                    return Err(reason.unwrap_or_else(|| "Receiver setup failed".into()));
                }
                return Ok(Outcome::Rejected(reason));
            }
            Signal::TransferAccepted {
                x25519_pubkey,
                lan_enc,
            } => (x25519_pubkey, lan_enc),
            _ => return Err("Expected a transfer decision".into()),
        };

        let secrets = kx.derive(&peer_public, self.request.request_id)?;
        if let Some(stream) = self.try_lan(channel, lan_enc, &secrets).await? {
            channel.send_acked(Signal::LanConnected).await?;
            return Ok(Outcome::Accepted(Link {
                endpoint: Endpoint::Lan(stream),
                password: secrets.into_password(),
            }));
        }

        let endpoint = self.fallback_hotspot(channel, &secrets).await?;
        Ok(Outcome::Accepted(Link {
            endpoint,
            password: secrets.into_password(),
        }))
    }

    async fn try_lan(
        &self,
        channel: &mut Channel<'_, '_>,
        lan_enc: Option<Vec<u8>>,
        secrets: &Secrets,
    ) -> Result<Option<TcpStream>, String> {
        let Some(enc) = lan_enc else {
            return Ok(None);
        };
        let creds = secrets.open_lan(enc)?;
        self.reporter.connecting("Trying local network…");
        channel
            .wait(probe_lan(&creds, secrets.lan_probe_key()))
            .await
    }

    async fn fallback_hotspot(
        &self,
        channel: &mut Channel<'_, '_>,
        secrets: &Secrets,
    ) -> Result<Endpoint, String> {
        self.reporter.connecting("Checking Wi-Fi access…");
        let wifi = match channel.wait(WifiCapabilities::prepare(self.app)).await? {
            Ok(wifi) => wifi,
            Err(error) => {
                let _ = channel
                    .send_acked(Signal::FallbackFailed {
                        reason: error.clone(),
                    })
                    .await;
                return Err(error);
            }
        };
        channel.send(&Signal::FallbackHotspot { wifi }).await?;
        self.reporter
            .connecting("Waiting for temporary Wi-Fi hotspot…");

        let response = channel
            .recv_timeout(
                HOTSPOT_DECISION_TIMEOUT,
                "Timed out waiting for Wi-Fi hotspot negotiation",
            )
            .await?;
        let (sender_hosts, hotspot_enc) = match response {
            Signal::TransferDeclined { reason, .. } => {
                return Err(reason.unwrap_or_else(|| "Receiver setup failed".into()));
            }
            Signal::HotspotDecision {
                sender_hosts,
                hotspot_enc,
            } => (sender_hosts, hotspot_enc),
            _ => return Err("Expected hotspot decision".into()),
        };

        if sender_hosts {
            let (endpoint, hotspot_enc) = match channel
                .wait(start_host(self.app, self.reporter, secrets))
                .await?
            {
                Ok(started) => started,
                Err(error) => {
                    let _ = channel.send_acked(Signal::HotspotFailed).await;
                    return Err(error);
                }
            };
            channel
                .send_acked(Signal::HotspotReady { hotspot_enc })
                .await?;
            Ok(endpoint)
        } else {
            let enc = hotspot_enc.ok_or("Missing receiver hotspot credentials")?;
            Ok(Endpoint::Join(secrets.open_hotspot(enc)?))
        }
    }
}
