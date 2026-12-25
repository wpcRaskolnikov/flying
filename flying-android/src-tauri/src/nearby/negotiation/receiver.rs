use super::{
    CONFIRM_TIMEOUT, Decision, HOTSPOT_READY_WAIT_TIMEOUT, Host, Link,
    crypto::{KeyExchange, Secrets},
    dialog, join_hotspot, notify_failure,
    protocol::{Channel, Signal},
    report_err, select_host, start_hotspot,
};
use crate::nearby::{
    TransferRequest,
    ble::BtpSession,
    events::{self, Status},
    link::{Endpoint, LAN_PROBE_TIMEOUT, LanServer, PREPARE_TIMEOUT, WifiCapabilities},
};
use std::time::Duration;
use tauri::AppHandle;
use tauri_plugin_os::platform;
use tokio::time::timeout;
use tracing::debug;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const LAN_OUTCOME_TIMEOUT: Duration = LAN_PROBE_TIMEOUT
    .saturating_add(PREPARE_TIMEOUT)
    .saturating_add(Duration::from_secs(15));

pub struct Receiver {
    app: AppHandle,
    channel: Channel,
    request: TransferRequest,
    peer_public: [u8; 32],
}

impl Receiver {
    fn emit(&self, status: Status) {
        events::emit_receive(&self.app, &self.request, status);
    }

    pub async fn accept(app: &AppHandle, session: BtpSession) -> Result<Self, String> {
        async fn recv_request(
            channel: &mut Channel,
        ) -> Result<(TransferRequest, [u8; 32]), String> {
            match channel.recv(REQUEST_TIMEOUT).await? {
                Signal::Failed { reason } => Err(reason),
                Signal::TransferRequest {
                    request,
                    x25519_pubkey,
                } => Ok((request, x25519_pubkey)),
                _ => Err("Expected a transfer request".into()),
            }
        }

        let mut channel = Channel::new(session);
        match recv_request(&mut channel).await {
            Ok((request, peer_public)) => Ok(Self {
                app: app.clone(),
                channel,
                request,
                peer_public,
            }),
            Err(error) => {
                let _ = channel.close().await;
                Err(error)
            }
        }
    }

    pub fn request(&self) -> &TransferRequest {
        &self.request
    }

    pub async fn fail(mut self, reason: &str) {
        notify_failure(&mut self.channel, reason).await;
        let _ = self.channel.close().await;
    }

    pub async fn negotiate(mut self) -> Result<Decision, String> {
        let result = async {
            if !self.confirm().await? {
                return Ok(Decision::Declined);
            }
            let (secrets, lan_server) = self.accept_request().await?;
            let endpoint = self.await_endpoint(&secrets, lan_server).await?;
            Ok(Decision::Accepted(Link {
                endpoint,
                password: secrets.into_password(),
            }))
        }
        .await;
        let _ = self.channel.close().await;
        result
    }

    async fn confirm(&mut self) -> Result<bool, String> {
        self.emit(Status::Waiting);
        let prompt = dialog::confirm(&self.app, &self.request);
        let accepted = self
            .channel
            .wait(timeout(CONFIRM_TIMEOUT, prompt))
            .await?
            .unwrap_or(false);
        if !accepted {
            let _ = self.channel.send(Signal::TransferDeclined).await;
        }
        Ok(accepted)
    }

    async fn accept_request(&mut self) -> Result<(Secrets, Option<LanServer>), String> {
        let kx = report_err(&mut self.channel, KeyExchange::generate()).await?;
        let x25519_pubkey = kx.public_key();
        let secrets = report_err(
            &mut self.channel,
            kx.derive(&self.peer_public, self.request.id),
        )
        .await?;

        let (lan_enc, lan_server) = match LanServer::start(secrets.lan_probe_key()) {
            Ok((server, creds)) => {
                self.emit(Status::Connecting("Trying local network…".into()));
                let enc = report_err(&mut self.channel, secrets.seal_lan(&creds)).await?;
                (Some(enc), Some(server))
            }
            Err(error) => {
                debug!("Nearby LAN unavailable, falling back to hotspot: {error}");
                (None, None)
            }
        };
        self.channel
            .send(Signal::TransferAccepted {
                x25519_pubkey,
                lan_enc,
            })
            .await?;
        Ok((secrets, lan_server))
    }

    async fn await_endpoint(
        &mut self,
        secrets: &Secrets,
        lan_server: Option<LanServer>,
    ) -> Result<Endpoint, String> {
        let signal = self.channel.recv(LAN_OUTCOME_TIMEOUT).await?;

        match (lan_server, signal) {
            (Some(server), Signal::LanConnected) => {
                let stream = report_err(&mut self.channel, server.accept().await).await?;
                self.channel.send(Signal::Ack).await?;
                Ok(Endpoint::Lan(stream))
            }
            (None, Signal::LanConnected) => {
                report_err(&mut self.channel, Err("LAN listener is not active".into())).await
            }
            (server, Signal::FallbackHotspot { wifi }) => {
                drop(server);
                self.negotiate_hotspot(wifi, secrets).await
            }
            (_, Signal::Failed { reason }) => Err(reason),
            _ => Err("Expected LAN probe outcome".into()),
        }
    }

    async fn negotiate_hotspot(
        &mut self,
        sender_wifi: WifiCapabilities,
        secrets: &Secrets,
    ) -> Result<Endpoint, String> {
        self.emit(Status::Connecting("Checking Wi-Fi access…".into()));
        let host = self
            .channel
            .wait(WifiCapabilities::prepare(&self.app))
            .await?
            .and_then(|wifi| select_host(platform(), wifi, &self.request.sender_os, sender_wifi));
        let host = report_err(&mut self.channel, host).await?;

        match host {
            Host::Receiver => {
                self.emit(Status::Connecting(
                    "Starting temporary Wi-Fi hotspot…".into(),
                ));
                start_hotspot(&self.app, &mut self.channel, secrets).await
            }
            Host::Sender => {
                self.channel.send(Signal::RequestHotspot).await?;
                self.emit(Status::Connecting(
                    "Waiting for sender's temporary hotspot…".into(),
                ));
                match self.channel.recv(HOTSPOT_READY_WAIT_TIMEOUT).await? {
                    Signal::HotspotReady { hotspot_enc } => {
                        join_hotspot(&mut self.channel, secrets, hotspot_enc).await
                    }
                    Signal::Failed { reason } => Err(reason),
                    _ => Err("Expected hotspot credentials".into()),
                }
            }
        }
    }
}
