use super::{
    CONFIRM_TIMEOUT, Decision, HOTSPOT_READY_WAIT_TIMEOUT, Link,
    crypto::{KeyExchange, Secrets},
    join_hotspot,
    protocol::{Channel, Signal},
    report_err, start_hotspot, wait_ack,
};
use crate::nearby::{
    TransferRequest,
    ble::BtpSession,
    events::{self, Status},
    link::{Endpoint, PREPARE_TIMEOUT, WifiCapabilities, probe_lan},
};
use std::time::Duration;
use tauri::AppHandle;
use tracing::warn;

const ACCEPT_TIMEOUT: Duration = CONFIRM_TIMEOUT.saturating_add(Duration::from_secs(15));
const HOTSPOT_DECISION_TIMEOUT: Duration =
    PREPARE_TIMEOUT.saturating_add(HOTSPOT_READY_WAIT_TIMEOUT);

#[must_use = "Call close().await to disconnect the BLE session"]
pub struct Sender {
    app: AppHandle,
    channel: Channel,
    address: String,
    request: TransferRequest,
}

impl Sender {
    fn emit(&self, status: Status) {
        events::emit_send(&self.app, &self.request, &self.address, status);
    }

    pub async fn connect(
        app: &AppHandle,
        address: &str,
        request: &TransferRequest,
    ) -> Result<Self, String> {
        events::emit_send(
            app,
            request,
            address,
            Status::Connecting("Connecting to device…".into()),
        );
        let session = BtpSession::connect(app, address).await?;
        Ok(Self {
            app: app.clone(),
            channel: Channel::new(session),
            address: address.to_owned(),
            request: request.clone(),
        })
    }

    pub async fn negotiate(&mut self) -> Result<Decision, String> {
        let Some((secrets, lan_enc)) = self.send_request().await? else {
            return Ok(Decision::Declined);
        };
        let endpoint = match self.try_lan(lan_enc, &secrets).await? {
            Some(lan) => lan,
            None => self.negotiate_hotspot(&secrets).await?,
        };
        Ok(Decision::Accepted(Link {
            endpoint,
            password: secrets.into_password(),
        }))
    }

    pub async fn close(self) {
        if let Err(error) = self.channel.close().await {
            warn!("Failed to close Nearby BLE connection: {error}");
        }
    }

    async fn send_request(&mut self) -> Result<Option<(Secrets, Option<Vec<u8>>)>, String> {
        self.emit(Status::Connecting("Sending transfer request…".into()));
        let kx = KeyExchange::generate()?;
        self.channel
            .send(Signal::TransferRequest {
                request: self.request.clone(),
                x25519_pubkey: kx.public_key(),
            })
            .await?;
        self.emit(Status::Waiting);

        match self.channel.recv(ACCEPT_TIMEOUT).await? {
            Signal::Failed { reason } => Err(reason),
            Signal::TransferDeclined => Ok(None),
            Signal::TransferAccepted {
                x25519_pubkey,
                lan_enc,
            } => {
                let secrets = kx.derive(&x25519_pubkey, self.request.id)?;
                Ok(Some((secrets, lan_enc)))
            }
            _ => Err("Expected a transfer decision".into()),
        }
    }

    async fn try_lan(
        &mut self,
        lan_enc: Option<Vec<u8>>,
        secrets: &Secrets,
    ) -> Result<Option<Endpoint>, String> {
        let Some(encrypted) = lan_enc else {
            return Ok(None);
        };
        let creds = report_err(&mut self.channel, secrets.open_lan(encrypted)).await?;

        self.emit(Status::Connecting("Trying local network…".into()));
        let stream = self
            .channel
            .wait(probe_lan(&creds, secrets.lan_probe_key()))
            .await?;

        match stream {
            Some(stream) => {
                self.channel.send(Signal::LanConnected).await?;
                wait_ack(&mut self.channel).await?;
                Ok(Some(Endpoint::Lan(stream)))
            }
            None => Ok(None),
        }
    }

    async fn negotiate_hotspot(&mut self, secrets: &Secrets) -> Result<Endpoint, String> {
        self.emit(Status::Connecting("Checking Wi-Fi access…".into()));
        let wifi = self
            .channel
            .wait(WifiCapabilities::prepare(&self.app))
            .await?;
        let wifi = report_err(&mut self.channel, wifi).await?;

        self.channel.send(Signal::FallbackHotspot { wifi }).await?;
        self.emit(Status::Connecting(
            "Waiting for temporary Wi-Fi hotspot…".into(),
        ));

        match self.channel.recv(HOTSPOT_DECISION_TIMEOUT).await? {
            Signal::RequestHotspot => {
                self.emit(Status::Connecting(
                    "Starting temporary Wi-Fi hotspot…".into(),
                ));
                start_hotspot(&self.app, &mut self.channel, secrets).await
            }
            Signal::HotspotReady { hotspot_enc } => {
                join_hotspot(&mut self.channel, secrets, hotspot_enc).await
            }
            Signal::Failed { reason } => Err(reason),
            _ => Err("Expected hotspot decision".into()),
        }
    }
}
