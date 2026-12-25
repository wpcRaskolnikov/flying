use super::{
    CONFIRM_TIMEOUT, HOTSPOT_READY_WAIT_TIMEOUT, Link,
    crypto::{KeyExchange, Secrets},
    join_hotspot, notify_failure,
    protocol::{Channel, Signal},
    start_hotspot, wait_ack,
};
use crate::nearby::{
    NearbyState, TransferRequest,
    ble::BtpSession,
    events,
    link::{Endpoint, PREPARE_TIMEOUT, WifiCapabilities, probe_lan},
    transfer,
};
use std::sync::Arc;
use std::time::Duration;
use tauri::{AppHandle, Manager as _};
use tokio::sync::watch;

const ACCEPT_TIMEOUT: Duration = CONFIRM_TIMEOUT.saturating_add(Duration::from_secs(15));
const HOTSPOT_DECISION_TIMEOUT: Duration =
    PREPARE_TIMEOUT.saturating_add(HOTSPOT_READY_WAIT_TIMEOUT);

enum Outcome {
    Accepted(Link),
    Rejected,
}

pub async fn send(app: AppHandle, ble_address: String, file_uri: String) -> Result<String, String> {
    let state = app.state::<Arc<NearbyState>>();
    if !state.is_running() {
        return Err("Nearby discovery is not running".into());
    }
    let permit = state
        .coordinator
        .try_acquire_transfer()
        .ok_or_else(|| "Another Nearby transfer is in progress".to_string())?;
    if !state.peers.lock().unwrap().contains(&ble_address) {
        return Err("Nearby peer not found".into());
    }
    let (prepared, request) =
        transfer::prepare_send(&app, file_uri, state.config().device_name).await?;
    let request_id = request.request_id;
    let running = state.subscribe();
    let negotiation = state.coordinator.acquire_negotiation().await;
    let reporter = events::Lease::sending(app, permit, request_id, ble_address.clone());
    tauri::async_runtime::spawn(async move {
        let result = connect_and_negotiate(&reporter, &ble_address, &request, running).await;
        drop(negotiation);
        match result {
            Ok(Outcome::Accepted(link)) => transfer::start(reporter, link, prepared),
            Ok(Outcome::Rejected) => reporter.rejected(Some("Declined by receiver".into())),
            Err(error) => {
                reporter.failed(&error);
                tracing::warn!("Nearby send negotiation failed: {error}");
            }
        }
    });
    Ok(request_id.to_string())
}

async fn connect_and_negotiate(
    reporter: &events::Lease,
    address: &str,
    request: &TransferRequest,
    mut running: watch::Receiver<bool>,
) -> Result<Outcome, String> {
    if !*running.borrow() {
        return Err("Nearby discovery stopped".into());
    }
    reporter.connecting("Connecting to device…");
    let exchange = async {
        let session = BtpSession::connect(reporter.app(), address).await?;
        let mut channel = Channel::new(session);
        reporter.connecting("Sending transfer request…");
        let result = negotiate(reporter, &mut channel, request).await;
        if let Err(error) = channel.close().await {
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

async fn negotiate(
    reporter: &events::Lease,
    channel: &mut Channel<'_>,
    request: &TransferRequest,
) -> Result<Outcome, String> {
    let kx = KeyExchange::generate()?;
    channel
        .send(Signal::from_request(request, kx.public_key()))
        .await?;
    reporter.waiting();

    let response = channel.recv(ACCEPT_TIMEOUT).await?;
    let (peer_public, lan_enc) = match response {
        Signal::Failed { reason } => return Err(reason),
        Signal::TransferDeclined => return Ok(Outcome::Rejected),
        Signal::TransferAccepted {
            x25519_pubkey,
            lan_enc,
        } => (x25519_pubkey, lan_enc),
        _ => return Err("Expected a transfer decision".into()),
    };

    let secrets = kx.derive(&peer_public, request.request_id)?;
    let lan_stream = match lan_enc.map(|enc| secrets.open_lan(enc)) {
        Some(Ok(creds)) => {
            reporter.connecting("Trying local network…");
            channel
                .wait(probe_lan(&creds, secrets.lan_probe_key()))
                .await?
        }
        Some(Err(error)) => {
            notify_failure(channel, "Invalid LAN credentials").await;
            return Err(error);
        }
        None => None,
    };
    let endpoint = if let Some(stream) = lan_stream {
        channel.send(Signal::LanConnected).await?;
        wait_ack(channel).await?;
        Endpoint::Lan(stream)
    } else {
        fallback_hotspot(reporter, channel, &secrets).await?
    };
    Ok(Outcome::Accepted(Link {
        endpoint,
        password: secrets.into_password(),
    }))
}

async fn fallback_hotspot(
    reporter: &events::Lease,
    channel: &mut Channel<'_>,
    secrets: &Secrets,
) -> Result<Endpoint, String> {
    reporter.connecting("Checking Wi-Fi access…");
    let wifi = match channel
        .wait(WifiCapabilities::prepare(reporter.app()))
        .await?
    {
        Ok(wifi) => wifi,
        Err(error) => {
            notify_failure(channel, &error).await;
            return Err(error);
        }
    };
    channel.send(Signal::FallbackHotspot { wifi }).await?;
    reporter.connecting("Waiting for temporary Wi-Fi hotspot…");

    let response = channel.recv(HOTSPOT_DECISION_TIMEOUT).await?;
    match response {
        Signal::RequestHotspot => {
            reporter.connecting("Starting temporary Wi-Fi hotspot…");
            start_hotspot(reporter.app(), channel, secrets).await
        }
        Signal::HotspotReady { hotspot_enc } => join_hotspot(channel, secrets, hotspot_enc).await,
        Signal::Failed { reason } => Err(reason),
        _ => Err("Expected hotspot decision".into()),
    }
}
