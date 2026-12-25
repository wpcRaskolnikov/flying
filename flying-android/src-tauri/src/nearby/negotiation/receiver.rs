use super::{
    CONFIRM_TIMEOUT, HOTSPOT_READY_WAIT_TIMEOUT, Host, Link,
    crypto::{KeyExchange, Secrets},
    dialog, join_hotspot, notify_failure,
    protocol::{Channel, Signal},
    select_host, start_hotspot,
};
use crate::nearby::{
    NearbyState, TransferRequest,
    ble::BtpSession,
    events,
    link::{Endpoint, LAN_PROBE_TIMEOUT, LanServer, PREPARE_TIMEOUT, WifiCapabilities},
    transfer::{self, PreparedTransfer},
};
use std::sync::Arc;
use std::time::Duration;
use tauri::{AppHandle, Manager as _};
use tauri_plugin_os::platform;

use tracing::debug;
use uuid::Uuid;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const LAN_OUTCOME_TIMEOUT: Duration = LAN_PROBE_TIMEOUT
    .saturating_add(PREPARE_TIMEOUT)
    .saturating_add(Duration::from_secs(15));

struct IncomingRequest {
    request: TransferRequest,
    peer_public: [u8; 32],
}

pub async fn receive(app: &AppHandle, session: BtpSession<'_>) -> Result<(), String> {
    let mut channel = Channel::new(session);
    let result = handle_request(app, &mut channel).await;
    let _ = channel.close().await;
    if let Some((reporter, link, prepared)) = result? {
        transfer::start(reporter, link, prepared);
    }
    Ok(())
}

async fn handle_request(
    app: &AppHandle,
    channel: &mut Channel<'_>,
) -> Result<Option<(events::Lease, Link, PreparedTransfer)>, String> {
    let state = app.state::<Arc<NearbyState>>();
    let mut running = state.subscribe();
    if !*running.borrow() {
        return Ok(None);
    }
    let prepare = async {
        let offer = read_offer(channel).await?;
        if !state.is_running() {
            return Ok(None);
        }
        let Some(permit) = state.coordinator.try_acquire_transfer() else {
            notify_failure(channel, "Another Nearby transfer is in progress").await;
            return Ok(None);
        };
        let negotiation = state.coordinator.acquire_negotiation().await;
        Ok::<_, String>(Some((offer, permit, negotiation)))
    };
    let ready = tokio::select! {
        biased;
        _ = running.changed() => return Ok(None),
        result = prepare => result?,
    };
    let Some((offer, permit, _negotiation)) = ready else {
        return Ok(None);
    };
    let mut reporter = events::Lease::receiving(app.clone(), permit, &offer.request);
    let result = tokio::select! {
        biased;
        _ = running.changed() => return Ok(None),
        result = confirm_and_negotiate(&reporter, channel, &offer) => result,
    };
    reporter.finish_negotiation();
    let accepted = result.inspect_err(|error| reporter.failed(error))?;
    Ok(accepted.map(|(link, prepared)| (reporter, link, prepared)))
}

async fn read_offer(channel: &mut Channel<'_>) -> Result<IncomingRequest, String> {
    let signal = channel.recv(REQUEST_TIMEOUT).await?;
    if let Signal::Failed { reason } = signal {
        return Err(reason);
    }
    let Signal::TransferRequest {
        request_id,
        sender_name,
        sender_os,
        file_name,
        total_size,
        is_folder,
        x25519_pubkey,
    } = signal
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
    Ok(IncomingRequest {
        request,
        peer_public: x25519_pubkey,
    })
}

async fn confirm_and_negotiate(
    reporter: &events::Lease,
    channel: &mut Channel<'_>,
    offer: &IncomingRequest,
) -> Result<Option<(Link, PreparedTransfer)>, String> {
    let app = reporter.app();
    reporter.waiting();
    let confirmation = dialog::confirm(app, &offer.request);
    let accepted = channel
        .wait(tokio::time::timeout(CONFIRM_TIMEOUT, confirmation))
        .await?
        .unwrap_or(false);
    if !accepted || !app.state::<Arc<NearbyState>>().is_running() {
        let _ = channel.send(Signal::TransferDeclined).await;
        reporter.rejected(None);
        return Ok(None);
    }
    let prepared = try_setup(channel, transfer::prepare_receive(app)).await?;
    let link = negotiate(reporter, channel, offer).await?;
    Ok(Some((link, prepared)))
}

async fn try_setup<T>(channel: &mut Channel<'_>, result: Result<T, String>) -> Result<T, String> {
    if result.is_err() {
        notify_failure(channel, "Receiver could not prepare the transfer").await;
    }
    result
}

async fn negotiate(
    reporter: &events::Lease,
    channel: &mut Channel<'_>,
    offer: &IncomingRequest,
) -> Result<Link, String> {
    let kx = try_setup(channel, KeyExchange::generate()).await?;
    let public = kx.public_key();
    let secrets = try_setup(
        channel,
        kx.derive(&offer.peer_public, offer.request.request_id),
    )
    .await?;
    let (lan_enc, lan_server) = match LanServer::start(secrets.lan_probe_key()) {
        Ok((server, creds)) => {
            reporter.connecting("Trying local network…");
            let enc = try_setup(channel, secrets.seal_lan(&creds)).await?;
            (Some(enc), Some(server))
        }
        Err(error) => {
            debug!("Nearby LAN unavailable, falling back to hotspot: {error}");
            (None, None)
        }
    };
    channel
        .send(Signal::TransferAccepted {
            x25519_pubkey: public,
            lan_enc,
        })
        .await?;
    let signal = channel.recv(LAN_OUTCOME_TIMEOUT).await?;
    let endpoint = match signal {
        Signal::LanConnected => {
            let server = try_setup(
                channel,
                lan_server.ok_or_else(|| {
                    "Peer reported LAN connection without an active listener".to_string()
                }),
            )
            .await?;
            let stream = try_setup(channel, server.accept().await).await?;
            channel.send(Signal::Ack).await?;
            Endpoint::Lan(stream)
        }

        Signal::FallbackHotspot { wifi } => {
            // Cancel LAN acceptance before hotspot activation reconfigures Wi-Fi.
            drop(lan_server);
            fallback_hotspot(reporter, channel, &offer.request.sender_os, wifi, &secrets).await?
        }
        Signal::Failed { reason } => return Err(reason),
        _ => return Err("Expected LAN probe outcome".into()),
    };
    Ok(Link {
        endpoint,
        password: secrets.into_password(),
    })
}

async fn fallback_hotspot(
    reporter: &events::Lease,
    channel: &mut Channel<'_>,
    sender_os: &str,
    sender_wifi: WifiCapabilities,
    secrets: &Secrets,
) -> Result<Endpoint, String> {
    reporter.connecting("Checking Wi-Fi access…");
    let host = channel
        .wait(WifiCapabilities::prepare(reporter.app()))
        .await?
        .and_then(|wifi| select_host(platform(), wifi, sender_os, sender_wifi));
    if try_setup(channel, host).await? == Host::Receiver {
        reporter.connecting("Starting temporary Wi-Fi hotspot…");
        return start_hotspot(reporter.app(), channel, secrets).await;
    }
    channel.send(Signal::RequestHotspot).await?;
    reporter.connecting("Waiting for sender's temporary hotspot…");
    let signal = channel.recv(HOTSPOT_READY_WAIT_TIMEOUT).await?;
    match signal {
        Signal::HotspotReady { hotspot_enc } => join_hotspot(channel, secrets, hotspot_enc).await,
        Signal::Failed { reason } => Err(reason),
        _ => Err("Expected hotspot status".into()),
    }
}
