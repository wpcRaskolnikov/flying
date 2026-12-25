mod crypto;
mod protocol;
mod receiver;
mod sender;

use super::{
    NearbyState, TransferRequest,
    ble::BtpSession,
    dialog,
    events::TransferReporter,
    link::{
        Endpoint, HOST_TIMEOUT, HotspotCredentials, LAN_PROBE_TIMEOUT, LanCredentials, LanServer,
        PREPARE_TIMEOUT, WifiCapabilities, probe_lan,
    },
    transfer::{Payload, SendSource, Transfer},
};
use crypto::{KeyExchange, Secrets};
use flying::metadata::Type;
use protocol::{Channel, Signal};
use sender::Outcome;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tauri::{AppHandle, Manager as _};
use tauri_plugin_os::platform;
use tokio::sync::watch;
use uuid::Uuid;

const CONFIRM_TIMEOUT: Duration = Duration::from_secs(60);
const HOTSPOT_READY_WAIT_TIMEOUT: Duration = HOST_TIMEOUT.saturating_add(Duration::from_secs(10));
const ACCEPT_TIMEOUT: Duration = CONFIRM_TIMEOUT.saturating_add(Duration::from_secs(15));
// Sender may prompt for Wi-Fi permission right after the brief LAN probe fails.
const POST_LAN_TIMEOUT: Duration = LAN_PROBE_TIMEOUT
    .saturating_add(PREPARE_TIMEOUT)
    .saturating_add(Duration::from_secs(15));
const HOTSPOT_DECISION_TIMEOUT: Duration =
    PREPARE_TIMEOUT.saturating_add(HOTSPOT_READY_WAIT_TIMEOUT);

pub(super) struct Link {
    pub endpoint: Endpoint,
    pub password: String,
}

pub(super) async fn send(
    app: AppHandle,
    ble_address: String,
    file_uri: String,
) -> Result<String, String> {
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
    let (source, meta) = SendSource::prepare(&app, file_uri).await?;
    let is_folder = meta.transfer_type == Type::Folder;
    let request_id = Uuid::new_v4();
    let request = TransferRequest {
        request_id,
        sender_name: state.config().device_name,
        sender_os: platform().into(),
        file_name: meta.relative_path,
        total_size: if is_folder { 0 } else { meta.size },
        is_folder,
    };
    let running = state.subscribe();
    let negotiation = state.coordinator.acquire_negotiation().await;
    let reporter = TransferReporter::sending(app.clone(), request_id, ble_address.clone());
    tauri::async_runtime::spawn(async move {
        let result = negotiate_send(&app, &ble_address, &request, &reporter, running).await;
        drop(negotiation);
        match result {
            Ok(Outcome::Accepted(link)) => {
                Transfer::new(app, reporter, link, Payload::Send(source), permit)
                    .run()
                    .await;
            }
            Ok(Outcome::Rejected(reason)) => reporter.rejected(reason),
            Err(error) => {
                reporter.failed(&error);
                tracing::warn!("Nearby send negotiation failed: {error}");
            }
        }
    });
    Ok(request_id.to_string())
}

async fn negotiate_send(
    app: &AppHandle,
    address: &str,
    request: &TransferRequest,
    reporter: &TransferReporter,
    mut running: watch::Receiver<bool>,
) -> Result<Outcome, String> {
    if !*running.borrow() {
        return Err("Nearby discovery stopped".into());
    }
    reporter.connecting("Connecting to device…");
    let exchange = async {
        let mut session = BtpSession::connect(app, address).await?;
        reporter.connecting("Sending transfer request…");
        let result = sender::offer(app, &mut session, request, reporter).await;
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

// Discovery shutdown can cancel negotiation while the UI is still waiting.
struct PendingReceive<'a>(Option<&'a TransferReporter>);

impl Drop for PendingReceive<'_> {
    fn drop(&mut self) {
        if let Some(reporter) = self.0 {
            reporter.rejected(None);
        }
    }
}

pub(super) async fn receive(app: &AppHandle, mut session: BtpSession<'_>) -> Result<(), String> {
    let result = negotiate_receive(app, &mut session).await;
    let _ = session.close().await;
    if let Some(transfer) = result? {
        // The Wi-Fi transfer must outlive BLE discovery.
        tauri::async_runtime::spawn(transfer.run());
    }
    Ok(())
}

async fn negotiate_receive(
    app: &AppHandle,
    session: &mut BtpSession<'_>,
) -> Result<Option<Transfer>, String> {
    let mut offer = receiver::Offer::read(session).await?;
    let state = app.state::<Arc<NearbyState>>();
    if !state.is_running() {
        return Ok(None);
    }
    let Some(permit) = state.coordinator.try_acquire_transfer() else {
        offer
            .decline(Some("Another Nearby transfer is in progress"))
            .await;
        return Ok(None);
    };
    let _negotiation = state.coordinator.acquire_negotiation().await;
    let reporter = TransferReporter::receiving(app.clone(), offer.request());
    let result = {
        let mut pending = PendingReceive(Some(&reporter));
        let result = async {
            reporter.waiting();
            let accepted = offer
                .wait_for_confirmation(dialog::confirm(app, offer.request()))
                .await?;
            if !accepted || !state.is_running() {
                offer.decline(None).await;
                reporter.rejected(None);
                return Ok(None);
            }
            let output_dir = match default_output_dir(app) {
                Ok(dir) => dir,
                Err(error) => {
                    offer.setup_failed().await;
                    return Err(error);
                }
            };
            let link = offer.accept(app, &reporter).await?;
            Ok(Some((link, output_dir)))
        }
        .await;
        pending.0 = None;
        result
    };
    let accepted = result.inspect_err(|error| reporter.failed(error))?;
    Ok(accepted.map(|(link, output_dir)| {
        Transfer::new(
            app.clone(),
            reporter,
            link,
            Payload::Receive { output_dir },
            permit,
        )
    }))
}

fn default_output_dir(app: &AppHandle) -> Result<PathBuf, String> {
    crate::utils::get_default_folder(app.clone()).map(PathBuf::from)
}

#[derive(Debug, PartialEq, Eq)]
enum Host {
    Sender,
    Receiver,
}

fn select_host(
    receiver_os: &str,
    receiver: WifiCapabilities,
    sender_os: &str,
    sender: WifiCapabilities,
) -> Result<Host, String> {
    fn priority(os: &str) -> u8 {
        match os {
            "windows" => 3,
            "linux" => 2,
            "android" => 1,
            _ => 0,
        }
    }

    let receiver_rank = priority(receiver_os);
    let sender_rank = priority(sender_os);
    let receiver_can_host = receiver_rank > 0 && receiver.can_host() && sender.can_join();
    let sender_can_host = sender_rank > 0 && sender.can_host() && receiver.can_join();
    match (receiver_can_host, sender_can_host) {
        (true, true) if sender_rank > receiver_rank => Ok(Host::Sender),
        (true, _) => Ok(Host::Receiver),
        (false, true) => Ok(Host::Sender),
        (false, false) => Err("No compatible Wi-Fi hotspot host and client available".into()),
    }
}

async fn start_host(
    app: &AppHandle,
    reporter: &TransferReporter,
    secrets: &Secrets,
) -> Result<(Endpoint, Vec<u8>), String> {
    reporter.connecting("Starting temporary Wi-Fi hotspot…");
    let (endpoint, creds) = Endpoint::host(app).await?;
    let enc = secrets.seal_hotspot(&creds)?;
    Ok((endpoint, enc))
}

#[cfg(test)]
mod tests {
    use super::{Host, WifiCapabilities, select_host};

    #[test]
    fn selects_higher_priority_host_or_compatible_fallback() {
        let both = WifiCapabilities::new(true, true);
        let join_only = WifiCapabilities::new(false, true);

        assert_eq!(
            select_host("android", both, "windows", both),
            Ok(Host::Sender)
        );
        assert_eq!(
            select_host("linux", both, "linux", both),
            Ok(Host::Receiver)
        );
        assert_eq!(
            select_host("windows", join_only, "android", both),
            Ok(Host::Sender)
        );
        assert!(select_host("macos", both, "android", join_only).is_err());
    }
}
