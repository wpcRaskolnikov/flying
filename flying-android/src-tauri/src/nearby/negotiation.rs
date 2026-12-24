mod crypto;
mod protocol;
mod receiver;
mod sender;

pub(super) use protocol::Request as TransferRequest;
pub(super) use receiver::Offer as IncomingOffer;
pub(super) use sender::{Outcome, offer};

use super::{
    ble::BtpSession,
    events::TransferReporter,
    link::{
        Endpoint, HOST_TIMEOUT, HotspotCredentials, LAN_PROBE_TIMEOUT, LanCredentials, LanServer,
        PREPARE_TIMEOUT, WifiCapabilities, probe_lan,
    },
};
use crypto::{KeyExchange, Secrets};
use protocol::{Channel, Signal};
use std::time::Duration;
use tauri::AppHandle;

pub(super) const CONFIRM_TIMEOUT: Duration = Duration::from_secs(60);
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
