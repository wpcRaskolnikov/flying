mod crypto;
mod dialog;
mod protocol;
mod receiver;
mod sender;

pub(super) use receiver::Receiver;
pub(super) use sender::Sender;

use super::link::{Endpoint, HOST_TIMEOUT, HotspotCredentials, LanCredentials, WifiCapabilities};
use super::models::Link;
use crypto::Secrets;
use protocol::{Channel, Signal};
use std::time::Duration;
use tauri::AppHandle;

const ACK_TIMEOUT: Duration = Duration::from_secs(15);
const CONFIRM_TIMEOUT: Duration = Duration::from_secs(60);
const HOTSPOT_READY_WAIT_TIMEOUT: Duration = HOST_TIMEOUT.saturating_add(Duration::from_secs(10));

pub(super) enum Decision {
    Accepted(Link),
    Declined,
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

    let receiver_can_host = receiver.can_host() && sender.can_join();
    let sender_can_host = sender.can_host() && receiver.can_join();
    match (receiver_can_host, sender_can_host) {
        (true, true) if priority(sender_os) > priority(receiver_os) => Ok(Host::Sender),
        (true, _) => Ok(Host::Receiver),
        (false, true) => Ok(Host::Sender),
        (false, false) => Err("No compatible Wi-Fi hotspot host and client available".into()),
    }
}

async fn wait_ack(channel: &mut Channel<'_>) -> Result<(), String> {
    match channel.recv(ACK_TIMEOUT).await? {
        Signal::Ack => Ok(()),
        Signal::Failed { reason } => Err(reason),
        _ => Err("Expected a transfer acknowledgement".into()),
    }
}

async fn notify_failure(channel: &mut Channel<'_>, reason: &str) {
    let failure = Signal::Failed {
        reason: reason.into(),
    };
    let _ = channel.send(failure).await;
}

async fn report_err<T>(channel: &mut Channel<'_>, result: Result<T, String>) -> Result<T, String> {
    if let Err(error) = &result {
        notify_failure(channel, error).await;
    }
    result
}

async fn start_hotspot(
    app: &AppHandle,
    channel: &mut Channel<'_>,
    secrets: &Secrets,
) -> Result<Endpoint, String> {
    let setup = channel
        .wait(Endpoint::host(app))
        .await?
        .and_then(|(endpoint, creds)| Ok((endpoint, secrets.seal_hotspot(&creds)?)));
    let (endpoint, hotspot_enc) = match setup {
        Ok(started) => started,
        Err(error) => {
            notify_failure(channel, "Could not start the hotspot").await;
            return Err(error);
        }
    };
    channel.send(Signal::HotspotReady { hotspot_enc }).await?;
    wait_ack(channel).await?;
    Ok(endpoint)
}

async fn join_hotspot(
    channel: &mut Channel<'_>,
    secrets: &Secrets,
    encrypted: Vec<u8>,
) -> Result<Endpoint, String> {
    match secrets.open_hotspot(encrypted) {
        Ok(creds) => {
            channel.send(Signal::Ack).await?;
            Ok(Endpoint::Join(creds))
        }
        Err(error) => {
            notify_failure(channel, "Invalid hotspot credentials").await;
            Err(error)
        }
    }
}
