#[cfg(target_os = "android")]
use super::android_service::NearbyService;
use super::{TransferRequest, ble::PeerRegistry};
use serde::Serialize;
use std::sync::Mutex;
#[cfg(target_os = "android")]
use tauri::Manager;
use tauri::{AppHandle, Emitter};

const EVENT_STATE_CHANGED: &str = "nearby-state-changed";
const EVENT_PEERS_UPDATED: &str = "nearby-peers-updated";
const EVENT_SEND_STATUS: &str = "nearby-send-status";
const EVENT_RECEIVE_STATUS: &str = "nearby-receive-status";

#[derive(Clone, Copy)]
pub(super) enum Status<'a> {
    Waiting,
    Connecting(&'a str),
    Transferring(u8),
    Completed(Option<&'a str>),
    Rejected(Option<&'a str>),
    Failed(&'a str),
}

impl<'a> Status<'a> {
    fn parts(self) -> (&'static str, Option<u8>, Option<&'a str>) {
        match self {
            Self::Waiting => ("waiting", None, None),
            Self::Connecting(message) => ("connecting", None, Some(message)),
            Self::Transferring(percent) => ("transferring", Some(percent), None),
            Self::Completed(message) => ("completed", Some(100), message),
            Self::Rejected(reason) => ("rejected", None, reason),
            Self::Failed(error) => ("error", None, Some(error)),
        }
    }
}

pub(super) fn emit_state_changed(app: &AppHandle) {
    let _ = app.emit(EVENT_STATE_CHANGED, ());
}

pub(super) fn emit_peers(app: &AppHandle, peers: &Mutex<PeerRegistry>) {
    let snapshot = peers.lock().unwrap().snapshot();
    let _ = app.emit(EVENT_PEERS_UPDATED, snapshot);
}

pub(super) fn emit_send(
    app: &AppHandle,
    request: &TransferRequest,
    ble_address: &str,
    status: Status<'_>,
) {
    emit_transfer(app, request, Target::Send { ble_address }, status);
}

pub(super) fn emit_receive(app: &AppHandle, request: &TransferRequest, status: Status<'_>) {
    let target = Target::Receive {
        sender_name: &request.sender_name,
        file_name: &request.file_name,
    };
    emit_transfer(app, request, target, status);
}

fn emit_transfer(
    app: &AppHandle,
    request: &TransferRequest,
    target: Target<'_>,
    status: Status<'_>,
) {
    #[cfg(not(target_os = "android"))]
    let _ = request;
    let (status, progress, message) = status.parts();
    #[cfg(target_os = "android")]
    app.state::<NearbyService>().update(
        &request.id.to_string(),
        matches!(target, Target::Receive { .. }),
        status,
        progress,
    );
    let event = TransferStatusEvent {
        target,
        status,
        progress,
        message,
    };
    if let Some(name) = event.frontend_event() {
        let _ = app.emit(name, event);
    }
}

#[derive(Clone, Copy, Serialize)]
#[serde(untagged, rename_all_fields = "camelCase")]
enum Target<'a> {
    Send {
        ble_address: &'a str,
    },
    Receive {
        sender_name: &'a str,
        file_name: &'a str,
    },
}

#[derive(Clone, Serialize)]
struct TransferStatusEvent<'a> {
    #[serde(flatten)]
    target: Target<'a>,
    status: &'static str,
    progress: Option<u8>,
    message: Option<&'a str>,
}

impl TransferStatusEvent<'_> {
    fn frontend_event(&self) -> Option<&'static str> {
        match self.target {
            Target::Send { .. } => Some(EVENT_SEND_STATUS),
            // Only the Android service tracks an offer awaiting local confirmation.
            Target::Receive { .. } if self.status == "waiting" => None,
            Target::Receive { .. } => Some(EVENT_RECEIVE_STATUS),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn waiting_is_only_visible_to_the_sender_frontend() {
        let send = Target::Send {
            ble_address: "peer",
        };
        let receive = Target::Receive {
            sender_name: "phone",
            file_name: "photo.jpg",
        };
        let event = TransferStatusEvent {
            target: send,
            status: "waiting",
            progress: None,
            message: None,
        };
        assert_eq!(event.frontend_event(), Some(EVENT_SEND_STATUS));
        let event = TransferStatusEvent {
            target: receive,
            ..event
        };
        assert_eq!(event.frontend_event(), None);
        let rejected = TransferStatusEvent {
            status: "rejected",
            ..event
        };
        assert_eq!(rejected.frontend_event(), Some(EVENT_RECEIVE_STATUS));
    }
}
