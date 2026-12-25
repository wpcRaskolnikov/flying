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

pub(super) enum Status {
    Waiting,
    Connecting(String),
    Transferring(u8),
    Completed(Option<String>),
    Rejected(Option<String>),
    Failed(String),
}

impl Status {
    fn parts(self) -> (String, Option<u8>, Option<String>) {
        let (status, progress, message) = match self {
            Self::Waiting => ("waiting", None, None),
            Self::Connecting(message) => ("connecting", None, Some(message)),
            Self::Transferring(percent) => ("transferring", Some(percent), None),
            Self::Completed(message) => ("completed", Some(100), message),
            Self::Rejected(reason) => ("rejected", None, reason),
            Self::Failed(error) => ("error", None, Some(error)),
        };
        (status.into(), progress, message)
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
    status: Status,
) {
    let target = Target::Send {
        ble_address: ble_address.to_owned(),
    };
    emit(app, request, target, status);
}

pub(super) fn emit_receive(app: &AppHandle, request: &TransferRequest, status: Status) {
    let target = Target::Receive {
        sender_name: request.sender_name.clone(),
        file_name: request.file_name.clone(),
    };
    emit(app, request, target, status);
}

fn emit(app: &AppHandle, request: &TransferRequest, target: Target, status: Status) {
    #[cfg(not(target_os = "android"))]
    let _ = request;
    let (status, progress, message) = status.parts();
    #[cfg(target_os = "android")]
    app.state::<NearbyService>().update(
        &request.id.to_string(),
        matches!(target, Target::Receive { .. }),
        &status,
        progress,
    );
    let data = TransferStatusEvent {
        target,
        status,
        progress,
        message,
    };
    if let Some(event) = data.frontend_event() {
        let _ = app.emit(event, &data);
    }
}

#[derive(Clone, Serialize)]
#[serde(untagged, rename_all_fields = "camelCase")]
enum Target {
    Send {
        ble_address: String,
    },
    Receive {
        sender_name: String,
        file_name: String,
    },
}

#[derive(Clone, Serialize)]
struct TransferStatusEvent {
    #[serde(flatten)]
    target: Target,
    status: String,
    progress: Option<u8>,
    message: Option<String>,
}

impl TransferStatusEvent {
    fn frontend_event(&self) -> Option<&str> {
        match self.target {
            Target::Send { .. } => Some(EVENT_SEND_STATUS),
            // Only the Android service tracks an offer awaiting local confirmation.
            Target::Receive { .. } if self.status == "waiting" => None,
            Target::Receive { .. } => Some(EVENT_RECEIVE_STATUS),
        }
    }
}
