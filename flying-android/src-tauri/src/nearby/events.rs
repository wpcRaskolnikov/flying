#[cfg(target_os = "android")]
use super::android_service::NearbyService;
use super::{ble::PeerRegistry, negotiation::TransferRequest, state::NearbyServiceState};
use serde::Serialize;
use std::sync::Mutex;
#[cfg(target_os = "android")]
use tauri::Manager;
use tauri::{AppHandle, Emitter};

const EVENT_STATE_CHANGED: &str = "nearby-state-changed";
const EVENT_AVAILABILITY_CHANGED: &str = "nearby-availability-changed";
const EVENT_STOPPED: &str = "nearby-stopped";
const EVENT_PEERS_UPDATED: &str = "nearby-peers-updated";
const EVENT_SEND_STATUS: &str = "nearby-send-status";
const EVENT_RECEIVE_STATUS: &str = "nearby-receive-status";

pub(super) fn set_listening(app: &AppHandle, listening: bool) {
    #[cfg(target_os = "android")]
    app.state::<NearbyService>().set_listening(listening);
    #[cfg(not(target_os = "android"))]
    let _ = (app, listening);
}

pub(super) fn emit_availability_changed(app: &AppHandle) {
    let _ = app.emit(EVENT_AVAILABILITY_CHANGED, ());
}

pub(super) fn emit_stopped(app: &AppHandle) {
    let _ = app.emit(EVENT_STOPPED, ());
}

pub(super) fn emit_peers(app: &AppHandle, peers: &Mutex<PeerRegistry>) {
    let snapshot = peers.lock().unwrap().snapshot();
    let _ = app.emit(EVENT_PEERS_UPDATED, snapshot);
}

pub(super) fn emit_state_changed(app: &AppHandle, state: &NearbyServiceState) {
    let _ = app.emit(EVENT_STATE_CHANGED, state);
}

pub(super) struct TransferReporter {
    app: AppHandle,
    #[cfg(target_os = "android")]
    request_id: String,
    target: ReportTarget,
}

#[derive(Serialize)]
#[serde(untagged, rename_all_fields = "camelCase")]
enum ReportTarget {
    Send {
        ble_address: String,
    },
    Receive {
        sender_name: String,
        file_name: String,
    },
}

#[derive(Clone, Serialize)]
struct TransferStatusEvent<'a> {
    #[serde(flatten)]
    target: &'a ReportTarget,
    status: &'static str,
    progress: Option<u8>,
    message: Option<&'a str>,
}

impl TransferStatusEvent<'_> {
    fn frontend_event(&self) -> Option<&'static str> {
        match self.target {
            ReportTarget::Send { .. } => Some(EVENT_SEND_STATUS),
            // Only the Android service tracks an offer awaiting local confirmation.
            ReportTarget::Receive { .. } if self.status == "waiting" => None,
            ReportTarget::Receive { .. } => Some(EVENT_RECEIVE_STATUS),
        }
    }
}

impl TransferReporter {
    pub(super) fn sending(app: AppHandle, request_id: uuid::Uuid, ble_address: String) -> Self {
        #[cfg(not(target_os = "android"))]
        let _ = request_id;
        Self {
            app,
            #[cfg(target_os = "android")]
            request_id: request_id.to_string(),
            target: ReportTarget::Send { ble_address },
        }
    }

    pub(super) fn receiving(app: AppHandle, request: &TransferRequest) -> Self {
        Self {
            app,
            #[cfg(target_os = "android")]
            request_id: request.request_id.to_string(),
            target: ReportTarget::Receive {
                sender_name: request.sender_name.clone(),
                file_name: request.file_name.clone(),
            },
        }
    }

    pub(super) fn waiting(&self) {
        self.status("waiting", None, None);
    }

    pub(super) fn connecting(&self, message: &str) {
        self.status("connecting", None, Some(message));
    }

    pub(super) fn progress(&self, percent: u8) {
        self.status("transferring", Some(percent), None);
    }

    pub(super) fn completed(&self, message: Option<String>) {
        self.status("completed", Some(100), message.as_deref());
    }

    pub(super) fn rejected(&self, reason: Option<String>) {
        self.status("rejected", None, reason.as_deref());
    }

    pub(super) fn failed(&self, error: &str) {
        self.status("error", None, Some(error));
    }

    fn status(&self, status: &'static str, progress: Option<u8>, message: Option<&str>) {
        #[cfg(target_os = "android")]
        self.app.state::<NearbyService>().update(
            &self.request_id,
            matches!(self.target, ReportTarget::Receive { .. }),
            status,
            progress,
        );
        let event = TransferStatusEvent {
            target: &self.target,
            status,
            progress,
            message,
        };
        if let Some(name) = event.frontend_event() {
            let _ = self.app.emit(name, event);
        }
    }
}
