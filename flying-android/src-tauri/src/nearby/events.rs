#[cfg(target_os = "android")]
use super::android_service::NearbyService;
use super::{TransferRequest, ble::PeerRegistry};
use serde::Serialize;
use std::sync::Mutex;
#[cfg(target_os = "android")]
use tauri::Manager;
use tauri::{AppHandle, Emitter};
use tokio::sync::OwnedMutexGuard;

const EVENT_STATE_CHANGED: &str = "nearby-state-changed";
const EVENT_PEERS_UPDATED: &str = "nearby-peers-updated";
const EVENT_SEND_STATUS: &str = "nearby-send-status";
const EVENT_RECEIVE_STATUS: &str = "nearby-receive-status";

pub(super) fn emit_state_changed(app: &AppHandle) {
    let _ = app.emit(EVENT_STATE_CHANGED, ());
}

pub(super) fn emit_peers(app: &AppHandle, peers: &Mutex<PeerRegistry>) {
    let snapshot = peers.lock().unwrap().snapshot();
    let _ = app.emit(EVENT_PEERS_UPDATED, snapshot);
}

#[must_use = "Keep the lease alive until the transfer and Wi-Fi cleanup finish"]
pub(super) struct Lease {
    app: AppHandle,
    _permit: OwnedMutexGuard<()>,
    #[cfg(target_os = "android")]
    request_id: String,
    target: ReportTarget,
    pending_receive: bool,
}

impl Drop for Lease {
    fn drop(&mut self) {
        // Discovery can drop the receive future before it observes shutdown.
        if self.pending_receive {
            self.rejected(None);
        }
    }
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

impl Lease {
    pub(super) fn sending(
        app: AppHandle,
        permit: OwnedMutexGuard<()>,
        request_id: uuid::Uuid,
        ble_address: String,
    ) -> Self {
        #[cfg(not(target_os = "android"))]
        let _ = request_id;
        Self {
            app,
            _permit: permit,
            #[cfg(target_os = "android")]
            request_id: request_id.to_string(),
            target: ReportTarget::Send { ble_address },
            pending_receive: false,
        }
    }

    pub(super) fn receiving(
        app: AppHandle,
        permit: OwnedMutexGuard<()>,
        request: &TransferRequest,
    ) -> Self {
        Self {
            app,
            _permit: permit,
            #[cfg(target_os = "android")]
            request_id: request.request_id.to_string(),
            pending_receive: true,
            target: ReportTarget::Receive {
                sender_name: request.sender_name.clone(),
                file_name: request.file_name.clone(),
            },
        }
    }

    pub(super) fn finish_negotiation(&mut self) {
        self.pending_receive = false;
    }

    pub(super) fn app(&self) -> &AppHandle {
        &self.app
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn waiting_is_only_visible_to_the_sender_frontend() {
        let send = ReportTarget::Send {
            ble_address: "peer".into(),
        };
        let receive = ReportTarget::Receive {
            sender_name: "phone".into(),
            file_name: "photo.jpg".into(),
        };
        let event = TransferStatusEvent {
            target: &send,
            status: "waiting",
            progress: None,
            message: None,
        };
        assert_eq!(event.frontend_event(), Some(EVENT_SEND_STATUS));
        let event = TransferStatusEvent {
            target: &receive,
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
