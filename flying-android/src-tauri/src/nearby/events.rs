use serde::Serialize;

pub(super) const EVENT_STATE_CHANGED: &str = "nearby-state-changed";
pub(super) const EVENT_PEERS_UPDATED: &str = "nearby-peers-updated";
pub(super) const EVENT_SEND_STATUS: &str = "nearby-send-status";
pub(super) const EVENT_RECEIVE_STATUS: &str = "nearby-receive-status";

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct NearbySendStatusEvent {
    pub device_id: String,
    pub request_id: String,
    /// "waiting" | "connecting" | "transferring" | "completed" | "rejected" | "error"
    pub status: String,
    pub progress: Option<u8>,
    pub channel: Option<String>,
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct NearbyReceiveStatusEvent {
    pub request_id: String,
    pub sender_name: String,
    pub file_name: String,
    /// "connecting" | "transferring" | "completed" | "rejected" | "error"
    pub status: String,
    pub progress: Option<u8>,
    pub channel: Option<String>,
    pub message: Option<String>,
}
