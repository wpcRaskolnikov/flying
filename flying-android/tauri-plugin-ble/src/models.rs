use serde::{Deserialize, Serialize};

pub const EVENT_PEER_DISCOVERED: &str = "ble://peer-discovered";
pub const EVENT_SIGNAL_RECEIVED: &str = "ble://signal-received";
pub const EVENT_INCOMING_DECISION: &str = "ble://incoming-transfer-decision";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum DeviceKind {
    #[default]
    Unknown,
    Desktop,
    Mobile,
}

impl DeviceKind {
    pub fn to_u8(self) -> u8 {
        match self {
            DeviceKind::Unknown => 0,
            DeviceKind::Desktop => 1,
            DeviceKind::Mobile => 2,
        }
    }

    pub fn from_u8(value: u8) -> Self {
        match value {
            1 => DeviceKind::Desktop,
            2 => DeviceKind::Mobile,
            _ => DeviceKind::Unknown,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalDeviceInfo {
    /// 8-character lowercase hex identifier (4 bytes), persisted per installation.
    pub device_id: String,
    /// Human-readable device nickname.
    pub name: String,
    pub device_kind: DeviceKind,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BlePeer {
    pub device_id: String,
    pub name: String,
    pub device_kind: DeviceKind,
    /// Platform-specific BLE address or identifier used to establish a GATT connection.
    pub ble_address: String,
    pub rssi: i16,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PermissionStatus {
    pub granted: bool,
    pub bluetooth_enabled: bool,
    #[serde(default)]
    pub notifications_granted: bool,
    #[serde(default)]
    pub overlay_granted: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SendSignalRequest {
    pub ble_address: String,
    pub payload: String,
    /// Timeout waiting for a framed response on the Read characteristic, in milliseconds (default: 65000).
    pub timeout_ms: Option<u64>,
    /// When true, keep the GATT session open after receiving the response so follow-up
    /// signaling (e.g., SoftAP fallback) can reuse it without reconnecting BLE.
    pub keep_alive: Option<bool>,
    /// When false, write the signal without polling for a response (default: true).
    pub wait_for_response: Option<bool>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SignalResponse {
    pub payload: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DisconnectPeerRequest {
    pub ble_address: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReplySignalRequest {
    pub payload: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IncomingSignalEvent {
    pub payload: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HotspotCredentialsDto {
    pub ssid: String,
    pub password: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct JoinHotspotRequest {
    pub ssid: String,
    pub password: String,
    pub timeout_ms: Option<u64>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct JoinHotspotResponse {
    pub gateway_ip: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ShowIncomingPromptRequest {
    pub request_id: String,
    pub sender_name: String,
    pub sender_os: String,
    pub file_name: String,
    pub total_size: u64,
    pub is_folder: bool,
    pub timeout_ms: u64,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ShowIncomingPromptResponse {
    pub shown: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DismissIncomingPromptRequest {
    pub request_id: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IncomingTransferDecisionEvent {
    pub request_id: String,
    pub accepted: bool,
}
