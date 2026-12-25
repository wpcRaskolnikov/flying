#[cfg(target_os = "android")]
use super::android_service;
use super::{
    ble::{NICKNAME_BYTES, SERVICE},
    link::Endpoint,
};
use serde::{Deserialize, Serialize};
use tauri_plugin_ble::ScanResult;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NearbyPeer {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Display hint inferred from the advertisement, not the negotiated platform.
    pub os: String,
    pub ble_address: String,
    pub rssi: i16,
}

impl From<ScanResult> for NearbyPeer {
    fn from(result: ScanResult) -> Self {
        fn nickname(bytes: &[u8]) -> Option<&str> {
            if bytes.len() > NICKNAME_BYTES {
                return None;
            }
            let text = std::str::from_utf8(bytes).ok()?.trim();
            (!text.is_empty() && !text.contains(char::is_control)).then_some(text)
        }

        let data = result.service_data.get(&SERVICE);
        let name = result
            .name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let (os, name) = match (data, name) {
            (Some(data), _) => ("android", nickname(data)),
            (None, Some(name)) => ("linux", Some(name)),
            (None, None) => ("windows", None),
        };
        Self {
            name: name.map(str::to_owned),
            os: os.into(),
            ble_address: result.address,
            rssi: result.rssi.unwrap_or(-100),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NearbyServiceState {
    pub enabled: bool,
    pub running: bool,
    pub device_name: String,
    pub bluetooth_enabled: bool,
    pub permissions_granted: bool,
    pub overlay_granted: bool,
    #[cfg(target_os = "android")]
    pub background_status: Option<android_service::BackgroundStatus>,
    pub peers: Vec<NearbyPeer>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct TransferRequest {
    pub(super) id: Uuid,
    pub(super) sender_name: String,
    pub(super) sender_os: String,
    pub(super) file_name: String,
    pub(super) total_size: u64,
    pub(super) is_folder: bool,
}

pub(super) struct Link {
    pub(super) endpoint: Endpoint,
    pub(super) password: String,
}
