use std::collections::HashMap;
use uuid::Uuid;

#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanResult {
    pub address: String,
    pub name: Option<String>,
    pub rssi: Option<i16>,
    pub service_uuids: Vec<Uuid>,
    pub manufacturer_data: HashMap<u16, Vec<u8>>,
}

#[derive(Debug, Clone, Copy, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GattProfile {
    pub service_uuid: Uuid,
    pub request_char_uuid: Uuid,
    pub response_char_uuid: Uuid,
}

impl GattProfile {
    pub fn new(service_uuid: Uuid, request_char_uuid: Uuid, response_char_uuid: Uuid) -> Self {
        Self {
            service_uuid,
            request_char_uuid,
            response_char_uuid,
        }
    }
}

#[derive(Debug, Clone)]
pub struct PeripheralOptions {
    pub profile: GattProfile,
    pub local_name: Option<String>,
    pub manufacturer_data: Option<(u16, Vec<u8>)>,
}

impl PeripheralOptions {
    pub fn new(profile: GattProfile) -> Self {
        Self {
            profile,
            local_name: None,
            manufacturer_data: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeripheralEvent {
    Connected,
    Subscribed,
    Write(Vec<u8>),
    Disconnected,
}

pub(crate) fn clamp_mtu(mtu: usize) -> usize {
    // BlueZ may underflow a zero MTU; GATT attributes are capped at 512 bytes.
    if (20..=512).contains(&mtu) { mtu } else { 20 }
}
