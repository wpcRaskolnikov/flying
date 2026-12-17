use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use tauri::plugin::PermissionState;
use uuid::Uuid;

#[derive(Debug, Clone, Deserialize)]
pub struct Permissions {
    pub scan: PermissionState,
    pub connect: PermissionState,
    pub advertise: PermissionState,
}

/// `None` means the backend cannot determine support before trying the operation.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Capabilities {
    pub has_adapter: bool,
    pub can_scan: Option<bool>,
    pub can_advertise: Option<bool>,
    pub can_gatt_client: Option<bool>,
    pub can_gatt_server: Option<bool>,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum AdapterState {
    #[default]
    Unknown,
    Unavailable,
    Unauthorized,
    PoweredOff,
    PoweredOn,
}

/// Opaque OS identifier from a scan, not necessarily a MAC or persistent identity.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Deserialize, Serialize)]
pub struct PeripheralId(pub String);
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub(crate) struct ConnectionId(pub u64);
/// Local, single-use reply capability. Not supplied by the remote device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RequestId(pub(crate) u128);

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanOptions {
    /// Match any listed service, or all peripherals if empty.
    pub service_uuids: Vec<Uuid>,
    pub min_rssi: Option<i16>,
    pub allow_duplicates: bool,
}

impl ScanOptions {
    pub(crate) fn matches(&self, result: &ScanResult) -> bool {
        result.rssi >= self.min_rssi
            && (self.service_uuids.is_empty()
                || result
                    .service_uuids
                    .iter()
                    .any(|uuid| self.service_uuids.contains(uuid)))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanResult {
    pub peripheral_id: PeripheralId,
    pub name: Option<String>,
    pub rssi: Option<i16>,
    pub service_uuids: Vec<Uuid>,
    #[serde(with = "crate::protocol::b64_map")]
    pub manufacturer_data: HashMap<u16, Vec<u8>>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ManufacturerData {
    pub company_id: u16,
    #[serde(with = "crate::protocol::b64")]
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PeripheralOptions {
    #[serde(flatten)]
    pub profile: GattProfile,
    pub local_name: Option<String>,
    pub manufacturer_data: Option<ManufacturerData>,
}

/// GATT profile shared by a client and its local peripheral counterpart.
#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GattProfile {
    pub service_uuid: Uuid,
    pub request_char_uuid: Uuid,
    pub response_char_uuid: Uuid,
}

impl GattProfile {
    pub(crate) fn validate(&self) -> crate::Result<()> {
        if self.request_char_uuid == self.response_char_uuid {
            return Err(crate::Error::InvalidOptions(
                "characteristic UUIDs must differ",
            ));
        }
        Ok(())
    }

    pub fn new(service_uuid: Uuid, request_char_uuid: Uuid, response_char_uuid: Uuid) -> Self {
        Self {
            service_uuid,
            request_char_uuid,
            response_char_uuid,
        }
    }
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
pub enum InboundEvent {
    Message(Vec<u8>),
    Request {
        request_id: RequestId,
        data: Vec<u8>,
    },
}
