use crate::platform;
use std::{collections::HashMap, sync::Arc};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Capabilities {
    pub has_adapter: bool,
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanResult {
    pub address: String,
    pub name: Option<String>,
    pub rssi: Option<i16>,
    pub service_uuids: Vec<Uuid>,
    pub service_data: HashMap<Uuid, Vec<u8>>,
}

#[derive(Debug, Clone, Copy, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GattProfile {
    pub service_uuid: Uuid,
    pub write_char_uuid: Uuid,
    pub indicate_char_uuid: Uuid,
}

impl GattProfile {
    pub fn new(service_uuid: Uuid, write_char_uuid: Uuid, indicate_char_uuid: Uuid) -> Self {
        Self {
            service_uuid,
            write_char_uuid,
            indicate_char_uuid,
        }
    }
}

#[derive(Debug, Clone)]
pub struct PeripheralOptions {
    pub profile: GattProfile,
    pub local_name: Option<String>,
    pub service_data: HashMap<Uuid, Vec<u8>>,
}

impl PeripheralOptions {
    pub fn new(profile: GattProfile) -> Self {
        Self {
            profile,
            local_name: None,
            service_data: HashMap::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum PeripheralEvent {
    Connected,
    Subscribed,
    Write { data: Vec<u8>, mtu: Option<u16> },
    Disconnected,
}

#[derive(PartialEq, Eq, Hash)]
pub(crate) enum TaskKind {
    Scan,
    Peripheral,
    Connection(String),
}

#[derive(Clone)]
pub(crate) enum TaskData {
    Scan,
    Peripheral(Arc<platform::Peripheral>),
    Connection {
        connection: Arc<platform::Connection>,
        mtu: u16,
    },
}
