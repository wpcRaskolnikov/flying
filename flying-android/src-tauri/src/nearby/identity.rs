use serde::{Deserialize, Serialize};
use tauri_plugin_ble::{GattProfile, PeripheralOptions, ScanResult};
use uuid::{Uuid, uuid};

pub(super) const SERVICE: Uuid = uuid!("f2000001-466c-7969-6e67-41697244726f");
const COMPANY_ID: u16 = 0xffff;
const IDENTITY_VERSION: u8 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum DeviceKind {
    #[default]
    Unknown = 0,
    Desktop = 1,
    Mobile = 2,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NearbyPeerDto {
    pub device_id: String,
    pub name: String,
    pub kind: DeviceKind,
    pub ble_address: String,
    pub rssi: i16,
}

pub(super) fn profile() -> GattProfile {
    GattProfile::new(
        SERVICE,
        uuid!("f2000002-466c-7969-6e67-41697244726f"),
        uuid!("f2000003-466c-7969-6e67-41697244726f"),
    )
}

fn fnv1a(bytes: impl Iterator<Item = u8>) -> u32 {
    bytes.fold(0x811c9dc5, |hash, byte| {
        (hash ^ u32::from(byte)).wrapping_mul(0x01000193)
    })
}

pub(super) fn advertising(device_id: &str, device_name: &str) -> PeripheralOptions {
    let mut options = PeripheralOptions::new(profile());
    if cfg!(any(target_os = "android", target_os = "linux")) {
        // Legacy ADV: flags (3) + service (18) + manufacturer header (4) + identity (6).
        let id = u32::from_str_radix(device_id, 16).unwrap_or_else(|_| fnv1a(device_id.bytes()));
        let [a, b, c, d] = id.to_be_bytes();
        let kind = if cfg!(target_os = "android") {
            DeviceKind::Mobile
        } else {
            DeviceKind::Desktop
        };
        options.manufacturer_data =
            Some((COMPANY_ID, vec![IDENTITY_VERSION, a, b, c, d, kind as u8]));
    }

    // BlueZ can put LocalName in the scan response; CoreBluetooth manages placement.
    // Reserve two bytes for the AD header. Android and WinRT control their own names.
    if cfg!(any(target_os = "linux", target_os = "macos")) {
        let name = device_name.trim();
        if !name.is_empty() {
            options.local_name = Some(name[..name.floor_char_boundary(29)].to_owned());
        }
    }
    options
}

pub(super) fn peer(result: ScanResult) -> NearbyPeerDto {
    let ble_address = result.address;
    let (id, kind) = match result.manufacturer_data.get(&COMPANY_ID).map(Vec::as_slice) {
        Some(&[IDENTITY_VERSION, a, b, c, d, kind, ..]) => {
            let kind = match kind {
                1 => DeviceKind::Desktop,
                2 => DeviceKind::Mobile,
                _ => DeviceKind::Unknown,
            };
            (u32::from_be_bytes([a, b, c, d]), kind)
        }
        _ => {
            let normalized = ble_address
                .bytes()
                .filter(|&b| b != b':' && b != b'-')
                .map(|b| b.to_ascii_lowercase());
            (fnv1a(normalized), DeviceKind::Unknown)
        }
    };
    let device_id = format!("{id:08x}");
    let name = result
        .name
        .as_deref()
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| format!("Flying-{}", &device_id[..4]));
    NearbyPeerDto {
        device_id,
        name,
        kind,
        ble_address,
        rssi: result.rssi.unwrap_or(-100),
    }
}
