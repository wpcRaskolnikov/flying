use serde::{Deserialize, Serialize};
use tauri_plugin_ble::{GattProfile, PeripheralOptions, ScanResult};
use uuid::{Uuid, uuid};

pub(super) const SERVICE: Uuid = uuid!("f2000001-466c-7969-6e67-41697244726f");
const WRITE: Uuid = uuid!("f2000002-466c-7969-6e67-41697244726f");
const INDICATE: Uuid = uuid!("f2000003-466c-7969-6e67-41697244726f");

// Fits in Android's legacy scan response and leaves room for the desktop hostname.
pub(super) const NICKNAME_BYTES: usize = 12;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum DeviceKind {
    #[default]
    Unknown,
    Mobile,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NearbyPeerDto {
    pub device_id: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nickname: Option<String>,
    pub kind: DeviceKind,
    pub ble_address: String,
    pub rssi: i16,
}

pub(super) fn profile() -> GattProfile {
    GattProfile::new(SERVICE, WRITE, INDICATE)
}

fn fnv1a(bytes: impl Iterator<Item = u8>) -> u32 {
    bytes.fold(0x811c9dc5, |hash, byte| {
        (hash ^ u32::from(byte)).wrapping_mul(0x01000193)
    })
}

fn android_payload(name: &str) -> Vec<u8> {
    name[..name.floor_char_boundary(NICKNAME_BYTES)]
        .trim()
        .as_bytes()
        .to_vec()
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn local_name(nickname: &str, host: &str) -> String {
    // Local Name uses two bytes for the AD length and type.
    const LOCAL_NAME_BYTES: usize = 29;

    // LocalName replaces the scanner's identifier, so include the host here.
    let nickname = nickname.trim();
    let mut name = nickname[..nickname.floor_char_boundary(NICKNAME_BYTES)].to_owned();
    let host = host.trim();
    if !host.is_empty() && !name.eq_ignore_ascii_case(host) && name.len() + 3 < LOCAL_NAME_BYTES {
        let end = host.floor_char_boundary(LOCAL_NAME_BYTES - name.len() - 3);
        if end > 0 {
            name.push_str(" - ");
            name.push_str(&host[..end]);
        }
    }
    name
}

pub(super) fn advertising(device_name: &str) -> PeripheralOptions {
    let mut options = PeripheralOptions::new(profile());
    if cfg!(target_os = "android") {
        options
            .service_data
            .insert(SERVICE, android_payload(device_name.trim()));
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        let host = hostname::get().unwrap_or_default();
        options.local_name = Some(local_name(device_name, &host.to_string_lossy()));
    }
    options
}

pub(super) fn peer(result: ScanResult) -> NearbyPeerDto {
    let ble_address = result.address;
    let nickname = result
        .service_data
        .get(&SERVICE)
        .filter(|bytes| bytes.len() <= NICKNAME_BYTES)
        .and_then(|bytes| std::str::from_utf8(bytes).ok())
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.contains(char::is_control))
        .map(str::to_owned);
    let kind = if nickname.is_some() {
        DeviceKind::Mobile
    } else {
        DeviceKind::Unknown
    };
    let normalized = ble_address
        .bytes()
        .filter(|&b| b != b':' && b != b'-')
        .map(|b| b.to_ascii_lowercase());
    let device_id = format!("{:08x}", fnv1a(normalized));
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
        nickname,
        kind,
        ble_address,
        rssi: result.rssi.unwrap_or(-100),
    }
}
