use serde::{Deserialize, Serialize};
use tauri_plugin_ble::{GattProfile, PeripheralOptions, ScanResult};
use uuid::{Uuid, uuid};

pub(super) const SERVICE: Uuid = uuid!("f2000001-466c-7969-6e67-41697244726f");
const COMPANY_ID: u16 = 0xffff;
const IDENTITY_VERSION: u8 = 1;
// Legacy ADV: 31 bytes minus flags (3), service (18) and manufacturer header (4).
pub(super) const MANU_NAME_BYTES: usize = 6;
// Local Name uses two bytes for the AD length and type.
const LOCAL_NAME_BYTES: usize = 29;
pub(super) const NICKNAME_BYTES: usize = if cfg!(target_os = "android") {
    MANU_NAME_BYTES
} else {
    // Reserve 3 bytes for " - " and at least 14 for the hostname.
    12
};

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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manu_name: Option<String>,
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

fn android_payload(name: &str) -> Vec<u8> {
    name[..name.floor_char_boundary(MANU_NAME_BYTES)]
        .trim()
        .as_bytes()
        .to_vec()
}

#[cfg(any(target_os = "linux", target_os = "macos", test))]
fn local_name(nickname: &str, host: &str) -> String {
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

pub(super) fn advertising(device_id: &str, device_name: &str) -> PeripheralOptions {
    let mut options = PeripheralOptions::new(profile());
    if cfg!(target_os = "android") {
        options.manufacturer_data = Some((COMPANY_ID, android_payload(device_name.trim())));
    } else if cfg!(target_os = "linux") {
        let id = u32::from_str_radix(device_id, 16).unwrap_or_else(|_| fnv1a(device_id.bytes()));
        let [a, b, c, d] = id.to_be_bytes();
        let kind = DeviceKind::Desktop;
        options.manufacturer_data =
            Some((COMPANY_ID, vec![IDENTITY_VERSION, a, b, c, d, kind as u8]));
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
    let mut manu_name = None;
    let (id, kind) = match result.manufacturer_data.get(&COMPANY_ID).map(Vec::as_slice) {
        Some(&[IDENTITY_VERSION, a, b, c, d, kind, ..]) => {
            let kind = match kind {
                1 => DeviceKind::Desktop,
                2 => DeviceKind::Mobile,
                _ => DeviceKind::Unknown,
            };
            (u32::from_be_bytes([a, b, c, d]), kind)
        }
        payload => {
            if let Some(bytes) = payload.filter(|bytes| bytes.len() <= MANU_NAME_BYTES) {
                manu_name = std::str::from_utf8(bytes)
                    .ok()
                    .map(str::trim)
                    .filter(|s| !s.is_empty() && !s.contains(char::is_control))
                    .map(str::to_owned);
            }
            let kind = if manu_name.is_some() {
                DeviceKind::Mobile
            } else {
                DeviceKind::Unknown
            };
            let normalized = ble_address
                .bytes()
                .filter(|&b| b != b':' && b != b'-')
                .map(|b| b.to_ascii_lowercase());
            (fnv1a(normalized), kind)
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
        manu_name,
        kind,
        ble_address,
        rssi: result.rssi.unwrap_or(-100),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(data: Vec<u8>) -> ScanResult {
        ScanResult {
            address: "AA:BB:CC:DD:EE:FF".into(),
            name: Some("Pixel".into()),
            rssi: Some(-55),
            service_uuids: vec![SERVICE],
            manufacturer_data: [(COMPANY_ID, data)].into(),
        }
    }

    #[test]
    fn android_nickname_survives_separate_scan_response() {
        let mut map = std::collections::HashMap::new();
        let mut first = report(android_payload("otter"));
        first.name = None;
        super::super::upsert_tracked_peer(&mut map, peer(first));
        let mut second = report(vec![]);
        second.manufacturer_data.clear();
        super::super::upsert_tracked_peer(&mut map, peer(second));
        assert_eq!(map.len(), 1);
        let result = &map.values().next().unwrap().peer;
        assert_eq!(result.kind, DeviceKind::Mobile);
        assert_eq!(result.manu_name.as_deref(), Some("otter"));
        assert_eq!(result.name, "Pixel");
    }

    #[test]
    fn names_respect_utf8_and_legacy_packet_limits() {
        let data = android_payload("小猫");
        assert_eq!(data, "小猫".as_bytes());
        assert_eq!(peer(report(data)).manu_name.as_deref(), Some("小猫"));
        assert_eq!(android_payload("猫ab猫"), "猫ab".as_bytes());
        assert!(peer(report(b"1234567".to_vec())).manu_name.is_none());
        assert_eq!(local_name("fox", "laptop"), "fox - laptop");
        assert_eq!(local_name("fox", "Fox"), "fox");
        assert!(local_name("fox", &"猫".repeat(12)).len() <= 29);
        #[cfg(not(target_os = "android"))]
        assert_eq!(
            local_name("九八七六五四三二一", "raskolnikov-FRI-HXX"),
            "九八七六 - raskolnikov-FR"
        );
        assert!(peer(report(vec![255])).manu_name.is_none());
    }

    #[test]
    fn legacy_identity_still_decodes() {
        let old = peer(report(vec![1, 0x12, 0x34, 0x56, 0x78, 2]));
        assert_eq!(old.device_id, "12345678");
        assert_eq!(old.kind, DeviceKind::Mobile);
        assert!(old.manu_name.is_none());
    }
}
