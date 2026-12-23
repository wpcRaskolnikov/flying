mod btp;
mod discovery;
mod peers;

pub(super) use btp::Session as BtpSession;
pub(super) use discovery::DiscoveryManager;
pub(crate) use discovery::ScanVisibility;
pub(super) use peers::PeerRegistry;

use serde::{Deserialize, Serialize};
use tauri_plugin_ble::{GattProfile, PeripheralOptions, ScanResult};
use uuid::{Uuid, uuid};

const SERVICE: Uuid = uuid!("f2000001-466c-7969-6e67-41697244726f");
const WRITE: Uuid = uuid!("f2000002-466c-7969-6e67-41697244726f");
const INDICATE: Uuid = uuid!("f2000003-466c-7969-6e67-41697244726f");

pub(super) const NICKNAME_BYTES: usize = 12;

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

fn profile() -> GattProfile {
    GattProfile::new(SERVICE, WRITE, INDICATE)
}

fn peripheral_options(device_name: &str) -> PeripheralOptions {
    debug_assert!(device_name.len() <= NICKNAME_BYTES);

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let local_name = {
        const LOCAL_NAME_BYTES: usize = 29;
        const SEPARATOR: &str = " - ";
        let mut name = device_name.to_owned();

        let host = hostname::get().unwrap_or_default();
        let host = host.to_string_lossy();
        let host = host.trim();
        if !host.is_empty() && !name.eq_ignore_ascii_case(host) {
            let end = host.floor_char_boundary(LOCAL_NAME_BYTES - name.len() - SEPARATOR.len());
            if end > 0 {
                name.push_str(SEPARATOR);
                name.push_str(&host[..end]);
            }
        }
        name
    };

    PeripheralOptions {
        #[cfg(target_os = "android")]
        service_data: [(SERVICE, device_name.as_bytes().to_vec())].into(),
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        local_name: Some(local_name),
        ..PeripheralOptions::new(profile())
    }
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
