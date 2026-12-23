mod advertiser;
mod btp;
mod peers;
mod scanner;

pub(super) use advertiser::Advertiser;
pub(super) use btp::Session as BtpSession;
pub(super) use peers::PeerRegistry;
pub(super) use scanner::Scanner;

use serde::{Deserialize, Serialize};
use tauri_plugin_ble::{GattProfile, ScanResult};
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
