mod advertiser;
mod btp;
mod peers;
mod scanner;

pub(super) use advertiser::Advertiser;
pub(super) use btp::Session as BtpSession;
pub(super) use peers::PeerRegistry;
pub(super) use scanner::Scanner;

use super::NearbyPeer;
use tauri_plugin_ble::GattProfile;
use uuid::{Uuid, uuid};

pub(super) const SERVICE: Uuid = uuid!("f2000001-466c-7969-6e67-41697244726f");
const WRITE: Uuid = uuid!("f2000002-466c-7969-6e67-41697244726f");
const INDICATE: Uuid = uuid!("f2000003-466c-7969-6e67-41697244726f");

pub(super) const NICKNAME_BYTES: usize = 12;

fn profile() -> GattProfile {
    GattProfile::new(SERVICE, WRITE, INDICATE)
}
