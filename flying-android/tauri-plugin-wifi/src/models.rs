use std::{sync::Arc, time::Duration};

use crate::{Error, Result, platform::Connection};

#[derive(Debug, Clone, Copy, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Capabilities {
    pub has_adapter: bool,
    pub connect: bool,
    /// None when driver support can only be determined by starting the AP.
    pub hotspot: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WifiMode {
    Station,
    #[cfg(not(target_os = "macos"))]
    AccessPoint,
}

impl WifiMode {
    pub(crate) fn for_request(request: &Request) -> Self {
        match request {
            Request::Connect(_) => Self::Station,
            #[cfg(not(target_os = "macos"))]
            Request::Hotspot => Self::AccessPoint,
        }
    }
}

pub struct ConnectOptions {
    pub ssid: String,
    pub password: String,
    pub timeout: Duration,
}

impl ConnectOptions {
    pub fn new(ssid: impl Into<String>, password: impl Into<String>) -> Self {
        Self {
            ssid: ssid.into(),
            password: password.into(),
            timeout: Duration::from_secs(45),
        }
    }
}

pub struct HotspotOptions {
    pub timeout: Duration,
}

impl Default for HotspotOptions {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(30),
        }
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
pub(crate) struct Credentials {
    pub(crate) ssid: String,
    pub(crate) password: String,
}

impl Credentials {
    pub(crate) fn new(ssid: String, password: String) -> Result<Self> {
        if !(1..=32).contains(&ssid.len()) || ssid.contains('\0') {
            return Err(Error::Invalid("SSID must be 1–32 bytes without NUL"));
        }
        if !(8..=63).contains(&password.len()) || !password.bytes().all(|b| (32..=126).contains(&b))
        {
            return Err(Error::Invalid(
                "WPA2 passphrase must be 8–63 printable ASCII characters",
            ));
        }
        Ok(Self { ssid, password })
    }

    #[cfg(any(target_os = "linux", target_os = "windows"))]
    pub(crate) fn generate() -> Self {
        use uuid::Uuid;

        Self {
            ssid: format!("WiFi-{}", &Uuid::new_v4().simple().to_string()[..8]),
            password: Uuid::new_v4().simple().to_string(),
        }
    }
}

pub(crate) enum Request {
    Connect(Credentials),
    #[cfg(not(target_os = "macos"))]
    Hotspot,
}

pub(crate) enum SessionData {
    Connection(Arc<Connection>),
    #[cfg(not(target_os = "macos"))]
    Hotspot(Credentials),
}
