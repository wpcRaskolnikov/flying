use crate::{
    Capabilities, Context, Credentials, Error, PermissionState, Request, Result, SessionData,
    WifiMode,
};
use nmrs::raw::zbus::{
    self, Proxy,
    proxy::{Builder, CacheProperties},
    zvariant::{ObjectPath, OwnedObjectPath, OwnedValue, Value},
};
use nmrs::{ActiveConnectionState, DeviceState, NetworkManager, WifiDevice};
use std::{
    collections::{BTreeSet, HashMap},
    net::Ipv4Addr,
    sync::{Arc, Mutex, Weak},
    time::Duration,
};
use tokio::time::{sleep, timeout};

const NM: &str = "org.freedesktop.NetworkManager";
const NM_PATH: &str = "/org/freedesktop/NetworkManager";
const DEVICE: &str = "org.freedesktop.NetworkManager.Device";
const WIRELESS: &str = "org.freedesktop.NetworkManager.Device.Wireless";
const ACTIVE: &str = "org.freedesktop.NetworkManager.Connection.Active";
const IP4: &str = "org.freedesktop.NetworkManager.IP4Config";
const CAP_AP: u32 = 0x40;
const ACTIVATION_POLL_INTERVAL: Duration = Duration::from_millis(250);
const MONITOR_INTERVAL: Duration = Duration::from_secs(1);
const DBUS_TIMEOUT: Duration = Duration::from_secs(5);

async fn proxy(
    conn: &zbus::Connection,
    path: OwnedObjectPath,
    iface: &'static str,
) -> zbus::Result<Proxy<'static>> {
    Builder::<Proxy<'_>>::new(conn)
        .destination(NM)?
        .path(path)?
        .interface(iface)?
        .cache_properties(CacheProperties::No)
        .build()
        .await
}

static LEASED_INTERFACES: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());

struct InterfaceLease(String);

impl InterfaceLease {
    fn try_acquire(interface: String) -> Option<Self> {
        LEASED_INTERFACES
            .lock()
            .unwrap()
            .insert(interface.clone())
            .then(|| Self(interface))
    }
}

impl Drop for InterfaceLease {
    fn drop(&mut self) {
        LEASED_INTERFACES.lock().unwrap().remove(&self.0);
    }
}

fn is_usable(device: &WifiDevice) -> bool {
    device.managed
        && matches!(
            device.state,
            DeviceState::Disconnected | DeviceState::Activated
        )
}

async fn supports_ap(manager: &NetworkManager, device: &WifiDevice) -> Option<bool> {
    let wifi = proxy(manager.dbus_connection(), device.path.clone(), WIRELESS)
        .await
        .ok()?;
    wifi.get_property::<u32>("WirelessCapabilities")
        .await
        .ok()
        .map(|flags| flags & CAP_AP != 0)
}

async fn acquire_device(
    manager: &NetworkManager,
    mode: WifiMode,
) -> Result<(InterfaceLease, OwnedObjectPath)> {
    let devices = manager.list_wifi_devices().await?;
    if devices.is_empty() {
        return Err(Error::NoAdapter);
    }

    let mut candidates = Vec::new();
    let mut unavailable = Error::Busy;
    for device in devices.into_iter().filter(is_usable) {
        let support = match mode {
            WifiMode::Station => Some(true),
            WifiMode::AccessPoint => supports_ap(manager, &device).await,
        };
        if support == Some(false) {
            unavailable = Error::Unsupported;
            continue;
        }
        candidates.push((support.is_none(), device));
    }
    if candidates.is_empty() {
        return Err(unavailable);
    }

    candidates.sort_by_key(|(unknown, device)| (*unknown, device.is_active));
    for (_, device) in candidates {
        if let Some(lease) = InterfaceLease::try_acquire(device.interface) {
            return Ok((lease, device.path));
        }
    }
    Err(Error::Busy)
}

#[derive(Clone)]
pub(crate) struct Backend;

impl Backend {
    pub(crate) async fn check_permissions(&self) -> Result<PermissionState> {
        Ok(PermissionState::Granted)
    }

    pub(crate) async fn request_permissions(&self) -> Result<PermissionState> {
        self.check_permissions().await
    }

    pub(crate) async fn capabilities(&self) -> Result<Capabilities> {
        let manager = NetworkManager::new().await?;
        let devices = manager.list_wifi_devices().await?;
        let mut caps = Capabilities {
            has_adapter: !devices.is_empty(),
            connect: false,
            hotspot: Some(false),
        };
        for device in devices.iter().filter(|device| device.managed) {
            caps.connect = true;
            match supports_ap(&manager, device).await {
                Some(true) => {
                    caps.hotspot = Some(true);
                    break;
                }
                None => caps.hotspot = None,
                Some(false) => {}
            }
        }
        Ok(caps)
    }

    pub(crate) async fn run(&self, ctx: Context, request: Request) -> Result<()> {
        if ctx.is_cancelled() {
            return Err(Error::Cancelled);
        }

        let mut session = ctx
            .run_until_cancelled(Session::prepare(&request))
            .await
            .ok_or(Error::Cancelled)??;
        let result = async {
            let (active, data) = ctx
                .run_until_cancelled(session.start(request))
                .await
                .ok_or(Error::Cancelled)??;
            ctx.ready(data)?;
            ctx.run_until_cancelled(monitor(&active))
                .await
                .unwrap_or(Ok(()))
        }
        .await;
        let _ = timeout(DBUS_TIMEOUT, session.cleanup()).await;
        result
    }
}

async fn object_path(proxy: &Proxy<'_>, property: &str) -> Option<OwnedObjectPath> {
    proxy
        .get_property::<OwnedObjectPath>(property)
        .await
        .ok()
        .filter(|p| p.as_str() != "/")
}

async fn previous_profile(device: &Proxy<'_>) -> Option<OwnedObjectPath> {
    let path = object_path(device, "ActiveConnection").await?;
    let active = proxy(device.connection(), path, ACTIVE).await.ok()?;
    object_path(&active, "Connection").await
}

async fn activate(
    nm: &Proxy<'_>,
    device: &Proxy<'_>,
    credentials: &Credentials,
    mode: WifiMode,
) -> Result<OwnedObjectPath> {
    let mut wifi = HashMap::from([("ssid", Value::from(credentials.ssid.as_bytes()))]);
    let mut security = HashMap::from([
        ("key-mgmt", Value::from("wpa-psk")),
        ("psk", Value::from(credentials.password.as_str())),
    ]);
    let mut settings = HashMap::from([
        (
            "connection",
            HashMap::from([("autoconnect", Value::from(false))]),
        ),
        ("ipv6", HashMap::from([("method", Value::from("ignore"))])),
    ]);

    if mode == WifiMode::AccessPoint {
        wifi.insert("mode", Value::from("ap"));
        security.insert("proto", Value::from(vec!["rsn"]));
        security.insert("pairwise", Value::from(vec!["ccmp"]));
        security.insert("group", Value::from(vec!["ccmp"]));
        settings.insert("ipv4", HashMap::from([("method", Value::from("shared"))]));
    }

    settings.insert("802-11-wireless", wifi);
    settings.insert("802-11-wireless-security", security);
    let options = HashMap::from([
        ("persist", Value::from("volatile")),
        ("bind-activation", Value::from("dbus-client")),
    ]);

    let (_, active_path, _): (
        OwnedObjectPath,
        OwnedObjectPath,
        HashMap<String, OwnedValue>,
    ) = nm
        .call(
            "AddAndActivateConnection2",
            &(settings, device.path(), ObjectPath::default(), options),
        )
        .await?;
    Ok(active_path)
}

pub(crate) struct Connection {
    active: Weak<Proxy<'static>>,
}
impl Connection {
    pub(crate) async fn gateway_ip(&self) -> Result<Option<Ipv4Addr>> {
        let active = self.active.upgrade().ok_or(Error::Lost)?;
        let path = active.get_property::<OwnedObjectPath>("Ip4Config").await?;
        if path.as_str() == "/" {
            return Ok(None);
        }
        let config = proxy(active.connection(), path, IP4).await?;
        let gateway = config.get_property::<String>("Gateway").await?;
        Ok(gateway
            .trim()
            .parse::<Ipv4Addr>()
            .ok()
            .filter(|ip| !ip.is_unspecified()))
    }
}

async fn state(active: &Proxy<'_>) -> Result<ActiveConnectionState> {
    Ok(active.get_property::<u32>("State").await?.into())
}

async fn wait_ready(active: &Proxy<'_>) -> Result<()> {
    loop {
        match state(active).await? {
            ActiveConnectionState::Activated => return Ok(()),
            ActiveConnectionState::Unknown | ActiveConnectionState::Activating => {
                sleep(ACTIVATION_POLL_INTERVAL).await
            }
            _ => return Err(Error::Platform("Wi-Fi activation failed".into())),
        }
    }
}

async fn monitor(active: &Proxy<'_>) -> Result<()> {
    loop {
        sleep(MONITOR_INTERVAL).await;
        if !matches!(
            timeout(DBUS_TIMEOUT, state(active)).await,
            Ok(Ok(ActiveConnectionState::Activated))
        ) {
            return Err(Error::Lost);
        }
    }
}

struct Session {
    nm: Proxy<'static>,
    device: Proxy<'static>,
    previous_profile_path: Option<OwnedObjectPath>,
    active_path: Option<OwnedObjectPath>,
    #[allow(dead_code, reason = "Keeps the interface lease alive")]
    interface: InterfaceLease,
}

impl Session {
    async fn prepare(request: &Request) -> Result<Self> {
        let manager = NetworkManager::new().await?;
        let mode = WifiMode::for_request(request);
        let (interface, path) = acquire_device(&manager, mode).await?;
        if mode == WifiMode::Station {
            let _ = manager.scan_networks(Some(&interface.0)).await;
        }
        let conn = manager.dbus_connection();
        let nm = Proxy::new(conn, NM, NM_PATH, NM).await?;
        let device = proxy(conn, path, DEVICE).await?;
        let previous = previous_profile(&device).await;
        Ok(Self {
            nm,
            device,
            previous_profile_path: previous,
            active_path: None,
            interface,
        })
    }

    async fn start(&mut self, request: Request) -> Result<(Arc<Proxy<'static>>, SessionData)> {
        let mode = WifiMode::for_request(&request);
        let credentials = match request {
            Request::Connect(credentials) => credentials,
            Request::Hotspot => Credentials::generate(),
        };
        let path = activate(&self.nm, &self.device, &credentials, mode).await?;
        self.active_path = Some(path.clone());

        let active = Arc::new(proxy(self.nm.connection(), path, ACTIVE).await?);
        wait_ready(&active).await?;

        let data = match mode {
            WifiMode::Station => SessionData::Connection(Arc::new(Connection {
                active: Arc::downgrade(&active),
            })),
            WifiMode::AccessPoint => SessionData::Hotspot(credentials),
        };
        Ok((active, data))
    }

    async fn cleanup(&self) {
        let Some(active) = &self.active_path else {
            return;
        };
        if let Some(previous) = &self.previous_profile_path
            && self
                .device
                .get_property::<OwnedObjectPath>("ActiveConnection")
                .await
                .is_ok_and(|current| current.as_str() == "/" || &current == active)
            && self
                .nm
                .call::<_, _, OwnedObjectPath>(
                    "ActivateConnection",
                    &(previous, self.device.path(), ObjectPath::default()),
                )
                .await
                .is_ok()
        {
            return;
        }
        let _ = self
            .nm
            .call::<_, _, ()>("DeactivateConnection", &(active,))
            .await;
    }
}
