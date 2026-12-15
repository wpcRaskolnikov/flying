use crate::{Capabilities, Context, Credentials, Error, Request, Result, SessionData};
use nmrs::raw::zbus::{
    self, Proxy,
    proxy::{Builder, CacheProperties},
    zvariant::{ObjectPath, OwnedObjectPath, OwnedValue, Value},
};
use nmrs::{ActiveConnectionState, ConnectionError, DeviceState, NetworkManager, WifiDevice};
use std::{
    collections::{BTreeSet, HashMap},
    net::Ipv4Addr,
    sync::{Arc, Mutex, Weak},
    time::Duration,
};
use tokio::time::{sleep, timeout};
use uuid::Uuid;

const NM: &str = "org.freedesktop.NetworkManager";
const NM_PATH: &str = "/org/freedesktop/NetworkManager";
const DEVICE: &str = "org.freedesktop.NetworkManager.Device";
const WIRELESS: &str = "org.freedesktop.NetworkManager.Device.Wireless";
const ACTIVE: &str = "org.freedesktop.NetworkManager.Connection.Active";
const IP4: &str = "org.freedesktop.NetworkManager.IP4Config";
const CAP_AP: u32 = 0x40;
const POLL: Duration = Duration::from_millis(250);
const MONITOR_INTERVAL: Duration = Duration::from_secs(1);
const DBUS_TIMEOUT: Duration = Duration::from_secs(5);

impl From<zbus::Error> for Error {
    fn from(error: zbus::Error) -> Self {
        match &error {
            zbus::Error::MethodError(name, _, _)
                if matches!(
                    name.as_str().rsplit('.').next(),
                    Some("PermissionDenied" | "AccessDenied" | "NotAuthorized")
                ) =>
            {
                Self::PermissionDenied
            }
            zbus::Error::FDO(err) if matches!(**err, zbus::fdo::Error::AccessDenied(_)) => {
                Self::PermissionDenied
            }
            zbus::Error::InputOutput(err) | zbus::Error::Connection(err, _)
                if err.kind() == std::io::ErrorKind::PermissionDenied =>
            {
                Self::PermissionDenied
            }
            _ => Self::Platform(error.to_string()),
        }
    }
}

impl From<ConnectionError> for Error {
    fn from(error: ConnectionError) -> Self {
        match error {
            ConnectionError::Dbus(source) | ConnectionError::DbusOperation { source, .. } => {
                source.into()
            }
            ConnectionError::NoWifiDevice => Self::NoAdapter,
            ConnectionError::Timeout => Self::Timeout,
            _ => Self::Platform(error.to_string()),
        }
    }
}

// An active object can disappear without another PropertiesChanged signal.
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

// NetworkManager replaces the active profile when the same interface is reused.
// Reserve the interface before any scan/activation, through rollback and cleanup.
static CLAIMED: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());

struct InterfaceLease(String);

impl InterfaceLease {
    async fn acquire(manager: &NetworkManager, host: bool) -> Result<(Self, OwnedObjectPath)> {
        let devices = manager.list_wifi_devices().await?;
        if devices.is_empty() {
            return Err(Error::NoAdapter);
        }
        let mut candidates = Vec::new();
        let mut unavailable = Error::Busy;
        for device in devices.into_iter().filter(usable) {
            let support = if host {
                hotspot_support(manager, &device).await?
            } else {
                Some(true)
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
        // Prefer confirmed AP support, then a free radio over interrupting a connection.
        candidates.sort_by_key(|(unknown, device)| (*unknown, device.is_active));
        let mut claimed = CLAIMED.lock().unwrap();
        for (_, device) in candidates {
            if claimed.insert(device.interface.clone()) {
                return Ok((Self(device.interface), device.path));
            }
        }
        Err(Error::Busy)
    }
}

impl Drop for InterfaceLease {
    fn drop(&mut self) {
        CLAIMED.lock().unwrap().remove(&self.0);
    }
}

fn usable(device: &WifiDevice) -> bool {
    device.managed
        && matches!(
            device.state,
            DeviceState::Disconnected | DeviceState::Activated
        )
}

async fn hotspot_support(manager: &NetworkManager, device: &WifiDevice) -> Result<Option<bool>> {
    let wifi = proxy(manager.dbus_connection(), device.path.clone(), WIRELESS).await?;
    Ok(wifi
        .get_property::<u32>("WirelessCapabilities")
        .await
        .ok()
        .map(|flags| flags & CAP_AP != 0))
}

pub(crate) async fn capabilities() -> Result<Capabilities> {
    let manager = NetworkManager::new().await?;
    let devices = manager.list_wifi_devices().await?;
    let mut caps = Capabilities {
        has_adapter: !devices.is_empty(),
        connect: false,
        hotspot: Some(false),
    };
    for device in devices.iter().filter(|device| usable(device)) {
        caps.connect = true;
        match hotspot_support(&manager, device).await? {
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

async fn object(proxy: &Proxy<'_>, property: &str) -> Option<OwnedObjectPath> {
    proxy
        .get_property::<OwnedObjectPath>(property)
        .await
        .ok()
        .filter(|p| p.as_str() != "/")
}

async fn previous_profile(device: &Proxy<'_>) -> Option<OwnedObjectPath> {
    let path = object(device, "ActiveConnection").await?;
    let active = proxy(device.connection(), path, ACTIVE).await.ok()?;
    object(&active, "Connection").await
}

async fn activate(
    nm: &Proxy<'_>,
    device: &Proxy<'_>,
    id: u64,
    credentials: &Credentials,
    host: bool,
) -> Result<OwnedObjectPath> {
    let connection = HashMap::from([
        ("id", Value::from(format!("wifi-session-{id}"))),
        ("uuid", Value::from(Uuid::new_v4().to_string())),
        ("type", Value::from("802-11-wireless")),
        ("autoconnect", Value::from(false)),
    ]);
    let mut wifi = HashMap::from([
        ("ssid", Value::from(credentials.ssid.as_bytes())),
        (
            "mode",
            Value::from(if host { "ap" } else { "infrastructure" }),
        ),
    ]);
    let mut security = HashMap::from([
        ("key-mgmt", Value::from("wpa-psk")),
        ("psk", Value::from(credentials.password.as_str())),
    ]);
    if host {
        wifi.insert("band", Value::from("bg"));
        security.insert("proto", Value::from(vec!["rsn"]));
        security.insert("pairwise", Value::from(vec!["ccmp"]));
        security.insert("group", Value::from(vec!["ccmp"]));
    }
    let ipv4 = HashMap::from([("method", Value::from(if host { "shared" } else { "auto" }))]);
    let settings = HashMap::from([
        ("connection", connection),
        ("802-11-wireless", wifi),
        ("802-11-wireless-security", security),
        ("ipv4", ipv4),
        ("ipv6", HashMap::from([("method", Value::from("ignore"))])),
    ]);
    let options = HashMap::from([
        ("persist", Value::from("volatile")),
        ("bind-activation", Value::from("dbus-client")),
    ]);
    let (_, active, _): (
        OwnedObjectPath,
        OwnedObjectPath,
        HashMap<String, OwnedValue>,
    ) = nm
        .call(
            "AddAndActivateConnection2",
            &(settings, device.path(), ObjectPath::default(), options),
        )
        .await?;
    Ok(active)
}

pub(crate) struct Connection {
    // A stale handle must not keep the session's D-Bus client alive.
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
            ActiveConnectionState::Unknown | ActiveConnectionState::Activating => sleep(POLL).await,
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
    previous: Option<OwnedObjectPath>,
    active: Option<OwnedObjectPath>,
    _interface: InterfaceLease,
}

impl Session {
    async fn prepare(request: &Request) -> Result<Self> {
        // One bus client per session: dropping it also tears down an in-flight activation.
        let manager = NetworkManager::new().await?;
        let host = matches!(request, Request::Hotspot);
        let (interface, path) = InterfaceLease::acquire(&manager, host).await?;
        if !host {
            let _ = manager.scan_networks(Some(&interface.0)).await;
        }
        let conn = manager.dbus_connection();
        let nm = Proxy::new(conn, NM, NM_PATH, NM).await?;
        let device = proxy(conn, path, DEVICE).await?;
        let previous = previous_profile(&device).await;
        Ok(Self {
            nm,
            device,
            previous,
            active: None,
            _interface: interface,
        })
    }

    async fn start(
        &mut self,
        id: u64,
        request: Request,
    ) -> Result<(Arc<Proxy<'static>>, SessionData)> {
        let (credentials, host) = match request {
            Request::Connect(credentials) => (credentials, false),
            Request::Hotspot => (Credentials::generate(), true),
        };
        let path = activate(&self.nm, &self.device, id, &credentials, host).await?;
        // Record the activation before the next await so cancellation can undo it.
        self.active = Some(path.clone());
        let active = Arc::new(proxy(self.nm.connection(), path, ACTIVE).await?);
        wait_ready(&active).await?;
        let data = if host {
            SessionData::Hotspot(credentials)
        } else {
            SessionData::Connection(Arc::new(Connection {
                active: Arc::downgrade(&active),
            }))
        };
        Ok((active, data))
    }

    async fn cleanup(&self) {
        if let Some(path) = &self.active {
            let _ = self
                .nm
                .call::<_, _, ()>("DeactivateConnection", &(path,))
                .await;
        }
        let Some(previous) = &self.previous else {
            return;
        };
        // Don't replace a network the user selected while the session was running.
        if let Ok(current) = self
            .device
            .get_property::<OwnedObjectPath>("ActiveConnection")
            .await
            && (current.as_str() == "/" || self.active.as_ref() == Some(&current))
        {
            let _ = self
                .nm
                .call::<_, _, OwnedObjectPath>(
                    "ActivateConnection",
                    &(previous, self.device.path(), ObjectPath::default()),
                )
                .await;
        }
    }
}

pub(crate) async fn run(ctx: Context, request: Request) -> Result<()> {
    if ctx.is_cancelled() {
        return Err(Error::Cancelled);
    }
    let mut session = ctx
        .run_until_cancelled(Session::prepare(&request))
        .await
        .ok_or(Error::Cancelled)??;
    let result = async {
        let (active, data) = ctx
            .run_until_cancelled(session.start(ctx.id, request))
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
