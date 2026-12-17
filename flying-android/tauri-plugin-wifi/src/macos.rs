//! CoreWLAN client only. The host app must obtain Location Services authorization
//! before connecting: macOS can otherwise redact both SSID and BSSID without an error.

use std::{
    net::Ipv4Addr,
    process::{Command, Stdio},
    sync::Arc,
    thread,
    time::{Duration, Instant},
};

use objc2::rc::{Retained, autoreleasepool};
use objc2_core_location::{CLAuthorizationStatus, CLLocationManager};
use objc2_core_wlan::{CWInterface, CWNetwork, CWPHYMode, CWSecurity, CWWiFiClient};
use objc2_foundation::{NSBundle, NSString};
use tauri::{AppHandle, Runtime};

use crate::{
    Capabilities, Context, Credentials, Error, PermissionState, Request, Result, SessionData,
};

const ACTIVATION_POLL_INTERVAL: Duration = Duration::from_millis(250);
const MONITOR_INTERVAL: Duration = Duration::from_secs(1);
const CLEANUP_TIMEOUT: Duration = Duration::from_secs(5);
const PERMISSION_TIMEOUT: Duration = Duration::from_secs(60);

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> Result<T> + Send + 'static) -> Result<T> {
    tokio::task::spawn_blocking(move || autoreleasepool(|_| f()))
        .await
        .map_err(|e| Error::Platform(format!("CoreWLAN worker failed: {e}")))?
}

fn sleep_or_cancel(ctx: &Context, mut remaining: Duration) -> bool {
    while !remaining.is_zero() {
        if ctx.is_cancelled() {
            return true;
        }
        let step = remaining.min(ACTIVATION_POLL_INTERVAL);
        thread::sleep(step);
        remaining -= step;
    }
    ctx.is_cancelled()
}

fn adapter() -> Option<Retained<CWInterface>> {
    // SAFETY: These are ordinary CoreWLAN getters. Keep all retained objects on
    // the blocking worker that acquired them, including during cleanup.
    unsafe { CWWiFiClient::sharedWiFiClient().interface() }
}

fn can_request_location() -> bool {
    let key = NSString::from_str("NSLocationUsageDescription");
    objc2::available!(macos = 10.15)
        && NSBundle::mainBundle()
            .objectForInfoDictionaryKey(&key)
            .as_deref()
            .and_then(|value| value.downcast_ref::<NSString>())
            .is_some_and(|text| !text.to_string().trim().is_empty())
}

fn location_permission(request: bool) -> PermissionState {
    // Keep the manager alive on the main run loop across the asynchronous prompt.
    thread_local! {
        static MANAGER: Retained<CLLocationManager> = unsafe { CLLocationManager::new() };
    }
    MANAGER.with(|manager| {
        let status = if objc2::available!(macos = 11.0) {
            unsafe { manager.authorizationStatus() }
        } else {
            #[allow(deprecated)]
            unsafe {
                CLLocationManager::authorizationStatus_class()
            }
        };
        match status {
            CLAuthorizationStatus::AuthorizedAlways
            | CLAuthorizationStatus::AuthorizedWhenInUse => PermissionState::Granted,
            CLAuthorizationStatus::NotDetermined if !request => PermissionState::Prompt,
            CLAuthorizationStatus::NotDetermined if can_request_location() => {
                unsafe { manager.requestWhenInUseAuthorization() };
                PermissionState::Prompt
            }
            _ => PermissionState::Denied,
        }
    })
}

pub(crate) struct Backend<R: Runtime> {
    app: AppHandle<R>,
}

impl<R: Runtime> Clone for Backend<R> {
    fn clone(&self) -> Self {
        Self::new(&self.app)
    }
}

impl<R: Runtime> Backend<R> {
    pub(crate) fn new(app: &AppHandle<R>) -> Self {
        Self { app: app.clone() }
    }

    pub(crate) async fn check_permissions(&self) -> Result<PermissionState> {
        self.permissions(false).await
    }

    pub(crate) async fn request_permissions(&self) -> Result<PermissionState> {
        self.permissions(true).await
    }

    async fn permissions(&self, request: bool) -> Result<PermissionState> {
        let deadline = Instant::now() + PERMISSION_TIMEOUT;
        let mut ask = request;
        loop {
            let (tx, rx) = tokio::sync::oneshot::channel();
            self.app
                .run_on_main_thread(move || {
                    let _ = tx.send(location_permission(ask));
                })
                .map_err(|e| Error::Platform(e.to_string()))?;
            let state = rx.await.map_err(|e| Error::Platform(e.to_string()))?;
            if !request || state != PermissionState::Prompt || Instant::now() >= deadline {
                return Ok(state);
            }
            ask = false;
            tokio::time::sleep(ACTIVATION_POLL_INTERVAL).await;
        }
    }

    pub(crate) async fn capabilities(&self) -> Result<Capabilities> {
        blocking(|| {
            let has_adapter = adapter().is_some();
            Ok(Capabilities {
                has_adapter,
                connect: has_adapter,
                hotspot: Some(false),
            })
        })
        .await
    }

    pub(crate) async fn run(&self, ctx: Context, request: Request) -> Result<()> {
        let Request::Connect(credentials) = request;
        blocking(move || {
            let session = Session::connect(&ctx, credentials)?;
            session.serve(&ctx)
        })
        .await
    }
}

fn supports_wpa2(network: &CWNetwork) -> bool {
    unsafe {
        network.supportsSecurity(CWSecurity::WPA2Personal)
            || network.supportsSecurity(CWSecurity::WPA3Transition)
    }
}

fn current_ssid(interface: &CWInterface) -> Result<Option<String>> {
    // Drain temporary Objective-C objects on every poll, not just at session end.
    autoreleasepool(|_| unsafe {
        if !interface.powerOn() {
            return Err(Error::Platform("Wi-Fi is off".into()));
        }
        if let Some(ssid) = interface.ssid() {
            return Ok(Some(ssid.to_string()));
        }
        if interface.bssid().is_none() && interface.activePHYMode() == CWPHYMode::ModeNone {
            Ok(None)
        } else {
            Err(Error::PermissionDenied)
        }
    })
}

fn scan(interface: &CWInterface, ssid: &str) -> Result<Retained<CWNetwork>> {
    let name = NSString::from_str(ssid);
    // SAFETY: CoreWLAN returns an immutable set of retained scan results.
    let networks = unsafe { interface.scanForNetworksWithName_error(Some(&name)) }?;
    let mut redacted = false;
    networks
        .iter()
        .filter(|network| unsafe {
            let Some(found) = network.ssid() else {
                redacted = true;
                return false;
            };
            found == name && supports_wpa2(network)
        })
        .max_by_key(|network| unsafe { network.rssiValue() })
        .ok_or_else(|| {
            if redacted {
                Error::PermissionDenied
            } else {
                Error::Platform("WPA2 network not found; check Wi-Fi and Location Services".into())
            }
        })
}

fn gateway(name: &str) -> Result<Option<Ipv4Addr>> {
    // The default route may still belong to Ethernet or a VPN.
    let output = Command::new("/usr/sbin/ipconfig")
        .args(["getoption", name, "router"])
        .output()?;
    if !output.status.success() {
        return Ok(None);
    }
    Ok(String::from_utf8_lossy(&output.stdout)
        .trim()
        .parse::<Ipv4Addr>()
        .ok()
        .filter(|ip| {
            !ip.is_unspecified() && !ip.is_broadcast() && !ip.is_multicast() && !ip.is_loopback()
        }))
}

pub(crate) struct Connection {
    name: String,
    ssid: String,
    query_after: Instant,
}

impl Connection {
    fn is_active(&self, interface: &CWInterface) -> Result<bool> {
        Ok(current_ssid(interface)?.as_deref() == Some(self.ssid.as_str()))
    }

    pub(crate) async fn gateway_ip(self: &Arc<Self>) -> Result<Option<Ipv4Addr>> {
        if Instant::now() < self.query_after {
            return Ok(None);
        }
        let connection = Arc::clone(self);
        blocking(move || {
            let ip = gateway(&connection.name)?;
            // The default adapter can change while this session is active.
            let name = NSString::from_str(&connection.name);
            let interface =
                unsafe { CWWiFiClient::sharedWiFiClient().interfaceWithName(Some(&name)) }
                    .ok_or(Error::NoAdapter)?;
            if !connection.is_active(&interface)? {
                return Err(Error::Lost);
            }
            Ok(ip)
        })
        .await
    }
}

enum Rollback {
    None,
    Disconnect,
    Restore(String),
}

// The CoreWLAN interface stays on the worker. Only the connection snapshot is shared.
struct Session {
    interface: Retained<CWInterface>,
    connection: Arc<Connection>,
    rollback: Rollback,
}

impl Session {
    fn connect(ctx: &Context, credentials: Credentials) -> Result<Self> {
        if ctx.is_cancelled() {
            return Err(Error::Cancelled);
        }
        let Credentials { ssid, password } = credentials;
        let interface = adapter().ok_or(Error::NoAdapter)?;
        let name = unsafe { interface.interfaceName() }
            .ok_or(Error::NoAdapter)?
            .to_string();
        let previous = current_ssid(&interface)?;
        if previous.as_deref() == Some(ssid.as_str()) {
            if !matches!(
                unsafe { interface.security() },
                CWSecurity::WPA2Personal | CWSecurity::WPA3Transition
            ) {
                return Err(Error::Platform(
                    "Current network is not WPA2 Personal".into(),
                ));
            }
            return Ok(Self {
                interface,
                connection: Arc::new(Connection {
                    name,
                    ssid,
                    query_after: Instant::now(),
                }),
                rollback: Rollback::None,
            });
        }

        let scanned = scan(&interface, &ssid);
        if ctx.is_cancelled() {
            return Err(Error::Cancelled);
        }
        let network = scanned?;
        // A directed scan can take several seconds. Don't undo a concurrent switch.
        if current_ssid(&interface)? != previous {
            return Err(Error::Busy);
        }
        let rollback = match previous {
            Some(previous) => Rollback::Restore(previous),
            None => Rollback::Disconnect,
        };
        // SAFETY: The scan result and password live through the synchronous call.
        let joined = unsafe {
            interface
                .associateToNetwork_password_error(&network, Some(&NSString::from_str(&password)))
        };
        // Own rollback before checking cancellation or the result of the blocking call.
        let session = Self {
            interface,
            connection: Arc::new(Connection {
                name,
                ssid,
                // Let configd invalidate the old DHCP lease without delaying connect().
                query_after: Instant::now() + ACTIVATION_POLL_INTERVAL,
            }),
            rollback,
        };
        if ctx.is_cancelled() {
            return Err(Error::Cancelled);
        }
        joined?;
        Ok(session)
    }

    fn serve(&self, ctx: &Context) -> Result<()> {
        loop {
            if ctx.is_cancelled() {
                return Err(Error::Cancelled);
            }
            match self.connection.is_active(&self.interface) {
                Ok(true) => break,
                Ok(false) | Err(Error::PermissionDenied) => {
                    thread::sleep(ACTIVATION_POLL_INTERVAL);
                }
                Err(error) => return Err(error),
            }
        }
        ctx.ready(SessionData::Connection(Arc::clone(&self.connection)))?;
        while !sleep_or_cancel(ctx, MONITOR_INTERVAL) {
            if !self.is_active() && !ctx.is_cancelled() {
                return Err(Error::Lost);
            }
        }
        Ok(())
    }

    fn is_active(&self) -> bool {
        self.connection.is_active(&self.interface).unwrap_or(false)
    }
}

fn restore_network(interface: &str, ssid: &str) {
    let Ok(mut child) = Command::new("/usr/sbin/networksetup")
        .args(["-setairportnetwork", interface, ssid])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    else {
        return;
    };
    let deadline = Instant::now() + CLEANUP_TIMEOUT;
    loop {
        if matches!(child.try_wait(), Ok(Some(_)) | Err(_)) {
            return;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return;
        }
        thread::sleep(Duration::from_millis(50));
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        // Never disconnect a pre-existing association or undo a user-initiated switch.
        if matches!(self.rollback, Rollback::None) || !self.is_active() {
            return;
        }
        if let Rollback::Restore(previous) = &self.rollback {
            // Let macOS use saved credentials if available. CoreWLAN requires an
            // explicit passphrase for WPA2; don't read the user's Keychain here.
            restore_network(&self.connection.name, previous);
            if !self.is_active() {
                return;
            }
        }
        unsafe { self.interface.disassociate() };
    }
}
