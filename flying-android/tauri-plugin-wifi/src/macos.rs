//! CoreWLAN client only. The host app must obtain Location Services authorization
//! before connecting: macOS can otherwise redact both SSID and BSSID without an error.

use std::{
    net::Ipv4Addr,
    process::Command,
    sync::Arc,
    thread,
    time::{Duration, Instant},
};

use objc2::rc::{Retained, autoreleasepool};
use objc2_core_location::{CLAuthorizationStatus, CLLocationManager};
use objc2_core_wlan::{
    CWErr, CWErrorDomain, CWInterface, CWNetwork, CWPHYMode, CWSecurity, CWWiFiClient,
};
use objc2_foundation::{NSBundle, NSError, NSPOSIXErrorDomain, NSString};

use crate::{
    Capabilities, Context, Credentials, Error, PermissionState, Request, Result, SessionData,
};

const POLL: Duration = Duration::from_millis(250);
const PERMISSION_TIMEOUT: Duration = Duration::from_secs(60);
const ASSOCIATION_TIMEOUT: Duration = Duration::from_secs(3);

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> Result<T> + Send + 'static) -> Result<T> {
    tokio::task::spawn_blocking(move || autoreleasepool(|_| f()))
        .await
        .map_err(|e| Error::Platform(format!("CoreWLAN worker failed: {e}")))?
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

pub(crate) async fn permissions<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    request: bool,
) -> Result<PermissionState> {
    let deadline = Instant::now() + PERMISSION_TIMEOUT;
    let mut ask = request;
    loop {
        let (tx, rx) = tokio::sync::oneshot::channel();
        app.run_on_main_thread(move || {
            let _ = tx.send(location_permission(ask));
        })
        .map_err(|e| Error::Platform(e.to_string()))?;
        let state = rx.await.map_err(|e| Error::Platform(e.to_string()))?;
        if !request || state != PermissionState::Prompt || Instant::now() >= deadline {
            return Ok(state);
        }
        ask = false;
        tokio::time::sleep(POLL).await;
    }
}

pub(crate) async fn capabilities() -> Result<Capabilities> {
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

pub(crate) async fn run(ctx: Context, request: Request) -> Result<()> {
    let Request::Connect(credentials) = request;
    blocking(move || {
        let session = Session::connect(&ctx, credentials)?;
        session.serve(&ctx)
    })
    .await
}

fn platform_error(error: Retained<NSError>) -> Error {
    let domain = error.domain();
    let code = error.code();
    if (&*domain == unsafe { CWErrorDomain } && code == CWErr::CWOperationNotPermittedErr.0)
        || (&*domain == unsafe { NSPOSIXErrorDomain } && matches!(code, 1 | 13))
    {
        Error::PermissionDenied
    } else {
        Error::Platform(format!("CoreWLAN: {domain} ({code})"))
    }
}

#[derive(PartialEq, Eq)]
struct Link {
    ssid: String,
    bssid: String,
}

fn current(interface: &CWInterface) -> Result<Option<Link>> {
    // Drain temporary Objective-C objects on every poll, not just at session end.
    autoreleasepool(|_| unsafe {
        if !interface.powerOn() {
            return Err(Error::Platform("Wi-Fi is off".into()));
        }
        match (interface.ssid(), interface.bssid()) {
            (Some(ssid), Some(bssid)) => Ok(Some(Link {
                ssid: ssid.to_string(),
                bssid: bssid.to_string(),
            })),
            (None, None) if interface.activePHYMode() == CWPHYMode::ModeNone => Ok(None),
            _ => Err(Error::PermissionDenied),
        }
    })
}

fn scan(interface: &CWInterface, ssid: String) -> Result<(Retained<CWNetwork>, Link)> {
    let name = NSString::from_str(&ssid);
    // SAFETY: CoreWLAN returns an immutable set of retained scan results.
    let networks =
        unsafe { interface.scanForNetworksWithName_error(Some(&name)) }.map_err(platform_error)?;
    let mut redacted = false;
    let (network, bssid) = networks
        .iter()
        .filter_map(|network| unsafe {
            let (Some(found), Some(bssid)) = (network.ssid(), network.bssid()) else {
                redacted = true;
                return None;
            };
            (found == name && network.supportsSecurity(CWSecurity::WPA2Personal))
                .then_some((network, bssid))
        })
        .max_by_key(|(network, _)| unsafe { network.rssiValue() })
        .ok_or_else(|| {
            if redacted {
                Error::PermissionDenied
            } else {
                Error::Platform("WPA2 network not found; check Wi-Fi and Location Services".into())
            }
        })?;
    Ok((
        network,
        Link {
            ssid,
            bssid: bssid.to_string(),
        },
    ))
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
    target: Link,
    query_after: Instant,
}

impl Connection {
    fn is_active(&self, interface: &CWInterface) -> Result<bool> {
        Ok(current(interface)?.as_ref() == Some(&self.target))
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

// The CoreWLAN interface stays on the worker. Only the connection snapshot is shared.
struct Session {
    interface: Retained<CWInterface>,
    connection: Arc<Connection>,
    previous: Option<Link>,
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
        let previous = current(&interface)?;
        if let Some(link) = previous.as_ref().filter(|link| link.ssid == ssid) {
            if !matches!(
                unsafe { interface.security() },
                CWSecurity::WPA2Personal | CWSecurity::WPA3Transition
            ) {
                return Err(Error::Platform(
                    "Current network is not WPA2 Personal".into(),
                ));
            }
            let target = Link {
                ssid,
                bssid: link.bssid.clone(),
            };
            return Ok(Self {
                interface,
                connection: Arc::new(Connection {
                    name,
                    target,
                    query_after: Instant::now(),
                }),
                previous,
            });
        }

        let scanned = scan(&interface, ssid);
        if ctx.is_cancelled() {
            return Err(Error::Cancelled);
        }
        let (network, target) = scanned?;
        // A directed scan can take several seconds. Don't undo a concurrent switch.
        if current(&interface)? != previous {
            return Err(Error::Lost);
        }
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
                target,
                // Let configd invalidate the old DHCP lease without delaying connect().
                query_after: Instant::now() + POLL,
            }),
            previous,
        };
        if ctx.is_cancelled() {
            return Err(Error::Cancelled);
        }
        joined.map_err(platform_error)?;
        Ok(session)
    }

    fn serve(&self, ctx: &Context) -> Result<()> {
        let deadline = Instant::now() + ASSOCIATION_TIMEOUT;
        loop {
            if ctx.is_cancelled() {
                return Err(Error::Cancelled);
            }
            match current(&self.interface)? {
                Some(link) if link == self.connection.target => break,
                None if Instant::now() < deadline => thread::sleep(POLL),
                _ => return Err(Error::Lost),
            }
        }
        ctx.ready(SessionData::Connection(Arc::clone(&self.connection)))?;
        while !ctx.is_cancelled() {
            if !self.is_active() && !ctx.is_cancelled() {
                return Err(Error::Lost);
            }
            thread::sleep(POLL);
        }
        Ok(())
    }

    fn is_active(&self) -> bool {
        self.connection.is_active(&self.interface).unwrap_or(false)
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        // Never disconnect a pre-existing association or undo a user-initiated switch.
        if self.previous.as_ref() == Some(&self.connection.target) || !self.is_active() {
            return;
        }
        if let Some(previous) = &self.previous {
            // Let macOS use saved credentials if available. CoreWLAN requires an
            // explicit passphrase for WPA2; don't read the user's Keychain here.
            let _ = Command::new("/usr/sbin/networksetup")
                .args(["-setairportnetwork", &self.connection.name, &previous.ssid])
                .output();
            if !self.is_active() {
                return;
            }
        }
        unsafe { self.interface.disassociate() };
    }
}
