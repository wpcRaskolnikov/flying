use std::{
    net::Ipv4Addr,
    process::{Command, Stdio},
    sync::Arc,
    thread,
    time::{Duration, Instant},
};

use dispatch2::DispatchQueue;
use objc2::rc::{Retained, autoreleasepool};
use objc2_core_foundation::{CFArray, CFString};
use objc2_core_location::{CLAuthorizationStatus, CLLocationManager};
use objc2_core_wlan::{CWInterface, CWNetwork, CWPHYMode, CWSecurity, CWWiFiClient};
use objc2_foundation::{NSDictionary, NSString};
use objc2_system_configuration::{SCDynamicStore, kSCPropInterfaceName, kSCPropNetIPv4Router};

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

fn check_cancelled(ctx: &Context) -> Result<()> {
    if ctx.is_cancelled() {
        Err(Error::Cancelled)
    } else {
        Ok(())
    }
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

thread_local! {
    static LOCATION_MANAGER: Retained<CLLocationManager> = unsafe { CLLocationManager::new() };
}

#[derive(Clone)]
pub(crate) struct Backend;
impl Backend {
    pub(crate) async fn check_permissions(&self) -> Result<PermissionState> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        DispatchQueue::main().exec_async(move || {
            let status = LOCATION_MANAGER.with(|manager| unsafe { manager.authorizationStatus() });
            let _ = tx.send(match status {
                CLAuthorizationStatus::AuthorizedAlways
                | CLAuthorizationStatus::AuthorizedWhenInUse => PermissionState::Granted,
                CLAuthorizationStatus::NotDetermined => PermissionState::Prompt,
                _ => PermissionState::Denied,
            });
        });
        rx.await.map_err(|e| Error::Platform(e.to_string()))
    }

    pub(crate) async fn request_permissions(&self) -> Result<PermissionState> {
        let deadline = Instant::now() + PERMISSION_TIMEOUT;
        let mut state = self.check_permissions().await?;
        if state != PermissionState::Prompt {
            return Ok(state);
        }

        DispatchQueue::main().exec_async(|| {
            LOCATION_MANAGER.with(|manager| unsafe { manager.requestWhenInUseAuthorization() });
        });
        while state == PermissionState::Prompt && Instant::now() < deadline {
            tokio::time::sleep(ACTIVATION_POLL_INTERVAL).await;
            state = self.check_permissions().await?;
        }
        Ok(state)
    }

    pub(crate) async fn capabilities(&self) -> Result<Capabilities> {
        blocking(|| {
            let has_adapter = Wlan::open(None).is_ok();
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
        blocking(move || Session::run(&ctx, credentials)).await
    }
}

struct Wlan(Retained<CWInterface>);
impl Wlan {
    fn open(name: Option<&str>) -> Result<Self> {
        let name = name.map(NSString::from_str);
        unsafe { CWWiFiClient::sharedWiFiClient().interfaceWithName(name.as_deref()) }
            .map(Self)
            .ok_or(Error::NoAdapter)
    }

    fn name(&self) -> Result<String> {
        unsafe { self.0.interfaceName() }
            .map(|name| name.to_string())
            .ok_or(Error::NoAdapter)
    }

    fn current(&self) -> Result<Option<String>> {
        autoreleasepool(|_| unsafe {
            if !self.0.powerOn() {
                return Err(Error::Platform("Wi-Fi is off".into()));
            }
            if let Some(ssid) = self.0.ssid() {
                return Ok(Some(ssid.to_string()));
            }
            if self.0.bssid().is_none() && self.0.activePHYMode() == CWPHYMode::ModeNone {
                Ok(None)
            } else {
                Err(Error::Platform(
                    "Unable to determine current Wi-Fi network".into(),
                ))
            }
        })
    }

    fn scan(&self, ssid: &str) -> Result<Retained<CWNetwork>> {
        let name = NSString::from_str(ssid);
        let networks = unsafe { self.0.scanForNetworksWithName_error(Some(&name)) }?;
        networks
            .iter()
            .filter(|network| unsafe {
                network.ssid().as_deref() == Some(&*name)
                    && (network.supportsSecurity(CWSecurity::WPA2Personal)
                        || network.supportsSecurity(CWSecurity::WPA3Transition))
            })
            .max_by_key(|network| unsafe { network.rssiValue() })
            .ok_or_else(|| Error::Platform("Compatible Wi-Fi network not found".into()))
    }

    fn connect(&self, network: &CWNetwork, password: &str) -> Result<()> {
        unsafe {
            self.0
                .associateToNetwork_password_error(network, Some(&NSString::from_str(password)))
        }?;
        Ok(())
    }

    fn disconnect(&self) {
        unsafe { self.0.disassociate() };
    }

    fn restore(name: &str, ssid: &str) -> Result<()> {
        let mut child = Command::new("/usr/sbin/networksetup")
            .args(["-setairportnetwork", name, ssid])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let deadline = Instant::now() + CLEANUP_TIMEOUT;
        let error = loop {
            match child.try_wait() {
                Ok(Some(status)) if status.success() => return Ok(()),
                Ok(Some(status)) => return Err(Error::Platform(format!("networksetup: {status}"))),
                Ok(None) if Instant::now() >= deadline => break Error::Timeout,
                Ok(None) => thread::sleep(Duration::from_millis(50)),
                Err(error) => break error.into(),
            }
        };
        let _ = child.kill();
        let _ = child.wait();
        Err(error)
    }
}

fn gateway(name: &str) -> Result<Option<Ipv4Addr>> {
    // The global default route may belong to Ethernet or a VPN.
    let pattern = CFString::from_static_str("State:/Network/Service/[^/]+/IPv4");
    let patterns = CFArray::from_objects(&[&*pattern]);
    // SAFETY: The pattern array contains only CFStrings.
    let entries = unsafe { SCDynamicStore::multiple(None, None, Some(patterns.as_opaque())) }
        .ok_or_else(|| Error::Platform("Cannot read Wi-Fi IPv4 configuration".into()))?;
    // SAFETY: Dynamic store keys and property list values bridge to Objective-C objects.
    let entries: &NSDictionary = unsafe { entries.cast_unchecked() }.as_ref();

    let name = NSString::from_str(name);
    // SAFETY: Both keys are immutable SystemConfiguration string constants.
    let (interface, router): (&NSString, &NSString) =
        unsafe { (kSCPropInterfaceName.as_ref(), kSCPropNetIPv4Router.as_ref()) };
    Ok(entries.allValues().iter().find_map(|value| {
        let ipv4 = value.downcast_ref::<NSDictionary>()?;
        if ipv4.objectForKey(interface)?.downcast_ref::<NSString>()? != &*name {
            return None;
        }
        ipv4.objectForKey(router)?
            .downcast_ref::<NSString>()?
            .to_string()
            .parse::<Ipv4Addr>()
            .ok()
            .filter(|ip| !ip.is_unspecified())
    }))
}

pub(crate) struct Connection {
    name: String,
    ssid: String,
}
impl Connection {
    fn is_active(&self, wlan: &Wlan) -> Result<bool> {
        Ok(wlan.current()?.as_deref() == Some(self.ssid.as_str()))
    }

    pub(crate) async fn gateway_ip(self: &Arc<Self>) -> Result<Option<Ipv4Addr>> {
        let connection = Arc::clone(self);
        blocking(move || {
            let ip = gateway(&connection.name)?;
            // The default adapter can change while this session is active.
            let wlan = Wlan::open(Some(&connection.name))?;
            if !connection.is_active(&wlan)? {
                return Err(Error::Lost);
            }
            Ok(ip)
        })
        .await
    }
}

struct Session {
    wlan: Wlan,
    connection: Arc<Connection>,
    previous_ssid: Option<String>,
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.cleanup();
    }
}

impl Session {
    fn run(ctx: &Context, credentials: Credentials) -> Result<()> {
        check_cancelled(ctx)?;
        let session = Self::connect(ctx, credentials)?;
        check_cancelled(ctx)?;
        if !session.is_active()? {
            return Err(Error::Lost);
        }
        ctx.ready(SessionData::Connection(Arc::clone(&session.connection)))?;
        session.monitor(ctx)
    }

    fn connect(ctx: &Context, credentials: Credentials) -> Result<Self> {
        let Credentials { ssid, password } = credentials;
        let wlan = Wlan::open(None)?;
        let name = wlan.name()?;
        let previous_ssid = wlan.current()?;

        let network = wlan.scan(&ssid)?;
        if wlan.current()? != previous_ssid {
            return Err(Error::Busy);
        }
        check_cancelled(ctx)?;

        let session = Self {
            wlan,
            connection: Arc::new(Connection { name, ssid }),
            previous_ssid,
        };
        session.wlan.connect(&network, &password)?;
        Ok(session)
    }

    fn is_active(&self) -> Result<bool> {
        self.connection.is_active(&self.wlan)
    }

    fn monitor(&self, ctx: &Context) -> Result<()> {
        while !sleep_or_cancel(ctx, MONITOR_INTERVAL) {
            if !self.is_active().unwrap_or(false) && !ctx.is_cancelled() {
                return Err(Error::Lost);
            }
        }
        Ok(())
    }

    fn cleanup(&self) -> Result<()> {
        let target = &self.connection.ssid;
        if let Some(previous) = &self.previous_ssid {
            match self.wlan.current()? {
                None => return Wlan::restore(&self.connection.name, previous),
                Some(current) if &current != target || previous == target => return Ok(()),
                Some(_) => {}
            }
            if Wlan::restore(&self.connection.name, previous).is_ok() {
                return Ok(());
            }
        }
        if self.is_active()? {
            self.wlan.disconnect();
        }
        Ok(())
    }
}
