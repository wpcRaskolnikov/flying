use crate::{Capabilities, Context, Credentials, Error, Request, Result, SessionData};
use std::{
    net::Ipv4Addr,
    ptr, slice,
    sync::Arc,
    thread,
    time::{Duration, Instant},
};
use windows::{
    Devices::WiFiDirect::{
        WiFiDirectAdvertisementPublisher as Publisher,
        WiFiDirectAdvertisementPublisherStatus as PublisherStatus,
    },
    Security::Credentials::PasswordCredential,
    Win32::{
        Foundation::{
            E_ACCESSDENIED, E_NOTIMPL, ERROR_ACCESS_DENIED, ERROR_DEVICE_NOT_CONNECTED,
            ERROR_INVALID_STATE, ERROR_NOT_FOUND, ERROR_NOT_SUPPORTED, HANDLE, REGDB_E_CLASSNOTREG,
            WIN32_ERROR,
        },
        NetworkManagement::{
            IpHelper::{
                ConvertInterfaceGuidToLuid, FreeMibTable, GetIpForwardTable2, MIB_IPFORWARD_ROW2,
            },
            WiFi::{
                DOT11_AUTH_ALGO_RSNA_PSK, WLAN_API_VERSION_2_0, WLAN_CONNECTION_ATTRIBUTES,
                WLAN_CONNECTION_MODE, WLAN_CONNECTION_PARAMETERS, WLAN_INTERFACE_INFO,
                WlanCloseHandle, WlanConnect, WlanDisconnect, WlanEnumInterfaces, WlanFreeMemory,
                WlanOpenHandle, WlanQueryInterface, dot11_BSS_type_infrastructure,
                wlan_connection_mode_profile, wlan_connection_mode_temporary_profile,
                wlan_interface_state_connected, wlan_interface_state_disconnected,
                wlan_intf_opcode_current_connection,
            },
        },
        Networking::WinSock::AF_INET,
    },
    core::{GUID, HSTRING, PCWSTR},
};

const POLL: Duration = Duration::from_millis(250);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const HOTSPOT_TIMEOUT: Duration = Duration::from_secs(15);

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> Result<T> + Send + 'static) -> Result<T> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| Error::Platform(format!("Windows Wi-Fi worker: {e}")))?
}

pub(crate) async fn capabilities() -> Result<Capabilities> {
    blocking(|| {
        let has_adapter = !Wlan::open()?.interfaces()?.is_empty();
        Ok(Capabilities {
            has_adapter,
            connect: has_adapter,
            // The publisher can exist even when the driver cannot start a legacy AP.
            hotspot: if has_adapter { None } else { Some(false) },
        })
    })
    .await
}

pub(crate) async fn run(ctx: Context, request: Request) -> Result<()> {
    blocking(move || {
        check_cancelled(&ctx)?;
        let wlan = Wlan::open()?;
        let interfaces = wlan.interfaces()?;
        if interfaces.is_empty() {
            return Err(Error::NoAdapter);
        }
        match request {
            Request::Connect(credentials) => {
                let interface = interfaces
                    .iter()
                    .find(|i| {
                        i.isState == wlan_interface_state_connected
                            || i.isState == wlan_interface_state_disconnected
                    })
                    .ok_or_else(|| Error::Platform("No Wi-Fi interface is ready".into()))?;
                wlan.join(&ctx, interface.InterfaceGuid, credentials)
            }
            Request::Hotspot => Hotspot::run(&ctx),
        }
    })
    .await
}

pub(crate) struct Connection {
    guid: GUID,
    ssid: String,
}

impl Connection {
    fn matches(&self, current: &WLAN_CONNECTION_ATTRIBUTES) -> bool {
        let actual = &current.wlanAssociationAttributes.dot11Ssid;
        actual.ucSSID.get(..actual.uSSIDLength as usize) == Some(self.ssid.as_bytes())
            && current.wlanSecurityAttributes.dot11AuthAlgorithm == DOT11_AUTH_ALGO_RSNA_PSK
    }

    fn is_active(&self, wlan: &Wlan) -> Result<bool> {
        Ok(wlan
            .current(&self.guid)?
            .is_some_and(|current| self.matches(&current)))
    }

    pub(crate) async fn gateway_ip(self: &Arc<Self>) -> Result<Option<Ipv4Addr>> {
        let connection = Arc::clone(self);
        blocking(move || {
            let ip = gateway(&connection.guid)?;
            if !connection.is_active(&Wlan::open()?)? {
                return Err(Error::Lost);
            }
            Ok(ip)
        })
        .await
    }
}

fn check_cancelled(ctx: &Context) -> Result<()> {
    if ctx.is_cancelled() {
        Err(Error::Cancelled)
    } else {
        Ok(())
    }
}

fn wait_ready(ctx: &Context, timeout: Duration, ready: impl Fn() -> Result<bool>) -> Result<()> {
    let deadline = Instant::now() + timeout;
    loop {
        check_cancelled(ctx)?;
        if ready()? {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(Error::Timeout);
        }
        thread::sleep(POLL);
    }
}

fn maintain(ctx: &Context, data: SessionData, active: impl Fn() -> Result<bool>) -> Result<()> {
    check_cancelled(ctx)?;
    ctx.ready(data)?;
    while !ctx.is_cancelled() {
        thread::sleep(POLL);
        if ctx.is_cancelled() {
            break;
        }
        match active() {
            Ok(true) => continue,
            _ if ctx.is_cancelled() => break,
            Ok(false) | Err(Error::NoAdapter) => return Err(Error::Lost),
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn win32(code: u32, operation: &str) -> Result<()> {
    match WIN32_ERROR(code) {
        WIN32_ERROR(0) => Ok(()),
        ERROR_ACCESS_DENIED => Err(Error::PermissionDenied),
        ERROR_NOT_SUPPORTED => Err(Error::Unsupported),
        ERROR_DEVICE_NOT_CONNECTED | ERROR_NOT_FOUND => Err(Error::NoAdapter),
        _ => Err(Error::Platform(format!(
            "{operation}: {}",
            std::io::Error::from_raw_os_error(code as i32)
        ))),
    }
}

struct Wlan(HANDLE);

impl Wlan {
    fn open() -> Result<Self> {
        let mut handle = HANDLE::default();
        let mut version = 0;
        win32(
            unsafe { WlanOpenHandle(WLAN_API_VERSION_2_0, None, &mut version, &mut handle) },
            "WlanOpenHandle",
        )?;
        Ok(Self(handle))
    }

    fn interfaces(&self) -> Result<Vec<WLAN_INTERFACE_INFO>> {
        let mut list = ptr::null_mut();
        win32(
            unsafe { WlanEnumInterfaces(self.0, None, &mut list) },
            "WlanEnumInterfaces",
        )?;
        // InterfaceInfo is a variable-length trailing array owned by WLAN API.
        unsafe {
            let items = slice::from_raw_parts(
                ptr::addr_of!((*list).InterfaceInfo).cast(),
                (*list).dwNumberOfItems as usize,
            )
            .to_vec();
            WlanFreeMemory(list.cast());
            Ok(items)
        }
    }

    fn current(&self, guid: &GUID) -> Result<Option<WLAN_CONNECTION_ATTRIBUTES>> {
        let mut data = ptr::null_mut();
        let mut size = 0;
        let code = unsafe {
            WlanQueryInterface(
                self.0,
                guid,
                wlan_intf_opcode_current_connection,
                None,
                &mut size,
                &mut data,
                None,
            )
        };
        if code == ERROR_INVALID_STATE.0 {
            return Ok(None);
        }
        win32(code, "WlanQueryInterface")?;
        // This opcode returns a single fixed-size structure, with no borrowed fields.
        let current = unsafe {
            let value = (size as usize >= size_of::<WLAN_CONNECTION_ATTRIBUTES>())
                .then(|| data.cast::<WLAN_CONNECTION_ATTRIBUTES>().read());
            WlanFreeMemory(data);
            value.ok_or_else(|| Error::Platform("Invalid WLAN connection attributes".into()))?
        };
        Ok((current.isState == wlan_interface_state_connected).then_some(current))
    }

    fn join(&self, ctx: &Context, guid: GUID, credentials: Credentials) -> Result<()> {
        let Credentials { ssid, password } = credentials;
        let connection = Arc::new(Connection { guid, ssid });
        let previous = self.current(&guid)?;
        // Only restore the network if we actually requested a new association.
        let mut guard = if previous
            .as_ref()
            .is_some_and(|current| connection.matches(current))
        {
            None
        } else {
            let xml = temporary_profile(ctx.id, &connection.ssid, &password);
            check_cancelled(ctx)?;
            self.connect(&guid, wlan_connection_mode_temporary_profile, &xml)?;
            Some(Join {
                wlan: self,
                connection: &connection,
                previous,
                associated: false,
            })
        };
        drop(password);
        let connected = || connection.is_active(self);
        wait_ready(ctx, CONNECT_TIMEOUT, connected)?;
        if let Some(join) = &mut guard {
            join.associated = true;
        }
        maintain(
            ctx,
            SessionData::Connection(Arc::clone(&connection)),
            connected,
        )
    }

    fn connect(&self, guid: &GUID, mode: WLAN_CONNECTION_MODE, profile: &[u16]) -> Result<()> {
        if !profile.contains(&0) {
            return Err(Error::Platform("Unterminated WLAN profile".into()));
        }
        let parameters = WLAN_CONNECTION_PARAMETERS {
            wlanConnectionMode: mode,
            strProfile: PCWSTR(profile.as_ptr()),
            dot11BssType: dot11_BSS_type_infrastructure,
            ..Default::default()
        };
        win32(
            unsafe { WlanConnect(self.0, guid, &parameters, None) },
            "WlanConnect",
        )
    }
}

impl Drop for Wlan {
    fn drop(&mut self) {
        unsafe { WlanCloseHandle(self.0, None) };
    }
}

fn temporary_profile(id: u64, ssid: &str, password: &str) -> Vec<u16> {
    // Hex preserves the exact UTF-8 SSID bytes without placing user text in XML tags.
    let hex: String = ssid.as_bytes().iter().map(|b| format!("{b:02X}")).collect();
    let key = password
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    format!(
        r#"<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
<name>wifi-session-{id}</name><SSIDConfig><SSID><hex>{hex}</hex></SSID></SSIDConfig>
<connectionType>ESS</connectionType><connectionMode>manual</connectionMode>
<MSM><security><authEncryption><authentication>WPA2PSK</authentication>
<encryption>AES</encryption><useOneX>false</useOneX></authEncryption>
<sharedKey><keyType>passPhrase</keyType><protected>false</protected>
<keyMaterial>{key}</keyMaterial></sharedKey></security></MSM></WLANProfile>"#
    )
    .encode_utf16()
    .chain([0])
    .collect()
}

struct Join<'a> {
    wlan: &'a Wlan,
    connection: &'a Connection,
    previous: Option<WLAN_CONNECTION_ATTRIBUTES>,
    associated: bool,
}

impl Drop for Join<'_> {
    fn drop(&mut self) {
        // WlanConnect queues work: even cancellation before association must cancel it.
        // Never undo a subsequent user-initiated switch to a different network.
        let guid = &self.connection.guid;
        if let Ok(Some(current)) = self.wlan.current(guid) {
            let still_previous = self.previous.as_ref().is_some_and(|old| {
                old.wlanAssociationAttributes.dot11Ssid
                    == current.wlanAssociationAttributes.dot11Ssid
            });
            if !self.connection.matches(&current) && (self.associated || !still_previous) {
                return;
            }
        }
        unsafe { WlanDisconnect(self.wlan.0, guid, None) };
        if let Some(old) = &self.previous
            && old.wlanConnectionMode != wlan_connection_mode_temporary_profile
            && old.strProfileName[0] != 0
        {
            let _ = self
                .wlan
                .connect(guid, wlan_connection_mode_profile, &old.strProfileName);
        }
    }
}

fn gateway(guid: &GUID) -> Result<Option<Ipv4Addr>> {
    let mut luid = Default::default();
    let mut table = ptr::null_mut();
    unsafe {
        win32(
            ConvertInterfaceGuidToLuid(guid, &mut luid).0,
            "ConvertInterfaceGuidToLuid",
        )?;
        win32(
            GetIpForwardTable2(AF_INET, &mut table).0,
            "GetIpForwardTable2",
        )?;
        // The API allocates NumEntries rows, not just the one in the C declaration.
        let rows = slice::from_raw_parts(
            ptr::addr_of!((*table).Table).cast::<MIB_IPFORWARD_ROW2>(),
            (*table).NumEntries as usize,
        );
        let best = rows
            .iter()
            .filter(|row| {
                row.InterfaceLuid.Value == luid.Value
                    && row.DestinationPrefix.PrefixLength == 0
                    && row.NextHop.si_family == AF_INET
                    && row.NextHop.Ipv4.sin_addr.S_un.S_addr != 0
            })
            .min_by_key(|row| row.Metric)
            // S_addr already contains network-order bytes in memory.
            .map(|row| Ipv4Addr::from(row.NextHop.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes()));
        FreeMibTable(table.cast());
        Ok(best)
    }
}

impl From<windows::core::Error> for Error {
    fn from(error: windows::core::Error) -> Self {
        match error.code() {
            E_ACCESSDENIED => Self::PermissionDenied,
            E_NOTIMPL | REGDB_E_CLASSNOTREG => Self::Unsupported,
            _ => Self::Platform(format!("Wi-Fi Direct: {error}")),
        }
    }
}

struct Hotspot(Publisher);

impl Drop for Hotspot {
    fn drop(&mut self) {
        let _ = self.0.Stop();
    }
}

impl Hotspot {
    fn start(ctx: &Context, credentials: &Credentials) -> Result<Self> {
        let publisher = Publisher::new()?;
        let advertisement = publisher.Advertisement()?;
        advertisement.SetIsAutonomousGroupOwnerEnabled(true)?;
        let legacy = advertisement.LegacySettings()?;
        legacy.SetIsEnabled(true)?;
        legacy.SetSsid(&HSTRING::from(&credentials.ssid))?;
        let credential = PasswordCredential::new()?;
        credential.SetPassword(&HSTRING::from(&credentials.password))?;
        legacy.SetPassphrase(&credential)?;

        check_cancelled(ctx)?;
        let hotspot = Self(publisher);
        hotspot.0.Start()?;
        wait_ready(ctx, HOTSPOT_TIMEOUT, || match hotspot.0.Status()? {
            PublisherStatus::Started => Ok(true),
            PublisherStatus::Created => Ok(false),
            status => Err(Error::Platform(format!(
                "Wi-Fi Direct failed to start: {status:?}"
            ))),
        })?;
        Ok(hotspot)
    }

    fn run(ctx: &Context) -> Result<()> {
        let credentials = Credentials::generate();
        let hotspot = Self::start(ctx, &credentials)?;
        maintain(ctx, SessionData::Hotspot(credentials), || {
            Ok(hotspot.0.Status()? == PublisherStatus::Started)
        })
    }
}
