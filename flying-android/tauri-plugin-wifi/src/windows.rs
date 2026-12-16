use crate::{Capabilities, Context, Credentials, Error, Request, Result, SessionData};
use std::{
    net::Ipv4Addr,
    ptr, slice,
    sync::{Arc, Mutex},
    thread,
    time::Duration,
};
use windows::{
    Devices::WiFiDirect::{
        WiFiDirectAdvertisementPublisher as Publisher,
        WiFiDirectAdvertisementPublisherStatus as PublisherStatus,
        WiFiDirectAdvertisementPublisherStatusChangedEventArgs as StatusChangedArgs,
        WiFiDirectError,
    },
    Foundation::TypedEventHandler,
    Security::Credentials::PasswordCredential,
    Win32::{
        Foundation::{ERROR_INVALID_STATE, HANDLE, REGDB_E_CLASSNOTREG},
        NetworkManagement::{
            IpHelper::{
                ConvertInterfaceGuidToLuid, FreeMibTable, GetIpForwardTable2, MIB_IPFORWARD_ROW2,
            },
            WiFi::{
                DOT11_AUTH_ALGO_RSNA_PSK, DOT11_AUTH_ALGO_WPA3_SAE, WLAN_API_VERSION_2_0,
                WLAN_CONNECTION_ATTRIBUTES, WLAN_CONNECTION_MODE, WLAN_CONNECTION_PARAMETERS,
                WLAN_INTERFACE_INFO, WLAN_INTERFACE_STATE, WlanCloseHandle, WlanConnect,
                WlanDisconnect, WlanEnumInterfaces, WlanFreeMemory, WlanOpenHandle,
                WlanQueryInterface, dot11_BSS_type_infrastructure, wlan_connection_mode_profile,
                wlan_connection_mode_temporary_profile, wlan_interface_state_associating,
                wlan_interface_state_authenticating, wlan_interface_state_connected,
                wlan_interface_state_disconnected, wlan_interface_state_discovering,
                wlan_interface_state_not_ready, wlan_intf_opcode_current_connection,
                wlan_intf_opcode_interface_state,
            },
        },
        Networking::WinSock::AF_INET,
    },
    core::{GUID, HRESULT, HSTRING, PCWSTR},
};

const ACTIVATION_POLL_INTERVAL: Duration = Duration::from_millis(250);
const MONITOR_INTERVAL: Duration = Duration::from_secs(1);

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
                // Prefer a free radio over interrupting an active connection.
                let interface = interfaces
                    .iter()
                    .filter(|i| {
                        i.isState == wlan_interface_state_connected
                            || i.isState == wlan_interface_state_disconnected
                    })
                    .min_by_key(|i| i.isState != wlan_interface_state_disconnected)
                    .ok_or(Error::Busy)?;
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
            && matches!(
                current.wlanSecurityAttributes.dot11AuthAlgorithm,
                DOT11_AUTH_ALGO_RSNA_PSK | DOT11_AUTH_ALGO_WPA3_SAE
            )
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

fn wait_ready(ctx: &Context, mut ready: impl FnMut() -> Result<bool>) -> Result<()> {
    loop {
        check_cancelled(ctx)?;
        if ready()? {
            return Ok(());
        }
        thread::sleep(ACTIVATION_POLL_INTERVAL);
    }
}

fn maintain(ctx: &Context, data: SessionData, active: impl Fn() -> Result<bool>) -> Result<()> {
    check_cancelled(ctx)?;
    ctx.ready(data)?;
    while !sleep_or_cancel(ctx, MONITOR_INTERVAL) {
        if !active().unwrap_or(false) && !ctx.is_cancelled() {
            return Err(Error::Lost);
        }
    }
    Ok(())
}

fn win32(code: u32, operation: &str) -> Result<()> {
    HRESULT::from_win32(code)
        .ok()
        .map_err(|error| match Error::from(error) {
            Error::Platform(message) => Error::Platform(format!("{operation}: {message}")),
            error => error,
        })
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

    fn state(&self, guid: &GUID) -> Result<WLAN_INTERFACE_STATE> {
        let mut data = ptr::null_mut();
        let mut size = 0;
        win32(
            unsafe {
                WlanQueryInterface(
                    self.0,
                    guid,
                    wlan_intf_opcode_interface_state,
                    None,
                    &mut size,
                    &mut data,
                    None,
                )
            },
            "WlanQueryInterface",
        )?;
        unsafe {
            let value = (size as usize >= size_of::<WLAN_INTERFACE_STATE>())
                .then(|| data.cast::<WLAN_INTERFACE_STATE>().read());
            WlanFreeMemory(data);
            value.ok_or_else(|| Error::Platform("Invalid WLAN interface state".into()))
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
            let xml = temporary_profile(&connection.ssid, &password);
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

        if let Some(join) = &mut guard {
            let mut attempt_started = false;
            wait_ready(ctx, || {
                if connection.is_active(self)? {
                    return Ok(true);
                }
                let state = self.state(&guid)?;
                if matches!(
                    state,
                    wlan_interface_state_discovering
                        | wlan_interface_state_associating
                        | wlan_interface_state_authenticating
                ) {
                    attempt_started = true;
                    return Ok(false);
                }
                if state == wlan_interface_state_not_ready {
                    return Err(Error::Platform("Wi-Fi interface is not ready".into()));
                }
                if attempt_started
                    && matches!(
                        state,
                        wlan_interface_state_disconnected | wlan_interface_state_connected
                    )
                {
                    return Err(Error::Platform("Wi-Fi connection attempt failed".into()));
                }
                Ok(false)
            })?;
            join.associated = true;
        }
        maintain(
            ctx,
            SessionData::Connection(Arc::clone(&connection)),
            || connection.is_active(self),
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

fn temporary_profile(ssid: &str, password: &str) -> Vec<u16> {
    // Hex preserves the exact UTF-8 SSID bytes without placing user text in XML tags.
    let hex: String = ssid.as_bytes().iter().map(|b| format!("{b:02X}")).collect();
    let key = password
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    format!(
        r#"<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
<name>wifi-session</name><SSIDConfig><SSID><hex>{hex}</hex></SSID></SSIDConfig>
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

struct Hotspot(Publisher);

impl Drop for Hotspot {
    fn drop(&mut self) {
        let _ = self.0.Stop();
    }
}

impl Hotspot {
    fn start(ctx: &Context, credentials: &Credentials) -> Result<Self> {
        let publisher = Publisher::new().map_err(|error| {
            if error.code() == REGDB_E_CLASSNOTREG {
                Error::Unsupported
            } else {
                error.into()
            }
        })?;
        let advertisement = publisher.Advertisement()?;
        advertisement.SetIsAutonomousGroupOwnerEnabled(true)?;
        let legacy = advertisement.LegacySettings()?;
        legacy.SetIsEnabled(true)?;
        legacy.SetSsid(&HSTRING::from(&credentials.ssid))?;
        let credential = PasswordCredential::new()?;
        credential.SetPassword(&HSTRING::from(&credentials.password))?;
        legacy.SetPassphrase(&credential)?;

        check_cancelled(ctx)?;
        let reason = Arc::new(Mutex::new(None));
        let captured = Arc::clone(&reason);
        let token = publisher.StatusChanged(
            &TypedEventHandler::<Publisher, StatusChangedArgs>::new(move |_, args| {
                if let Some(args) = args.as_ref() {
                    *captured.lock().unwrap() = Some(args.Error()?);
                }
                Ok(())
            }),
        )?;

        let hotspot = Self(publisher);
        let started = hotspot.0.Start().map_err(Error::from).and_then(|()| {
            wait_ready(ctx, || match hotspot.0.Status()? {
                PublisherStatus::Started => Ok(true),
                PublisherStatus::Created => Ok(false),
                status => match *reason.lock().unwrap() {
                    Some(WiFiDirectError::ResourceInUse) => Err(Error::Busy),
                    Some(WiFiDirectError::RadioNotAvailable) => {
                        Err(Error::Platform("Wi-Fi radio is off or unavailable".into()))
                    }
                    _ => Err(Error::Platform(format!(
                        "Wi-Fi Direct failed to start: {status:?}"
                    ))),
                },
            })
        });
        let _ = hotspot.0.RemoveStatusChanged(token);
        started?;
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
