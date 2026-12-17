use crate::{
    Capabilities, Context, Credentials, Error, PermissionState, Request, Result, SessionData,
};
use std::{net::Ipv4Addr, ptr, slice, sync::Arc, thread, time::Duration};
use windows::{
    Devices::WiFi::{WiFiAccessStatus, WiFiAdapter},
    Devices::WiFiDirect::{
        WiFiDirectAdvertisementPublisher as Publisher,
        WiFiDirectAdvertisementPublisherStatus as PublisherStatus,
    },
    Security::Authorization::AppCapabilityAccess::{AppCapability, AppCapabilityAccessStatus},
    Security::Credentials::PasswordCredential,
    Win32::{
        Foundation::{ERROR_INVALID_STATE, HANDLE, REGDB_E_CLASSNOTREG},
        NetworkManagement::{
            IpHelper::{
                ConvertInterfaceGuidToLuid, FreeMibTable, GetIpForwardTable2, MIB_IPFORWARD_ROW2,
            },
            WiFi::{
                WLAN_API_VERSION_2_0, WLAN_CONNECTION_ATTRIBUTES, WLAN_CONNECTION_MODE,
                WLAN_CONNECTION_PARAMETERS, WLAN_INTERFACE_INFO, WLAN_INTERFACE_STATE,
                WlanCloseHandle, WlanConnect, WlanDisconnect, WlanEnumInterfaces, WlanFreeMemory,
                WlanOpenHandle, WlanQueryInterface, dot11_BSS_type_infrastructure,
                wlan_connection_mode_auto, wlan_connection_mode_profile,
                wlan_connection_mode_temporary_profile, wlan_interface_state_connected,
                wlan_interface_state_disconnected, wlan_intf_opcode_current_connection,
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

#[derive(Clone)]
pub(crate) struct Backend;

impl Backend {
    pub(crate) async fn check_permissions(&self) -> Result<PermissionState> {
        // Windows 11 24H2 introduced location consent for querying the current WLAN connection.
        if windows_version::OsVersion::current().build < 26100 {
            return Ok(PermissionState::Granted);
        }
        blocking(|| {
            let capability = AppCapability::Create(&HSTRING::from("wiFiControl"))?;
            match capability.CheckAccess()? {
                AppCapabilityAccessStatus::Allowed => Ok(PermissionState::Granted),
                AppCapabilityAccessStatus::UserPromptRequired => Ok(PermissionState::Prompt),
                AppCapabilityAccessStatus::NotDeclaredByApp => Err(Error::Platform(
                    "Windows reports that the app has not declared wiFiControl".into(),
                )),
                _ => Ok(PermissionState::Denied),
            }
        })
        .await
    }

    pub(crate) async fn request_permissions(&self) -> Result<PermissionState> {
        let state = self.check_permissions().await?;
        if state != PermissionState::Prompt {
            return Ok(state);
        }
        match WiFiAdapter::RequestAccessAsync()?.await? {
            WiFiAccessStatus::Allowed => Ok(PermissionState::Granted),
            WiFiAccessStatus::Unspecified => self.check_permissions().await,
            _ => Ok(PermissionState::Denied),
        }
    }

    pub(crate) async fn capabilities(&self) -> Result<Capabilities> {
        blocking(|| {
            let has_adapter = !Wlan::open()?.interfaces()?.is_empty();
            Ok(Capabilities {
                has_adapter,
                connect: has_adapter,
                hotspot: if has_adapter { None } else { Some(false) },
            })
        })
        .await
    }

    pub(crate) async fn run(&self, ctx: Context, request: Request) -> Result<()> {
        blocking(move || Session::run(&ctx, request)).await
    }
}

pub(crate) struct Connection {
    guid: GUID,
    ssid: String,
    profile_name: String,
}

impl Connection {
    fn matches(&self, current: &WLAN_CONNECTION_ATTRIBUTES) -> bool {
        let actual = &current.wlanAssociationAttributes.dot11Ssid;
        current.wlanConnectionMode == wlan_connection_mode_temporary_profile
            && actual.ucSSID.get(..actual.uSSIDLength as usize) == Some(self.ssid.as_bytes())
            && current
                .strProfileName
                .iter()
                .copied()
                .take_while(|&c| c != 0)
                .eq(self.profile_name.encode_utf16())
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

fn win32_result(code: u32, operation: &str) -> Result<()> {
    HRESULT::from_win32(code)
        .ok()
        .map_err(|error| match Error::from(error) {
            Error::Platform(message) => Error::Platform(format!("{operation}: {message}")),
            error => error,
        })
}

struct Wlan(HANDLE);
impl Drop for Wlan {
    fn drop(&mut self) {
        unsafe { WlanCloseHandle(self.0, None) };
    }
}

impl Wlan {
    fn open() -> Result<Self> {
        let mut handle = HANDLE::default();
        let mut version = 0;
        win32_result(
            unsafe { WlanOpenHandle(WLAN_API_VERSION_2_0, None, &mut version, &mut handle) },
            "WlanOpenHandle",
        )?;
        Ok(Self(handle))
    }

    fn interfaces(&self) -> Result<Vec<WLAN_INTERFACE_INFO>> {
        let mut list = ptr::null_mut();
        win32_result(
            unsafe { WlanEnumInterfaces(self.0, None, &mut list) },
            "WlanEnumInterfaces",
        )?;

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
        win32_result(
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
            let value = data.cast::<WLAN_INTERFACE_STATE>().read();
            WlanFreeMemory(data);
            Ok(value)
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
        win32_result(code, "WlanQueryInterface")?;

        let current = unsafe {
            let value = (size as usize >= size_of::<WLAN_CONNECTION_ATTRIBUTES>())
                .then(|| data.cast::<WLAN_CONNECTION_ATTRIBUTES>().read());
            WlanFreeMemory(data);
            value.ok_or_else(|| Error::Platform("Invalid WLAN connection attributes".into()))?
        };
        Ok((current.isState == wlan_interface_state_connected).then_some(current))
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
        win32_result(
            unsafe { WlanConnect(self.0, guid, &parameters, None) },
            "WlanConnect",
        )
    }

    fn disconnect(&self, guid: &GUID) -> Result<()> {
        win32_result(
            unsafe { WlanDisconnect(self.0, guid, None) },
            "WlanDisconnect",
        )
    }
}

enum Session {
    Station {
        wlan: Wlan,
        connection: Arc<Connection>,
        previous_profile: Option<Box<[u16]>>,
    },
    AccessPoint(Publisher),
}
impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.cleanup();
    }
}

impl Session {
    fn run(ctx: &Context, request: Request) -> Result<()> {
        check_cancelled(ctx)?;
        let (session, data) = match request {
            Request::Connect(credentials) => Self::connect(ctx, credentials)?,
            Request::Hotspot => Self::hotspot(ctx)?,
        };
        session.wait_ready(ctx)?;
        check_cancelled(ctx)?;
        ctx.ready(data)?;
        session.monitor(ctx)
    }

    fn connect(ctx: &Context, credentials: Credentials) -> Result<(Self, SessionData)> {
        let wlan = Wlan::open()?;
        let interfaces = wlan.interfaces()?;
        if interfaces.is_empty() {
            return Err(Error::NoAdapter);
        }

        let interface = interfaces
            .iter()
            .filter(|i| {
                i.isState == wlan_interface_state_connected
                    || i.isState == wlan_interface_state_disconnected
            })
            .min_by_key(|i| i.isState != wlan_interface_state_disconnected)
            .ok_or(Error::Busy)?;
        let guid = interface.InterfaceGuid;
        let previous_profile = wlan
            .current(&guid)?
            .filter(|old| {
                (old.wlanConnectionMode == wlan_connection_mode_profile
                    || old.wlanConnectionMode == wlan_connection_mode_auto)
                    && old.strProfileName[0] != 0
            })
            .map(|old| Box::<[u16]>::from(old.strProfileName));

        let Credentials { ssid, password } = credentials;
        let connection = Arc::new(Connection {
            guid,
            ssid,
            profile_name: format!("wifi-{}", uuid::Uuid::new_v4().simple()),
        });
        let xml = temporary_profile(&connection.profile_name, &connection.ssid, &password);
        check_cancelled(ctx)?;
        wlan.connect(&guid, wlan_connection_mode_temporary_profile, &xml)?;
        let session = Self::Station {
            wlan,
            connection: Arc::clone(&connection),
            previous_profile,
        };
        Ok((session, SessionData::Connection(connection)))
    }

    fn hotspot(ctx: &Context) -> Result<(Self, SessionData)> {
        let credentials = Credentials::generate();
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
        // Keep the cleanup guard alive even if Start fails.
        let session = Self::AccessPoint(publisher.clone());
        publisher.Start()?;
        Ok((session, SessionData::Hotspot(credentials)))
    }

    fn wait_ready(&self, ctx: &Context) -> Result<()> {
        loop {
            check_cancelled(ctx)?;
            if self.is_active()? {
                return Ok(());
            }
            thread::sleep(ACTIVATION_POLL_INTERVAL);
        }
    }

    fn is_active(&self) -> Result<bool> {
        match self {
            Self::Station {
                wlan, connection, ..
            } => connection.is_active(wlan),
            Self::AccessPoint(publisher) => match publisher.Status()? {
                PublisherStatus::Started => Ok(true),
                PublisherStatus::Created => Ok(false),
                status => Err(Error::Platform(format!(
                    "Wi-Fi Direct publisher status: {status:?}"
                ))),
            },
        }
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
        let (wlan, connection, previous_profile) = match self {
            Self::AccessPoint(publisher) => return Ok(publisher.Stop()?),
            Self::Station {
                wlan,
                connection,
                previous_profile,
            } => (wlan, connection, previous_profile),
        };
        let guid = &connection.guid;
        if let Some(profile) = previous_profile {
            match wlan.current(guid)? {
                Some(current) if !connection.matches(&current) => return Ok(()),
                None if wlan.state(guid)? != wlan_interface_state_disconnected => return Ok(()),
                _ => {}
            }
            if wlan
                .connect(guid, wlan_connection_mode_profile, profile)
                .is_ok()
            {
                return Ok(());
            }
        }

        if connection.is_active(wlan)? {
            wlan.disconnect(guid)?;
        }
        Ok(())
    }
}

fn temporary_profile(profile_name: &str, ssid: &str, password: &str) -> Vec<u16> {
    let hex: String = ssid.as_bytes().iter().map(|b| format!("{b:02X}")).collect();
    let key = password
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    format!(
        r#"<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
<name>{profile_name}</name><SSIDConfig><SSID><hex>{hex}</hex></SSID></SSIDConfig>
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

fn gateway(guid: &GUID) -> Result<Option<Ipv4Addr>> {
    let mut luid = Default::default();
    let mut table = ptr::null_mut();
    unsafe {
        win32_result(
            ConvertInterfaceGuidToLuid(guid, &mut luid).0,
            "ConvertInterfaceGuidToLuid",
        )?;
        win32_result(
            GetIpForwardTable2(AF_INET, &mut table).0,
            "GetIpForwardTable2",
        )?;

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
            .map(|row| Ipv4Addr::from(row.NextHop.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes()));
        FreeMibTable(table.cast());
        Ok(best)
    }
}
