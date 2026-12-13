use tauri::AppHandle;

#[derive(Debug, Clone)]
pub struct HostedHotspotInfo {
    pub ssid: String,
    pub password: String,
}

#[derive(Debug, Clone)]
pub struct JoinedHotspotInfo {
    pub gateway_ip: String,
}

/// Decides which side hosts the temporary SoftAP hotspot based on platform capability priority:
/// `Windows (3) > Linux (2) > Android (1) > macOS / iOS (0)`.
/// When both sides run the same OS, the receiver hosts.
pub fn should_host_hotspot(
    local_os: &str,
    peer_os: &str,
    is_receiver: bool,
) -> Result<bool, String> {
    let local_rank = os_host_priority(local_os);
    let peer_rank = os_host_priority(peer_os);

    if local_rank == 0 && peer_rank == 0 {
        return Err(
            "Neither device can host a temporary Wi-Fi hotspot (macOS/iOS cannot host SoftAP)"
                .to_string(),
        );
    }

    if local_rank > peer_rank {
        Ok(true)
    } else if local_rank < peer_rank {
        Ok(false)
    } else {
        Ok(is_receiver)
    }
}

fn os_host_priority(os: &str) -> u8 {
    match os.to_ascii_lowercase().as_str() {
        "windows" => 3,
        "linux" => 2,
        "android" => 1,
        _ => 0,
    }
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
fn generate_hotspot_credentials() -> (String, String) {
    use ring::rand::{SecureRandom, SystemRandom};
    let rng = SystemRandom::new();
    let mut ssid_bytes = [0u8; 3];
    let mut pass_bytes = [0u8; 10];
    let _ = rng.fill(&mut ssid_bytes);
    let _ = rng.fill(&mut pass_bytes);

    let ssid = format!(
        "Flying-{:02X}{:02X}{:02X}",
        ssid_bytes[0], ssid_bytes[1], ssid_bytes[2]
    );
    const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
    let password: String = pass_bytes
        .iter()
        .map(|b| ALPHABET[(*b as usize) % ALPHABET.len()] as char)
        .collect();
    (ssid, password)
}

/// RAII handle for an active temporary SoftAP (either hosted or joined).
/// Call `stop().await` for orderly async teardown; dropping also triggers best-effort cleanup.
pub struct HotspotSession {
    inner: platform::PlatformSession,
}

impl HotspotSession {
    pub async fn start_host(app: &AppHandle) -> Result<(HostedHotspotInfo, Self), String> {
        platform::start_host(app)
            .await
            .map(|(info, inner)| (info, Self { inner }))
    }

    pub async fn join(
        app: &AppHandle,
        ssid: &str,
        password: &str,
    ) -> Result<(JoinedHotspotInfo, Self), String> {
        platform::join(app, ssid, password)
            .await
            .map(|(info, inner)| (info, Self { inner }))
    }

    pub async fn stop(mut self) {
        platform::stop(&mut self.inner).await;
    }
}

impl Drop for HotspotSession {
    fn drop(&mut self) {
        platform::drop_cleanup(&mut self.inner);
    }
}

// ===========================================================================
// Linux implementation: pure Rust `zbus` -> org.freedesktop.NetworkManager
// ===========================================================================
#[cfg(target_os = "linux")]
mod platform {
    use super::{HostedHotspotInfo, JoinedHotspotInfo, generate_hotspot_credentials};
    use std::collections::HashMap;
    use std::time::{Duration, Instant};
    use tauri::AppHandle;
    use uuid::Uuid;
    use zbus::{
        Connection, ObjectPath, OwnedObjectPath, OwnedVariant as OwnedValue, Proxy,
        Variant as Value,
    };

    const NM_SERVICE: &str = "org.freedesktop.NetworkManager";
    const NM_PATH: &str = "/org/freedesktop/NetworkManager";
    const NM_IFACE: &str = "org.freedesktop.NetworkManager";
    const NM_DEVICE_IFACE: &str = "org.freedesktop.NetworkManager.Device";
    const NM_WIRELESS_IFACE: &str = "org.freedesktop.NetworkManager.Device.Wireless";
    const NM_ACTIVE_CONN_IFACE: &str = "org.freedesktop.NetworkManager.Connection.Active";
    const NM_IP4_CONFIG_IFACE: &str = "org.freedesktop.NetworkManager.IP4Config";

    const NM_DEVICE_TYPE_WIFI: u32 = 2;
    const NM_ACTIVE_STATE_ACTIVATED: u32 = 2;
    const NM_ACTIVE_STATE_DEACTIVATING: u32 = 3;
    const NM_ACTIVE_STATE_DEACTIVATED: u32 = 4;

    pub(super) struct PlatformSession {
        conn: Option<Connection>,
        active_conn_path: Option<OwnedObjectPath>,
        device_path: Option<OwnedObjectPath>,
        prev_conn_path: Option<OwnedObjectPath>,
        cleaned_up: bool,
    }

    async fn find_wifi_device(conn: &Connection) -> Result<OwnedObjectPath, String> {
        let nm = Proxy::new(conn, NM_SERVICE, NM_PATH, NM_IFACE)
            .await
            .map_err(|e| format!("Failed to connect to NetworkManager D-Bus: {e}"))?;

        let devices: Vec<OwnedObjectPath> = nm
            .call("GetAllDevices", &())
            .await
            .map_err(|e| format!("NetworkManager GetAllDevices failed: {e}"))?;

        for dev_path in devices {
            let dev = Proxy::new(conn, NM_SERVICE, dev_path.as_str(), NM_DEVICE_IFACE)
                .await
                .map_err(|e| format!("Failed to inspect NM device: {e}"))?;
            let dev_type: u32 = dev.get_property("DeviceType").await.unwrap_or(0);
            let state: u32 = dev.get_property("State").await.unwrap_or(0);
            if dev_type == NM_DEVICE_TYPE_WIFI && state > 20 {
                return Ok(dev_path);
            }
        }

        Err("No usable Wi-Fi device found via NetworkManager".to_string())
    }

    async fn get_previous_connection(
        conn: &Connection,
        device_path: &OwnedObjectPath,
    ) -> Option<OwnedObjectPath> {
        let dev = Proxy::new(conn, NM_SERVICE, device_path.as_str(), NM_DEVICE_IFACE)
            .await
            .ok()?;
        let active_path: OwnedObjectPath = dev.get_property("ActiveConnection").await.ok()?;
        if active_path.as_str() == "/" {
            return None;
        }
        let active = Proxy::new(conn, NM_SERVICE, active_path.as_str(), NM_ACTIVE_CONN_IFACE)
            .await
            .ok()?;
        let conn_path: OwnedObjectPath = active.get_property("Connection").await.ok()?;
        if conn_path.as_str() == "/" {
            None
        } else {
            Some(conn_path)
        }
    }

    async fn wait_active_connection(
        conn: &Connection,
        active_path: &OwnedObjectPath,
        timeout: Duration,
    ) -> Result<(), String> {
        let deadline = Instant::now() + timeout;
        let active = Proxy::new(conn, NM_SERVICE, active_path.as_str(), NM_ACTIVE_CONN_IFACE)
            .await
            .map_err(|e| format!("Failed to watch NM ActiveConnection: {e}"))?;

        loop {
            let state: u32 = active.get_property("State").await.unwrap_or(0);
            if state == NM_ACTIVE_STATE_ACTIVATED {
                return Ok(());
            }
            if state == NM_ACTIVE_STATE_DEACTIVATING || state == NM_ACTIVE_STATE_DEACTIVATED {
                return Err("Temporary Wi-Fi connection failed to activate".to_string());
            }
            if Instant::now() >= deadline {
                return Err(
                    "Timed out waiting for temporary Wi-Fi connection to activate".to_string(),
                );
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    async fn read_gateway_ip(
        conn: &Connection,
        active_path: &OwnedObjectPath,
        timeout: Duration,
    ) -> Result<String, String> {
        let deadline = Instant::now() + timeout;
        let active = Proxy::new(conn, NM_SERVICE, active_path.as_str(), NM_ACTIVE_CONN_IFACE)
            .await
            .map_err(|e| format!("Failed to read NM ActiveConnection: {e}"))?;

        loop {
            if let Ok(ip4_path) = active.get_property::<OwnedObjectPath>("Ip4Config").await {
                if ip4_path.as_str() != "/" {
                    if let Ok(ip4) =
                        Proxy::new(conn, NM_SERVICE, ip4_path.as_str(), NM_IP4_CONFIG_IFACE).await
                    {
                        if let Ok(gw) = ip4.get_property::<String>("Gateway").await {
                            let trimmed = gw.trim();
                            if !trimmed.is_empty() && trimmed != "0.0.0.0" {
                                return Ok(trimmed.to_string());
                            }
                        }
                    }
                }
            }
            if Instant::now() >= deadline {
                return Err(
                    "Timed out waiting for hotspot gateway IP from NetworkManager".to_string(),
                );
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    pub(super) async fn start_host(
        _app: &AppHandle,
    ) -> Result<(HostedHotspotInfo, PlatformSession), String> {
        let conn = Connection::system()
            .await
            .map_err(|e| format!("Failed to open system D-Bus connection: {e}"))?;
        let device_path = find_wifi_device(&conn).await?;
        let prev_conn_path = get_previous_connection(&conn, &device_path).await;

        let (ssid, password) = generate_hotspot_credentials();
        let conn_uuid = Uuid::new_v4().to_string();

        let mut s_conn: HashMap<&str, Value<'_>> = HashMap::new();
        s_conn.insert("id", Value::from(ssid.as_str()));
        s_conn.insert("type", Value::from("802-11-wireless"));
        s_conn.insert("uuid", Value::from(conn_uuid.as_str()));
        s_conn.insert("autoconnect", Value::from(false));

        let mut s_wifi: HashMap<&str, Value<'_>> = HashMap::new();
        s_wifi.insert("ssid", Value::from(ssid.as_bytes().to_vec()));
        s_wifi.insert("mode", Value::from("ap"));
        s_wifi.insert("band", Value::from("bg"));

        let mut s_sec: HashMap<&str, Value<'_>> = HashMap::new();
        s_sec.insert("key-mgmt", Value::from("wpa-psk"));
        s_sec.insert("psk", Value::from(password.as_str()));
        s_sec.insert("proto", Value::from(vec!["rsn"]));
        s_sec.insert("pairwise", Value::from(vec!["ccmp"]));
        s_sec.insert("group", Value::from(vec!["ccmp"]));
        // Disable PMF (1 = NM_SETTING_WIRELESS_SECURITY_PMF_DISABLE) for broad device compatibility
        s_sec.insert("pmf", Value::from(1i32));

        let mut s_ip4: HashMap<&str, Value<'_>> = HashMap::new();
        s_ip4.insert("method", Value::from("shared"));

        let mut s_ip6: HashMap<&str, Value<'_>> = HashMap::new();
        s_ip6.insert("method", Value::from("ignore"));

        let mut settings: HashMap<&str, HashMap<&str, Value<'_>>> = HashMap::new();
        settings.insert("connection", s_conn);
        settings.insert("802-11-wireless", s_wifi);
        settings.insert("802-11-wireless-security", s_sec);
        settings.insert("ipv4", s_ip4);
        settings.insert("ipv6", s_ip6);

        let mut options: HashMap<&str, Value<'_>> = HashMap::new();
        options.insert("persist", Value::from("volatile"));

        let nm = Proxy::new(&conn, NM_SERVICE, NM_PATH, NM_IFACE)
            .await
            .map_err(|e| format!("Failed to create NetworkManager proxy: {e}"))?;
        let specific_obj = ObjectPath::try_from("/").unwrap();

        eprintln!(
            "[hotspot-linux] starting volatile SoftAP ssid={ssid} on {}",
            device_path.as_str()
        );
        let (_conn_path, active_path, _result): (
            OwnedObjectPath,
            OwnedObjectPath,
            HashMap<String, OwnedValue>,
        ) = nm
            .call(
                "AddAndActivateConnection2",
                &(settings, device_path.as_ref(), specific_obj, options),
            )
            .await
            .map_err(|e| format!("NetworkManager failed to start SoftAP hotspot: {e}"))?;

        let mut session = PlatformSession {
            conn: Some(conn.clone()),
            active_conn_path: Some(active_path.clone()),
            device_path: Some(device_path),
            prev_conn_path,
            cleaned_up: false,
        };

        if let Err(e) = wait_active_connection(&conn, &active_path, Duration::from_secs(20)).await {
            stop(&mut session).await;
            return Err(e);
        }

        eprintln!("[hotspot-linux] SoftAP active: ssid={ssid}");
        Ok((HostedHotspotInfo { ssid, password }, session))
    }

    pub(super) async fn join(
        _app: &AppHandle,
        ssid: &str,
        password: &str,
    ) -> Result<(JoinedHotspotInfo, PlatformSession), String> {
        let conn = Connection::system()
            .await
            .map_err(|e| format!("Failed to open system D-Bus connection: {e}"))?;
        let device_path = find_wifi_device(&conn).await?;
        let prev_conn_path = get_previous_connection(&conn, &device_path).await;

        let nm = Proxy::new(&conn, NM_SERVICE, NM_PATH, NM_IFACE)
            .await
            .map_err(|e| format!("Failed to create NetworkManager proxy: {e}"))?;
        let wireless = Proxy::new(&conn, NM_SERVICE, device_path.as_str(), NM_WIRELESS_IFACE)
            .await
            .ok();

        let deadline = Instant::now() + Duration::from_secs(30);
        let mut last_err: String;

        loop {
            // Trigger a fresh Wi-Fi scan so NetworkManager sees the newly created SoftAP immediately.
            if let Some(ref w) = wireless {
                let empty_opts: HashMap<&str, Value<'_>> = HashMap::new();
                let _ = w.call::<_, _, ()>("RequestScan", &(empty_opts,)).await;
            }

            let conn_uuid = Uuid::new_v4().to_string();
            let mut s_conn: HashMap<&str, Value<'_>> = HashMap::new();
            s_conn.insert("id", Value::from(ssid));
            s_conn.insert("type", Value::from("802-11-wireless"));
            s_conn.insert("uuid", Value::from(conn_uuid.as_str()));
            s_conn.insert("autoconnect", Value::from(false));

            let mut s_wifi: HashMap<&str, Value<'_>> = HashMap::new();
            s_wifi.insert("ssid", Value::from(ssid.as_bytes().to_vec()));
            s_wifi.insert("mode", Value::from("infrastructure"));

            let mut s_sec: HashMap<&str, Value<'_>> = HashMap::new();
            s_sec.insert("key-mgmt", Value::from("wpa-psk"));
            s_sec.insert("psk", Value::from(password));

            let mut s_ip4: HashMap<&str, Value<'_>> = HashMap::new();
            s_ip4.insert("method", Value::from("auto"));

            let mut s_ip6: HashMap<&str, Value<'_>> = HashMap::new();
            s_ip6.insert("method", Value::from("ignore"));

            let mut settings: HashMap<&str, HashMap<&str, Value<'_>>> = HashMap::new();
            settings.insert("connection", s_conn);
            settings.insert("802-11-wireless", s_wifi);
            settings.insert("802-11-wireless-security", s_sec);
            settings.insert("ipv4", s_ip4);
            settings.insert("ipv6", s_ip6);

            let mut options: HashMap<&str, Value<'_>> = HashMap::new();
            options.insert("persist", Value::from("volatile"));

            let specific_obj = ObjectPath::try_from("/").unwrap();
            eprintln!("[hotspot-linux] attempting to join ssid={ssid} via NetworkManager D-Bus...");

            match nm
                .call::<_, _, (
                    OwnedObjectPath,
                    OwnedObjectPath,
                    HashMap<String, OwnedValue>,
                )>(
                    "AddAndActivateConnection2",
                    &(settings, device_path.as_ref(), specific_obj, options),
                )
                .await
            {
                Ok((_conn_path, active_path, _res)) => {
                    let mut session = PlatformSession {
                        conn: Some(conn.clone()),
                        active_conn_path: Some(active_path.clone()),
                        device_path: Some(device_path.clone()),
                        prev_conn_path: prev_conn_path.clone(),
                        cleaned_up: false,
                    };

                    let remaining = deadline.saturating_duration_since(Instant::now());
                    match wait_active_connection(
                        &conn,
                        &active_path,
                        remaining.min(Duration::from_secs(15)),
                    )
                    .await
                    {
                        Ok(()) => {
                            let gw = read_gateway_ip(&conn, &active_path, Duration::from_secs(10))
                                .await?;
                            eprintln!("[hotspot-linux] joined ssid={ssid}, gateway_ip={gw}");
                            return Ok((JoinedHotspotInfo { gateway_ip: gw }, session));
                        }
                        Err(e) => {
                            last_err = e;
                            // Deactivate the failed attempt before retrying
                            let _ = nm
                                .call::<_, _, ()>("DeactivateConnection", &(active_path.as_ref(),))
                                .await;
                            session.cleaned_up = true;
                        }
                    }
                }
                Err(e) => {
                    last_err = format!("NetworkManager join error: {e}");
                }
            }

            if Instant::now() >= deadline {
                // Best-effort restore previous Wi-Fi if our attempts dropped it
                if let Some(ref prev) = prev_conn_path {
                    let root = ObjectPath::try_from("/").unwrap();
                    let _ = nm
                        .call::<_, _, OwnedObjectPath>(
                            "ActivateConnection",
                            &(prev.as_ref(), device_path.as_ref(), root),
                        )
                        .await;
                }
                return Err(last_err);
            }
            tokio::time::sleep(Duration::from_millis(1_500)).await;
        }
    }

    pub(super) async fn stop(session: &mut PlatformSession) {
        if session.cleaned_up {
            return;
        }
        session.cleaned_up = true;

        let Some(conn) = session.conn.take() else {
            return;
        };
        let Ok(nm) = Proxy::new(&conn, NM_SERVICE, NM_PATH, NM_IFACE).await else {
            return;
        };

        if let Some(active_path) = session.active_conn_path.take() {
            eprintln!("[hotspot-linux] deactivating temporary volatile Wi-Fi connection");
            let _ = nm
                .call::<_, _, ()>("DeactivateConnection", &(active_path.as_ref(),))
                .await;
        }

        if let (Some(prev), Some(dev)) = (session.prev_conn_path.take(), session.device_path.take())
        {
            let root = ObjectPath::try_from("/").unwrap();
            let _ = nm
                .call::<_, _, OwnedObjectPath>(
                    "ActivateConnection",
                    &(prev.as_ref(), dev.as_ref(), root),
                )
                .await;
        }
    }

    pub(super) fn drop_cleanup(session: &mut PlatformSession) {
        if session.cleaned_up {
            return;
        }
        let mut owned = PlatformSession {
            conn: session.conn.take(),
            active_conn_path: session.active_conn_path.take(),
            device_path: session.device_path.take(),
            prev_conn_path: session.prev_conn_path.take(),
            cleaned_up: false,
        };
        session.cleaned_up = true;
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                stop(&mut owned).await;
            });
        }
    }
}

// ===========================================================================
// Android implementation: delegates to tauri-plugin-ble Kotlin SoftAP APIs
// ===========================================================================
#[cfg(target_os = "android")]
mod platform {
    use super::{HostedHotspotInfo, JoinedHotspotInfo};
    use tauri::AppHandle;
    use tauri_plugin_ble::{BleExt, JoinHotspotRequest};

    pub(super) struct PlatformSession {
        app: Option<AppHandle>,
        cleaned_up: bool,
    }

    pub(super) async fn start_host(
        app: &AppHandle,
    ) -> Result<(HostedHotspotInfo, PlatformSession), String> {
        let creds = app.ble().start_hotspot().await.map_err(|e| e.to_string())?;
        Ok((
            HostedHotspotInfo {
                ssid: creds.ssid,
                password: creds.password,
            },
            PlatformSession {
                app: Some(app.clone()),
                cleaned_up: false,
            },
        ))
    }

    pub(super) async fn join(
        app: &AppHandle,
        ssid: &str,
        password: &str,
    ) -> Result<(JoinedHotspotInfo, PlatformSession), String> {
        let res = app
            .ble()
            .join_hotspot(JoinHotspotRequest {
                ssid: ssid.to_string(),
                password: password.to_string(),
                timeout_ms: Some(45_000),
            })
            .await
            .map_err(|e| e.to_string())?;
        Ok((
            JoinedHotspotInfo {
                gateway_ip: res.gateway_ip,
            },
            PlatformSession {
                app: Some(app.clone()),
                cleaned_up: false,
            },
        ))
    }

    pub(super) async fn stop(session: &mut PlatformSession) {
        if session.cleaned_up {
            return;
        }
        session.cleaned_up = true;
        if let Some(app) = session.app.take() {
            let _ = app.ble().stop_hotspot().await;
        }
    }

    pub(super) fn drop_cleanup(session: &mut PlatformSession) {
        if session.cleaned_up {
            return;
        }
        session.cleaned_up = true;
        if let Some(app) = session.app.take() {
            tauri::async_runtime::spawn(async move {
                let _ = app.ble().stop_hotspot().await;
            });
        }
    }
}

// ===========================================================================
// Windows implementation: `wifidirect-legacy-ap` (Host) + netsh WLAN (Join)
// ===========================================================================
#[cfg(target_os = "windows")]
mod platform {
    use super::{HostedHotspotInfo, JoinedHotspotInfo, generate_hotspot_credentials};
    use std::sync::mpsc;
    use std::time::{Duration, Instant};
    use tauri::AppHandle;
    use wifidirect_legacy_ap::WlanHostedNetworkHelper;

    pub(super) struct PlatformSession {
        hosted: Option<WlanHostedNetworkHelper>,
        joined_profile: Option<String>,
        cleaned_up: bool,
    }

    pub(super) async fn start_host(
        _app: &AppHandle,
    ) -> Result<(HostedHotspotInfo, PlatformSession), String> {
        let (ssid, password) = generate_hotspot_credentials();
        let ssid_clone = ssid.clone();
        let pass_clone = password.clone();

        let helper = tokio::task::spawn_blocking(move || {
            let (msg_tx, msg_rx) = mpsc::channel::<String>();
            let (ok_tx, ok_rx) = mpsc::channel::<bool>();

            let helper = WlanHostedNetworkHelper::new(&ssid_clone, &pass_clone, msg_tx, ok_tx)
                .map_err(|e| format!("Failed to create Windows Wi-Fi Direct hotspot: {e}"))?;

            std::thread::spawn(move || {
                while let Ok(msg) = msg_rx.recv() {
                    eprintln!("[hotspot-windows] {msg}");
                }
            });

            let started = ok_rx
                .recv_timeout(Duration::from_secs(15))
                .map_err(|_| "Timed out starting Windows Wi-Fi Direct hotspot".to_string())?;
            if !started {
                return Err("Windows Wi-Fi Direct hotspot failed to start".to_string());
            }
            Ok::<_, String>(helper)
        })
        .await
        .map_err(|e| format!("Hotspot task panicked: {e}"))??;

        Ok((
            HostedHotspotInfo { ssid, password },
            PlatformSession {
                hosted: Some(helper),
                joined_profile: None,
                cleaned_up: false,
            },
        ))
    }

    pub(super) async fn join(
        _app: &AppHandle,
        ssid: &str,
        password: &str,
    ) -> Result<(JoinedHotspotInfo, PlatformSession), String> {
        let ssid_owned = ssid.to_string();
        let pass_owned = password.to_string();

        let gateway_ip = tokio::task::spawn_blocking(move || {
            let xml = format!(
                r#"<?xml version="1.0"?>
<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
    <name>{ssid}</name>
    <SSIDConfig><SSID><name>{ssid}</name></SSID></SSIDConfig>
    <connectionType>ESS</connectionType>
    <connectionMode>manual</connectionMode>
    <MSM><security><authEncryption><authentication>WPA2PSK</authentication><encryption>AES</encryption><useOneX>false</useOneX></authEncryption><sharedKey><keyType>passPhrase</keyType><protected>false</protected><keyMaterial>{pass}</keyMaterial></sharedKey></security></MSM>
</WLANProfile>"#,
                ssid = escape_xml(&ssid_owned),
                pass = escape_xml(&pass_owned)
            );
            let tmp_path = std::env::temp_dir().join(format!("flying-profile-{}.xml", uuid::Uuid::new_v4()));
            std::fs::write(&tmp_path, xml)
                .map_err(|e| format!("Failed to write temporary Wi-Fi profile: {e}"))?;

            let add_out = std::process::Command::new("netsh")
                .args(["wlan", "add", "profile"])
                .arg(format!("filename={}", tmp_path.display()))
                .output()
                .map_err(|e| format!("Failed to run netsh add profile: {e}"))?;
            let _ = std::fs::remove_file(&tmp_path);
            if !add_out.status.success() {
                return Err(format!(
                    "netsh add profile failed: {}",
                    String::from_utf8_lossy(&add_out.stderr)
                ));
            }

            let deadline = Instant::now() + Duration::from_secs(30);
            loop {
                let conn_out = std::process::Command::new("netsh")
                    .args(["wlan", "connect", &format!("name={ssid_owned}"), &format!("ssid={ssid_owned}")])
                    .output()
                    .map_err(|e| format!("Failed to run netsh connect: {e}"))?;
                if conn_out.status.success() {
                    if let Some(gw) = find_windows_gateway() {
                        return Ok(gw);
                    }
                }
                if Instant::now() >= deadline {
                    return Err(format!("Timed out joining hotspot {ssid_owned} on Windows"));
                }
                std::thread::sleep(Duration::from_millis(1_000));
            }
        })
        .await
        .map_err(|e| format!("Hotspot join task panicked: {e}"))??;

        Ok((
            JoinedHotspotInfo { gateway_ip },
            PlatformSession {
                hosted: None,
                joined_profile: Some(ssid.to_string()),
                cleaned_up: false,
            },
        ))
    }

    fn escape_xml(s: &str) -> String {
        s.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
            .replace('\'', "&apos;")
    }

    fn find_windows_gateway() -> Option<String> {
        let out = std::process::Command::new("route")
            .args(["print", "-4", "0.0.0.0"])
            .output()
            .ok()?;
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 3 && parts[0] == "0.0.0.0" && parts[1] == "0.0.0.0" {
                if parts[2].parse::<std::net::Ipv4Addr>().is_ok() {
                    return Some(parts[2].to_string());
                }
            }
        }
        None
    }

    pub(super) async fn stop(session: &mut PlatformSession) {
        drop_cleanup(session);
    }

    pub(super) fn drop_cleanup(session: &mut PlatformSession) {
        if session.cleaned_up {
            return;
        }
        session.cleaned_up = true;
        drop(session.hosted.take());
        if let Some(profile) = session.joined_profile.take() {
            let _ = std::process::Command::new("netsh")
                .args(["wlan", "delete", "profile", &format!("name={profile}")])
                .output();
        }
    }
}

// ===========================================================================
// macOS implementation: Join only (macOS cannot host SoftAP)
// ===========================================================================
#[cfg(target_os = "macos")]
mod platform {
    use super::{HostedHotspotInfo, JoinedHotspotInfo};
    use std::time::{Duration, Instant};
    use tauri::AppHandle;

    pub(super) struct PlatformSession {
        cleaned_up: bool,
    }

    pub(super) async fn start_host(
        _app: &AppHandle,
    ) -> Result<(HostedHotspotInfo, PlatformSession), String> {
        Err("macOS does not support hosting a temporary SoftAP hotspot".to_string())
    }

    pub(super) async fn join(
        _app: &AppHandle,
        ssid: &str,
        password: &str,
    ) -> Result<(JoinedHotspotInfo, PlatformSession), String> {
        let ssid_owned = ssid.to_string();
        let pass_owned = password.to_string();

        let gateway_ip = tokio::task::spawn_blocking(move || {
            let iface = find_macos_wifi_device()
                .ok_or_else(|| "No Wi-Fi interface found on macOS".to_string())?;
            let deadline = Instant::now() + Duration::from_secs(30);
            loop {
                let out = std::process::Command::new("networksetup")
                    .args(["-setairportnetwork", &iface, &ssid_owned, &pass_owned])
                    .output()
                    .map_err(|e| format!("Failed to run networksetup: {e}"))?;
                if out.status.success() {
                    let gw_out = std::process::Command::new("ipconfig")
                        .args(["getoption", &iface, "router"])
                        .output()
                        .ok();
                    if let Some(o) = gw_out {
                        let gw = String::from_utf8_lossy(&o.stdout).trim().to_string();
                        if !gw.is_empty() {
                            return Ok(gw);
                        }
                    }
                }
                if Instant::now() >= deadline {
                    return Err(format!("Timed out joining hotspot {ssid_owned} on macOS"));
                }
                std::thread::sleep(Duration::from_millis(1_000));
            }
        })
        .await
        .map_err(|e| format!("macOS hotspot join panicked: {e}"))??;

        Ok((
            JoinedHotspotInfo { gateway_ip },
            PlatformSession { cleaned_up: false },
        ))
    }

    fn find_macos_wifi_device() -> Option<String> {
        let out = std::process::Command::new("networksetup")
            .args(["-listallhardwareports"])
            .output()
            .ok()?;
        let text = String::from_utf8_lossy(&out.stdout);
        let mut next_is_wifi = false;
        for line in text.lines() {
            if line.contains("Wi-Fi") || line.contains("AirPort") {
                next_is_wifi = true;
            } else if next_is_wifi && line.trim_start().starts_with("Device:") {
                return line.split(':').nth(1).map(|s| s.trim().to_string());
            }
        }
        None
    }

    pub(super) async fn stop(session: &mut PlatformSession) {
        session.cleaned_up = true;
    }

    pub(super) fn drop_cleanup(session: &mut PlatformSession) {
        session.cleaned_up = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_priority_matches_platform_matrix() {
        assert_eq!(
            should_host_hotspot("windows", "android", false).unwrap(),
            true
        );
        assert_eq!(
            should_host_hotspot("android", "windows", true).unwrap(),
            false
        );
        for is_receiver in [false, true] {
            assert!(should_host_hotspot("windows", "linux", is_receiver).unwrap());
            assert!(!should_host_hotspot("linux", "windows", is_receiver).unwrap());
            assert!(should_host_hotspot("linux", "android", is_receiver).unwrap());
            assert!(!should_host_hotspot("android", "linux", is_receiver).unwrap());
        }
        assert_eq!(should_host_hotspot("linux", "macos", false).unwrap(), true);
        assert_eq!(
            should_host_hotspot("android", "android", true).unwrap(),
            true
        );
        assert_eq!(
            should_host_hotspot("android", "android", false).unwrap(),
            false
        );
        assert!(should_host_hotspot("macos", "ios", true).is_err());
    }
}
