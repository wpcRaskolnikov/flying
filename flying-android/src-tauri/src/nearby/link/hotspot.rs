use std::{net::SocketAddr, time::Duration};

use super::while_active;
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Wry};
use tauri_plugin_wifi::{
    ConnectOptions, HotspotOptions, PermissionState, WifiConnection, WifiExt, WifiHotspot,
};
use tokio::{
    net::{TcpListener, TcpSocket, TcpStream},
    time::{sleep, timeout},
};

pub const PREPARE_TIMEOUT: Duration = Duration::from_secs(65);
pub const HOST_TIMEOUT: Duration = Duration::from_secs(30);

const JOIN_TIMEOUT: Duration = Duration::from_secs(45);
const GATEWAY_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct Capabilities {
    host: bool,
    join: bool,
}

impl Capabilities {
    pub const fn new(host: bool, join: bool) -> Self {
        Self { host, join }
    }

    pub const fn can_host(self) -> bool {
        self.host
    }

    pub const fn can_join(self) -> bool {
        self.join
    }

    pub async fn prepare(app: &AppHandle) -> Result<Self, String> {
        timeout(PREPARE_TIMEOUT, async {
            let wifi = app.wifi();
            if !matches!(wifi.check_permissions().await?, PermissionState::Granted)
                && !matches!(wifi.request_permissions().await?, PermissionState::Granted)
            {
                return Err(tauri_plugin_wifi::Error::PermissionDenied);
            }

            let caps = wifi.capabilities().await?;
            if !caps.has_adapter {
                return Err(tauri_plugin_wifi::Error::NoAdapter);
            }

            let host = caps.hotspot != Some(false);
            if !host && !caps.connect {
                return Err(tauri_plugin_wifi::Error::Unsupported);
            }
            Ok(Self::new(host, caps.connect))
        })
        .await
        .map_err(|_| "Timed out checking Wi-Fi access".to_string())?
        .map_err(|e| e.to_string())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Credentials {
    pub ssid: String,
    pub password: String,
    pub port: u16,
}

pub struct Server {
    hotspot: WifiHotspot,
    listener: TcpListener,
}

impl Server {
    pub(super) async fn start(app: &AppHandle) -> Result<(Self, Credentials), String> {
        let listener = flying::create_listener(0).map_err(|e| format!("TCP listen failed: {e}"))?;
        let port = listener.local_addr().map_err(|e| e.to_string())?.port();
        let hotspot = app
            .wifi()
            .start_hotspot(HotspotOptions {
                timeout: HOST_TIMEOUT,
            })
            .await
            .map_err(|e| format!("Failed to start hotspot: {e}"))?;
        let creds = Credentials {
            ssid: hotspot.ssid().to_owned(),
            password: hotspot.password().to_owned(),
            port,
        };
        Ok((Self { hotspot, listener }, creds))
    }

    pub(super) async fn accept(&mut self) -> Result<TcpStream, String> {
        let listener = &self.listener;
        let budget = JOIN_TIMEOUT + GATEWAY_TIMEOUT + CONNECT_TIMEOUT + Duration::from_secs(10);
        while_active(self.hotspot.wait_for_end(), async move {
            let (stream, _) = timeout(budget, listener.accept())
                .await
                .map_err(|_| "Timed out waiting for peer to join hotspot".to_string())?
                .map_err(|e| format!("TCP accept failed: {e}"))?;
            Ok(stream)
        })
        .await
    }

    pub(super) fn into_hotspot(self) -> WifiHotspot {
        self.hotspot
    }
}

pub(super) struct Client {
    connection: WifiConnection<Wry>,
    port: u16,
}

impl Client {
    pub(super) async fn join(app: &AppHandle, creds: Credentials) -> Result<Self, String> {
        let mut options = ConnectOptions::new(creds.ssid, creds.password);
        options.timeout = JOIN_TIMEOUT;
        let connection = app
            .wifi()
            .connect(options)
            .await
            .map_err(|e| format!("Failed to join hotspot: {e}"))?;
        Ok(Self {
            connection,
            port: creds.port,
        })
    }

    pub(super) async fn connect(&self) -> Result<TcpStream, String> {
        while_active(self.connection.wait_for_end(), async {
            let gateway = self
                .connection
                .wait_for_gateway(GATEWAY_TIMEOUT)
                .await
                .map_err(|e| e.to_string())?;
            let addr = SocketAddr::from((gateway, self.port));

            timeout(CONNECT_TIMEOUT, async {
                loop {
                    let socket = TcpSocket::new_v4().map_err(|e| e.to_string())?;
                    #[cfg(target_os = "android")]
                    self.connection
                        .bind_socket(&socket)
                        .map_err(|e| e.to_string())?;
                    if let Ok(Ok(stream)) =
                        timeout(Duration::from_secs(3), socket.connect(addr)).await
                    {
                        return Ok(stream);
                    }
                    sleep(Duration::from_millis(300)).await;
                }
            })
            .await
            .map_err(|_| format!("Timed out connecting to hotspot gateway {addr}"))?
        })
        .await
    }

    pub(super) fn into_connection(self) -> WifiConnection<Wry> {
        self.connection
    }
}
