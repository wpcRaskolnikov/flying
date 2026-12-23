use std::{net::SocketAddr, time::Duration};

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Wry};
use tauri_plugin_wifi::{
    ConnectOptions, HotspotOptions, PermissionState, WifiConnection, WifiExt, WifiHotspot,
};
use tokio::{
    net::{TcpListener, TcpSocket, TcpStream},
    time::{sleep, timeout},
};
use tracing::warn;

pub const PREPARE_TIMEOUT: Duration = Duration::from_secs(65);
pub const HOST_TIMEOUT: Duration = Duration::from_secs(30);
const JOIN_TIMEOUT: Duration = Duration::from_secs(45);
const GATEWAY_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct WifiCapabilities {
    host: bool,
    join: bool,
}

impl WifiCapabilities {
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
            Ok(Self {
                host,
                join: caps.connect,
            })
        })
        .await
        .map_err(|_| "Timed out checking Wi-Fi access".to_string())?
        .map_err(|e| e.to_string())
    }
}

fn priority(os: &str) -> u8 {
    match os {
        "windows" => 3,
        "linux" => 2,
        "android" => 1,
        _ => 0,
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Host {
    Sender,
    Receiver,
}

pub(super) fn select_host(
    receiver_os: &str,
    receiver: WifiCapabilities,
    sender_os: &str,
    sender: WifiCapabilities,
) -> Result<Host, String> {
    let receiver_rank = priority(receiver_os);
    let sender_rank = priority(sender_os);
    let receiver_can_host = receiver_rank > 0 && receiver.host && sender.join;
    let sender_can_host = sender_rank > 0 && sender.host && receiver.join;
    match (receiver_can_host, sender_can_host) {
        (true, true) if sender_rank > receiver_rank => Ok(Host::Sender),
        (true, _) => Ok(Host::Receiver),
        (false, true) => Ok(Host::Sender),
        (false, false) => Err("No compatible Wi-Fi hotspot host and client available".into()),
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HotspotCredentials {
    pub ssid: String,
    pub password: String,
    pub port: u16,
}

pub enum Endpoint {
    Lan(TcpStream),
    Host(WifiHotspot, TcpListener),
    Join(HotspotCredentials),
}

impl Endpoint {
    pub async fn host(app: &AppHandle) -> Result<(Self, HotspotCredentials), String> {
        let listener = flying::create_listener(0).map_err(|e| format!("TCP listen failed: {e}"))?;
        let port = listener.local_addr().map_err(|e| e.to_string())?.port();
        let hotspot = app
            .wifi()
            .start_hotspot(HotspotOptions {
                timeout: HOST_TIMEOUT,
            })
            .await
            .map_err(|e| format!("Failed to start hotspot: {e}"))?;
        let creds = HotspotCredentials {
            ssid: hotspot.ssid().to_owned(),
            password: hotspot.password().to_owned(),
            port,
        };
        Ok((Self::Host(hotspot, listener), creds))
    }

    pub async fn connect(self, app: &AppHandle) -> Result<(WifiSession, TcpStream), String> {
        let (session, stream) = match self {
            Self::Lan(stream) => (WifiSession::Lan, Ok(stream)),

            Self::Host(hotspot, listener) => {
                let budget =
                    JOIN_TIMEOUT + GATEWAY_TIMEOUT + CONNECT_TIMEOUT + Duration::from_secs(10);
                let session = WifiSession::Host(hotspot);
                let stream = session
                    .while_connected(async move {
                        let (stream, _) = timeout(budget, listener.accept())
                            .await
                            .map_err(|_| "Timed out waiting for peer to join hotspot".to_string())?
                            .map_err(|e| format!("TCP accept failed: {e}"))?;
                        Ok(stream)
                    })
                    .await;
                (session, stream)
            }

            Self::Join(creds) => {
                let mut options = ConnectOptions::new(creds.ssid, creds.password);
                options.timeout = JOIN_TIMEOUT;
                let connection = app
                    .wifi()
                    .connect(options)
                    .await
                    .map_err(|e| format!("Failed to join hotspot: {e}"))?;
                let session = WifiSession::Join(connection);
                let stream = session
                    .while_connected(session.connect_gateway(creds.port))
                    .await;
                (session, stream)
            }
        };

        match stream {
            Ok(stream) => Ok((session, stream)),
            Err(error) => {
                session.close().await;
                Err(error)
            }
        }
    }
}

#[must_use = "Keep the Wi-Fi session alive until the TCP transfer finishes"]
pub(super) enum WifiSession {
    Lan,
    Host(WifiHotspot),
    Join(WifiConnection<Wry>),
}

impl WifiSession {
    pub async fn while_connected<T>(
        &self,
        operation: impl Future<Output = Result<T, String>>,
    ) -> Result<T, String> {
        if matches!(self, Self::Lan) {
            return operation.await;
        }
        tokio::select! {
            biased;
            result = operation => result,
            end = self.wait_for_end() => {
                Err(end.err().unwrap_or(tauri_plugin_wifi::Error::Lost).to_string())
            }
        }
    }

    async fn wait_for_end(&self) -> tauri_plugin_wifi::Result<()> {
        match self {
            Self::Lan => std::future::pending().await,
            Self::Host(hotspot) => hotspot.wait_for_end().await,
            Self::Join(connection) => connection.wait_for_end().await,
        }
    }

    pub async fn close(self) {
        let result = match self {
            Self::Lan => Ok(()),
            Self::Host(hotspot) => hotspot.stop().await,
            Self::Join(connection) => connection.disconnect().await,
        };
        if let Err(e) = result {
            warn!("Nearby Wi-Fi session ended with an error: {e}");
        }
    }

    async fn connect_gateway(&self, port: u16) -> Result<TcpStream, String> {
        let Self::Join(connection) = self else {
            return Err("Only a Wi-Fi client can connect to the hotspot gateway".into());
        };
        let gateway = connection
            .wait_for_gateway(GATEWAY_TIMEOUT)
            .await
            .map_err(|e| e.to_string())?;
        let addr = SocketAddr::from((gateway, port));

        timeout(CONNECT_TIMEOUT, async {
            loop {
                let socket = TcpSocket::new_v4().map_err(|e| e.to_string())?;
                #[cfg(target_os = "android")]
                connection.bind_socket(&socket).map_err(|e| e.to_string())?;
                if let Ok(Ok(stream)) = timeout(Duration::from_secs(3), socket.connect(addr)).await
                {
                    return Ok(stream);
                }
                sleep(Duration::from_millis(300)).await;
            }
        })
        .await
        .map_err(|_| format!("Timed out connecting to hotspot gateway {addr}"))?
    }
}
