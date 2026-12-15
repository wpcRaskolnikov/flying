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

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub struct WifiRoles {
    host: bool,
    join: bool,
}

impl WifiRoles {
    /// Ask for Wi-Fi access only on an explicit send or after accepting an offer.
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
            // Some drivers only report AP support when starting a hotspot.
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

    pub const fn legacy() -> Self {
        Self {
            host: true,
            join: true,
        }
    }
}

fn priority(os: &str) -> u8 {
    match os.to_ascii_lowercase().as_str() {
        "windows" => 3,
        "linux" => 2,
        "android" => 1,
        _ => 0,
    }
}

/// Older offers carry only the OS. Prefer the receiver when both can host at equal priority.
pub fn receiver_hosts(
    receiver_os: &str,
    receiver: WifiRoles,
    sender_os: &str,
    sender: Option<WifiRoles>,
) -> Result<bool, String> {
    let sender = sender.unwrap_or(WifiRoles {
        host: true,
        join: true,
    });
    let receiver_rank = priority(receiver_os);
    let sender_rank = priority(sender_os);
    let receiver_can_host = receiver_rank > 0 && receiver.host && sender.join;
    let sender_can_host = sender_rank > 0 && sender.host && receiver.join;
    match (receiver_can_host, sender_can_host) {
        (true, true) => Ok(receiver_rank >= sender_rank),
        (true, false) => Ok(true),
        (false, true) => Ok(false),
        (false, false) => Err("No compatible Wi-Fi hotspot host and client available".into()),
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HotspotCredentials {
    pub ssid: String,
    pub password: String,
    pub port: u16,
}

/// The TCP server is always the hotspot owner, independent of file direction.
pub enum Endpoint {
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
        let credentials = HotspotCredentials {
            ssid: hotspot.ssid().to_owned(),
            password: hotspot.password().to_owned(),
            port,
        };
        Ok((Self::Host(hotspot, listener), credentials))
    }

    pub async fn transfer<F, Fut>(self, app: &AppHandle, transfer: F) -> Result<(), String>
    where
        F: FnOnce(TcpStream) -> Fut,
        Fut: Future<Output = Result<(), String>>,
    {
        let (result, cleanup) = match self {
            Self::Host(hotspot, listener) => {
                // The peer needs time for system approval, DHCP and TCP retries.
                let budget =
                    JOIN_TIMEOUT + GATEWAY_TIMEOUT + CONNECT_TIMEOUT + Duration::from_secs(10);
                let result = while_connected(hotspot.wait_for_end(), async move {
                    let (stream, _) = timeout(budget, listener.accept())
                        .await
                        .map_err(|_| "Timed out waiting for peer to join hotspot".to_string())?
                        .map_err(|e| format!("TCP accept failed: {e}"))?;
                    drop(listener);
                    transfer(stream).await
                })
                .await;
                (result, hotspot.stop().await)
            }
            Self::Join(creds) => {
                if creds.port == 0 {
                    return Err("Invalid hotspot transfer port".into());
                }
                let mut options = ConnectOptions::new(creds.ssid, creds.password);
                options.timeout = JOIN_TIMEOUT;
                let connection = app
                    .wifi()
                    .connect(options)
                    .await
                    .map_err(|e| format!("Failed to join hotspot: {e}"))?;
                let result = while_connected(connection.wait_for_end(), async {
                    let stream = connect_gateway(&connection, creds.port).await?;
                    transfer(stream).await
                })
                .await;
                (result, connection.disconnect().await)
            }
        };
        if let Err(e) = cleanup {
            warn!("Nearby Wi-Fi session ended with an error: {e}");
        }
        result
    }
}

async fn while_connected(
    ended: impl Future<Output = tauri_plugin_wifi::Result<()>>,
    operation: impl Future<Output = Result<(), String>>,
) -> Result<(), String> {
    tokio::select! {
        biased;
        result = operation => result,
        end = ended => Err(end.err().unwrap_or(tauri_plugin_wifi::Error::Lost).to_string()),
    }
}

async fn connect_gateway(connection: &WifiConnection<Wry>, port: u16) -> Result<TcpStream, String> {
    let gateway = connection
        .wait_for_gateway(GATEWAY_TIMEOUT)
        .await
        .map_err(|e| e.to_string())?;
    let addr = SocketAddr::from((gateway, port));
    timeout(CONNECT_TIMEOUT, async {
        loop {
            let socket = TcpSocket::new_v4().map_err(|e| e.to_string())?;
            // A WifiNetworkSpecifier network is not Android's default network. Bind every
            // new socket before connecting, without rerouting other application traffic.
            #[cfg(target_os = "android")]
            connection.bind_socket(&socket).map_err(|e| e.to_string())?;
            if let Ok(Ok(stream)) = timeout(Duration::from_secs(3), socket.connect(addr)).await {
                return Ok(stream);
            }
            sleep(Duration::from_millis(300)).await;
        }
    })
    .await
    .map_err(|_| format!("Timed out connecting to hotspot gateway {addr}"))?
}

#[cfg(test)]
mod tests {
    use super::*;

    const BOTH: WifiRoles = WifiRoles {
        host: true,
        join: true,
    };
    const JOIN: WifiRoles = WifiRoles {
        host: false,
        join: true,
    };

    #[test]
    fn host_priority_and_legacy_offers() {
        let platforms = ["windows", "linux", "android", "macos"];
        for (i, receiver) in platforms.iter().enumerate() {
            for (j, sender) in platforms.iter().enumerate() {
                let result = receiver_hosts(receiver, BOTH, sender, None);
                if i == 3 && j == 3 {
                    assert!(result.is_err());
                } else {
                    assert_eq!(result.unwrap(), i <= j);
                }
            }
        }
    }

    #[test]
    fn capabilities_override_os_priority() {
        assert!(receiver_hosts("android", BOTH, "linux", Some(JOIN)).unwrap());
        assert!(!receiver_hosts("linux", JOIN, "android", Some(BOTH)).unwrap());
        assert!(receiver_hosts("linux", JOIN, "android", Some(JOIN)).is_err());
    }

    #[tokio::test]
    async fn network_loss_interrupts_a_pending_transfer() {
        let result = while_connected(
            async { Err(tauri_plugin_wifi::Error::Lost) },
            std::future::pending(),
        )
        .await;
        assert_eq!(
            result.unwrap_err(),
            tauri_plugin_wifi::Error::Lost.to_string()
        );
    }
}
