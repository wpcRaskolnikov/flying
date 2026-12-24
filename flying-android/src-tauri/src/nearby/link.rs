mod hotspot;
mod lan;

pub(super) use hotspot::{
    Capabilities as WifiCapabilities, Credentials as HotspotCredentials, HOST_TIMEOUT,
    PREPARE_TIMEOUT, Server as HotspotServer,
};
pub(super) use lan::{
    Credentials as LanCredentials, PROBE_TIMEOUT as LAN_PROBE_TIMEOUT, Server as LanServer,
    probe as probe_lan,
};

use hotspot::Client;
use tauri::{AppHandle, Wry};
use tauri_plugin_wifi::{WifiConnection, WifiHotspot};
use tokio::net::TcpStream;
use tracing::warn;

pub(super) enum Endpoint {
    Lan(TcpStream),
    Host(HotspotServer),
    Join(HotspotCredentials),
}

impl Endpoint {
    pub async fn host(app: &AppHandle) -> Result<(Self, HotspotCredentials), String> {
        let (server, creds) = HotspotServer::start(app).await?;
        Ok((Self::Host(server), creds))
    }

    pub async fn connect(self, app: &AppHandle) -> Result<(Lease, TcpStream), String> {
        let (lease, stream) = match self {
            Self::Lan(stream) => (Lease::Lan, Ok(stream)),
            Self::Host(mut server) => {
                let stream = server.accept().await;
                (Lease::Host(server.into_hotspot()), stream)
            }
            Self::Join(creds) => {
                let client = Client::join(app, creds).await?;
                let stream = client.connect().await;
                (Lease::Join(client.into_connection()), stream)
            }
        };

        match stream {
            Ok(stream) => {
                if let Err(e) = stream.set_nodelay(true) {
                    lease.close().await;
                    return Err(e.to_string());
                }
                Ok((lease, stream))
            }
            Err(error) => {
                lease.close().await;
                Err(error)
            }
        }
    }
}

#[must_use = "Keep the Wi-Fi lease alive until the TCP transfer finishes"]
pub(super) enum Lease {
    Lan,
    Host(WifiHotspot),
    Join(WifiConnection<Wry>),
}

impl Lease {
    pub async fn wait<T>(
        &self,
        operation: impl Future<Output = Result<T, String>>,
    ) -> Result<T, String> {
        match self {
            Self::Lan => operation.await,
            Self::Host(hotspot) => while_active(hotspot.wait_for_end(), operation).await,
            Self::Join(connection) => while_active(connection.wait_for_end(), operation).await,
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
}

async fn while_active<T>(
    wait_for_end: impl Future<Output = tauri_plugin_wifi::Result<()>>,
    operation: impl Future<Output = Result<T, String>>,
) -> Result<T, String> {
    tokio::select! {
        biased;
        result = operation => result,
        end = wait_for_end => {
            Err(end.err().unwrap_or(tauri_plugin_wifi::Error::Lost).to_string())
        }
    }
}
