use crate::nearby::{TransferRequest, ble::BtpSession, link::WifiCapabilities};
use serde::{Deserialize, Serialize};
use std::time::Duration;

const VERSION: u8 = 3;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(super) enum Signal {
    TransferRequest {
        request: TransferRequest,
        x25519_pubkey: [u8; 32],
    },
    TransferDeclined,
    TransferAccepted {
        x25519_pubkey: [u8; 32],
        lan_enc: Option<Vec<u8>>,
    },

    LanConnected,
    FallbackHotspot {
        wifi: WifiCapabilities,
    },
    RequestHotspot,
    HotspotReady {
        hotspot_enc: Vec<u8>,
    },
    Failed {
        reason: String,
    },
    Ack,
}

impl Signal {
    fn encode(&self) -> Result<Vec<u8>, String> {
        postcard::to_allocvec(&(VERSION, self)).map_err(|e| e.to_string())
    }

    fn decode(bytes: &[u8]) -> Result<Self, String> {
        let (&version, payload) = bytes.split_first().ok_or("Empty Nearby signal")?;
        if version != VERSION {
            return Err(format!("Unsupported Nearby signal version: {version}"));
        }
        let (msg, rest) = postcard::take_from_bytes(payload)
            .map_err(|e| format!("Invalid Nearby signal: {e}"))?;
        if !rest.is_empty() {
            return Err("Trailing bytes in Nearby signal".into());
        }
        Ok(msg)
    }
}

pub(super) struct Channel<'a>(BtpSession<'a>);

impl<'a> Channel<'a> {
    pub fn new(session: BtpSession<'a>) -> Self {
        Self(session)
    }

    pub async fn close(self) -> Result<(), String> {
        self.0.close().await
    }

    pub async fn send(&mut self, message: Signal) -> Result<(), String> {
        self.0.send(&message.encode()?).await
    }

    pub async fn recv(&mut self, limit: Duration) -> Result<Signal, String> {
        let bytes = tokio::time::timeout(limit, self.0.recv())
            .await
            .map_err(|_| format!("Timed out waiting for a Nearby signal after {limit:?}"))??;
        Signal::decode(&bytes)
    }

    pub async fn wait<F: Future>(&mut self, future: F) -> Result<F::Output, String> {
        self.0.wait(future).await
    }
}
