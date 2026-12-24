use super::{BtpSession, WifiCapabilities};
use serde::{Deserialize, Serialize};
use std::time::Duration;
use uuid::Uuid;

const VERSION: u8 = 2;
const ACK_TIMEOUT: Duration = Duration::from_secs(15);

// Postcard encodes variants and fields by position. Bump VERSION for layout changes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(super) enum Signal {
    TransferOffer {
        request_id: [u8; 16],
        sender_name: String,
        sender_os: String,
        file_name: String,
        total_size: u64,
        is_folder: bool,
        x25519_pubkey: [u8; 32],
    },
    TransferDeclined {
        reason: Option<String>,
        setup_failed: bool,
    },
    TransferAccepted {
        x25519_pubkey: [u8; 32],
        /// AES-256-GCM encrypted `LanCredentials` when receiver has candidate LAN addresses.
        lan_enc: Option<Vec<u8>>,
    },
    LanConnected,
    FallbackHotspot {
        wifi: WifiCapabilities,
    },
    FallbackFailed {
        reason: String,
    },
    HotspotDecision {
        sender_hosts: bool,
        /// AES-256-GCM encrypted `HotspotCredentials` when receiver hosts the SoftAP.
        hotspot_enc: Option<Vec<u8>>,
    },
    HotspotReady {
        hotspot_enc: Vec<u8>,
    },
    HotspotFailed,
    // Completing a GATT write does not guarantee the peer has processed the signal.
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

pub struct Request {
    pub request_id: Uuid,
    pub sender_name: String,
    pub sender_os: String,
    pub file_name: String,
    pub total_size: u64,
    pub is_folder: bool,
}

impl Request {
    pub(super) fn to_offer(&self, x25519_pubkey: [u8; 32]) -> Signal {
        Signal::TransferOffer {
            request_id: self.request_id.into_bytes(),
            sender_name: self.sender_name.clone(),
            sender_os: self.sender_os.clone(),
            file_name: self.file_name.clone(),
            total_size: self.total_size,
            is_folder: self.is_folder,
            x25519_pubkey,
        }
    }
}

pub(super) struct Channel<'s, 'b>(&'s mut BtpSession<'b>);

impl<'s, 'b> Channel<'s, 'b> {
    pub fn new(session: &'s mut BtpSession<'b>) -> Self {
        Self(session)
    }

    pub async fn send(&mut self, message: &Signal) -> Result<(), String> {
        self.0.send(&message.encode()?).await
    }

    pub async fn recv(&mut self) -> Result<Signal, String> {
        Signal::decode(&self.0.recv().await?)
    }

    pub async fn recv_timeout(
        &mut self,
        limit: Duration,
        timeout_error: &'static str,
    ) -> Result<Signal, String> {
        tokio::time::timeout(limit, self.recv())
            .await
            .map_err(|_| timeout_error.to_string())?
    }

    pub async fn send_acked(&mut self, message: Signal) -> Result<(), String> {
        self.send(&message).await?;
        match tokio::time::timeout(ACK_TIMEOUT, self.recv()).await {
            Ok(Ok(Signal::Ack)) => Ok(()),
            Ok(Ok(Signal::TransferDeclined { reason, .. })) => {
                Err(reason.unwrap_or_else(|| "Peer aborted transfer setup".into()))
            }
            Ok(Err(error)) => Err(error),
            _ => Err("Peer did not acknowledge transfer signal".into()),
        }
    }

    pub async fn ack(&mut self) -> Result<(), String> {
        self.send(&Signal::Ack).await
    }

    pub async fn decline(&mut self, setup_error: Option<&str>) {
        let decision = Signal::TransferDeclined {
            reason: Some(setup_error.unwrap_or("Declined by receiver").to_string()),
            setup_failed: setup_error.is_some(),
        };
        let _ = self.send(&decision).await;
    }

    pub async fn setup_failed(&mut self) {
        self.decline(Some("Receiver could not prepare the Wi-Fi transfer"))
            .await;
    }

    pub async fn wait<F: Future>(&mut self, future: F) -> Result<F::Output, String> {
        self.0.wait(future).await
    }
}

#[cfg(test)]
mod tests {
    use super::Signal;

    #[test]
    fn roundtrips_v2_signals() {
        let signals = [
            Signal::TransferAccepted {
                x25519_pubkey: [7; 32],
                lan_enc: Some(vec![1, 2, 3]),
            },
            Signal::LanConnected,
            Signal::HotspotReady {
                hotspot_enc: vec![0, 255, 42],
            },
            Signal::Ack,
        ];
        for signal in signals {
            let bytes = signal.encode().unwrap();
            assert_eq!(bytes[0], 2);
            assert_eq!(Signal::decode(&bytes).unwrap(), signal);
        }
    }

    #[test]
    fn rejects_empty_wrong_version_truncated_and_trailing_data() {
        for bytes in [
            &[][..],
            &[1, 2, 3, 0, 255, 42],
            &[2, 99],
            &[2, 7, 1],
            &[2, 9, 0],
        ] {
            assert!(Signal::decode(bytes).is_err(), "{bytes:?}");
        }
    }
}
