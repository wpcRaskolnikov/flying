use super::WifiCapabilities;
use humansize::{BINARY, format_size};
use serde::{Deserialize, Serialize};

const SIGNAL_VERSION: u8 = 1;

// Postcard encodes variants and fields by position. Bump SIGNAL_VERSION for layout changes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(super) enum SignalMessage {
    TransferOffer {
        request_id: [u8; 16],
        sender_name: String,
        sender_os: String,
        wifi: WifiCapabilities,
        file_name: String,
        total_size: u64,
        is_folder: bool,
        x25519_pubkey: [u8; 32],
    },
    TransferDecision {
        accepted: bool,
        sender_hosts: bool,
        x25519_pubkey: Option<[u8; 32]>,
        /// AES-256-GCM encrypted `HotspotCredentials` when receiver hosts the SoftAP.
        hotspot_enc: Option<Vec<u8>>,
        reason: Option<String>,
        setup_failed: bool,
    },
    HotspotReady {
        hotspot_enc: Vec<u8>,
    },
    HotspotFailed,
    // Completing a GATT write does not guarantee the peer has processed the signal.
    HotspotReceived,
}

impl SignalMessage {
    pub(super) fn encode(&self) -> Result<Vec<u8>, String> {
        postcard::to_allocvec(&(SIGNAL_VERSION, self)).map_err(|e| e.to_string())
    }

    pub(super) fn decode(bytes: &[u8]) -> Result<Self, String> {
        let (&version, payload) = bytes.split_first().ok_or("Empty Nearby signal")?;
        if version != SIGNAL_VERSION {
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

pub struct TransferRequest {
    pub request_id: uuid::Uuid,
    pub sender_name: String,
    pub(super) sender_os: String,
    pub file_name: String,
    pub(super) total_size: u64,
    pub(super) is_folder: bool,
}

impl TransferRequest {
    pub(super) fn message(&self) -> String {
        let kind = if self.is_folder { "folder" } else { "file" };
        let mut sender = self.sender_name.to_owned();
        if !self.sender_os.is_empty() {
            sender.push_str(&format!(" ({})", self.sender_os));
        }
        let mut message = format!("{sender} wants to send {kind}:\n\n{}", self.file_name);
        if self.total_size > 0 {
            message.push_str(&format!(" ({})", format_size(self.total_size, BINARY)));
        }
        message
    }
}

#[cfg(test)]
mod tests {
    use super::SignalMessage;

    #[test]
    fn hotspot_ready_preserves_v1_wire_format() {
        let signal = SignalMessage::HotspotReady {
            hotspot_enc: vec![0, 255, 42],
        };
        let bytes = [1, 2, 3, 0, 255, 42];
        assert_eq!(signal.encode().unwrap(), bytes);
        assert_eq!(SignalMessage::decode(&bytes).unwrap(), signal);
    }

    #[test]
    fn rejects_empty_wrong_version_truncated_and_trailing_data() {
        for bytes in [&[][..], &[2, 4], &[1, 2, 1], &[1, 4, 0]] {
            assert!(SignalMessage::decode(bytes).is_err(), "{bytes:?}");
        }
    }
}
