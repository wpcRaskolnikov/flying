use super::hotspot::WifiRoles;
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
        wifi: WifiRoles,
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

pub(super) fn encode_signal(msg: &SignalMessage) -> Result<Vec<u8>, String> {
    postcard::to_allocvec(&(SIGNAL_VERSION, msg)).map_err(|e| e.to_string())
}

pub(super) fn decode_signal(bytes: &[u8]) -> Result<SignalMessage, String> {
    let (&version, payload) = bytes.split_first().ok_or("Empty Nearby signal")?;
    if version != SIGNAL_VERSION {
        return Err(format!("Unsupported Nearby signal version: {version}"));
    }
    let (msg, rest) =
        postcard::take_from_bytes(payload).map_err(|e| format!("Invalid Nearby signal: {e}"))?;
    if !rest.is_empty() {
        return Err("Trailing bytes in Nearby signal".into());
    }
    Ok(msg)
}

pub(super) struct TransferRequest {
    pub(super) request_id: uuid::Uuid,
    pub(super) sender_name: String,
    pub(super) sender_os: String,
    pub(super) file_name: String,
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
