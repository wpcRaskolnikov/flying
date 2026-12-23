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

pub(super) struct IncomingTransferRequest {
    pub(super) request_id: uuid::Uuid,
    pub(super) sender_name: String,
    pub(super) sender_os: String,
    pub(super) file_name: String,
    pub(super) total_size: u64,
    pub(super) is_folder: bool,
}

impl IncomingTransferRequest {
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
    use super::*;

    #[test]
    fn v1_offer_has_fixed_width_uuid_and_public_key() {
        let mut bytes = vec![1, 0]; // version, TransferOffer
        bytes.extend_from_slice(&[0xab; 16]);
        bytes.extend_from_slice(b"\x01A\x05linux\x01\x00\x05a.txt\x80\x01\x00");
        bytes.extend_from_slice(&[0xff; 32]);

        let msg = decode_signal(&bytes).unwrap();
        assert_eq!(encode_signal(&msg).unwrap(), bytes);
        let SignalMessage::TransferOffer {
            request_id,
            sender_name,
            sender_os,
            file_name,
            total_size,
            is_folder,
            x25519_pubkey,
            ..
        } = msg
        else {
            panic!("Expected transfer offer");
        };
        assert_eq!(request_id, [0xab; 16]);
        assert_eq!(sender_name, "A");
        assert_eq!(sender_os, "linux");
        assert_eq!(file_name, "a.txt");
        assert_eq!(total_size, 128);
        assert!(!is_folder);
        assert_eq!(x25519_pubkey, [0xff; 32]);
    }

    #[test]
    fn v1_decisions_and_hotspot_signals_round_trip() {
        let messages = [
            SignalMessage::TransferDecision {
                accepted: true,
                sender_hosts: false,
                x25519_pubkey: Some([0xff; 32]),
                hotspot_enc: Some(vec![0, 128, 255]),
                reason: None,
                setup_failed: false,
            },
            SignalMessage::TransferDecision {
                accepted: false,
                sender_hosts: false,
                x25519_pubkey: None,
                hotspot_enc: None,
                reason: Some("拒绝".into()),
                setup_failed: false,
            },
            SignalMessage::HotspotReady {
                hotspot_enc: vec![0, 128, 255],
            },
            SignalMessage::HotspotFailed,
            SignalMessage::HotspotReceived,
        ];
        for msg in messages {
            let bytes = encode_signal(&msg).unwrap();
            assert_eq!(decode_signal(&bytes).unwrap(), msg);
        }
        assert_eq!(
            encode_signal(&SignalMessage::HotspotReceived).unwrap(),
            [1, 4]
        );
    }

    #[test]
    fn rejects_invalid_or_incompatible_signals() {
        for bytes in [&[][..], &[1], &[2, 4], &[1, 4, 0], &[1, 2, 5, 0], b"{}"] {
            assert!(decode_signal(bytes).is_err());
        }
    }
}
