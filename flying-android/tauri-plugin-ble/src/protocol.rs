use std::time::{Duration, Instant};

use crate::{DeviceKind, Error, Result};

/// Fixed 128-bit GATT Service UUID advertised by all Flying Nearby devices.
pub const FLYING_SERVICE_UUID: &str = "f1000001-466c-7969-6e67-41697244726f";

/// Inbound GATT Characteristic (WriteRequest, no bonding required) for Central -> Peripheral frames.
pub const FLYING_SIGNAL_CHAR_UUID: &str = "f1000002-466c-7969-6e67-41697244726f";

/// Outbound GATT Characteristic (Read, no bonding required) for Peripheral -> Central responses.
/// Using GATT Read (which natively supports Long Read up to 512B across Linux/Android/Windows/macOS)
/// avoids cross-platform Notify/CCCD races and silent MTU truncation.
pub const FLYING_RESPONSE_CHAR_UUID: &str = "f1000003-466c-7969-6e67-41697244726f";

/// Private / internal-use Company ID used for compact ManufacturerData (Linux & Android).
pub const FLYING_COMPANY_ID: u16 = 0xFFFF;

pub const PROTOCOL_VERSION: u8 = 1;

/// Maximum allowed signaling JSON frame payload (16 KiB).
pub const MAX_FRAME_LEN: usize = 16 * 1024;

/// Safe notification chunk size compatible with CoreBluetooth (185 MTU) and Android/BlueZ/WinRT (517 MTU).
pub const DEFAULT_NOTIFY_CHUNK_SIZE: usize = 180;

/// Compact 6-byte ManufacturerData payload:
/// `[0] = version (1)`, `[1..5] = 4-byte device_id`, `[5] = device_kind`.
/// Fits alongside a 128-bit Service UUID inside a legacy 31-byte BLE ADV packet
/// (`3B flags + 18B UUID + 2B mfr hdr + 2B companyId + 6B payload = 31B`).
pub fn encode_manufacturer_data(device_id_hex: &str, kind: DeviceKind) -> [u8; 6] {
    let id_bytes = parse_device_id_bytes(device_id_hex);
    [
        PROTOCOL_VERSION,
        id_bytes[0],
        id_bytes[1],
        id_bytes[2],
        id_bytes[3],
        kind.to_u8(),
    ]
}

pub fn decode_manufacturer_data(bytes: &[u8]) -> Option<(String, DeviceKind)> {
    if bytes.len() < 6 || bytes[0] != PROTOCOL_VERSION {
        return None;
    }
    let device_id = format!(
        "{:02x}{:02x}{:02x}{:02x}",
        bytes[1], bytes[2], bytes[3], bytes[4]
    );
    let kind = DeviceKind::from_u8(bytes[5]);
    Some((device_id, kind))
}

/// Derives a deterministic 8-hex-char fallback ID from a BLE address when ManufacturerData is
/// unavailable (e.g., Windows WinRT GattServiceProvider or macOS CoreBluetooth peripherals).
pub fn fallback_device_id_from_address(ble_address: &str) -> String {
    // FNV-1a 32-bit hash over normalized ASCII address
    let mut hash: u32 = 0x811c9dc5;
    for b in ble_address.bytes() {
        let lower = b.to_ascii_lowercase();
        if lower == b':' || lower == b'-' {
            continue;
        }
        hash ^= u32::from(lower);
        hash = hash.wrapping_mul(0x01000193);
    }
    format!("{hash:08x}")
}

fn parse_device_id_bytes(device_id_hex: &str) -> [u8; 4] {
    let cleaned: String = device_id_hex
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .take(8)
        .collect();
    if cleaned.len() == 8 {
        let mut out = [0u8; 4];
        let mut ok = true;
        for (i, slot) in out.iter_mut().enumerate() {
            match u8::from_str_radix(&cleaned[i * 2..i * 2 + 2], 16) {
                Ok(v) => *slot = v,
                Err(_) => {
                    ok = false;
                    break;
                }
            }
        }
        if ok {
            return out;
        }
    }

    // Fallback: hash arbitrary string into 4 deterministic bytes
    let mut hash: u32 = 0x811c9dc5;
    for b in device_id_hex.bytes() {
        hash ^= u32::from(b);
        hash = hash.wrapping_mul(0x01000193);
    }
    hash.to_be_bytes()
}

/// Encodes a UTF-8 JSON payload as `[total_len: u16 LE][payload_bytes...]`.
pub fn encode_frame(payload: &[u8]) -> Result<Vec<u8>> {
    if payload.len() > MAX_FRAME_LEN || payload.len() > u16::MAX as usize {
        return Err(Error::Protocol(format!(
            "Frame payload too large: {} bytes (max {})",
            payload.len(),
            MAX_FRAME_LEN
        )));
    }
    let mut out = Vec::with_capacity(2 + payload.len());
    out.extend_from_slice(&(payload.len() as u16).to_le_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

pub fn chunk_bytes(data: &[u8], max_chunk: usize) -> Vec<Vec<u8>> {
    let size = max_chunk.max(20);
    data.chunks(size).map(|c| c.to_vec()).collect()
}

/// Decodes a single complete framed payload `[total_len: u16 LE][utf8_payload...]`.
/// Returns `Ok(None)` when `bytes` is empty (no response populated yet).
pub fn decode_complete_frame(bytes: &[u8]) -> Result<Option<String>> {
    if bytes.is_empty() {
        return Ok(None);
    }
    if bytes.len() < 2 {
        return Err(Error::Protocol("Truncated frame header".to_string()));
    }
    let expected = u16::from_le_bytes([bytes[0], bytes[1]]) as usize;
    if expected == 0 || expected > MAX_FRAME_LEN {
        return Err(Error::Protocol(format!("Invalid frame length: {expected}")));
    }
    if bytes.len() < 2 + expected {
        return Err(Error::Protocol(format!(
            "Incomplete frame: got {} bytes, expected {}",
            bytes.len().saturating_sub(2),
            expected
        )));
    }
    let text = String::from_utf8(bytes[2..2 + expected].to_vec())
        .map_err(|e| Error::Protocol(format!("Invalid UTF-8 frame: {e}")))?;
    Ok(Some(text))
}

// CoreBluetooth does not report disconnects for clients that only write and read.
const FRAME_IDLE_TIMEOUT: Duration = Duration::from_secs(5);

/// Incrementally reassembles `[total_len: u16 LE][utf8_payload...]` chunks.
#[derive(Debug, Default)]
pub struct FrameAssembler {
    buf: Vec<u8>,
    expected_len: Option<usize>,
    last_chunk: Option<Instant>,
}

impl FrameAssembler {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn reset(&mut self) {
        self.buf.clear();
        self.expected_len = None;
        self.last_chunk = None;
    }

    pub fn push(&mut self, chunk: &[u8]) -> Result<Option<String>> {
        self.push_at(chunk, Instant::now())
    }

    fn push_at(&mut self, chunk: &[u8], now: Instant) -> Result<Option<String>> {
        if chunk.is_empty() {
            return Ok(None);
        }
        if self
            .last_chunk
            .is_some_and(|last| now.duration_since(last) >= FRAME_IDLE_TIMEOUT)
        {
            self.reset();
        }
        self.last_chunk = Some(now);
        self.buf.extend_from_slice(chunk);

        if self.expected_len.is_none() {
            if self.buf.len() < 2 {
                return Ok(None);
            }
            let len = u16::from_le_bytes([self.buf[0], self.buf[1]]) as usize;
            if len == 0 || len > MAX_FRAME_LEN {
                self.reset();
                return Err(Error::Protocol(format!("Invalid frame length: {len}")));
            }
            self.expected_len = Some(len);
        }

        let expected = self.expected_len.unwrap();
        if self.buf.len() < 2 + expected {
            return Ok(None);
        }

        let payload_bytes = self.buf[2..2 + expected].to_vec();
        // Discard consumed frame (keep any trailing bytes if coalesced)
        self.buf.drain(..2 + expected);
        self.expected_len = None;

        let text = String::from_utf8(payload_bytes)
            .map_err(|e| Error::Protocol(format!("Invalid UTF-8 frame: {e}")))?;
        Ok(Some(text))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manufacturer_data_roundtrip() {
        let encoded = encode_manufacturer_data("a1b2c3d4", DeviceKind::Desktop);
        assert_eq!(encoded.len(), 6);
        let decoded = decode_manufacturer_data(&encoded).unwrap();
        assert_eq!(decoded, ("a1b2c3d4".to_string(), DeviceKind::Desktop));
    }

    #[test]
    fn expires_partial_header_and_body_after_idle_gap() {
        let now = Instant::now();
        let next = encode_frame(b"next").unwrap();
        for partial in [&[10u8][..], &[10, 0, 1][..]] {
            let mut asm = FrameAssembler::new();
            assert_eq!(asm.push_at(partial, now).unwrap(), None);
            let result = asm.push_at(&next, now + FRAME_IDLE_TIMEOUT).unwrap();
            assert_eq!(result.as_deref(), Some("next"));
        }
    }

    #[test]
    fn progress_refreshes_frame_idle_deadline() {
        let now = Instant::now();
        let mut asm = FrameAssembler::new();
        let frame = encode_frame(b"test").unwrap();
        let mut result = None;
        for (i, chunk) in frame.chunks(2).enumerate() {
            result = asm
                .push_at(chunk, now + Duration::from_secs(i as u64 * 4))
                .unwrap();
        }
        assert_eq!(result.as_deref(), Some("test"));
    }

    #[test]
    fn frame_chunking_and_reassembly() {
        let msg = r#"{"type":"TransferOffer","fileName":"report.pdf","size":123456}"#;
        let framed = encode_frame(msg.as_bytes()).unwrap();
        let chunks = chunk_bytes(&framed, 20);
        assert!(chunks.len() >= 3);

        let mut assembler = FrameAssembler::new();
        let mut result = None;
        for chunk in chunks {
            if let Some(done) = assembler.push(&chunk).unwrap() {
                result = Some(done);
            }
        }
        assert_eq!(result.as_deref(), Some(msg));
    }
}
