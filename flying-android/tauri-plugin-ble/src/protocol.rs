//! Each ATT write carries its own kind, random transfer tag, byte offset and total
//! (little endian). Never append bytes just because two writes were consecutive.
use crate::{Error, InboundEvent, RequestId, Result, Uuid};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::{
    collections::{HashMap, HashSet},
    time::{Duration, Instant},
};

pub(crate) const MAX_DATA: usize = 16 * 1024;
const MESSAGE: u8 = 0x11;
const REQUEST: u8 = 0x12;
const RESPONSE: u8 = 0x13;
const HEADER: usize = 13;
pub(crate) const REPLY_HEADER: usize = 9;
const IDLE: Duration = Duration::from_secs(5);
const EXPIRY: Duration = Duration::from_secs(90);

pub(crate) struct B64(pub Vec<u8>);

impl Serialize for B64 {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        b64::serialize(&self.0, serializer)
    }
}

impl<'de> Deserialize<'de> for B64 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        b64::deserialize(deserializer).map(Self)
    }
}

pub(crate) mod b64 {
    use super::{Deserialize, Deserializer, Engine, STANDARD, Serializer};

    pub fn serialize<S: Serializer>(
        bytes: &[u8],
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&STANDARD.encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Vec<u8>, D::Error> {
        let encoded = String::deserialize(deserializer)?;
        STANDARD.decode(encoded).map_err(serde::de::Error::custom)
    }
}

pub(crate) mod b64_map {
    use super::{B64, Deserialize, Deserializer, HashMap};

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<HashMap<u16, Vec<u8>>, D::Error> {
        let raw = HashMap::<u16, B64>::deserialize(deserializer)?;
        Ok(raw.into_iter().map(|(k, v)| (k, v.0)).collect())
    }
}

pub(crate) struct Transfer {
    pub data: Vec<u8>,
    pub mtu: usize,
    pub tag: u64,
    pub request: bool,
}

impl Transfer {
    // SimpleRsBLE takes &Vec<u8>. Reuse the same frame for every synchronous write.
    pub fn for_each_chunk<E>(
        &self,
        mut write: impl FnMut(&Vec<u8>) -> std::result::Result<(), E>,
    ) -> std::result::Result<(), E> {
        let size = self.mtu - HEADER;
        let mut frame = Vec::with_capacity(self.mtu);
        frame.push(if self.request { REQUEST } else { MESSAGE });
        frame.extend(self.tag.to_le_bytes());
        frame.extend([0, 0]);
        frame.extend((self.data.len() as u16).to_le_bytes());
        for offset in (0..self.data.len().max(1)).step_by(size) {
            frame.truncate(HEADER);
            frame[9..11].copy_from_slice(&(offset as u16).to_le_bytes());
            frame.extend_from_slice(&self.data[offset..(offset + size).min(self.data.len())]);
            write(&frame)?;
        }
        Ok(())
    }
}

#[cfg(target_os = "android")]
impl Serialize for Transfer {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let count = self.data.len().max(1).div_ceil(self.mtu - HEADER);
        let mut seq = serializer.serialize_seq(Some(count))?;
        self.for_each_chunk(|frame| seq.serialize_element(&STANDARD.encode(frame)))?;
        seq.end()
    }
}

pub(crate) fn response(tag: u64, data: &[u8]) -> Option<&[u8]> {
    // An old Read value can remain visible until the next reply is staged.
    data.strip_prefix(&[RESPONSE])?
        .strip_prefix(&tag.to_le_bytes())
}

pub(crate) fn notified_tag(data: &[u8]) -> Option<u64> {
    let rest = data.strip_prefix(&[RESPONSE])?;
    Some(u64::from_le_bytes(rest.get(..8)?.try_into().ok()?))
}

struct Partial {
    kind: u8,
    tag: u64,
    total: usize,
    updated: Instant,
    bytes: Vec<u8>,
}

struct Pending {
    id: RequestId,
    tag: u64,
    since: Instant,
    staged: bool,
}

/// Reassembles inbound chunks, quarantines overlapping clients (characteristic callbacks
/// expose no peer address), and guards the single GATT Read response slot.
#[derive(Default)]
pub(crate) struct Inbox {
    clients: HashSet<String>,
    blocked: bool,
    pub session: u64,
    frame: Option<Partial>,
    pending: Option<Pending>,
    response: Vec<u8>,
}

impl Inbox {
    pub fn has_clients(&self) -> bool {
        !self.clients.is_empty()
    }

    fn reset(&mut self) {
        self.session += 1;
        self.frame = None;
        self.pending = None;
        self.response.clear();
    }

    pub fn client_connected(&mut self, address: String) {
        if self.clients.insert(address) && self.clients.len() > 1 && !self.blocked {
            self.blocked = true;
            self.reset();
        }
    }

    pub fn client_disconnected(&mut self, address: &str) {
        self.clients.remove(address);
        if self.clients.is_empty() {
            self.blocked = false;
        }
        self.reset();
    }

    /// One local Read slot: overlapping requests may time out but cannot overwrite it.
    pub fn push(&mut self, chunk: &[u8]) -> Option<InboundEvent> {
        if self.blocked {
            return None;
        }
        let (&kind, _) = chunk.split_first()?;
        let data = chunk.get(HEADER..)?;
        let tag = u64::from_le_bytes(chunk[1..9].try_into().ok()?);
        let offset = u16::from_le_bytes([chunk[9], chunk[10]]) as usize;
        let total = u16::from_le_bytes([chunk[11], chunk[12]]) as usize;
        if !matches!(kind, MESSAGE | REQUEST)
            || total > MAX_DATA
            || offset + data.len() > total
            || (data.is_empty() && total > 0)
        {
            return None;
        }
        let now = Instant::now();
        if self
            .frame
            .as_ref()
            .is_some_and(|f| now.duration_since(f.updated) >= IDLE)
        {
            self.frame = None;
        }
        if self.frame.is_none() && offset == 0 {
            self.frame = Some(Partial {
                kind,
                tag,
                total,
                updated: now,
                bytes: Vec::with_capacity(total),
            });
        }
        let f = self.frame.as_mut()?;
        if (f.kind, f.tag, f.total, f.bytes.len()) != (kind, tag, total, offset) {
            return None;
        }
        f.updated = now;
        f.bytes.extend(data);
        if f.bytes.len() != total {
            return None;
        }
        let payload = self.frame.take()?.bytes;
        if kind == MESSAGE {
            return Some(InboundEvent::Message(payload));
        }
        if self
            .pending
            .as_ref()
            .is_some_and(|p| now.duration_since(p.since) < EXPIRY)
        {
            return None;
        }
        self.response.clear();
        let id = RequestId(Uuid::new_v4().as_u128());
        self.pending = Some(Pending {
            id,
            tag,
            since: now,
            staged: false,
        });
        Some(InboundEvent::Request {
            request_id: id,
            data: payload,
        })
    }

    pub fn discard_undelivered(&mut self, id: RequestId) {
        self.pending.take_if(|p| p.id == id && !p.staged);
    }

    pub fn reply(&mut self, id: RequestId, data: Vec<u8>) -> Result<(u64, Vec<u8>)> {
        if self.blocked {
            return Err(Error::Disconnected);
        }
        let pending = self
            .pending
            .as_mut()
            .filter(|p| p.id == id && !p.staged && p.since.elapsed() < EXPIRY)
            .ok_or(Error::InvalidRequest)?;
        if data.len() > 512 - REPLY_HEADER {
            return Err(Error::Protocol("reply exceeds 503 bytes"));
        }
        let mut frame = Vec::with_capacity(REPLY_HEADER + data.len());
        frame.push(RESPONSE);
        frame.extend(pending.tag.to_le_bytes());
        frame.extend(data);
        pending.staged = true;
        self.response = frame.clone();
        Ok((self.session, frame))
    }

    pub fn read_local(&mut self) -> Vec<u8> {
        if self.blocked || self.response.is_empty() {
            return Vec::new();
        }
        let data = self.response.clone();
        self.read(&data);
        data
    }

    pub fn read(&mut self, data: &[u8]) {
        self.pending
            .take_if(|p| p.staged && response(p.tag, data).is_some());
    }
}
