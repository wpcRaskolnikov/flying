use super::{NearbyPeerDto, events::EVENT_PEERS_UPDATED, identity::DeviceKind};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tauri::{AppHandle, Emitter};

const PEER_TTL: Duration = Duration::from_secs(30);
const PEER_SWEEP_INTERVAL: Duration = Duration::from_secs(10);

struct TrackedPeer {
    peer: NearbyPeerDto,
    first_seen: Instant,
    last_seen: Instant,
    pins: usize,
}

#[derive(Default)]
pub(super) struct PeerRegistry {
    peers: Mutex<HashMap<String, TrackedPeer>>,
}

pub(super) struct PinnedPeer {
    registry: Arc<PeerRegistry>,
    device_id: String,
    pub(super) ble_address: String,
}

impl Drop for PinnedPeer {
    fn drop(&mut self) {
        let mut peers = self.registry.peers.lock().unwrap();
        // Discovery may have cleared the registry during a Wi-Fi transfer.
        if let Some(peer) = peers.get_mut(&self.device_id)
            && peer.pins > 0
        {
            peer.pins -= 1;
            peer.last_seen = Instant::now();
        }
    }
}

impl PeerRegistry {
    pub(super) fn snapshot(&self) -> Vec<NearbyPeerDto> {
        peers_in_discovery_order(&self.peers.lock().unwrap())
    }

    pub(super) fn pin(self: &Arc<Self>, device_id: &str) -> Option<PinnedPeer> {
        let mut peers = self.peers.lock().unwrap();
        let tracked = peers.get_mut(device_id)?;
        tracked.pins += 1;
        Some(PinnedPeer {
            registry: self.clone(),
            device_id: device_id.to_owned(),
            ble_address: tracked.peer.ble_address.clone(),
        })
    }

    pub(super) fn track(&self, app: &AppHandle, peer: NearbyPeerDto) {
        upsert_tracked_peer(&mut self.peers.lock().unwrap(), peer);
        let _ = app.emit(EVENT_PEERS_UPDATED, self.snapshot());
    }

    pub(super) fn clear(&self, app: &AppHandle) {
        self.peers.lock().unwrap().clear();
        let _ = app.emit(EVENT_PEERS_UPDATED, Vec::<NearbyPeerDto>::new());
    }

    pub(super) async fn sweep_expired(&self, app: &AppHandle) {
        let mut interval = tokio::time::interval(PEER_SWEEP_INTERVAL);
        loop {
            interval.tick().await;
            if self.expire(Instant::now()) {
                let _ = app.emit(EVENT_PEERS_UPDATED, self.snapshot());
            }
        }
    }

    fn expire(&self, now: Instant) -> bool {
        let mut peers = self.peers.lock().unwrap();
        let before = peers.len();
        peers.retain(|_, peer| peer.pins > 0 || now.duration_since(peer.last_seen) <= PEER_TTL);
        peers.len() != before
    }
}

fn peers_in_discovery_order(map: &HashMap<String, TrackedPeer>) -> Vec<NearbyPeerDto> {
    let mut peers: Vec<_> = map.values().collect();
    peers.sort_unstable_by_key(|t| (t.first_seen, &t.peer.device_id));
    peers.into_iter().map(|t| t.peer.clone()).collect()
}

#[cfg(test)]
fn report(id: &str, name: &str, rssi: i16) -> NearbyPeerDto {
    NearbyPeerDto {
        device_id: id.into(),
        name: name.into(),
        nickname: None,
        kind: DeviceKind::Unknown,
        ble_address: id.into(),
        rssi,
    }
}

#[test]
fn pinned_peer_gets_a_fresh_ttl_when_released() {
    let registry = Arc::new(PeerRegistry::default());
    let peer = report("a", "Laptop", -40);
    upsert_tracked_peer(&mut registry.peers.lock().unwrap(), peer);
    let pin = registry.pin("a").unwrap();
    let now = Instant::now();
    registry
        .peers
        .lock()
        .unwrap()
        .get_mut("a")
        .unwrap()
        .last_seen = now - PEER_TTL - Duration::from_secs(1);
    assert!(!registry.expire(now));
    drop(pin);
    assert!(!registry.expire(Instant::now()));
    assert!(registry.expire(Instant::now() + PEER_TTL + Duration::from_secs(1)));
    assert!(registry.snapshot().is_empty());
}

#[test]
fn scan_updates_preserve_pins_until_the_last_guard_drops() {
    let registry = Arc::new(PeerRegistry::default());
    let update = |rssi| {
        upsert_tracked_peer(
            &mut registry.peers.lock().unwrap(),
            report("a", "Laptop", rssi),
        );
    };
    update(-40);
    let first = registry.pin("a").unwrap();
    let second = registry.pin("a").unwrap();
    update(-60);
    drop(first);
    let later = Instant::now() + PEER_TTL + Duration::from_secs(1);
    assert!(!registry.expire(later));
    drop(second);
    assert!(registry.expire(later));
}

#[test]
fn peer_order_survives_signal_changes_and_address_rotation() {
    let mut peers = HashMap::new();
    upsert_tracked_peer(&mut peers, report("a", "Laptop", -40));
    upsert_tracked_peer(&mut peers, report("b", "Desktop", -60));
    upsert_tracked_peer(&mut peers, report("a", "Laptop", -80));
    let list = peers_in_discovery_order(&peers);
    assert_eq!(list[0].device_id, "a");
    assert_eq!(list[0].rssi, -80);

    upsert_tracked_peer(&mut peers, report("c", "Laptop", -75));
    let list = peers_in_discovery_order(&peers);
    assert_eq!(list.len(), 2);
    assert_eq!(list[0].device_id, "c");
    assert_eq!(list[1].device_id, "b");
}

fn is_placeholder_name(name: &str) -> bool {
    name.starts_with("Flying-")
}

/// Merges scan updates and deduplicates named peers that rotate their addresses.
fn upsert_tracked_peer(map: &mut HashMap<String, TrackedPeer>, mut incoming: NearbyPeerDto) {
    let target_key = incoming.device_id.clone();
    let now = Instant::now();
    let (mut first_seen, pins) = map
        .get(&target_key)
        .map_or((now, 0), |t| (t.first_seen, t.pins));

    // A later scan update can carry the system name without the nickname.
    if incoming.kind == DeviceKind::Unknown
        && let Some(existing) = map.get(&target_key)
        && existing.peer.nickname.is_some()
    {
        incoming.nickname = existing.peer.nickname.clone();
        incoming.kind = DeviceKind::Mobile;
    }

    if incoming.kind == DeviceKind::Unknown && !is_placeholder_name(&incoming.name) {
        map.retain(|k, v| {
            let rotated = *k != target_key
                && v.peer.kind == DeviceKind::Unknown
                && v.peer.name.eq_ignore_ascii_case(&incoming.name);
            if rotated {
                first_seen = first_seen.min(v.first_seen);
            }
            !rotated
        });
    }

    if let Some(existing) = map.get(&target_key)
        && is_placeholder_name(&incoming.name)
        && !is_placeholder_name(&existing.peer.name)
    {
        incoming.name = existing.peer.name.clone();
    }

    map.insert(
        target_key,
        TrackedPeer {
            peer: incoming,
            first_seen,
            last_seen: now,
            pins,
        },
    );
}
