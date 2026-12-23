use crate::nearby::{
    NearbyPeerDto, NearbyState, events::EVENT_PEERS_UPDATED, identity::DeviceKind,
};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tauri::{AppHandle, Emitter};

const PEER_TTL: Duration = Duration::from_secs(30);
const PEER_SWEEP_INTERVAL: Duration = Duration::from_secs(10);

pub(crate) struct TrackedPeer {
    peer: NearbyPeerDto,
    first_seen: Instant,
    last_seen: Instant,
}

impl NearbyState {
    pub(crate) fn snapshot_peers(&self) -> Vec<NearbyPeerDto> {
        peers_in_discovery_order(&self.peers.lock().unwrap())
    }

    pub(crate) fn lookup_peer(&self, device_id: &str) -> Option<NearbyPeerDto> {
        self.peers
            .lock()
            .unwrap()
            .get(device_id)
            .map(|t| t.peer.clone())
    }

    pub(crate) fn refresh_peer(&self, device_id: &str) {
        if let Some(tracked) = self.peers.lock().unwrap().get_mut(device_id) {
            tracked.last_seen = Instant::now();
        }
    }
}

fn peers_in_discovery_order(map: &HashMap<String, TrackedPeer>) -> Vec<NearbyPeerDto> {
    let mut peers: Vec<_> = map.values().collect();
    peers.sort_unstable_by_key(|t| (t.first_seen, &t.peer.device_id));
    peers.into_iter().map(|t| t.peer.clone()).collect()
}

#[test]
fn peer_order_survives_signal_changes_and_address_rotation() {
    let mut peers = HashMap::new();
    let report = |id: &str, name: &str, rssi| NearbyPeerDto {
        device_id: id.into(),
        name: name.into(),
        nickname: None,
        kind: DeviceKind::Unknown,
        ble_address: id.into(),
        rssi,
    };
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
pub(crate) fn upsert_tracked_peer(
    map: &mut HashMap<String, TrackedPeer>,
    mut incoming: NearbyPeerDto,
) {
    let target_key = incoming.device_id.clone();
    let now = Instant::now();
    let mut first_seen = map.get(&target_key).map_or(now, |t| t.first_seen);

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
        },
    );
}

pub(crate) async fn sweep_expired(app: AppHandle, state: Arc<NearbyState>) {
    let mut interval = tokio::time::interval(PEER_SWEEP_INTERVAL);
    loop {
        interval.tick().await;
        let active_peer = state.active_outbound_peer.lock().unwrap().clone();
        let changed = {
            let mut map = state.peers.lock().unwrap();
            let before = map.len();
            let now = Instant::now();
            map.retain(|key, tracked| {
                active_peer.as_ref() == Some(key)
                    || now.duration_since(tracked.last_seen) <= PEER_TTL
            });
            map.len() != before
        };
        if changed {
            let _ = app.emit(EVENT_PEERS_UPDATED, state.snapshot_peers());
        }
    }
}
