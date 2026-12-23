use super::{NearbyPeer, events::EVENT_PEERS_UPDATED};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tauri::{AppHandle, Emitter};

const PEER_TTL: Duration = Duration::from_secs(30);
const PEER_SWEEP_INTERVAL: Duration = Duration::from_secs(10);

struct TrackedPeer {
    peer: NearbyPeer,
    first_seen: Instant,
    last_seen: Instant,
    pins: usize,
}

impl TrackedPeer {
    fn update(&mut self, incoming: NearbyPeer) {
        // Partial reports can omit service data or the local name. Prefer Android, then Linux, then Windows.
        let replace = if incoming.os == self.peer.os {
            incoming.name.is_some()
        } else {
            incoming.os == "android" || self.peer.os == "windows"
        };
        if replace {
            self.peer = incoming;
        } else {
            self.peer.rssi = incoming.rssi;
        }
        self.last_seen = Instant::now();
    }
}

#[derive(Default)]
pub(super) struct PeerRegistry {
    peers: Mutex<HashMap<String, TrackedPeer>>,
}

pub(super) struct PinnedPeer {
    registry: Arc<PeerRegistry>,
    pub(super) ble_address: String,
}

impl Drop for PinnedPeer {
    fn drop(&mut self) {
        let mut peers = self.registry.peers.lock().unwrap();
        // Discovery may have cleared the registry during a Wi-Fi transfer.
        if let Some(peer) = peers.get_mut(&self.ble_address)
            && peer.pins > 0
        {
            peer.pins -= 1;
            peer.last_seen = Instant::now();
        }
    }
}

impl PeerRegistry {
    pub(super) fn snapshot(&self) -> Vec<NearbyPeer> {
        peers_in_discovery_order(&self.peers.lock().unwrap())
    }

    pub(super) fn pin(self: &Arc<Self>, ble_address: &str) -> Option<PinnedPeer> {
        let mut peers = self.peers.lock().unwrap();
        let tracked = peers.get_mut(ble_address)?;
        tracked.pins += 1;
        Some(PinnedPeer {
            registry: self.clone(),
            ble_address: ble_address.to_owned(),
        })
    }

    pub(super) fn track(&self, app: &AppHandle, peer: NearbyPeer) {
        upsert_tracked_peer(&mut self.peers.lock().unwrap(), peer);
        let _ = app.emit(EVENT_PEERS_UPDATED, self.snapshot());
    }

    pub(super) fn clear(&self, app: &AppHandle) {
        self.peers.lock().unwrap().clear();
        let _ = app.emit(EVENT_PEERS_UPDATED, Vec::<NearbyPeer>::new());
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

fn peers_in_discovery_order(map: &HashMap<String, TrackedPeer>) -> Vec<NearbyPeer> {
    let mut peers: Vec<_> = map.values().collect();
    peers.sort_unstable_by_key(|t| (t.first_seen, &t.peer.ble_address));
    peers.into_iter().map(|t| t.peer.clone()).collect()
}

fn upsert_tracked_peer(map: &mut HashMap<String, TrackedPeer>, peer: NearbyPeer) {
    if let Some(tracked) = map.get_mut(&peer.ble_address) {
        tracked.update(peer);
        return;
    }
    let now = Instant::now();
    map.insert(
        peer.ble_address.clone(),
        TrackedPeer {
            peer,
            first_seen: now,
            last_seen: now,
            pins: 0,
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(address: &str, os: &str, name: Option<&str>) -> NearbyPeer {
        NearbyPeer {
            ble_address: address.into(),
            os: os.into(),
            name: name.map(str::to_owned),
            rssi: -60,
        }
    }

    #[test]
    fn unnamed_peers_keep_their_full_addresses() {
        let mut peers = HashMap::new();
        for address in ["AA:00:00:00:12:34", "BB:00:00:00:12:34"] {
            upsert_tracked_peer(&mut peers, peer(address, "windows", None));
            let peer = &peers[address].peer;
            assert_eq!(peer.ble_address, address);
            assert!(peer.name.is_none());
            assert_eq!(peer.os, "windows");
        }
        assert_eq!(peers.len(), 2);
    }

    #[test]
    fn partial_scans_do_not_downgrade_the_peer() {
        let mut peers = HashMap::new();
        let address = "AA:00:00:00:12:34";
        upsert_tracked_peer(&mut peers, peer(address, "windows", None));
        upsert_tracked_peer(&mut peers, peer(address, "linux", Some("Laptop")));
        upsert_tracked_peer(&mut peers, peer(address, "windows", None));
        assert_eq!(peers[address].peer.os, "linux");
        upsert_tracked_peer(&mut peers, peer(address, "android", Some("Alex")));
        upsert_tracked_peer(&mut peers, peer(address, "linux", Some("Cached phone")));
        let mut partial = peer(address, "windows", None);
        partial.rssi = -42;
        upsert_tracked_peer(&mut peers, partial);
        let current = &peers_in_discovery_order(&peers)[0];
        assert_eq!(current.name.as_deref(), Some("Alex"));
        assert_eq!(current.os, "android");
        assert_eq!(current.rssi, -42);
    }

    #[test]
    fn invalid_nickname_updates_do_not_replace_a_valid_nickname() {
        let mut peers = HashMap::new();
        let address = "AA:00:00:00:12:34";
        upsert_tracked_peer(&mut peers, peer(address, "android", Some("Alex")));
        upsert_tracked_peer(&mut peers, peer(address, "android", None));
        assert_eq!(peers[address].peer.name.as_deref(), Some("Alex"));
        upsert_tracked_peer(&mut peers, peer(address, "android", Some("Sam")));
        assert_eq!(peers[address].peer.name.as_deref(), Some("Sam"));
    }

    #[test]
    fn matching_names_do_not_merge_addresses() {
        let mut peers = HashMap::new();
        for address in ["AA:00:00:00:12:34", "BB:00:00:00:12:34"] {
            upsert_tracked_peer(&mut peers, peer(address, "linux", Some("Alex")));
        }
        let snapshot = peers_in_discovery_order(&peers);
        assert_eq!(snapshot.len(), 2);
        assert!(snapshot.iter().all(|p| p.name.as_deref() == Some("Alex")));
    }
}
