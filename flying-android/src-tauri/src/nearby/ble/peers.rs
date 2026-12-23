use super::NearbyPeer;

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

const PEER_TTL: Duration = Duration::from_secs(30);

struct TrackedPeer {
    peer: NearbyPeer,
    first_seen: Duration,
    last_seen: Duration,
}

impl TrackedPeer {
    fn update(&mut self, incoming: NearbyPeer, scan_time: Duration) {
        let replace = match (incoming.os.as_str(), self.peer.os.as_str()) {
            (new, current) if new == current => incoming.name.is_some(),
            ("android", _) | (_, "windows") => true,
            _ => false,
        };

        if replace {
            self.peer = incoming;
        } else {
            self.peer.rssi = incoming.rssi;
        }
        self.last_seen = scan_time;
    }
}

#[derive(Default)]
pub struct PeerRegistry {
    peers: Mutex<HashMap<String, TrackedPeer>>,
}

impl PeerRegistry {
    pub fn snapshot(&self) -> Vec<NearbyPeer> {
        let peers = self.peers.lock().unwrap();
        let mut ordered: Vec<_> = peers.values().collect();
        ordered.sort_unstable_by_key(|t| (t.first_seen, &t.peer.ble_address));
        ordered.into_iter().map(|t| t.peer.clone()).collect()
    }

    pub fn contains(&self, ble_address: &str) -> bool {
        self.peers.lock().unwrap().contains_key(ble_address)
    }

    pub(super) fn track(&self, peer: NearbyPeer, scan_time: Duration) {
        let mut peers = self.peers.lock().unwrap();
        if let Some(tracked) = peers.get_mut(&peer.ble_address) {
            tracked.update(peer, scan_time);
            return;
        }

        peers.insert(
            peer.ble_address.clone(),
            TrackedPeer {
                peer,
                first_seen: scan_time,
                last_seen: scan_time,
            },
        );
    }

    pub(super) fn clear(&self) {
        self.peers.lock().unwrap().clear();
    }

    pub(super) fn expire(&self, scan_time: Duration) -> bool {
        let mut peers = self.peers.lock().unwrap();
        let before = peers.len();
        peers.retain(|_, peer| scan_time.saturating_sub(peer.last_seen) <= PEER_TTL);
        peers.len() != before
    }
}
