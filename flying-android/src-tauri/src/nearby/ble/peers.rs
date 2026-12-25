use super::NearbyPeer;

use std::collections::HashMap;
use std::time::Duration;

const PEER_TTL: Duration = Duration::from_secs(10);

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
    peers: HashMap<String, TrackedPeer>,
    scanned: Duration,
    last_sweep: Duration,
}

impl PeerRegistry {
    pub fn snapshot(&self) -> Vec<NearbyPeer> {
        let mut ordered: Vec<_> = self.peers.values().collect();
        ordered.sort_unstable_by_key(|t| (t.first_seen, &t.peer.ble_address));
        ordered.into_iter().map(|t| t.peer.clone()).collect()
    }

    pub fn contains(&self, ble_address: &str) -> bool {
        self.peers.contains_key(ble_address)
    }

    pub(super) const SWEEP_INTERVAL: Duration = Duration::from_secs(3);

    pub(super) fn next_sweep_in(&self) -> Duration {
        (self.last_sweep + Self::SWEEP_INTERVAL).saturating_sub(self.scanned)
    }

    // Only completed scans count toward the baseline for the next session.
    pub(super) fn pause(&mut self, elapsed: Duration) {
        self.scanned += elapsed;
    }

    pub(super) fn track(&mut self, peer: NearbyPeer, elapsed: Duration) {
        let scan_time = self.scanned + elapsed;
        if let Some(tracked) = self.peers.get_mut(&peer.ble_address) {
            tracked.update(peer, scan_time);
            return;
        }

        self.peers.insert(
            peer.ble_address.clone(),
            TrackedPeer {
                peer,
                first_seen: scan_time,
                last_seen: scan_time,
            },
        );
    }

    pub fn clear(&mut self) {
        *self = Self::default();
    }

    pub(super) fn sweep(&mut self, elapsed: Duration) -> bool {
        self.last_sweep += Self::SWEEP_INTERVAL;
        let scan_time = self.scanned + elapsed;
        let before = self.peers.len();
        self.peers
            .retain(|_, peer| scan_time.saturating_sub(peer.last_seen) <= PEER_TTL);
        self.peers.len() != before
    }
}
