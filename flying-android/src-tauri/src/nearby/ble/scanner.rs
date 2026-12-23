use super::{PeerRegistry, SERVICE};
use std::sync::{Arc, Mutex};

use tauri::AppHandle;
use tauri_plugin_ble::{BleExt, BleScan};
use tokio::time::{Instant, Interval, interval_at};

pub struct Scanner {
    scan: BleScan,
    peers: Arc<Mutex<PeerRegistry>>,
    started: Instant,
    sweep: Interval,
}

impl Scanner {
    pub async fn start(app: &AppHandle, peers: Arc<Mutex<PeerRegistry>>) -> Result<Self, String> {
        let scan = app
            .ble()
            .start_scan(&[SERVICE])
            .await
            .map_err(|e| format!("Could not start Nearby BLE scan: {e}"))?;

        let started = Instant::now();
        let next_sweep = started + peers.lock().unwrap().next_sweep_in();
        let sweep = interval_at(next_sweep, PeerRegistry::SWEEP_INTERVAL);
        Ok(Self {
            scan,
            peers,
            started,
            sweep,
        })
    }

    pub async fn update_peers(&mut self) -> Result<(), String> {
        loop {
            tokio::select! {
                biased;
                _ = self.sweep.tick() => {
                    if self.peers.lock().unwrap().sweep(self.started.elapsed()) {
                        return Ok(());
                    }
                }
                report = self.scan.recv() => {
                    let report = report.ok_or_else(|| "Nearby BLE scan ended unexpectedly".to_string())?;
                    let peer = report.into();
                    self.peers.lock().unwrap().track(peer, self.started.elapsed());
                    return Ok(());
                }
            }
        }
    }

    pub async fn stop(self) -> Result<(), String> {
        self.peers.lock().unwrap().pause(self.started.elapsed());
        self.scan.stop().await.map_err(|e| e.to_string())
    }
}
