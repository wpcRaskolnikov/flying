use super::ble;
use std::sync::Arc;
use tauri::AppHandle;
use tauri_plugin_store::StoreExt;
use tokio::sync::{Mutex, MutexGuard, Notify, OwnedMutexGuard};

#[derive(Clone)]
pub(super) struct Config {
    pub(super) device_name: String,
    pub(super) enabled: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum ConfigChange {
    SetEnabled(bool),
    Rename,
    Unchanged,
}

impl Config {
    pub(super) fn ready(&self) -> bool {
        self.enabled && !self.device_name.is_empty()
    }

    pub(super) fn update(
        &mut self,
        name: Option<String>,
        enabled: Option<bool>,
    ) -> Result<ConfigChange, String> {
        let mut change = ConfigChange::Unchanged;
        if let Some(name) = name {
            let name = name.trim();
            if name.len() > ble::NICKNAME_BYTES {
                return Err(format!(
                    "BLE nicknames must fit in {} UTF-8 bytes",
                    ble::NICKNAME_BYTES
                ));
            }
            if cfg!(target_os = "android") && name.contains(char::is_control) {
                return Err("Android BLE nicknames cannot contain control characters".into());
            }
            if !name.is_empty() && name != self.device_name {
                self.device_name = name.to_owned();
                change = ConfigChange::Rename;
            }
        }
        if let Some(enabled) = enabled
            && enabled != self.enabled
        {
            self.enabled = enabled;
            change = ConfigChange::SetEnabled(enabled);
        }
        Ok(change)
    }

    pub(super) fn load(app: &AppHandle) -> Self {
        let store = app.store("settings.json").ok();
        let get = |key: &str| store.as_ref()?.get(key);

        let stored_name = get("nearby_device_name");
        let name = stored_name
            .as_ref()
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .trim();
        let device_name = name[..name.floor_char_boundary(ble::NICKNAME_BYTES)]
            .trim_end()
            .to_owned();

        let enabled = get("nearby_enabled")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);

        Self {
            device_name,
            enabled,
        }
    }
}

#[derive(Default)]
pub(super) struct Coordinator {
    transfer: Arc<Mutex<()>>,
    negotiation: Arc<Mutex<()>>,
    scanning: Mutex<()>,
    negotiation_started: Notify,
}

impl Coordinator {
    pub(super) async fn acquire_scan(&self) -> (MutexGuard<'_, ()>, impl Future<Output = ()> + '_) {
        // Register before releasing the negotiation lock so the scan can't miss a stop request.
        let _idle = self.negotiation.lock().await;
        (
            self.scanning.lock().await,
            self.negotiation_started.notified(),
        )
    }

    pub(super) async fn acquire_negotiation(&self) -> OwnedMutexGuard<()> {
        let permit = self.negotiation.clone().lock_owned().await;
        self.negotiation_started.notify_waiters();
        // Native scan cleanup must finish before negotiation can use BLE.
        drop(self.scanning.lock().await);
        permit
    }

    pub(super) fn try_acquire_transfer(&self) -> Option<OwnedMutexGuard<()>> {
        self.transfer.clone().try_lock_owned().ok()
    }

    pub(super) fn try_acquire_recovery(&self) -> Option<MutexGuard<'_, ()>> {
        self.transfer.try_lock().ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn scan_resumes_after_negotiation_while_transfer_is_still_active() {
        let coordinator = Coordinator::default();
        let (scan, stop) = coordinator.acquire_scan().await;
        let transfer = coordinator.try_acquire_transfer().unwrap();
        let negotiation = coordinator.acquire_negotiation();
        tokio::pin!(negotiation);
        tokio::select! {
            biased;
            _ = &mut negotiation => panic!("negotiation skipped scan cleanup"),
            _ = stop => (),
            _ = std::future::ready(()) => panic!("scan was not notified"),
        }
        drop(scan);
        let permit = negotiation.await;
        let resume = coordinator.acquire_scan();
        tokio::pin!(resume);
        tokio::select! {
            biased;
            _ = &mut resume => panic!("scan started during negotiation"),
            _ = std::future::ready(()) => (),
        }
        drop(permit);
        let _scan = tokio::time::timeout(Duration::from_secs(1), resume)
            .await
            .expect("Wi-Fi transfer blocked scanning");
        assert!(coordinator.try_acquire_transfer().is_none());
        assert!(coordinator.try_acquire_recovery().is_none());
        drop(transfer);
        assert!(coordinator.try_acquire_transfer().is_some());
    }
}
