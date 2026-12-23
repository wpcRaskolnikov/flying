use super::{
    coordinator::BleCoordinator,
    discovery::DiscoveryManager,
    events::EVENT_STATE_CHANGED,
    identity::{self, NearbyPeerDto},
    peers::PeerRegistry,
};
#[cfg(target_os = "android")]
use super::{overlay_granted, service};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tauri::{AppHandle, Emitter};
use tauri_plugin_ble::{BleExt, PermissionState};
use tauri_plugin_store::StoreExt;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NearbyServiceState {
    pub enabled: bool,
    pub running: bool,
    pub device_name: String,
    pub bluetooth_enabled: bool,
    pub permissions_granted: bool,
    pub overlay_granted: bool,
    #[cfg(target_os = "android")]
    pub background_status: Option<service::BackgroundStatus>,
    pub peers: Vec<NearbyPeerDto>,
}

#[derive(Clone)]
pub(super) struct NearbyConfig {
    pub(super) device_name: String,
    pub(super) enabled: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum ConfigChange {
    SetEnabled(bool),
    Rename,
    Unchanged,
}

impl NearbyConfig {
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
            if name.len() > identity::NICKNAME_BYTES {
                return Err(format!(
                    "BLE nicknames must fit in {} UTF-8 bytes",
                    identity::NICKNAME_BYTES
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

    fn load(app: &AppHandle) -> Self {
        let store = app.store("settings.json").ok();
        let get = |key: &str| store.as_ref()?.get(key);

        let stored_name = get("nearby_device_name");
        let name = stored_name
            .as_ref()
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .trim();
        let device_name = name[..name.floor_char_boundary(identity::NICKNAME_BYTES)]
            .trim_end()
            .to_owned();

        let enabled = get("nearby_enabled")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);

        NearbyConfig {
            device_name,
            enabled,
        }
    }
}

pub struct NearbyState {
    pub(super) ble: BleCoordinator,
    pub(super) discovery: DiscoveryManager,
    pub(super) peers: Arc<PeerRegistry>,
}

impl NearbyState {
    pub(super) fn new(app: &AppHandle) -> Self {
        Self {
            ble: BleCoordinator::default(),
            discovery: DiscoveryManager::new(NearbyConfig::load(app)),
            peers: Arc::default(),
        }
    }

    pub(super) async fn snapshot(&self, app: &AppHandle) -> NearbyServiceState {
        let permissions_granted = matches!(
            app.ble().check_permissions().await,
            Ok(PermissionState::Granted)
        );
        let bluetooth_enabled = app
            .ble()
            .capabilities()
            .await
            .is_ok_and(|caps| caps.enabled);
        let NearbyConfig {
            enabled,
            device_name,
        } = self.discovery.config();
        let running = self.discovery.is_running();
        #[cfg(target_os = "android")]
        let (overlay_granted, background_status) =
            tokio::join!(overlay_granted(app), service::background_status(app));

        NearbyServiceState {
            enabled,
            running,
            device_name,
            bluetooth_enabled,
            permissions_granted,
            #[cfg(target_os = "android")]
            overlay_granted,
            #[cfg(target_os = "android")]
            background_status,
            #[cfg(not(target_os = "android"))]
            overlay_granted: true,
            peers: self.peers.snapshot(),
        }
    }

    pub(super) async fn finish_config_change(
        &self,
        app: &AppHandle,
        result: Result<ConfigChange, String>,
    ) -> Result<NearbyServiceState, String> {
        #[cfg(target_os = "android")]
        if matches!(result, Ok(ConfigChange::SetEnabled(true))) && self.discovery.is_running() {
            service::request_notifications(app).await;
        }

        // Report the applied configuration even if BLE could not start or stop.
        let snapshot = self.snapshot(app).await;
        let _ = app.emit(EVENT_STATE_CHANGED, &snapshot);
        result.map(|_| snapshot)
    }
}

#[cfg(test)]
mod tests {
    use super::{ConfigChange, NearbyConfig, identity};

    #[test]
    fn recovery_requires_an_enabled_named_device() {
        let mut config = NearbyConfig {
            device_name: String::new(),
            enabled: true,
        };
        assert!(!config.ready());
        assert_eq!(
            config.update(Some("  ".into()), None).unwrap(),
            ConfigChange::Unchanged
        );
        assert_eq!(
            config.update(Some("  Phone ".into()), None).unwrap(),
            ConfigChange::Rename
        );
        assert_eq!(config.device_name, "Phone");
        assert!(config.ready());
        assert_eq!(
            config.update(Some("Phone".into()), Some(true)).unwrap(),
            ConfigChange::Unchanged
        );
    }

    #[test]
    fn switching_discovery_takes_priority_over_restarting_for_a_rename() {
        let mut config = NearbyConfig {
            device_name: "Laptop".into(),
            enabled: true,
        };
        assert_eq!(
            config.update(Some("Desk".into()), Some(false)).unwrap(),
            ConfigChange::SetEnabled(false)
        );
        assert!(!config.ready());
        assert_eq!(config.device_name, "Desk");
        assert_eq!(
            config.update(Some("Mobile".into()), Some(true)).unwrap(),
            ConfigChange::SetEnabled(true)
        );
        assert!(config.ready());
    }

    #[test]
    fn invalid_name_does_not_apply_an_accompanying_toggle() {
        let mut config = NearbyConfig {
            device_name: "Desk".into(),
            enabled: true,
        };
        let name = "界".repeat(identity::NICKNAME_BYTES / 3 + 1);
        assert!(config.update(Some(name), Some(false)).is_err());
        assert!(config.enabled);
        assert_eq!(config.device_name, "Desk");
    }
}
