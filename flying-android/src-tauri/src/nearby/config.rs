use crate::nearby::identity;
use tauri::AppHandle;
use tauri_plugin_store::StoreExt;
use uuid::Uuid;

const SETTINGS_STORE_FILE: &str = "settings.json";
const KEY_DEVICE_ID: &str = "nearby_device_id";
pub(crate) const KEY_DEVICE_NAME: &str = "nearby_device_name";
pub(crate) const KEY_NEARBY_ENABLED: &str = "nearby_enabled";

pub(crate) struct NearbyConfig {
    pub(crate) device_id: String,
    pub(crate) device_name: String,
    pub(crate) enabled: bool,
}

pub(crate) fn local_os_name() -> &'static str {
    std::env::consts::OS
}

fn default_device_name() -> String {
    use petname::{Generator, Petnames};

    let mut names = Petnames::medium();
    names.retain(|word| word.len() <= identity::NICKNAME_BYTES);
    names
        .generate_one(1, "")
        .expect("petname noun within nickname limit")
}

fn generate_random_device_id() -> String {
    Uuid::new_v4().simple().to_string()[..8].to_owned()
}

pub(crate) fn load_or_init_config(app: &AppHandle) -> NearbyConfig {
    let Ok(store) = app.store(SETTINGS_STORE_FILE) else {
        return NearbyConfig {
            device_id: generate_random_device_id(),
            device_name: default_device_name(),
            enabled: true,
        };
    };

    let device_id = store
        .get(KEY_DEVICE_ID)
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_else(|| {
            let fresh = generate_random_device_id();
            store.set(KEY_DEVICE_ID, serde_json::json!(fresh));
            fresh
        });

    let stored_name = store.get(KEY_DEVICE_NAME);
    let stored_name = stored_name.as_ref().and_then(serde_json::Value::as_str);
    let device_name = stored_name
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(|name| {
            name[..name.floor_char_boundary(identity::NICKNAME_BYTES)]
                .trim_end()
                .to_owned()
        })
        .unwrap_or_else(default_device_name);
    if stored_name != Some(device_name.as_str()) {
        store.set(KEY_DEVICE_NAME, serde_json::json!(device_name));
    }

    let enabled = store
        .get(KEY_NEARBY_ENABLED)
        .and_then(|v| v.as_bool())
        .unwrap_or(true);

    let _ = store.save();
    store.close_resource();

    NearbyConfig {
        device_id,
        device_name,
        enabled,
    }
}

pub(crate) fn save_setting(app: &AppHandle, key: &str, value: impl Into<serde_json::Value>) {
    if let Ok(store) = app.store(SETTINGS_STORE_FILE) {
        store.set(key, value.into());
        let _ = store.save();
        store.close_resource();
    }
}
