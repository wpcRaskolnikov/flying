use crate::nearby::identity;
use tauri::AppHandle;
use tauri_plugin_store::StoreExt;

const SETTINGS_STORE_FILE: &str = "settings.json";
const KEY_DEVICE_NAME: &str = "nearby_device_name";
const KEY_NEARBY_ENABLED: &str = "nearby_enabled";

pub(crate) struct NearbyConfig {
    pub(crate) device_name: String,
    pub(crate) enabled: bool,
}

pub(crate) fn local_os_name() -> &'static str {
    std::env::consts::OS
}

pub(crate) fn load_config(app: &AppHandle) -> NearbyConfig {
    let Ok(store) = app.store(SETTINGS_STORE_FILE) else {
        return NearbyConfig {
            device_name: String::new(),
            enabled: true,
        };
    };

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
        .unwrap_or_default();

    let enabled = store
        .get(KEY_NEARBY_ENABLED)
        .and_then(|v| v.as_bool())
        .unwrap_or(true);

    NearbyConfig {
        device_name,
        enabled,
    }
}
