mod btp;
mod crypto;
mod dialog;
mod discovery;
mod events;
mod hotspot;
mod identity;
mod peers;
mod protocol;
#[cfg(target_os = "android")]
mod service;
mod state;
mod transfer;

pub(crate) use discovery::ScanVisibility;
use discovery::{release_discovery, start_ble_internal, stop_ble_internal};
pub use identity::NearbyPeerDto;
#[cfg(target_os = "android")]
pub(super) use service::init as init_service;
pub use state::{NearbyServiceState, NearbyState};

use std::sync::Arc;
use tauri::{AppHandle, Manager, State};
#[cfg(target_os = "android")]
use tauri_plugin_android_overlay::AndroidOverlayExt;
#[cfg(target_os = "android")]
use tauri_plugin_ble::PermissionState;

pub fn setup(app: &AppHandle) {
    let state = Arc::new(NearbyState::new(app));
    app.manage(state.clone());

    tauri::async_runtime::spawn(peers::sweep_expired(app.clone(), state.clone()));
    #[cfg(desktop)]
    tauri::async_runtime::spawn(discovery::watch_window_visibility(
        app.clone(),
        state.running.subscribe(),
    ));
    tauri::async_runtime::spawn(discovery::watch_ble_recovery(app.clone(), state));
}

#[tauri::command]
pub async fn nearby_get_state(
    app: AppHandle,
    state: State<'_, Arc<NearbyState>>,
) -> Result<NearbyServiceState, String> {
    Ok(state.snapshot(&app).await)
}

#[tauri::command]
pub async fn nearby_start(
    app: AppHandle,
    state: State<'_, Arc<NearbyState>>,
) -> Result<NearbyServiceState, String> {
    state.config.lock().unwrap().enabled = true;

    let result = start_ble_internal(&app, state.inner(), true).await;
    state.publish(&app, result).await
}

#[tauri::command]
pub async fn nearby_stop(
    app: AppHandle,
    state: State<'_, Arc<NearbyState>>,
) -> Result<NearbyServiceState, String> {
    state.config.lock().unwrap().enabled = false;

    let result = stop_ble_internal(&app, state.inner()).await;
    state.publish(&app, result).await
}

#[tauri::command]
pub async fn update_nearby_config(
    app: AppHandle,
    state: State<'_, Arc<NearbyState>>,
    device_name: Option<String>,
    enabled: Option<bool>,
) -> Result<NearbyServiceState, String> {
    let mut name_changed = false;
    let mut desired_enabled = None;

    {
        let mut cfg = state.config.lock().unwrap();
        if let Some(name) = device_name {
            let trimmed = name.trim().to_string();
            if trimmed.len() > identity::NICKNAME_BYTES {
                return Err(format!(
                    "BLE nicknames must fit in {} UTF-8 bytes",
                    identity::NICKNAME_BYTES
                ));
            }
            if cfg!(target_os = "android") && trimmed.contains(char::is_control) {
                return Err("Android BLE nicknames cannot contain control characters".into());
            }
            if !trimmed.is_empty() && trimmed != cfg.device_name {
                cfg.device_name = trimmed;
                name_changed = true;
            }
        }
        if let Some(en) = enabled
            && en != cfg.enabled
        {
            cfg.enabled = en;
            desired_enabled = Some(en);
        }
    }

    let result = match desired_enabled {
        Some(false) => stop_ble_internal(&app, state.inner()).await,
        Some(true) => start_ble_internal(&app, state.inner(), true).await,
        None if name_changed && *state.running.borrow() => {
            let stopped = release_discovery(&mut *state.discovery.lock().await).await;
            match stopped {
                Ok(()) => start_ble_internal(&app, state.inner(), false).await,
                Err(error) => Err(error),
            }
        }
        None => Ok(()),
    };

    state.publish(&app, result).await
}

#[tauri::command]
pub async fn nearby_open_background_settings(app: AppHandle) -> Result<(), String> {
    #[cfg(target_os = "android")]
    service::open_background_settings(&app).await?;
    #[cfg(not(target_os = "android"))]
    let _ = app;
    Ok(())
}

#[cfg(target_os = "android")]
async fn overlay_granted(app: &AppHandle) -> bool {
    matches!(
        app.android_overlay().check_permissions().await,
        Ok(PermissionState::Granted)
    )
}

#[tauri::command]
pub async fn nearby_open_overlay_settings(app: AppHandle) -> Result<(), String> {
    #[cfg(target_os = "android")]
    app.android_overlay()
        .request_permissions()
        .await
        .map_err(|e| e.to_string())?;
    #[cfg(not(target_os = "android"))]
    let _ = app;
    Ok(())
}

#[tauri::command]
pub async fn nearby_send_to_peer(
    app: AppHandle,
    state: State<'_, Arc<NearbyState>>,
    device_id: String,
    file_uri: String,
) -> Result<String, String> {
    transfer::send_to_peer(app, state.inner(), device_id, file_uri).await
}
