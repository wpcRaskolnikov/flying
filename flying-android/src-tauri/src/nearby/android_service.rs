//! Android process protection for Nearby. No transfer data goes through the service.
use super::nearby_stop;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tauri::{
    AppHandle, Manager, Wry,
    ipc::{Channel, InvokeResponseBody},
    plugin::{Builder, PluginHandle, TauriPlugin},
};
use tokio::sync::watch;
use tracing::warn;

#[derive(Serialize)]
struct Snapshot {
    listening: bool,
    transfer: Option<Transfer>,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct Transfer {
    request_id: String,
    receiving: bool,
    waiting: bool,
    progress: Option<u8>,
}

// Nearby admits one transfer at a time. Turning off discovery shouldn't interrupt
// a transfer that's already using Wi-Fi, nor should its completion restart BLE.
#[derive(Default)]
pub struct NearbyService {
    transfer: watch::Sender<Option<Transfer>>,
    cancel: watch::Sender<()>,
}

impl NearbyService {
    pub fn update(&self, id: &str, receiving: bool, status: &str, progress: Option<u8>) {
        self.transfer.send_replace(match status {
            "connecting" | "waiting" | "transferring" => Some(Transfer {
                request_id: id.into(),
                receiving,
                waiting: status == "waiting",
                progress,
            }),
            _ => None,
        });
    }

    pub fn cancellation(&self) -> watch::Receiver<()> {
        self.cancel.subscribe()
    }

    fn cancel_transfer(&self, id: &str) {
        // An action from a previous notification must not cancel a later transfer.
        if let Some(transfer) = self.transfer.borrow().as_ref()
            && transfer.request_id == id
            && transfer.progress.is_some()
        {
            let _ = self.cancel.send(());
        }
    }
}

struct Bridge(PluginHandle<Wry>);

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BackgroundStatus {
    manufacturer: String,
    ignoring_battery_optimizations: Option<bool>,
    background_restricted: Option<bool>,
}

pub async fn background_status(app: &AppHandle) -> Option<BackgroundStatus> {
    let bridge = app.state::<Bridge>();
    let query = bridge
        .0
        .run_mobile_plugin_async("backgroundStatus", json!({}));
    // This advisory check must not hold up Nearby if the Activity stops responding.
    match tokio::time::timeout(std::time::Duration::from_secs(1), query).await {
        Ok(Ok(status)) => Some(status),
        Ok(Err(e)) => {
            warn!("Could not read Nearby background status: {e}");
            None
        }
        Err(_) => {
            warn!("Timed out reading Nearby background status");
            None
        }
    }
}

pub async fn open_background_settings(app: &AppHandle) -> Result<(), String> {
    app.state::<Bridge>()
        .0
        .run_mobile_plugin_async("openBackgroundSettings", json!({}))
        .await
        .map_err(|e| e.to_string())
}

#[derive(Deserialize)]
#[serde(
    tag = "action",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
enum Action {
    Stop,
    Cancel { request_id: String },
}

pub fn init() -> TauriPlugin<Wry> {
    Builder::new("nearby-service")
        .setup(|app, api| {
            let handle =
                api.register_android_plugin("com.wpc.flying_android", "NearbyServicePlugin")?;
            app.manage(NearbyService::default());
            app.manage(Bridge(handle));
            Ok(())
        })
        .build()
}

pub(super) fn monitor(app: &AppHandle, mut running: watch::Receiver<bool>) {
    let handle = app.state::<Bridge>().0.clone();
    let mut transfer = app.state::<NearbyService>().transfer.subscribe();
    let app = app.clone();
    let actions = Channel::<()>::new(move |body| {
        if let InvokeResponseBody::Json(data) = body {
            match serde_json::from_str::<Action>(&data)? {
                Action::Stop => {
                    let app = app.clone();
                    tauri::async_runtime::spawn(async move {
                        if let Err(e) = nearby_stop(app.clone(), app.state()).await {
                            warn!("Failed to stop Nearby from notification: {e}");
                        }
                    });
                }
                Action::Cancel { request_id } => {
                    app.state::<NearbyService>().cancel_transfer(&request_id)
                }
            }
        }
        Ok(())
    });
    // Configure asynchronously, then publish the latest state even if it changed during startup.
    tauri::async_runtime::spawn(async move {
        if let Err(e) = handle
            .run_mobile_plugin_async::<()>("configure", json!({ "handler": actions }))
            .await
        {
            warn!("Could not configure Nearby foreground service: {e}");
            return;
        }
        loop {
            let snapshot = Snapshot {
                listening: *running.borrow_and_update(),
                transfer: transfer.borrow_and_update().clone(),
            };
            if let Err(e) = handle
                .run_mobile_plugin_async::<()>("update", snapshot)
                .await
            {
                warn!("Nearby foreground service update failed: {e}");
            }
            let changed = tokio::select! {
                result = running.changed() => result,
                result = transfer.changed() => result,
            };
            if changed.is_err() {
                break;
            }
        }
    });
}

pub async fn request_notifications(app: &AppHandle) {
    // Notification permission is optional for a foreground service on Android 13+.
    if let Err(e) = app
        .state::<Bridge>()
        .0
        .run_mobile_plugin_async::<serde_json::Value>("requestPermissions", json!({}))
        .await
    {
        warn!("Could not request Nearby notification permission: {e}");
    }
}
