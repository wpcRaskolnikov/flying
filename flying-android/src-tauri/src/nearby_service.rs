//! Android process protection for Nearby. No transfer data goes through the service.
use serde::Serialize;
use tokio::sync::watch;

#[derive(Clone, Default, Serialize)]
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
pub struct NearbyService {
    updates: watch::Sender<Snapshot>,
    cancel: watch::Sender<()>,
}

impl NearbyService {
    fn new() -> (Self, watch::Receiver<Snapshot>) {
        let (updates, rx) = watch::channel(Snapshot::default());
        let (cancel, _) = watch::channel(());
        (Self { updates, cancel }, rx)
    }

    pub fn set_listening(&self, listening: bool) {
        self.updates.send_modify(|s| s.listening = listening);
    }

    pub fn update(&self, id: &str, receiving: bool, status: &str, progress: Option<u8>) {
        self.updates.send_modify(|s| {
            s.transfer = match status {
                "connecting" | "waiting" | "transferring" => Some(Transfer {
                    request_id: id.into(),
                    receiving,
                    waiting: status == "waiting",
                    progress,
                }),
                _ => None,
            };
        });
    }

    pub fn cancellation(&self) -> watch::Receiver<()> {
        self.cancel.subscribe()
    }

    fn cancel_transfer(&self, id: &str) {
        // An action from a previous notification must not cancel a later transfer.
        let state = self.updates.borrow();
        if let Some(transfer) = &state.transfer
            && transfer.request_id == id
            && transfer.progress.is_some()
        {
            let _ = self.cancel.send(());
        }
    }
}

#[cfg(target_os = "android")]
pub use android::{
    BackgroundStatus, background_status, init, open_background_settings, request_notifications,
};

#[cfg(target_os = "android")]
mod android {
    use super::NearbyService;
    use serde::{Deserialize, Serialize};
    use serde_json::json;
    use tauri::{
        AppHandle, Manager, Wry,
        ipc::{Channel, InvokeResponseBody},
        plugin::{Builder, PluginHandle, TauriPlugin},
    };
    use tracing::warn;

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
                let (service, mut updates) = NearbyService::new();
                app.manage(service);
                app.manage(Bridge(handle.clone()));
                let app = app.clone();
                let actions = Channel::<()>::new(move |body| {
                    if let InvokeResponseBody::Json(data) = body {
                        match serde_json::from_str::<Action>(&data)? {
                            Action::Stop => {
                                let app = app.clone();
                                tauri::async_runtime::spawn(async move {
                                    if let Err(e) =
                                        crate::nearby::nearby_stop(app.clone(), app.state()).await
                                    {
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
                // Never wait for the Android main thread during Tauri startup. The watch
                // channel retains the latest state until the native callback is registered.
                tauri::async_runtime::spawn(async move {
                    if let Err(e) = handle
                        .run_mobile_plugin_async::<()>("configure", json!({ "handler": actions }))
                        .await
                    {
                        warn!("Could not configure Nearby foreground service: {e}");
                        return;
                    }
                    while updates.changed().await.is_ok() {
                        let snapshot = updates.borrow_and_update().clone();
                        if let Err(e) = handle
                            .run_mobile_plugin_async::<()>("update", snapshot)
                            .await
                        {
                            warn!("Nearby foreground service update failed: {e}");
                        }
                    }
                });
                Ok(())
            })
            .build()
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
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stopping_discovery_does_not_end_an_active_transfer_or_restart_it_later() {
        let (service, rx) = NearbyService::new();
        service.set_listening(true);
        service.update("req", true, "connecting", None);
        service.set_listening(false);
        assert!(rx.borrow().transfer.is_some());
        service.update("req", true, "completed", Some(100));
        assert!(!rx.borrow().listening);
        assert!(rx.borrow().transfer.is_none());
    }

    #[test]
    fn incoming_confirmation_and_rejection_restore_the_listening_notification() {
        let (service, rx) = NearbyService::new();
        service.set_listening(true);
        service.update("req", true, "waiting", None);
        assert_eq!(
            serde_json::to_value(&*rx.borrow()).unwrap(),
            serde_json::json!({
                "listening": true,
                "transfer": { "requestId": "req", "receiving": true, "waiting": true, "progress": null }
            })
        );
        service.update("req", true, "rejected", None);
        assert!(rx.borrow().listening && rx.borrow().transfer.is_none());
    }

    #[test]
    fn only_cancel_the_displayed_file_transfer() {
        let (service, rx) = NearbyService::new();
        let mut cancelled = service.cancellation();
        service.set_listening(true);
        service.update("new", false, "waiting", None);
        service.cancel_transfer("new");
        service.update("new", false, "transferring", Some(0));
        service.cancel_transfer("old");
        assert!(!cancelled.has_changed().unwrap());
        service.cancel_transfer("new");
        assert!(cancelled.has_changed().unwrap());
        cancelled.borrow_and_update();
        service.update("new", false, "error", None);
        service.cancel_transfer("new");
        assert!(!cancelled.has_changed().unwrap());
        assert!(rx.borrow().listening && rx.borrow().transfer.is_none());
    }
}
