//! Android process protection for Nearby. No transfer data goes through the service.
use super::{NearbyState, events::Status, nearby_stop};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::sync::Arc;
use std::time::Duration;
use tauri::{
    AppHandle, Manager, Wry,
    ipc::{Channel, InvokeResponseBody},
    plugin::{Builder, PluginHandle, TauriPlugin},
};
use tokio::sync::watch;
use tokio::time::Instant;
use tracing::warn;
use uuid::Uuid;

const UPDATE_INTERVAL: Duration = Duration::from_millis(500);
const WAKE_RENEW_INTERVAL: Duration = Duration::from_secs(5 * 60);
const INDETERMINATE: i32 = -1;
const STOP_TOKEN: &str = "stop";
const CANCEL_PREFIX: &str = "cancel:";

#[derive(Clone)]
struct ActiveTransfer {
    id: Uuid,
    receiving: bool,
    phase: Phase,
}

#[derive(Clone)]
enum Phase {
    Waiting,
    Connecting(String),
    Transferring(u8),
}

#[derive(Serialize)]
struct UpdateArgs<'a> {
    spec: Option<&'a ServiceSpec>,
}

#[derive(Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
struct ServiceSpec {
    text: String,
    progress: Option<i32>,
    action_label: Option<&'static str>,
    action_token: Option<String>,
    wake_lock: bool,
}

// Nearby admits one transfer at a time. Turning off discovery shouldn't interrupt
// a transfer that's already using Wi-Fi, nor should its completion restart BLE.
#[derive(Default)]
pub struct NearbyService {
    transfer: watch::Sender<Option<ActiveTransfer>>,
}

impl NearbyService {
    pub(super) fn update(&self, id: Uuid, receiving: bool, status: &Status) {
        let phase = match status {
            Status::Waiting => Some(Phase::Waiting),
            Status::Connecting(detail) => Some(Phase::Connecting(detail.clone())),
            Status::Transferring(pct) => Some(Phase::Transferring(*pct)),
            Status::Completed(_) | Status::Rejected(_) | Status::Failed(_) => None,
        };
        self.transfer.send_replace(phase.map(|phase| ActiveTransfer {
            id,
            receiving,
            phase,
        }));
    }
}

fn build_spec(listening: bool, transfer: Option<&ActiveTransfer>) -> Option<ServiceSpec> {
    let Some(active) = transfer else {
        return listening.then(|| ServiceSpec {
            text: "Ready to receive files from nearby devices".into(),
            progress: None,
            action_label: Some("Turn off Nearby"),
            action_token: Some(STOP_TOKEN.into()),
            wake_lock: false,
        });
    };

    match &active.phase {
        Phase::Waiting if active.receiving => Some(ServiceSpec {
            text: "Incoming transfer · Waiting for your approval".into(),
            progress: None,
            action_label: None,
            action_token: None,
            // An unsolicited offer must not be able to hold the CPU awake.
            wake_lock: false,
        }),
        Phase::Waiting => Some(ServiceSpec {
            text: "Waiting for confirmation…".into(),
            progress: None,
            action_label: None,
            action_token: None,
            wake_lock: true,
        }),
        Phase::Connecting(detail) => Some(ServiceSpec {
            text: if detail.is_empty() {
                "Preparing a nearby transfer…".into()
            } else {
                detail.clone()
            },
            progress: Some(INDETERMINATE),
            action_label: None,
            action_token: None,
            wake_lock: true,
        }),
        Phase::Transferring(pct) => {
            let (text, progress) = if *pct == 0 {
                ("Starting secure transfer…".into(), INDETERMINATE)
            } else if active.receiving {
                (format!("Receiving · {pct}%"), i32::from(*pct))
            } else {
                (format!("Sending · {pct}%"), i32::from(*pct))
            };
            Some(ServiceSpec {
                text,
                progress: Some(progress),
                action_label: Some("Cancel transfer"),
                action_token: Some(format!("{CANCEL_PREFIX}{}", active.id)),
                wake_lock: true,
            })
        }
    }
}

fn determinate_id(transfer: Option<&ActiveTransfer>) -> Option<Uuid> {
    match transfer {
        Some(ActiveTransfer {
            id,
            phase: Phase::Transferring(pct),
            ..
        }) if *pct > 0 => Some(*id),
        _ => None,
    }
}

fn throttle_deadline(
    transfer: Option<&ActiveTransfer>,
    throttled_id: Option<Uuid>,
    last_push_at: Option<Instant>,
) -> Option<Instant> {
    let id = determinate_id(transfer)?;
    if throttled_id != Some(id) {
        return None;
    }
    let deadline = last_push_at? + UPDATE_INTERVAL;
    (Instant::now() < deadline).then_some(deadline)
}

struct Bridge(PluginHandle<Wry>);

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BackgroundStatus {
    ignoring_battery_optimizations: Option<bool>,
    background_restricted: Option<bool>,
}

pub fn background_status(app: &AppHandle) -> Option<BackgroundStatus> {
    match app
        .state::<Bridge>()
        .0
        .run_mobile_plugin("backgroundStatus", json!({}))
    {
        Ok(status) => Some(status),
        Err(e) => {
            warn!("Could not read Nearby background status: {e}");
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
struct ActionEvent {
    token: String,
}

pub(super) fn init() -> TauriPlugin<Wry> {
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
            let ActionEvent { token } = serde_json::from_str(&data)?;
            if token == STOP_TOKEN {
                if app.state::<NearbyService>().transfer.borrow().is_none() {
                    let app = app.clone();
                    tauri::async_runtime::spawn(async move {
                        if let Err(e) = nearby_stop(app.clone(), app.state()).await {
                            warn!("Failed to stop Nearby from notification: {e}");
                        }
                    });
                }
            } else if let Some(raw_id) = token.strip_prefix(CANCEL_PREFIX)
                && let Ok(id) = Uuid::parse_str(raw_id)
            {
                app.state::<Arc<NearbyState>>().cancel_transfer(Some(id));
            }
        }
        Ok(())
    });

    // Subscribe before the first update so notification actions always have a listener.
    tauri::async_runtime::spawn(async move {
        if let Err(e) = handle
            .run_mobile_plugin_async::<()>(
                "registerListener",
                json!({ "event": "nearby-action", "handler": actions }),
            )
            .await
        {
            warn!("Could not subscribe to Nearby notification actions: {e}");
            return;
        }

        let mut last_sent: Option<ServiceSpec> = None;
        let mut last_push_at: Option<Instant> = None;
        let mut throttled_id: Option<Uuid> = None;

        loop {
            let listening = *running.borrow_and_update();
            let current = transfer.borrow_and_update().clone();
            let spec = build_spec(listening, current.as_ref());
            let wake_renewal_due = spec.as_ref().is_some_and(|s| s.wake_lock)
                && last_push_at.is_some_and(|t| t.elapsed() >= WAKE_RENEW_INTERVAL);

            if spec != last_sent || wake_renewal_due {
                if let Some(deadline) =
                    throttle_deadline(current.as_ref(), throttled_id, last_push_at)
                {
                    tokio::select! {
                        () = tokio::time::sleep_until(deadline) => continue,
                        res = running.changed() => if res.is_err() { break; } else { continue; },
                        res = transfer.wait_for(|t| determinate_id(t.as_ref()) != throttled_id) => {
                            if res.is_err() { break; } else { continue; }
                        }
                    }
                }

                let result = handle
                    .run_mobile_plugin_async::<()>("update", UpdateArgs { spec: spec.as_ref() })
                    .await;
                throttled_id = determinate_id(current.as_ref());
                last_push_at = Some(Instant::now());
                match result {
                    Ok(()) => last_sent = spec,
                    Err(e) => warn!("Nearby foreground service update failed: {e}"),
                }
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
