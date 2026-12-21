#[cfg(target_os = "android")]
use crate::nearby::EVENT_INCOMING_REQUEST;
use crate::nearby::{IncomingTransferRequest, NearbyState};
use std::sync::Arc;
use tauri::AppHandle;
#[cfg(target_os = "android")]
use tauri::Emitter;
#[cfg(not(target_os = "android"))]
use tauri::Manager;
#[cfg(target_os = "android")]
use tauri_plugin_android_overlay::AndroidOverlayExt;
#[cfg(target_os = "android")]
use tauri_plugin_ble::PermissionState;
#[cfg(not(target_os = "android"))]
use tauri_plugin_dialog::{DialogExt, MessageDialogButtons, MessageDialogKind};
use tokio::sync::oneshot;
#[cfg(any(target_os = "windows", target_os = "android"))]
use tracing::warn;
#[cfg(target_os = "windows")]
use uuid::Uuid;

impl IncomingTransferRequest<'_> {
    fn message(&self) -> String {
        let kind = if self.is_folder { "folder" } else { "file" };
        let mut sender = self.sender_name.to_owned();
        if !self.sender_os.is_empty() {
            sender.push_str(&format!(" ({})", self.sender_os));
        }
        let mut message = format!("{sender} wants to send {kind}:\n\n{}", self.file_name);
        if self.total_size > 0 {
            message.push_str(&format!(" ({})", format_human_bytes(self.total_size)));
        }
        message
    }
}

#[cfg(target_os = "android")]
pub(crate) async fn overlay_granted(app: &AppHandle) -> bool {
    matches!(
        app.android_overlay().check_permissions().await,
        Ok(PermissionState::Granted)
    )
}

#[cfg(target_os = "windows")]
struct DialogOwner(tauri::Window);

#[cfg(target_os = "windows")]
impl DialogOwner {
    fn new(app: &AppHandle) -> tauri::Result<Self> {
        tauri::WindowBuilder::new(app, format!("nearby-dialog-{}", Uuid::new_v4()))
            .visible(false)
            .focused(false)
            .skip_taskbar(true)
            .always_on_top(true)
            .build()
            .map(Self)
    }
}

#[cfg(target_os = "windows")]
impl Drop for DialogOwner {
    fn drop(&mut self) {
        if let Err(e) = self.0.destroy() {
            warn!("Could not destroy Nearby dialog owner: {e}");
        }
    }
}

pub(crate) async fn confirm_incoming_transfer(
    app: &AppHandle,
    state: &Arc<NearbyState>,
    request: &IncomingTransferRequest<'_>,
) -> bool {
    #[cfg(target_os = "android")]
    if overlay_granted(app).await {
        match app
            .android_overlay()
            .confirm(request.message())
            .title("Incoming Nearby Transfer")
            .ok_label("Accept")
            .cancel_label("Decline")
            .show()
            .await
        {
            Ok(accepted) => return accepted,
            Err(e) => warn!("Could not show overlay, using in-app confirmation: {e}"),
        }
    }

    let (tx, rx) = oneshot::channel();
    state
        .pending_incoming
        .lock()
        .unwrap()
        .insert(request.request_id.to_owned(), tx);

    #[cfg(target_os = "android")]
    if app.emit(EVENT_INCOMING_REQUEST, &request).is_err() {
        state
            .pending_incoming
            .lock()
            .unwrap()
            .remove(request.request_id);
        return false;
    }

    // Keep the owner alive across rx.await, including timeout and disconnect cancellation.
    #[cfg(target_os = "windows")]
    let owner = DialogOwner::new(app);

    #[cfg(not(target_os = "android"))]
    {
        let window = app.get_webview_window("main");
        if let Some(window) = &window {
            let _ = window.request_user_attention(Some(tauri::UserAttentionType::Informational));
        }
        let dialog = app.dialog().message(request.message());
        #[cfg(target_os = "windows")]
        let dialog = match &owner {
            Ok(owner) => dialog.parent(&owner.0),
            Err(e) => {
                warn!("Could not create Nearby dialog owner, using main window: {e}");
                match window {
                    Some(window) => dialog.parent(&window),
                    None => dialog,
                }
            }
        };
        let state = state.clone();
        let request_id = request.request_id.to_owned();
        dialog
            .title("Incoming Nearby Transfer")
            .kind(MessageDialogKind::Info)
            .buttons(MessageDialogButtons::OkCancelCustom(
                "Accept".to_string(),
                "Decline".to_string(),
            ))
            .show(move |accepted| {
                if let Some(tx) = state.pending_incoming.lock().unwrap().remove(&request_id) {
                    let _ = tx.send(accepted);
                }
            });
    }

    rx.await.unwrap_or(false)
}

fn format_human_bytes(bytes: u64) -> String {
    if bytes == 0 {
        return String::new();
    }
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut value = bytes as f64;
    let mut idx = 0usize;
    while value >= 1024.0 && idx < UNITS.len() - 1 {
        value /= 1024.0;
        idx += 1;
    }
    if idx == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[idx])
    }
}
