use crate::nearby::IncomingTransferRequest;
use tauri::AppHandle;
#[cfg(desktop)]
use tauri::Manager;
#[cfg(target_os = "android")]
use tauri_plugin_android_overlay::AndroidOverlayExt;
#[cfg(target_os = "android")]
use tauri_plugin_ble::PermissionState;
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
    request: &IncomingTransferRequest<'_>,
) -> bool {
    const TITLE: &str = "Incoming Nearby Transfer";
    const ACCEPT: &str = "Accept";
    const DECLINE: &str = "Decline";

    #[cfg(target_os = "android")]
    if overlay_granted(app).await {
        match app
            .android_overlay()
            .confirm(request.message())
            .title(TITLE)
            .ok_label(ACCEPT)
            .cancel_label(DECLINE)
            .show()
            .await
        {
            Ok(accepted) => return accepted,
            Err(e) => warn!("Could not show overlay, using native dialog: {e}"),
        }
    }

    #[cfg(desktop)]
    let window = app.get_webview_window("main");
    #[cfg(desktop)]
    if let Some(window) = &window {
        let _ = window.request_user_attention(Some(tauri::UserAttentionType::Informational));
    }

    let dialog = app.dialog().message(request.message());
    // Keep the owner alive until the response, timeout or disconnect.
    #[cfg(target_os = "windows")]
    let owner = DialogOwner::new(app);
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

    let (tx, rx) = oneshot::channel();
    dialog
        .title(TITLE)
        .kind(MessageDialogKind::Info)
        .buttons(MessageDialogButtons::OkCancelCustom(
            ACCEPT.into(),
            DECLINE.into(),
        ))
        .show(move |accepted| {
            let _ = tx.send(accepted);
        });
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
