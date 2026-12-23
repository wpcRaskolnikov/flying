use super::protocol::IncomingTransferRequest;
use tauri::AppHandle;
use tauri_plugin_dialog::{DialogExt, MessageDialogButtons, MessageDialogKind};
use tokio::sync::oneshot;

const TITLE: &str = "Incoming Nearby Transfer";
const ACCEPT: &str = "Accept";
const DECLINE: &str = "Decline";

pub(super) async fn confirm_incoming_transfer(
    app: &AppHandle,
    request: &IncomingTransferRequest,
) -> bool {
    let message = request.message();

    #[cfg(target_os = "android")]
    if let Some(accepted) = confirm_overlay(app, &message).await {
        return accepted;
    }

    #[cfg(desktop)]
    {
        use tauri::Manager;

        if let Some(window) = app.get_webview_window("main") {
            let _ = window.request_user_attention(Some(tauri::UserAttentionType::Informational));
        }
    }

    let dialog = app.dialog().message(message);
    #[cfg(target_os = "windows")]
    let (dialog, _owner) = windows::attach_owner(app, dialog);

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

#[cfg(target_os = "android")]
async fn confirm_overlay(app: &AppHandle, message: &str) -> Option<bool> {
    use tauri_plugin_android_overlay::AndroidOverlayExt;

    if !super::overlay_granted(app).await {
        return None;
    }
    match app
        .android_overlay()
        .confirm(message)
        .title(TITLE)
        .ok_label(ACCEPT)
        .cancel_label(DECLINE)
        .show()
        .await
    {
        Ok(accepted) => Some(accepted),
        Err(e) => {
            tracing::warn!("Could not show overlay, using native dialog: {e}");
            None
        }
    }
}

#[cfg(target_os = "windows")]
mod windows {
    use tauri::{AppHandle, Manager, Window, WindowBuilder, Wry};
    use tauri_plugin_dialog::MessageDialogBuilder;
    use tracing::warn;
    use uuid::Uuid;

    pub(super) struct DialogOwner(Window);

    pub(super) fn attach_owner(
        app: &AppHandle,
        dialog: MessageDialogBuilder<Wry>,
    ) -> (MessageDialogBuilder<Wry>, Option<DialogOwner>) {
        let owner = WindowBuilder::new(app, format!("nearby-dialog-{}", Uuid::new_v4()))
            .visible(false)
            .focused(false)
            .skip_taskbar(true)
            .always_on_top(true)
            .build();
        match owner {
            Ok(window) => (dialog.parent(&window), Some(DialogOwner(window))),
            Err(e) => {
                warn!("Could not create Nearby dialog owner, using main window: {e}");
                let dialog = match app.get_webview_window("main") {
                    Some(window) => dialog.parent(&window),
                    None => dialog,
                };
                (dialog, None)
            }
        }
    }

    impl Drop for DialogOwner {
        fn drop(&mut self) {
            if let Err(e) = self.0.destroy() {
                warn!("Could not destroy Nearby dialog owner: {e}");
            }
        }
    }
}
