#![cfg(target_os = "android")]

use tauri::{
    Manager, Runtime,
    plugin::{Builder, TauriPlugin},
};

mod commands;
mod error;
mod mobile;
mod models;

use models::ConfirmRequest;

pub use error::{Error, Result};
pub use mobile::AndroidOverlay;
pub use tauri::plugin::PermissionState;

pub trait AndroidOverlayExt<R: Runtime> {
    fn android_overlay(&self) -> &AndroidOverlay<R>;
}

impl<R: Runtime, T: Manager<R>> AndroidOverlayExt<R> for T {
    fn android_overlay(&self) -> &AndroidOverlay<R> {
        self.state::<AndroidOverlay<R>>().inner()
    }
}

impl<R: Runtime> AndroidOverlay<R> {
    pub fn confirm(&self, message: impl Into<String>) -> ConfirmBuilder<R> {
        ConfirmBuilder {
            overlay: self.clone(),
            request: ConfirmRequest {
                message: message.into(),
                title: None,
                ok_label: None,
                cancel_label: None,
            },
        }
    }
}

pub fn init<R: Runtime>() -> TauriPlugin<R> {
    Builder::new("android-overlay")
        .invoke_handler(tauri::generate_handler![
            commands::check_permissions,
            commands::request_permissions,
            commands::confirm,
        ])
        .setup(|app, api| {
            app.manage(mobile::init(api)?);
            Ok(())
        })
        .build()
}

#[must_use = "call .show().await to display the dialog"]
pub struct ConfirmBuilder<R: Runtime> {
    overlay: AndroidOverlay<R>,
    request: ConfirmRequest,
}

impl<R: Runtime> ConfirmBuilder<R> {
    pub fn title(mut self, title: impl Into<String>) -> Self {
        self.request.title = Some(title.into());
        self
    }

    pub fn ok_label(mut self, label: impl Into<String>) -> Self {
        self.request.ok_label = Some(label.into());
        self
    }

    pub fn cancel_label(mut self, label: impl Into<String>) -> Self {
        self.request.cancel_label = Some(label.into());
        self
    }

    pub async fn show(self) -> Result<bool> {
        self.overlay.show_confirm(self.request).await
    }
}
