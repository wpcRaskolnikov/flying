use tauri::{AppHandle, Runtime, command};

use crate::{AndroidOverlayExt, PermissionState, Result, models::ConfirmRequest};

#[command]
pub(crate) async fn check_permissions<R: Runtime>(app: AppHandle<R>) -> Result<PermissionState> {
    app.android_overlay().check_permissions().await
}

#[command]
pub(crate) async fn request_permissions<R: Runtime>(app: AppHandle<R>) -> Result<PermissionState> {
    app.android_overlay().request_permissions().await
}

#[command]
pub(crate) async fn confirm<R: Runtime>(
    app: AppHandle<R>,
    options: ConfirmRequest,
) -> Result<bool> {
    app.android_overlay().show_confirm(options).await
}
