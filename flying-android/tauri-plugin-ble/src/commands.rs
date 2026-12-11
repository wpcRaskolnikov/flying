use tauri::{command, AppHandle, Runtime};

use crate::models::*;
use crate::{BleExt, Result};

#[command]
pub(crate) async fn check_permissions<R: Runtime>(app: AppHandle<R>) -> Result<PermissionStatus> {
    app.ble().check_permissions().await
}

#[command]
pub(crate) async fn request_permissions<R: Runtime>(app: AppHandle<R>) -> Result<PermissionStatus> {
    app.ble().request_permissions().await
}

#[command]
pub(crate) async fn start<R: Runtime>(app: AppHandle<R>, payload: LocalDeviceInfo) -> Result<()> {
    app.ble().start(payload).await
}

#[command]
pub(crate) async fn stop<R: Runtime>(app: AppHandle<R>) -> Result<()> {
    app.ble().stop().await
}

#[command]
pub(crate) async fn get_discovered_peers<R: Runtime>(app: AppHandle<R>) -> Result<Vec<BlePeer>> {
    app.ble().get_discovered_peers().await
}

#[command]
pub(crate) async fn send_signal<R: Runtime>(
    app: AppHandle<R>,
    payload: SendSignalRequest,
) -> Result<SignalResponse> {
    app.ble().send_signal(payload).await
}

#[command]
pub(crate) async fn disconnect_peer<R: Runtime>(
    app: AppHandle<R>,
    payload: DisconnectPeerRequest,
) -> Result<()> {
    app.ble().disconnect_peer(payload).await
}

#[command]
pub(crate) async fn reply_signal<R: Runtime>(
    app: AppHandle<R>,
    payload: ReplySignalRequest,
) -> Result<()> {
    app.ble().reply_signal(payload).await
}
