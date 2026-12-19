use serde::de::DeserializeOwned;
use tauri::{
    Runtime,
    plugin::{PluginApi, PluginHandle},
};

use crate::{PermissionState, Result, models::ConfirmRequest};

const PLUGIN_IDENTIFIER: &str = "com.plugin.android_overlay";

pub(crate) fn init<R: Runtime, C: DeserializeOwned>(
    api: PluginApi<R, C>,
) -> Result<AndroidOverlay<R>> {
    api.register_android_plugin(PLUGIN_IDENTIFIER, "OverlayPlugin")
        .map(AndroidOverlay)
        .map_err(Into::into)
}

pub struct AndroidOverlay<R: Runtime>(PluginHandle<R>);

impl<R: Runtime> Clone for AndroidOverlay<R> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<R: Runtime> AndroidOverlay<R> {
    pub async fn check_permissions(&self) -> Result<PermissionState> {
        self.0
            .run_mobile_plugin_async("checkPermissions", ())
            .await
            .map_err(Into::into)
    }

    /// Requests overlay permission through Android's system settings
    /// and returns the resulting permission state.
    pub async fn request_permissions(&self) -> Result<PermissionState> {
        self.0
            .run_mobile_plugin_async("requestPermissions", ())
            .await
            .map_err(Into::into)
    }

    pub(crate) async fn show_confirm(&self, request: ConfirmRequest) -> Result<bool> {
        self.0
            .run_mobile_plugin_async("confirm", request)
            .await
            .map_err(Into::into)
    }
}
