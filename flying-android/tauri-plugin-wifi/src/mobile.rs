use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::json;
use std::{
    net::Ipv4Addr,
    num::NonZeroU64,
    os::fd::{AsFd, AsRawFd},
};
use tauri::{
    Runtime,
    plugin::{PluginApi, PluginHandle},
};

use crate::{Capabilities, Context, Error, PermissionState, Request, Result, SessionData};

const PLUGIN_IDENTIFIER: &str = "com.plugin.wifi";

pub(crate) fn init<R: Runtime, C: DeserializeOwned>(
    api: PluginApi<R, C>,
) -> Result<AndroidWifi<R>> {
    api.register_android_plugin(PLUGIN_IDENTIFIER, "WifiPlugin")
        .map(AndroidWifi)
        .map_err(Into::into)
}

pub(crate) struct AndroidWifi<R: Runtime>(PluginHandle<R>);

impl<R: Runtime> Clone for AndroidWifi<R> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

#[derive(Deserialize)]
struct PermissionResponse {
    nearby: PermissionState,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ConnectArgs {
    id: String,
    ssid: String,
    password: String,
}

#[derive(Deserialize)]
struct HotspotResponse {
    ssid: String,
    password: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Connection {
    network_handle: NonZeroU64,
}

impl Connection {
    pub(crate) fn bind_socket(&self, socket: &impl AsFd) -> Result<()> {
        #[link(name = "android")]
        unsafe extern "C" {
            fn android_setsocknetwork(network: u64, fd: i32) -> i32;
        }
        let fd = socket.as_fd();
        // SAFETY: The borrowed fd remains valid during the call.
        if unsafe { android_setsocknetwork(self.network_handle.get(), fd.as_raw_fd()) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(())
    }
}

impl<R: Runtime> AndroidWifi<R> {
    pub(crate) async fn capabilities(&self) -> Result<Capabilities> {
        self.0
            .run_mobile_plugin_async("capabilities", ())
            .await
            .map_err(Into::into)
    }

    pub(crate) async fn check_permissions(&self) -> Result<PermissionState> {
        self.0
            .run_mobile_plugin_async::<PermissionResponse>("checkPermissions", ())
            .await
            .map(|r| r.nearby)
            .map_err(Into::into)
    }

    pub(crate) async fn request_permissions(&self) -> Result<PermissionState> {
        self.0
            .run_mobile_plugin_async::<PermissionResponse>("requestPermissions", json!({}))
            .await
            .map(|r| r.nearby)
            .map_err(Into::into)
    }

    pub(crate) async fn gateway_ip(&self, id: u64) -> Result<Option<Ipv4Addr>> {
        self.0
            .run_mobile_plugin_async("gatewayIp", json!({ "id": id.to_string() }))
            .await
            .map_err(Into::into)
    }

    async fn start(&self, id: u64, request: Request) -> Result<SessionData> {
        match request {
            // A specifier is scoped to the request, not the process default network.
            Request::Connect { ssid, password } => {
                let args = ConnectArgs {
                    id: id.to_string(),
                    ssid,
                    password,
                };
                let connection = self.0.run_mobile_plugin_async("connect", args).await?;
                Ok(SessionData::connection(connection))
            }
            Request::Hotspot { .. } => {
                let HotspotResponse { ssid, password } = self
                    .0
                    .run_mobile_plugin_async("hotspot", json!({ "id": id.to_string() }))
                    .await?;
                Ok(SessionData::Hotspot { ssid, password })
            }
        }
    }

    pub(crate) async fn run(&self, ctx: Context, request: Request) -> Result<()> {
        if ctx.stopped() {
            return Err(Error::Cancelled);
        }

        let permission = ctx
            .until_stopped(self.check_permissions())
            .await
            .ok_or(Error::Cancelled)??;
        if permission != PermissionState::Granted {
            return Err(Error::PermissionDenied);
        }

        let id = ctx.id;
        let result = async {
            let data = ctx
                .until_stopped(self.start(id, request))
                .await
                .ok_or(Error::Cancelled)??;
            ctx.ready(data)?;
            let ended = self
                .0
                .run_mobile_plugin_async::<()>("waitForEnd", json!({ "id": id.to_string() }));
            match ctx.until_stopped(ended).await {
                None => Ok(()),
                Some(Ok(())) => Err(Error::Lost),
                Some(Err(error)) => Err(error.into()),
            }
        }
        .await;

        // Dropping the invoke future does not cancel the native operation.
        // closeSession must release resources and settle pending invokes.
        let closed = self
            .0
            .run_mobile_plugin_async::<()>("closeSession", json!({ "id": id.to_string() }))
            .await
            .map_err(Into::into);
        result.and(closed)
    }
}
