use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::json;
use std::{
    net::Ipv4Addr,
    num::NonZeroU64,
    os::fd::{AsFd, AsRawFd},
    sync::Arc,
};
use tauri::{
    Runtime,
    plugin::{PluginApi, PluginHandle},
};

use crate::{
    Capabilities, Context, Credentials, Error, PermissionState, Request, Result, SessionData,
};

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
struct ConnectArgs {
    id: String,
    #[serde(flatten)]
    credentials: Credentials,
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
            Request::Connect(credentials) => {
                let args = ConnectArgs {
                    id: id.to_string(),
                    credentials,
                };
                let connection = self.0.run_mobile_plugin_async("connect", args).await?;
                Ok(SessionData::Connection(Arc::new(connection)))
            }
            Request::Hotspot => {
                let credentials = self
                    .0
                    .run_mobile_plugin_async("hotspot", json!({ "id": id.to_string() }))
                    .await?;
                Ok(SessionData::Hotspot(credentials))
            }
        }
    }

    pub(crate) async fn run(&self, ctx: Context, request: Request) -> Result<()> {
        if ctx.is_cancelled() {
            return Err(Error::Cancelled);
        }

        let id = ctx.id();
        let result = async {
            let data = ctx
                .run_until_cancelled(self.start(id, request))
                .await
                .ok_or(Error::Cancelled)??;
            ctx.ready(data)?;
            let ended = self
                .0
                .run_mobile_plugin_async::<()>("waitForEnd", json!({ "id": id.to_string() }));
            match ctx.run_until_cancelled(ended).await {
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
