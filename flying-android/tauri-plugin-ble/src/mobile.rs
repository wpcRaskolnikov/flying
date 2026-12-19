use crate::{
    Capabilities, GattProfile, PeripheralEvent, PeripheralOptions, PermissionState, Result,
    ScanResult, TaskData, task::Context,
};
use futures_util::future::BoxFuture;
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};
use tauri::{
    Runtime,
    ipc::Channel,
    plugin::{PluginApi, PluginHandle},
};
use tokio::sync::{mpsc, oneshot};
use uuid::Uuid;

#[derive(Deserialize)]
struct PermissionResponse {
    bluetooth: PermissionState,
}

#[derive(Deserialize)]
struct Event {
    id: u64,
    event: Payload,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
enum Payload {
    Scan(ScanResult),
    Peripheral(PeripheralEvent),
    Indication(Vec<u8>),
    Stopped,
}

enum Stream {
    Scan(mpsc::Sender<ScanResult>),
    Peripheral(mpsc::Sender<PeripheralEvent>),
    Connection(mpsc::Sender<Vec<u8>>),
}

type Routes = Mutex<HashMap<u64, (Stream, oneshot::Sender<()>)>>;

impl Event {
    fn deliver(self, routes: &Routes) {
        let mut routes = routes.lock().unwrap();
        let Some((stream, _)) = routes.get(&self.id) else {
            return;
        };
        // Scan updates may be dropped. A gap in GATT data ends the session instead.
        let stop = match (stream, self.event) {
            (_, Payload::Stopped) => true,
            (Stream::Scan(tx), Payload::Scan(result)) => {
                let _ = tx.try_send(result);
                false
            }
            (Stream::Peripheral(tx), Payload::Peripheral(event)) => tx.try_send(event).is_err(),
            (Stream::Connection(tx), Payload::Indication(data)) => tx.try_send(data).is_err(),
            _ => return,
        };
        if stop {
            routes.remove(&self.id);
        }
    }
}

pub(crate) struct Backend<R: Runtime> {
    handle: PluginHandle<R>,
    routes: Arc<Routes>,
}

impl<R: Runtime> Clone for Backend<R> {
    fn clone(&self) -> Self {
        Self {
            handle: self.handle.clone(),
            routes: self.routes.clone(),
        }
    }
}

impl<R: Runtime> Backend<R> {
    pub(crate) fn new<C: DeserializeOwned>(api: PluginApi<R, C>) -> Result<Self> {
        let handle = api.register_android_plugin("com.plugin.ble", "BlePlugin")?;
        let routes = Arc::new(Routes::default());
        let weak = Arc::downgrade(&routes);
        let events = Channel::<()>::new(move |body| {
            if let Some(routes) = weak.upgrade() {
                body.deserialize::<Event>()?.deliver(&routes);
            }
            Ok(())
        });
        handle.run_mobile_plugin::<()>(
            "registerListener",
            json!({ "event": "ble", "handler": events }),
        )?;
        Ok(Self { handle, routes })
    }

    async fn permissions(&self, command: &str, args: Value) -> Result<PermissionState> {
        let response: PermissionResponse =
            self.handle.run_mobile_plugin_async(command, args).await?;
        Ok(response.bluetooth)
    }

    pub(crate) async fn check_permissions(&self) -> Result<PermissionState> {
        self.permissions("checkPermissions", Value::Null).await
    }

    pub(crate) async fn request_permissions(&self) -> Result<PermissionState> {
        self.permissions("requestPermissions", json!({})).await
    }

    pub(crate) async fn capabilities(&self) -> Result<Capabilities> {
        Ok(self
            .handle
            .run_mobile_plugin_async("capabilities", ())
            .await?)
    }

    pub(crate) async fn scan(
        &self,
        ctx: Context,
        services: Vec<Uuid>,
        tx: mpsc::Sender<ScanResult>,
    ) -> Result<()> {
        let args = json!({ "serviceUuids": services });
        self.execute(ctx, Stream::Scan(tx), args, |()| TaskData::Scan)
            .await
    }

    pub(crate) async fn start_peripheral(
        &self,
        ctx: Context,
        options: PeripheralOptions,
        tx: mpsc::Sender<PeripheralEvent>,
    ) -> Result<()> {
        let mut args = json!(options.profile);
        args["serviceData"] = json!(options.service_data);
        let peripheral = Peripheral(self.sender(ctx.id()));
        self.execute(ctx, Stream::Peripheral(tx), args, |()| {
            TaskData::Peripheral(Arc::new(peripheral))
        })
        .await
    }

    pub(crate) async fn connect(
        &self,
        ctx: Context,
        address: String,
        profile: GattProfile,
        tx: mpsc::Sender<Vec<u8>>,
    ) -> Result<()> {
        let mut args = json!(profile);
        args["address"] = json!(address);
        let connection = Arc::new(Connection(self.sender(ctx.id())));
        self.execute(ctx, Stream::Connection(tx), args, |mtu| {
            TaskData::Connection { connection, mtu }
        })
        .await
    }

    async fn execute<V: DeserializeOwned>(
        &self,
        ctx: Context,
        stream: Stream,
        mut args: Value,
        build: impl FnOnce(V) -> TaskData,
    ) -> Result<()> {
        let id = ctx.id();
        args["id"] = json!(id);
        let start = match &stream {
            Stream::Scan(_) => "startScan",
            Stream::Peripheral(_) => "startPeripheral",
            Stream::Connection(_) => "connect",
        };
        let (ended, end) = oneshot::channel();
        self.routes.lock().unwrap().insert(id, (stream, ended));
        ctx.run(
            async {
                let value = self.handle.run_mobile_plugin_async(start, args).await?;
                ctx.ready(build(value))?;
                let _ = end.await;
                Ok(())
            },
            async {
                self.routes.lock().unwrap().remove(&id);
                self.handle
                    .run_mobile_plugin_async::<()>("stop", json!({ "id": id }))
                    .await?;
                Ok(())
            },
        )
        .await
    }

    fn sender(&self, id: u64) -> SendData {
        let handle = self.handle.clone();
        Box::new(move |data| {
            let handle = handle.clone();
            Box::pin(async move {
                Ok(handle
                    .run_mobile_plugin_async("sendData", json!({ "id": id, "data": data }))
                    .await?)
            })
        })
    }
}

type SendData = Box<dyn Fn(Vec<u8>) -> BoxFuture<'static, Result<()>> + Send + Sync>;

pub(crate) struct Peripheral(SendData);

impl Peripheral {
    pub(crate) async fn indicate(&self, data: Vec<u8>) -> Result<()> {
        (self.0)(data).await
    }
}

pub(crate) struct Connection(SendData);

impl Connection {
    pub(crate) async fn write(&self, data: Vec<u8>) -> Result<()> {
        (self.0)(data).await
    }
}
