use crate::{
    Capabilities, GattProfile, PeripheralEvent, PeripheralOptions, PermissionState, Result,
    ScanResult, TaskData, task::Context,
};
use futures_util::{TryFutureExt, future::BoxFuture};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::json;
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

type Routes = Mutex<HashMap<u64, (EventSink, oneshot::Sender<()>)>>;

#[derive(Deserialize)]
struct PermissionResponse {
    bluetooth: PermissionState,
}

#[derive(Deserialize)]
struct Event {
    id: u64,
    event: Payload,
}

impl Event {
    fn deliver(self, routes: &Routes) {
        let mut routes = routes.lock().unwrap();
        let Some((sink, _)) = routes.get(&self.id) else {
            return;
        };

        let stop = match (sink, self.event) {
            (_, Payload::Stopped) => true,
            (EventSink::Scan(tx), Payload::Scan(result)) => {
                let _ = tx.try_send(result);
                false
            }
            (EventSink::Peripheral(tx), Payload::Peripheral(event)) => tx.try_send(event).is_err(),
            (EventSink::Connection(tx), Payload::Indication(data)) => tx.try_send(data).is_err(),
            _ => return,
        };
        if stop {
            routes.remove(&self.id);
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
enum Payload {
    Scan(ScanResult),
    Peripheral(PeripheralEvent),
    Indication(Vec<u8>),
    Stopped,
}

enum EventSink {
    Scan(mpsc::Sender<ScanResult>),
    Peripheral(mpsc::Sender<PeripheralEvent>),
    Connection(mpsc::Sender<Vec<u8>>),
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

    async fn invoke<T: DeserializeOwned>(&self, command: &str, args: impl Serialize) -> Result<T> {
        self.handle
            .run_mobile_plugin_async(command, args)
            .await
            .map_err(Into::into)
    }

    pub(crate) async fn check_permissions(&self) -> Result<PermissionState> {
        self.invoke::<PermissionResponse>("checkPermissions", ())
            .map_ok(|response| response.bluetooth)
            .await
    }

    pub(crate) async fn request_permissions(&self) -> Result<PermissionState> {
        self.invoke::<PermissionResponse>("requestPermissions", json!({}))
            .map_ok(|response| response.bluetooth)
            .await
    }

    pub(crate) async fn capabilities(&self) -> Result<Capabilities> {
        self.invoke("capabilities", ()).await
    }

    pub(crate) async fn request_enable(&self) -> Result<bool> {
        self.invoke("requestEnable", ()).await
    }

    pub(crate) async fn scan(
        &self,
        ctx: Context,
        services: Vec<Uuid>,
        tx: mpsc::Sender<ScanResult>,
    ) -> Result<()> {
        let args = json!({ "id": ctx.id(), "serviceUuids": services });
        let start = self.invoke("startScan", args).map_ok(|()| TaskData::Scan);
        self.run(ctx, EventSink::Scan(tx), start).await
    }

    pub(crate) async fn start_peripheral(
        &self,
        ctx: Context,
        options: PeripheralOptions,
        tx: mpsc::Sender<PeripheralEvent>,
    ) -> Result<()> {
        let id = ctx.id();
        let mut args = json!(options.profile);
        args["id"] = json!(id);
        args["serviceData"] = json!(options.service_data);

        let peripheral = Peripheral(self.sender(id));
        let start = self
            .invoke("startPeripheral", args)
            .map_ok(|()| TaskData::Peripheral(Arc::new(peripheral)));
        self.run(ctx, EventSink::Peripheral(tx), start).await
    }

    pub(crate) async fn connect(
        &self,
        ctx: Context,
        address: String,
        profile: GattProfile,
        tx: mpsc::Sender<Vec<u8>>,
    ) -> Result<()> {
        let id = ctx.id();
        let mut args = json!(profile);
        args["id"] = json!(id);
        args["address"] = json!(address);

        let connection = Arc::new(Connection(self.sender(id)));
        let start = self
            .invoke("connect", args)
            .map_ok(|mtu| TaskData::Connection { connection, mtu });
        self.run(ctx, EventSink::Connection(tx), start).await
    }

    async fn run(
        &self,
        ctx: Context,
        sink: EventSink,
        start: impl Future<Output = Result<TaskData>>,
    ) -> Result<()> {
        let id = ctx.id();
        let (ended, end) = oneshot::channel();
        self.routes.lock().unwrap().insert(id, (sink, ended));
        ctx.run(
            async {
                ctx.ready(start.await?)?;
                let _ = end.await;
                Ok(())
            },
            async {
                self.routes.lock().unwrap().remove(&id);
                self.invoke("stop", json!({ "id": id })).await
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
