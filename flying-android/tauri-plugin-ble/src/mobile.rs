use crate::task::{ActiveTask, Context};
use crate::{
    Capabilities, GattProfile, PeripheralEvent, PeripheralOptions, PermissionState, Result,
    ScanResult,
};
use futures_util::future::BoxFuture;
use serde::{Deserialize, de::DeserializeOwned};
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

const PLUGIN_IDENTIFIER: &str = "com.plugin.ble";

#[derive(Deserialize)]
struct PermissionResponse {
    bluetooth: PermissionState,
}

type Streams = Mutex<HashMap<u64, Route>>;

struct Route {
    stream: Stream,
    ended: Option<oneshot::Sender<()>>,
}

enum Stream {
    Scan(mpsc::Sender<ScanResult>),
    Peripheral(mpsc::Sender<PeripheralEvent>),
    Connection(mpsc::Sender<Vec<u8>>),
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
enum Event {
    Discovered { id: u64, result: ScanResult },
    ScanStopped(u64),
    ClientConnected(u64),
    ClientDisconnected(u64),
    Subscribed(u64),
    Written { id: u64, data: Vec<u8> },
    PeripheralStopped(u64),
    Indicated { id: u64, data: Vec<u8> },
    Disconnected(u64),
}

impl Event {
    fn deliver(self, streams: &Streams) {
        let mut routes = streams.lock().unwrap();
        let id = match &self {
            Self::ScanStopped(id) | Self::PeripheralStopped(id) | Self::Disconnected(id) => {
                routes.remove(id);
                return;
            }
            Self::Discovered { id, .. }
            | Self::Indicated { id, .. }
            | Self::Written { id, .. }
            | Self::ClientConnected(id)
            | Self::ClientDisconnected(id)
            | Self::Subscribed(id) => *id,
        };
        let Some(route) = routes.get_mut(&id) else {
            return;
        };
        let failed = match (&route.stream, self) {
            (Stream::Scan(tx), Self::Discovered { result, .. }) => {
                // Scan updates are lossy; GATT writes and indications must stay ordered.
                let _ = tx.try_send(result);
                return;
            }
            (Stream::Connection(tx), Self::Indicated { data, .. }) => tx.try_send(data).is_err(),
            (Stream::Peripheral(tx), event) => {
                let event = match event {
                    Self::ClientConnected(_) => PeripheralEvent::Connected,
                    Self::ClientDisconnected(_) => PeripheralEvent::Disconnected,
                    Self::Subscribed(_) => PeripheralEvent::Subscribed,
                    Self::Written { data, .. } => PeripheralEvent::Write(data),
                    _ => return,
                };
                tx.try_send(event).is_err()
            }
            _ => return,
        };
        if failed {
            route.ended.take();
        }
    }
}

pub(crate) struct Backend<R: Runtime> {
    handle: PluginHandle<R>,
    streams: Arc<Streams>,
}

impl<R: Runtime> Clone for Backend<R> {
    fn clone(&self) -> Self {
        Self {
            handle: self.handle.clone(),
            streams: self.streams.clone(),
        }
    }
}

impl<R: Runtime> Backend<R> {
    pub(crate) fn new<C: DeserializeOwned>(api: PluginApi<R, C>) -> Result<Self> {
        let handle = api.register_android_plugin(PLUGIN_IDENTIFIER, "BlePlugin")?;
        let streams = Arc::new(Streams::default());
        let weak = Arc::downgrade(&streams);
        let events = Channel::<()>::new(move |body| {
            if let Some(streams) = weak.upgrade() {
                body.deserialize::<Event>()?.deliver(&streams);
            }
            Ok(())
        });
        handle.run_mobile_plugin::<()>(
            "registerListener",
            json!({ "event": "ble", "handler": events }),
        )?;
        Ok(Self { handle, streams })
    }

    pub(crate) async fn check_permissions(&self) -> Result<PermissionState> {
        self.handle
            .run_mobile_plugin_async::<PermissionResponse>("checkPermissions", ())
            .await
            .map(|r| r.bluetooth)
            .map_err(Into::into)
    }

    pub(crate) async fn request_permissions(&self) -> Result<PermissionState> {
        self.handle
            .run_mobile_plugin_async::<PermissionResponse>("requestPermissions", json!({}))
            .await
            .map(|r| r.bluetooth)
            .map_err(Into::into)
    }

    pub(crate) async fn capabilities(&self) -> Result<Capabilities> {
        self.handle
            .run_mobile_plugin_async("capabilities", ())
            .await
            .map_err(Into::into)
    }

    pub(crate) async fn scan(
        &self,
        ctx: Context,
        services: Vec<Uuid>,
        tx: mpsc::Sender<ScanResult>,
    ) -> Result<()> {
        self.execute(
            ctx,
            Stream::Scan(tx),
            json!({ "serviceUuids": services }),
            |()| ActiveTask::Scan,
        )
        .await
    }

    pub(crate) async fn start_peripheral(
        &self,
        ctx: Context,
        options: PeripheralOptions,
        tx: mpsc::Sender<PeripheralEvent>,
    ) -> Result<()> {
        let id = ctx.id();
        let args = json!({
            "serviceUuid": options.profile.service_uuid,
            "writeCharUuid": options.profile.write_char_uuid,
            "indicateCharUuid": options.profile.indicate_char_uuid,
            "companyId": options.manufacturer_data.as_ref().map(|(c, _)| *c),
            "manufacturerData": options.manufacturer_data.as_ref().map(|(_, d)| d),
        });
        self.execute(ctx, Stream::Peripheral(tx), args, |()| {
            ActiveTask::Peripheral(Arc::new(Peripheral(sender(
                self.handle.clone(),
                "indicate",
                id,
            ))))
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
        let id = ctx.id();
        let args = json!({
            "address": address,
            "serviceUuid": profile.service_uuid,
            "writeCharUuid": profile.write_char_uuid,
            "indicateCharUuid": profile.indicate_char_uuid,
        });
        self.execute(ctx, Stream::Connection(tx), args, |mtu| {
            ActiveTask::Connection {
                connection: Arc::new(Connection(sender(self.handle.clone(), "write", id))),
                mtu,
            }
        })
        .await
    }

    async fn execute<V: DeserializeOwned>(
        &self,
        ctx: Context,
        stream: Stream,
        mut args: serde_json::Value,
        build: impl FnOnce(V) -> ActiveTask,
    ) -> Result<()> {
        let id = ctx.id();
        args["id"] = json!(id);
        let (start, stop) = match &stream {
            Stream::Scan(_) => ("startScan", "stopScan"),
            Stream::Peripheral(_) => ("startPeripheral", "stopPeripheral"),
            Stream::Connection(_) => ("connect", "disconnect"),
        };
        let (ended, end) = oneshot::channel();
        self.streams.lock().unwrap().insert(
            id,
            Route {
                stream,
                ended: Some(ended),
            },
        );

        let cleanup = async {
            // A native stop event has already removed its route.
            let route = self.streams.lock().unwrap().remove(&id);
            if route.is_some() {
                self.handle
                    .run_mobile_plugin_async::<()>(stop, json!({ "id": id }))
                    .await?;
            }
            Ok(())
        };
        ctx.run(
            async {
                let value = self
                    .handle
                    .run_mobile_plugin_async::<V>(start, args)
                    .await?;
                ctx.ready(build(value))?;
                let _ = end.await;
                Ok(())
            },
            cleanup,
        )
        .await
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

fn sender(handle: PluginHandle<impl Runtime>, command: &'static str, id: u64) -> SendData {
    Box::new(move |data| {
        let handle = handle.clone();
        Box::pin(async move {
            handle
                .run_mobile_plugin_async(command, json!({ "id": id, "data": data }))
                .await
                .map_err(Into::into)
        })
    })
}
