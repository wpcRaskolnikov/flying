use crate::{
    Error, GattProfile, PeripheralEvent, PeripheralOptions, PermissionState, Result, ScanResult,
    models::clamp_mtu,
};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::json;
use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};
use tauri::{
    Runtime,
    async_runtime::spawn,
    ipc::Channel,
    plugin::{PluginApi, PluginHandle},
};
use tokio::sync::mpsc;
use uuid::Uuid;

const PLUGIN_IDENTIFIER: &str = "com.plugin.ble";
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Deserialize)]
struct PermissionResponse {
    bluetooth: PermissionState,
}

#[derive(Default)]
struct Streams {
    scan: Mutex<Option<(u64, mpsc::Sender<ScanResult>)>>,
    peripheral: Mutex<Option<(u64, mpsc::Sender<PeripheralEvent>)>>,
    connections: Mutex<HashMap<u64, mpsc::Sender<Vec<u8>>>>,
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
        match self {
            Self::Discovered { id, result } => {
                if let Some((active, tx)) = streams.scan.lock().unwrap().as_ref()
                    && *active == id
                {
                    let _ = tx.try_send(result);
                }
            }
            Self::ScanStopped(id) => {
                streams.scan.lock().unwrap().take_if(|(a, _)| *a == id);
            }
            Self::ClientConnected(id) => Self::peripheral(streams, id, PeripheralEvent::Connected),
            Self::ClientDisconnected(id) => {
                Self::peripheral(streams, id, PeripheralEvent::Disconnected)
            }
            Self::Subscribed(id) => Self::peripheral(streams, id, PeripheralEvent::Subscribed),
            Self::Written { id, data } => {
                Self::peripheral(streams, id, PeripheralEvent::Write(data))
            }
            Self::PeripheralStopped(id) => {
                streams
                    .peripheral
                    .lock()
                    .unwrap()
                    .take_if(|(a, _)| *a == id);
            }
            Self::Indicated { id, data } => {
                let mut map = streams.connections.lock().unwrap();
                if map.get(&id).is_some_and(|tx| tx.try_send(data).is_err()) {
                    map.remove(&id);
                }
            }
            Self::Disconnected(id) => {
                streams.connections.lock().unwrap().remove(&id);
            }
        }
    }

    fn peripheral(streams: &Streams, id: u64, event: PeripheralEvent) {
        let mut slot = streams.peripheral.lock().unwrap();
        if slot
            .as_ref()
            .is_some_and(|(a, tx)| *a == id && tx.try_send(event).is_err())
        {
            *slot = None;
        }
    }
}

struct Lease<R: Runtime> {
    id: u64,
    stop_cmd: &'static str,
    handle: Option<PluginHandle<R>>,
    streams: Arc<Streams>,
}

impl<R: Runtime> Lease<R> {
    fn new(stop_cmd: &'static str, backend: &Backend<R>) -> Self {
        Self {
            id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
            stop_cmd,
            handle: Some(backend.handle.clone()),
            streams: backend.streams.clone(),
        }
    }

    fn clear_stream(&self) {
        match self.stop_cmd {
            "stopScan" => {
                self.streams
                    .scan
                    .lock()
                    .unwrap()
                    .take_if(|(a, _)| *a == self.id);
            }
            "stopPeripheral" => {
                self.streams
                    .peripheral
                    .lock()
                    .unwrap()
                    .take_if(|(a, _)| *a == self.id);
            }
            _ => {
                self.streams.connections.lock().unwrap().remove(&self.id);
            }
        }
    }

    async fn close(mut self) -> Result<()> {
        self.clear_stream();
        let Some(handle) = self.handle.take() else {
            return Ok(());
        };
        handle
            .run_mobile_plugin_async(self.stop_cmd, json!({ "id": self.id }))
            .await
            .map_err(Into::into)
    }
}

impl<R: Runtime> Drop for Lease<R> {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            self.clear_stream();
            let (cmd, id) = (self.stop_cmd, self.id);
            spawn(async move {
                let _ = handle
                    .run_mobile_plugin_async::<()>(cmd, json!({ "id": id }))
                    .await;
            });
        }
    }
}

pub(crate) struct Backend<R: Runtime> {
    handle: PluginHandle<R>,
    streams: Arc<Streams>,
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

    pub(crate) async fn is_enabled(&self) -> Result<bool> {
        self.handle
            .run_mobile_plugin_async("isEnabled", ())
            .await
            .map_err(Into::into)
    }

    pub(crate) async fn start_scan(&self, services: Vec<Uuid>) -> Result<Scan<R>> {
        let lease = Lease::new("stopScan", self);
        let (tx, rx) = mpsc::channel(128);
        {
            let mut slot = self.streams.scan.lock().unwrap();
            if slot.is_some() {
                return Err(Error::Busy);
            }
            *slot = Some((lease.id, tx));
        }
        self.handle
            .run_mobile_plugin_async::<()>(
                "startScan",
                json!({ "id": lease.id, "serviceUuids": services }),
            )
            .await?;
        Ok(Scan { lease, rx })
    }

    pub(crate) async fn start_peripheral(
        &self,
        options: PeripheralOptions,
    ) -> Result<Peripheral<R>> {
        let lease = Lease::new("stopPeripheral", self);
        let (tx, rx) = mpsc::channel(64);
        {
            let mut slot = self.streams.peripheral.lock().unwrap();
            if slot.is_some() {
                return Err(Error::Busy);
            }
            *slot = Some((lease.id, tx));
        }
        self.handle
            .run_mobile_plugin_async::<()>(
                "startPeripheral",
                json!({
                    "id": lease.id,
                    "serviceUuid": options.profile.service_uuid,
                    "requestCharUuid": options.profile.request_char_uuid,
                    "responseCharUuid": options.profile.response_char_uuid,
                    "companyId": options.manufacturer_data.as_ref().map(|(c, _)| *c),
                    "manufacturerData": options.manufacturer_data.as_ref().map(|(_, d)| d),
                }),
            )
            .await?;
        Ok(Peripheral { lease, rx })
    }

    pub(crate) async fn connect(
        &self,
        address: String,
        profile: GattProfile,
    ) -> Result<Connection<R>> {
        let lease = Lease::new("disconnect", self);
        let (tx, rx) = mpsc::channel(128);
        self.streams
            .connections
            .lock()
            .unwrap()
            .insert(lease.id, tx);
        let mtu = self
            .handle
            .run_mobile_plugin_async(
                "connect",
                json!({
                    "id": lease.id,
                    "address": address,
                    "serviceUuid": profile.service_uuid,
                    "requestCharUuid": profile.request_char_uuid,
                    "responseCharUuid": profile.response_char_uuid,
                }),
            )
            .await?;
        Ok(Connection {
            writable_bytes: clamp_mtu(mtu),
            lease,
            rx,
        })
    }
}

pub(crate) struct Scan<R: Runtime> {
    pub(crate) rx: mpsc::Receiver<ScanResult>,
    lease: Lease<R>,
}

impl<R: Runtime> Scan<R> {
    pub(crate) async fn stop(self) -> Result<()> {
        self.lease.close().await
    }
}

pub(crate) struct Peripheral<R: Runtime> {
    pub(crate) rx: mpsc::Receiver<PeripheralEvent>,
    lease: Lease<R>,
}

impl<R: Runtime> Peripheral<R> {
    pub(crate) async fn indicate(&self, data: Vec<u8>) -> Result<()> {
        self.lease
            .handle
            .as_ref()
            .ok_or(Error::Disconnected)?
            .run_mobile_plugin_async("indicate", json!({ "id": self.lease.id, "data": data }))
            .await
            .map_err(Into::into)
    }

    pub(crate) async fn stop(self) -> Result<()> {
        self.lease.close().await
    }
}

pub(crate) struct Connection<R: Runtime> {
    pub(crate) writable_bytes: usize,
    pub(crate) rx: mpsc::Receiver<Vec<u8>>,
    lease: Lease<R>,
}

impl<R: Runtime> Connection<R> {
    pub(crate) async fn write(&self, data: Vec<u8>) -> Result<()> {
        self.lease
            .handle
            .as_ref()
            .ok_or(Error::Disconnected)?
            .run_mobile_plugin_async("write", json!({ "id": self.lease.id, "data": data }))
            .await
            .map_err(Into::into)
    }

    pub(crate) async fn disconnect(self) -> Result<()> {
        self.lease.close().await
    }
}
