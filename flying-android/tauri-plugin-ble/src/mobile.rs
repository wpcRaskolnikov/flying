use crate::{
    AdapterState, Capabilities, ConnectionId, Error, GattProfile, PeripheralId, PeripheralOptions,
    Permissions, Result, ScanOptions, ScanResult,
    protocol::{self, B64},
    session::Sink,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use tauri::{
    Runtime,
    ipc::Channel,
    plugin::{PluginApi, PluginHandle, mobile::PluginInvokeError},
};

pub(crate) struct Backend<R: Runtime>(PluginHandle<R>);

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
enum Event {
    Discovered { epoch: u64, result: ScanResult },
    Adapter(AdapterState),
    Failed { epoch: u64, reason: String },
    Disconnected { id: u64, reason: String },
    Notified { id: u64, data: B64 },
    ClientConnected { epoch: u64, address: String },
    ClientDisconnected { epoch: u64, address: String },
    Inbound { epoch: u64, chunk: B64 },
    ResponseRead { epoch: u64, data: B64 },
}

impl Event {
    fn deliver(self, sink: &Sink) {
        match self {
            Self::Discovered { epoch, result } => sink.discovered_with(epoch, result, || {}),
            Self::Adapter(state) => sink.adapter(state),
            Self::Failed { epoch, reason } => sink.failed(epoch, reason),
            Self::Disconnected { id, reason } => sink.disconnected(ConnectionId(id), reason),
            Self::Notified { id, data } => sink.notified(ConnectionId(id), &data.0),
            Self::ClientConnected { epoch, address } => sink.client_connected(epoch, address),
            Self::ClientDisconnected { epoch, address } => {
                sink.client_disconnected(epoch, &address)
            }
            Self::Inbound { epoch, chunk } => sink.inbound(epoch, chunk.0),
            Self::ResponseRead { epoch, data } => sink.response_read(epoch, &data.0),
        }
    }
}

impl From<PluginInvokeError> for Error {
    fn from(error: PluginInvokeError) -> Self {
        if let PluginInvokeError::InvokeRejected(response) = &error {
            match response.code.as_deref() {
                Some("DISCONNECTED") => return Self::Disconnected,
                Some("UNSUPPORTED") => return Self::Unsupported,
                _ => {}
            }
        }
        Self::Backend(error.to_string())
    }
}

// Argument names match the fields of BleArgs in BlePlugin.kt.
macro_rules! commands {
    ($($method:ident($($arg:ident: $ty:ty),*) -> $ret:ty => $name:literal;)*) => {
        $(pub(crate) async fn $method(&self, $($arg: $ty),*) -> Result<$ret> {
            #[derive(Serialize)]
            struct Args { $($arg: $ty),* }
            Ok(self.0.run_mobile_plugin_async($name, Args { $($arg),* }).await?)
        })*
    };
}

impl<R: Runtime> Backend<R> {
    pub(crate) fn new(api: PluginApi<R, ()>, sink: Sink) -> Result<Self> {
        let handle = api.register_android_plugin("com.plugin.ble", "BlePlugin")?;
        // The Tauri registry outlives this plugin, so the listener must not own its state.
        let weak = Arc::downgrade(&sink);
        let events: Channel = Channel::new(move |body| {
            if let Some(sink) = weak.upgrade() {
                body.deserialize::<Event>()?.deliver(&sink);
            }
            Ok(())
        });
        // Bind before returning so even the first scan and adapter change have a listener.
        handle.run_mobile_plugin::<()>(
            "registerListener",
            json!({ "event": "ble", "handler": events }),
        )?;
        Ok(Self(handle))
    }

    commands! {
        check_permissions() -> Permissions => "checkPermissions";
        request_permissions() -> Permissions => "requestPermissions";
        capabilities() -> Capabilities => "capabilities";
        adapter_state() -> AdapterState => "adapterState";
        start_scan(epoch: u64, filter: ScanOptions) -> () => "startScan";
        stop_scan() -> () => "stopScan";
        start_peripheral(epoch: u64, options: PeripheralOptions) -> () => "startPeripheral";
        stop_peripheral() -> () => "stopPeripheral";
        connect(id: ConnectionId, peer: PeripheralId, options: GattProfile) -> usize => "connect";
        disconnect(id: ConnectionId) -> () => "disconnect";
        write(id: ConnectionId, chunks: protocol::Transfer) -> () => "write";
        read_raw(id: ConnectionId) -> B64 => "read";
        stage_raw(epoch: u64, session: u64, data: B64) -> () => "stage";
        cancel_io(id: ConnectionId) -> () => "cancelIo";
    }

    pub(crate) async fn read(&self, id: ConnectionId) -> Result<Vec<u8>> {
        Ok(self.read_raw(id).await?.0)
    }

    pub(crate) async fn stage(&self, epoch: u64, session: u64, data: Vec<u8>) -> Result<()> {
        self.stage_raw(epoch, session, B64(data)).await
    }

    pub(crate) async fn write_chunks(
        &self,
        id: ConnectionId,
        chunks: protocol::Transfer,
        cancelled: Arc<AtomicBool>,
    ) -> Result<()> {
        if cancelled.load(Ordering::Relaxed) {
            return Err(Error::Disconnected);
        }
        self.write(id, chunks).await
    }

    pub(crate) async fn shutdown(&self) {
        let _ = self
            .0
            .run_mobile_plugin_async::<()>("shutdown", json!({}))
            .await;
    }
}
