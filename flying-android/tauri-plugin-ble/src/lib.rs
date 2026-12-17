#![doc = include_str!("../README.md")]
mod connection;
#[cfg(desktop)]
mod desktop;
mod error;
#[cfg(target_os = "android")]
mod mobile;
mod models;
mod protocol;
mod session;
#[cfg(target_os = "ios")]
compile_error!("tauri-plugin-ble currently supports desktop and Android only");

pub use connection::BleConnection;
pub use error::{Error, Result};
use models::ConnectionId;
pub use models::{
    AdapterState, Capabilities, GattProfile, InboundEvent, ManufacturerData, PeripheralId,
    PeripheralOptions, Permissions, RequestId, ScanOptions, ScanResult,
};
pub use session::{BlePeripheral, BleScan};
pub use tauri::plugin::PermissionState;
pub use uuid::Uuid;

#[cfg(desktop)]
use desktop::Backend;
#[cfg(target_os = "android")]
use mobile::Backend;
use session::Sink;
use std::sync::Arc;
use tauri::{
    Manager, RunEvent, Runtime,
    async_runtime::spawn,
    plugin::{Builder, TauriPlugin},
};
use tokio::sync::Mutex;

pub trait BleExt<R: Runtime> {
    fn ble(&self) -> &Ble<R>;
}
impl<R: Runtime, T: Manager<R>> BleExt<R> for T {
    fn ble(&self) -> &Ble<R> {
        self.state::<Ble<R>>().inner()
    }
}

pub fn init<R: Runtime>() -> TauriPlugin<R> {
    Builder::new("ble")
        .setup(|app, api| {
            let sink = Sink::default();
            let backend = Backend::new(api, sink.clone())?;
            app.manage(Ble::new(sink, backend));
            Ok(())
        })
        .on_event(|app, event| {
            if matches!(event, RunEvent::Exit) {
                app.ble().shutdown();
            }
        })
        .on_drop(|app| {
            if let Some(ble) = app.try_state::<Ble<R>>() {
                ble.shutdown();
            }
        })
        .build()
}

pub struct Ble<R: Runtime> {
    sink: Sink,
    backend: Arc<Backend<R>>,
    permissions: Mutex<()>,
}

impl<R: Runtime> Ble<R> {
    fn new(sink: Sink, backend: Backend<R>) -> Self {
        Self {
            sink,
            backend: Arc::new(backend),
            permissions: Mutex::new(()),
        }
    }

    pub async fn check_permissions(&self) -> Result<Permissions> {
        self.backend.check_permissions().await
    }
    pub async fn request_permissions(&self) -> Result<Permissions> {
        let _dialog = self.permissions.try_lock().map_err(|_| Error::Busy)?;
        self.backend.request_permissions().await
    }
    pub async fn capabilities(&self) -> Result<Capabilities> {
        self.backend.capabilities().await
    }
    pub async fn adapter_state(&self) -> Result<AdapterState> {
        let state = self.backend.adapter_state().await?;
        self.sink.adapter(state);
        Ok(state)
    }

    fn shutdown(&self) {
        let Some(links) = self.sink.shutdown() else {
            return;
        };
        let backend = self.backend.clone();
        let sink = self.sink.clone();
        spawn(async move {
            for link in links {
                let _ = link.closed().await;
            }
            let _exclusive = sink.workers.write().await;
            backend.shutdown().await;
        });
    }
}
