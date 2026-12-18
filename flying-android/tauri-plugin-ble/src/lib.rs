mod error;
mod models;
mod task;

#[cfg(desktop)]
#[path = "desktop.rs"]
mod platform;

#[cfg(target_os = "android")]
#[path = "mobile.rs"]
mod platform;

pub use error::{Error, Result};
pub use models::{Capabilities, GattProfile, PeripheralEvent, PeripheralOptions, ScanResult};
pub(crate) use models::{TaskData, TaskKind};
pub use task::{BleConnection, BlePeripheral, BleScan};
pub use tauri::plugin::PermissionState;
pub use uuid::Uuid;

use serde::de::DeserializeOwned;
#[cfg(desktop)]
use std::marker::PhantomData;
use std::sync::Arc;
use task::TaskManager;
use tauri::{
    Manager, Runtime,
    plugin::{Builder, PluginApi, TauriPlugin},
};
use tokio::sync::mpsc;

const CHANNEL_CAPACITY: usize = 128;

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
            app.manage(Ble::new(api)?);
            Ok(())
        })
        .on_event(|app, event| {
            if matches!(event, tauri::RunEvent::Exit) {
                app.ble().tasks.shutdown();
            }
        })
        .build()
}

pub struct Ble<R: Runtime> {
    tasks: Arc<TaskManager>,
    #[cfg(target_os = "android")]
    backend: platform::Backend<R>,
    #[cfg(desktop)]
    backend: platform::Backend,
    #[cfg(desktop)]
    runtime: PhantomData<fn() -> R>,
}

impl<R: Runtime> Ble<R> {
    fn new<C: DeserializeOwned>(api: PluginApi<R, C>) -> Result<Self> {
        #[cfg(desktop)]
        let _ = api;

        Ok(Self {
            tasks: TaskManager::new(),
            #[cfg(target_os = "android")]
            backend: platform::Backend::new(api)?,
            #[cfg(desktop)]
            backend: platform::Backend::default(),
            #[cfg(desktop)]
            runtime: PhantomData,
        })
    }

    pub async fn check_permissions(&self) -> Result<PermissionState> {
        self.backend.check_permissions().await
    }

    pub async fn request_permissions(&self) -> Result<PermissionState> {
        self.backend.request_permissions().await
    }

    pub async fn capabilities(&self) -> Result<Capabilities> {
        self.backend.capabilities().await
    }

    pub async fn start_scan(&self, service_uuids: &[Uuid]) -> Result<BleScan> {
        let (tx, rx) = mpsc::channel(CHANNEL_CAPACITY);
        let backend = self.backend.clone();
        let services = service_uuids.to_vec();

        let (lease, startup_info) = self
            .tasks
            .start(TaskKind::Scan, move |ctx| async move {
                backend.scan(ctx, services, tx).await
            })
            .await?;
        let TaskData::Scan = startup_info else {
            return Err(Error::Platform("Unexpected scan response".into()));
        };
        Ok(BleScan { lease, rx })
    }

    pub async fn start_peripheral(&self, options: PeripheralOptions) -> Result<BlePeripheral> {
        let (tx, rx) = mpsc::channel(CHANNEL_CAPACITY);
        let backend = self.backend.clone();

        let (lease, startup_info) = self
            .tasks
            .start(TaskKind::Peripheral, move |ctx| async move {
                backend.start_peripheral(ctx, options, tx).await
            })
            .await?;
        let TaskData::Peripheral(_) = startup_info else {
            return Err(Error::Platform("Unexpected peripheral response".into()));
        };
        Ok(BlePeripheral { lease, rx })
    }

    pub async fn connect(&self, address: &str, profile: GattProfile) -> Result<BleConnection> {
        let (tx, rx) = mpsc::channel(CHANNEL_CAPACITY);
        let backend = self.backend.clone();
        let address = address.to_owned();
        let (lease, startup_info) = self
            .tasks
            .start(
                TaskKind::Connection(address.clone()),
                move |ctx| async move { backend.connect(ctx, address, profile, tx).await },
            )
            .await?;
        let TaskData::Connection { mtu, .. } = startup_info else {
            return Err(Error::Platform("Unexpected connection response".into()));
        };
        let writable_bytes = if (20..=514).contains(&mtu) {
            mtu.min(512)
        } else {
            20
        };
        Ok(BleConnection {
            lease,
            rx,
            writable_bytes,
        })
    }
}
