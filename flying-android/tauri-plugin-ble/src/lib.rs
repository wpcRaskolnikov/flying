//! BLE scanning, advertising and raw GATT writes/indications for Tauri.

mod error;
mod models;

#[cfg(desktop)]
#[path = "desktop.rs"]
mod platform;
#[cfg(target_os = "android")]
#[path = "mobile.rs"]
mod platform;
#[cfg(target_os = "ios")]
compile_error!("tauri-plugin-ble currently supports desktop and Android only");

pub use error::{Error, Result};
pub use models::{GattProfile, PeripheralEvent, PeripheralOptions, ScanResult};
pub use tauri::plugin::PermissionState;
pub use uuid::Uuid;

use serde::de::DeserializeOwned;
use tauri::{
    Manager, Runtime,
    plugin::{Builder, PluginApi, TauriPlugin},
};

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
        .build()
}

pub struct Ble<R: Runtime> {
    backend: platform::Backend<R>,
}

impl<R: Runtime> Ble<R> {
    fn new<C: DeserializeOwned>(api: PluginApi<R, C>) -> Result<Self> {
        Ok(Self {
            backend: platform::Backend::new(api)?,
        })
    }

    pub async fn check_permissions(&self) -> Result<PermissionState> {
        self.backend.check_permissions().await
    }

    pub async fn request_permissions(&self) -> Result<PermissionState> {
        self.backend.request_permissions().await
    }

    pub async fn is_enabled(&self) -> Result<bool> {
        self.backend.is_enabled().await
    }

    pub async fn start_scan(&self, service_uuids: &[Uuid]) -> Result<BleScan<R>> {
        self.backend
            .start_scan(service_uuids.to_vec())
            .await
            .map(BleScan)
    }

    pub async fn start_peripheral(&self, options: PeripheralOptions) -> Result<BlePeripheral<R>> {
        self.backend
            .start_peripheral(options)
            .await
            .map(BlePeripheral)
    }

    pub async fn connect(&self, address: &str, profile: GattProfile) -> Result<BleConnection<R>> {
        self.backend
            .connect(address.to_owned(), profile)
            .await
            .map(BleConnection)
    }
}

#[must_use = "dropping the scan stops discovery"]
pub struct BleScan<R: Runtime>(platform::Scan<R>);

impl<R: Runtime> BleScan<R> {
    pub async fn recv(&mut self) -> Option<ScanResult> {
        self.0.rx.recv().await
    }

    pub async fn stop(self) -> Result<()> {
        self.0.stop().await
    }
}

#[must_use = "dropping the peripheral stops the local GATT server"]
pub struct BlePeripheral<R: Runtime>(platform::Peripheral<R>);

impl<R: Runtime> BlePeripheral<R> {
    pub async fn recv(&mut self) -> Option<PeripheralEvent> {
        self.0.rx.recv().await
    }

    pub async fn indicate(&self, data: Vec<u8>) -> Result<()> {
        self.0.indicate(data).await
    }

    pub async fn stop(self) -> Result<()> {
        self.0.stop().await
    }
}

#[must_use = "dropping the connection initiates disconnect"]
pub struct BleConnection<R: Runtime>(platform::Connection<R>);

impl<R: Runtime> BleConnection<R> {
    pub fn writable_bytes(&self) -> usize {
        self.0.writable_bytes
    }

    pub async fn write(&self, data: Vec<u8>) -> Result<()> {
        self.0.write(data).await
    }

    pub async fn recv(&mut self) -> Option<Vec<u8>> {
        self.0.rx.recv().await
    }

    pub async fn disconnect(self) -> Result<()> {
        self.0.disconnect().await
    }
}
