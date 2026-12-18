mod error;
mod models;
mod task;

#[cfg(target_os = "ios")]
compile_error!("tauri-plugin-ble currently supports desktop and Android only");

pub use error::{Error, Result};
pub use models::{Capabilities, GattProfile, PeripheralEvent, PeripheralOptions, ScanResult};
pub use task::{Ble, BleConnection, BlePeripheral, BleScan};
pub use tauri::plugin::PermissionState;
pub use uuid::Uuid;

use tauri::{
    Manager, Runtime,
    plugin::{Builder, TauriPlugin},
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
        .on_event(|app, event| {
            if matches!(event, tauri::RunEvent::Exit) {
                app.ble().shutdown();
            }
        })
        .build()
}
