use tauri::{
    Manager, Runtime,
    plugin::{Builder, TauriPlugin},
};

pub use models::*;

#[cfg(desktop)]
mod desktop;
#[cfg(mobile)]
mod mobile;

mod commands;
mod error;
mod models;

pub use error::{Error, Result};

#[cfg(desktop)]
use desktop::Ble;
#[cfg(mobile)]
use mobile::Ble;

/// Extensions to [`tauri::App`], [`tauri::AppHandle`] and [`tauri::Window`] to access the ble APIs.
pub trait BleExt<R: Runtime> {
    fn ble(&self) -> &Ble<R>;
}

impl<R: Runtime, T: Manager<R>> crate::BleExt<R> for T {
    fn ble(&self) -> &Ble<R> {
        self.state::<Ble<R>>().inner()
    }
}

/// Initializes the plugin.
pub fn init<R: Runtime>() -> TauriPlugin<R> {
    Builder::new("ble")
        .invoke_handler(tauri::generate_handler![commands::ping])
        .setup(|app, api| {
            #[cfg(mobile)]
            let ble = mobile::init(app, api)?;
            #[cfg(desktop)]
            let ble = desktop::init(app, api)?;
            app.manage(ble);
            Ok(())
        })
        .build()
}
