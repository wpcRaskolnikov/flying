use tauri::{
  plugin::{Builder, TauriPlugin},
  Manager, Runtime,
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
use desktop::Wifi;
#[cfg(mobile)]
use mobile::Wifi;

/// Extensions to [`tauri::App`], [`tauri::AppHandle`] and [`tauri::Window`] to access the wifi APIs.
pub trait WifiExt<R: Runtime> {
  fn wifi(&self) -> &Wifi<R>;
}

impl<R: Runtime, T: Manager<R>> crate::WifiExt<R> for T {
  fn wifi(&self) -> &Wifi<R> {
    self.state::<Wifi<R>>().inner()
  }
}

/// Initializes the plugin.
pub fn init<R: Runtime>() -> TauriPlugin<R> {
  Builder::new("wifi")
    .invoke_handler(tauri::generate_handler![commands::ping])
    .setup(|app, api| {
      #[cfg(mobile)]
      let wifi = mobile::init(app, api)?;
      #[cfg(desktop)]
      let wifi = desktop::init(app, api)?;
      app.manage(wifi);
      Ok(())
    })
    .build()
}
