use tauri::{
    plugin::{Builder, TauriPlugin},
    Manager, Runtime,
};

pub use models::*;
pub use protocol::{
    chunk_bytes, decode_complete_frame, decode_manufacturer_data, encode_frame,
    encode_manufacturer_data, fallback_device_id_from_address, FrameAssembler,
    DEFAULT_NOTIFY_CHUNK_SIZE, FLYING_COMPANY_ID, FLYING_RESPONSE_CHAR_UUID, FLYING_SERVICE_UUID,
    FLYING_SIGNAL_CHAR_UUID, PROTOCOL_VERSION,
};

#[cfg(desktop)]
mod desktop;
#[cfg(mobile)]
mod mobile;

mod commands;
mod error;
mod models;
mod protocol;

pub use error::{Error, Result};

#[cfg(desktop)]
use desktop::Ble;
#[cfg(mobile)]
use mobile::Ble;

/// Extensions to [`tauri::App`], [`tauri::AppHandle`] and [`tauri::Window`] to access the BLE APIs.
pub trait BleExt<R: Runtime> {
    fn ble(&self) -> &Ble<R>;
}

impl<R: Runtime, T: Manager<R>> crate::BleExt<R> for T {
    fn ble(&self) -> &Ble<R> {
        self.state::<Ble<R>>().inner()
    }
}

/// Initializes the BLE plugin.
pub fn init<R: Runtime>() -> TauriPlugin<R> {
    Builder::new("ble")
        .invoke_handler(tauri::generate_handler![
            commands::check_permissions,
            commands::request_permissions,
            commands::start,
            commands::stop,
            commands::get_discovered_peers,
            commands::send_signal,
            commands::disconnect_peer,
            commands::reply_signal,
        ])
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
