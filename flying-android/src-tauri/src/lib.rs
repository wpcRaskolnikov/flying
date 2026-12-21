mod collab_server;
mod discovery;
mod file_picker;
mod hotspot;
mod nearby;
#[cfg(target_os = "android")]
mod nearby_service;
mod receiver;
mod room_manager;
mod sender;
#[cfg(desktop)]
mod tray;
mod utils;

use std::sync::{Arc, Mutex as StdMutex};

#[derive(Default, Clone)]
pub struct SendState {
    pub abort_handle: Arc<StdMutex<Option<tokio::sync::oneshot::Sender<()>>>>,
}

#[derive(Default, Clone)]
pub struct ReceiveState {
    pub abort_handle: Arc<StdMutex<Option<tokio::sync::oneshot::Sender<()>>>>,
}

#[derive(Default)]
pub struct CollabServerState {
    pub room_manager: Arc<room_manager::RoomManager>,
    pub abort_handle: StdMutex<Option<tokio::sync::oneshot::Sender<()>>>,
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let builder = tauri::Builder::default();
    #[cfg(desktop)]
    let builder = builder
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            tray::show_main(app);
        }))
        .plugin(tauri_plugin_process::init())
        .plugin(tauri_plugin_updater::Builder::new().build());

    let builder = builder
        .plugin(tauri_plugin_os::init())
        .plugin(tauri_plugin_store::Builder::new().build())
        .plugin(tauri_plugin_clipboard_manager::init())
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_opener::init());

    #[cfg(target_os = "android")]
    let builder = builder
        .plugin(tauri_plugin_android_fs::init())
        .plugin(tauri_plugin_android_overlay::init())
        .plugin(nearby_service::init());

    builder
        .manage(nearby::ScanVisibility::default())
        .plugin(tauri_plugin_ble::init())
        .plugin(tauri_plugin_wifi::init())
        .setup(|app| {
            #[cfg(desktop)]
            if let Err(error) = tray::setup_tray(app) {
                tracing::warn!("Tray unavailable, keeping normal close behavior: {error}");
            }
            nearby::setup(app.handle());
            Ok(())
        })
        .manage(SendState::default())
        .manage(ReceiveState::default())
        .manage(CollabServerState::default())
        .invoke_handler(tauri::generate_handler![
            discovery::discover_hosts,
            file_picker::pick_file,
            file_picker::pick_folder,
            sender::send_file,
            sender::cancel_send,
            receiver::receive_file,
            receiver::cancel_receive,
            utils::generate_password,
            utils::get_default_folder,
            collab_server::start_collab_server,
            collab_server::stop_collab_server,
            nearby::nearby_get_state,
            nearby::nearby_start,
            nearby::nearby_stop,
            nearby::update_nearby_config,
            nearby::nearby_send_to_peer,
            nearby::nearby_open_overlay_settings,
            nearby::nearby_open_background_settings,
            nearby::respond_incoming_transfer,
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
