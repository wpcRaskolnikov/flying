use super::{BtpSession, NICKNAME_BYTES, profile};
use std::sync::Arc;
use tauri::AppHandle;
use tauri_plugin_ble::{BleExt, BlePeripheral, PeripheralOptions, PermissionState};
use tokio::sync::Mutex;

pub struct Advertiser {
    server: Arc<Mutex<BlePeripheral>>,
}

impl Advertiser {
    #[cfg(target_os = "android")]
    pub async fn request_permissions(app: &AppHandle) -> Result<bool, String> {
        let ble = app.ble();
        if ble.request_permissions().await.map_err(|e| e.to_string())? != PermissionState::Granted {
            return Err("Bluetooth permissions not granted".into());
        }

        let caps = ble.capabilities().await.map_err(|e| e.to_string())?;
        if !caps.has_adapter {
            return Err("No Bluetooth adapter detected".into());
        }
        if !caps.enabled {
            return ble.request_enable().await.map_err(|e| e.to_string());
        }
        Ok(true)
    }

    pub async fn check_available(app: &AppHandle) -> Result<(), String> {
        let ble = app.ble();
        if ble.check_permissions().await.map_err(|e| e.to_string())? != PermissionState::Granted {
            return Err("Bluetooth permissions not granted".into());
        }

        let caps = ble.capabilities().await.map_err(|e| e.to_string())?;
        if !caps.has_adapter {
            return Err("No Bluetooth adapter detected".into());
        }
        if !caps.enabled {
            return Err("Bluetooth is turned off".into());
        }
        Ok(())
    }

    pub async fn start(app: &AppHandle, device_name: &str) -> Result<Self, String> {
        Self::check_available(app).await?;
        let server = app
            .ble()
            .start_peripheral(Self::peripheral_options(device_name))
            .await
            .map_err(|e| e.to_string())?;
        Ok(Self {
            server: Arc::new(Mutex::new(server)),
        })
    }

    fn peripheral_options(device_name: &str) -> PeripheralOptions {
        debug_assert!(device_name.len() <= NICKNAME_BYTES);

        #[cfg(any(target_os = "linux", target_os = "macos"))]
        let local_name = {
            const LOCAL_NAME_BYTES: usize = 29;
            const SEPARATOR: &str = " - ";
            let mut name = device_name.to_owned();

            let host = hostname::get().unwrap_or_default();
            let host = host.to_string_lossy();
            let host = host.trim();
            if !host.is_empty() && !name.eq_ignore_ascii_case(host) {
                let end = host.floor_char_boundary(LOCAL_NAME_BYTES - name.len() - SEPARATOR.len());
                if end > 0 {
                    name.push_str(SEPARATOR);
                    name.push_str(&host[..end]);
                }
            }
            name
        };

        PeripheralOptions {
            #[cfg(any(target_os = "android", target_os = "windows"))]
            service_data: [(super::SERVICE, device_name.as_bytes().to_vec())].into(),
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            local_name: Some(local_name),
            ..PeripheralOptions::new(profile())
        }
    }

    pub async fn accept(&mut self) -> Result<Option<BtpSession>, String> {
        let server = Arc::clone(&self.server).lock_owned().await;
        BtpSession::accept(server).await
    }

    pub async fn stop(self) -> Result<(), String> {
        let server = Arc::try_unwrap(self.server)
            .map_err(|_| "BLE peripheral is still in use")?
            .into_inner();
        server.stop().await.map_err(|e| e.to_string())
    }
}
