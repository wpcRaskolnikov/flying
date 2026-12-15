mod error;
mod models;
mod session;

#[cfg(target_os = "android")]
#[path = "mobile.rs"]
mod platform;
#[cfg(target_os = "linux")]
#[path = "linux.rs"]
mod platform;
#[cfg(target_os = "macos")]
#[path = "macos.rs"]
mod platform;
#[cfg(target_os = "windows")]
#[path = "windows.rs"]
mod platform;

use serde::de::DeserializeOwned;
use std::{sync::Arc, time::Duration};
pub use tauri::plugin::PermissionState;
use tauri::{
    AppHandle, Manager, Runtime,
    plugin::{Builder, PluginApi, TauriPlugin},
};

pub use error::{Error, Result};

pub use models::{Capabilities, ConnectOptions, HotspotOptions};
use models::{Credentials, Operation, Request, SessionData};

use session::{Context, SessionLease, SessionManager};
pub use session::{WifiConnection, WifiHotspot, WifiHotspot as HotspotSession};

pub trait WifiExt<R: Runtime> {
    fn wifi(&self) -> &Wifi<R>;
}

impl<R: Runtime, T: Manager<R>> WifiExt<R> for T {
    fn wifi(&self) -> &Wifi<R> {
        self.state::<Wifi<R>>().inner()
    }
}

pub fn init<R: Runtime>() -> TauriPlugin<R> {
    Builder::new("wifi")
        .setup(|app, api| {
            app.manage(Wifi::new(app, api)?);
            Ok(())
        })
        .on_event(|app, event| {
            if matches!(event, tauri::RunEvent::Exit) {
                app.wifi().sessions.release_all();
            }
        })
        .build()
}

pub struct Wifi<R: Runtime> {
    sessions: Arc<SessionManager>,
    #[cfg(target_os = "android")]
    android: platform::AndroidWifi<R>,
    #[cfg(target_os = "macos")]
    app: AppHandle<R>,
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    runtime: std::marker::PhantomData<fn() -> R>,
}

impl<R: Runtime> Wifi<R> {
    fn new<C: DeserializeOwned>(app: &AppHandle<R>, api: PluginApi<R, C>) -> Result<Self> {
        #[cfg(not(target_os = "macos"))]
        let _ = app;
        #[cfg(not(target_os = "android"))]
        let _ = api;

        Ok(Self {
            sessions: SessionManager::new(),
            #[cfg(target_os = "android")]
            android: platform::init(api)?,
            #[cfg(target_os = "macos")]
            app: app.clone(),
            #[cfg(any(target_os = "linux", target_os = "windows"))]
            runtime: std::marker::PhantomData,
        })
    }

    pub async fn check_permissions(&self) -> Result<PermissionState> {
        #[cfg(target_os = "android")]
        return self.android.check_permissions().await;
        #[cfg(target_os = "macos")]
        return platform::permissions(&self.app, false).await;
        #[cfg(any(target_os = "linux", target_os = "windows"))]
        Ok(PermissionState::Granted)
    }

    pub async fn request_permissions(&self) -> Result<PermissionState> {
        #[cfg(target_os = "android")]
        return self.android.request_permissions().await;
        #[cfg(target_os = "macos")]
        return platform::permissions(&self.app, true).await;
        #[cfg(any(target_os = "linux", target_os = "windows"))]
        self.check_permissions().await
    }

    pub async fn capabilities(&self) -> Result<Capabilities> {
        #[cfg(target_os = "android")]
        return self.android.capabilities().await;
        #[cfg(not(target_os = "android"))]
        platform::capabilities().await
    }

    async fn start(
        &self,
        timeout: Duration,
        request: Request,
    ) -> Result<(SessionLease, SessionData)> {
        let operation = match request {
            Request::Connect(_) => Operation::Connect,
            #[cfg(not(target_os = "macos"))]
            Request::Hotspot => Operation::Hotspot,
        };
        #[cfg(target_os = "android")]
        let android = self.android.clone();
        self.sessions
            .start(operation, timeout, move |ctx| async move {
                #[cfg(target_os = "android")]
                return android.run(ctx, request).await;
                #[cfg(not(target_os = "android"))]
                platform::run(ctx, request).await
            })
            .await
    }

    /// On desktop, cleanup attempts to restore the previous network.
    pub async fn connect(&self, options: ConnectOptions) -> Result<WifiConnection<R>> {
        let credentials = Credentials::new(options.ssid, options.password)?;
        let (lease, data) = self
            .start(options.timeout, Request::Connect(credentials))
            .await?;
        match data {
            SessionData::Connection(_) => Ok(WifiConnection {
                lease,
                #[cfg(target_os = "android")]
                android: self.android.clone(),
                #[cfg(not(target_os = "android"))]
                runtime: std::marker::PhantomData,
            }),
            #[cfg(not(target_os = "macos"))]
            SessionData::Hotspot(_) => Err(Error::Platform("Unexpected hotspot response".into())),
        }
    }

    pub async fn start_hotspot(&self, options: HotspotOptions) -> Result<WifiHotspot> {
        #[cfg(target_os = "macos")]
        {
            let _ = options;
            Err(Error::Unsupported)
        }
        #[cfg(not(target_os = "macos"))]
        {
            let (lease, data) = self.start(options.timeout, Request::Hotspot).await?;
            let SessionData::Hotspot(credentials) = data else {
                return Err(Error::Platform("Unexpected hotspot response".into()));
            };
            Ok(WifiHotspot { lease, credentials })
        }
    }
}
