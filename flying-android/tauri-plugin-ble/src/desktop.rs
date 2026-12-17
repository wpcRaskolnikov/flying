use crate::{
    Error, GattProfile, PeripheralEvent, PeripheralOptions, PermissionState, Result, ScanResult,
    models::clamp_mtu,
};
use futures_util::StreamExt;
use serde::de::DeserializeOwned;
use simplersble::{
    Adapter, CharacteristicCapability, ClientEvent, ConnectionEvent, ErrorCode,
    LocalCharacteristic, LocalCharacteristicEvent, PowerEvent, ScanEvent, ValueChangedEvent,
};
use std::{
    collections::HashMap,
    marker::PhantomData,
    sync::{Arc, Mutex},
    time::Duration,
};
use tauri::{
    Runtime,
    async_runtime::{JoinHandle, spawn, spawn_blocking},
    plugin::PluginApi,
};
use tokio::sync::{Mutex as AsyncMutex, mpsc};
use uuid::Uuid;

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> Result<T> + Send + 'static) -> Result<T> {
    spawn_blocking(f)
        .await
        .map_err(|e| Error::Platform(e.to_string()))?
}

fn powered(adapter: &Adapter) -> std::result::Result<bool, simplersble::Error> {
    match adapter.is_powered() {
        Err(e) if e.code() == ErrorCode::OperationNotSupported => Adapter::bluetooth_enabled(),
        result => result,
    }
}

fn find_adapter() -> Result<Option<Adapter>> {
    #[cfg(target_os = "linux")]
    {
        static INIT: std::sync::Once = std::sync::Once::new();
        INIT.call_once(|| {
            simplersble::config::simplebluez::set_connection_timeout(Duration::from_secs(10));
            simplersble::config::simplebluez::set_disconnection_timeout(Duration::from_secs(5));
        });
    }
    let adapters = Adapter::get_adapters()?;
    if adapters.is_empty() {
        return Err(Error::NoAdapter);
    }
    Ok(adapters.into_iter().find(|a| powered(a).unwrap_or(false)))
}

fn discovery(p: &simplersble::Peripheral) -> Option<ScanResult> {
    let address = p.address().ok().filter(|a| !a.is_empty())?;
    Some(ScanResult {
        address,
        name: p.identifier().ok().filter(|s| !s.trim().is_empty()),
        rssi: p.rssi().ok(),
        service_uuids: p
            .services()
            .unwrap_or_default()
            .iter()
            .filter_map(|s| Uuid::parse_str(&s.uuid()).ok())
            .collect(),
        manufacturer_data: p.manufacturer_data().unwrap_or_default(),
    })
}

struct Teardown {
    task: JoinHandle<()>,
    cleanup: Option<Box<dyn FnOnce() -> Result<()> + Send + Sync>>,
}

impl Teardown {
    fn new(
        task: JoinHandle<()>,
        cleanup: impl FnOnce() -> Result<()> + Send + Sync + 'static,
    ) -> Self {
        Self {
            task,
            cleanup: Some(Box::new(cleanup)),
        }
    }

    async fn close(mut self) -> Result<()> {
        self.task.abort();
        let _ = (&mut self.task).await;
        if let Some(cleanup) = self.cleanup.take() {
            blocking(cleanup).await?;
        }
        Ok(())
    }
}

impl Drop for Teardown {
    fn drop(&mut self) {
        self.task.abort();
        if let Some(cleanup) = self.cleanup.take() {
            spawn_blocking(move || {
                let _ = cleanup();
            });
        }
    }
}

pub(crate) struct Backend<R: Runtime> {
    _runtime: PhantomData<fn() -> R>,
    active_scan: Arc<AsyncMutex<Option<Adapter>>>,
    peers: Arc<Mutex<HashMap<String, simplersble::Peripheral>>>,
}

impl<R: Runtime> Backend<R> {
    pub(crate) fn new<C: DeserializeOwned>(_api: PluginApi<R, C>) -> Result<Self> {
        Ok(Self {
            _runtime: PhantomData,

            active_scan: Arc::default(),
            peers: Arc::default(),
        })
    }

    pub(crate) async fn check_permissions(&self) -> Result<PermissionState> {
        match blocking(find_adapter).await {
            Err(Error::PermissionDenied) => Ok(PermissionState::Denied),
            _ => Ok(PermissionState::Granted),
        }
    }

    pub(crate) async fn request_permissions(&self) -> Result<PermissionState> {
        self.check_permissions().await
    }

    pub(crate) async fn is_enabled(&self) -> Result<bool> {
        Ok(matches!(blocking(find_adapter).await, Ok(Some(_))))
    }

    async fn adapter(&self) -> Result<Adapter> {
        blocking(find_adapter)
            .await?
            .ok_or_else(|| Error::Platform("Bluetooth is turned off".into()))
    }

    pub(crate) async fn start_scan(&self, services: Vec<Uuid>) -> Result<Scan<R>> {
        let mut active = self.active_scan.clone().lock_owned().await;
        if active.is_some() {
            return Err(Error::Busy);
        }
        let old_peers = std::mem::take(&mut *self.peers.lock().unwrap());
        let adapter = self.adapter().await?;
        let slot = self.active_scan.clone();
        let peers = self.peers.clone();
        blocking(move || {
            drop(old_peers);
            let mut events = adapter.on_scan_event();
            let mut power = adapter.on_power_event();
            adapter.scan_start()?;
            *active = Some(adapter.clone());
            let (tx, rx) = mpsc::channel(128);
            let pause_lock = slot.clone();
            let task = spawn(async move {
                loop {
                    tokio::select! {
                        p = power.next() => if matches!(p, Some(PowerEvent::Off) | None) { break; },
                        event = events.next() => match event {
                            Some(ScanEvent::Found(p) | ScanEvent::Updated(p)) => {
                                let Ok((Some(res), p)) = blocking(move || Ok((discovery(&p), p))).await else {
                                    continue;
                                };
                                if !services.is_empty() && !res.service_uuids.iter().any(|u| services.contains(u)) {
                                    continue;
                                }
                                peers.lock().unwrap().insert(res.address.clone(), p);
                                if tx.send(res).await.is_err() { break; }
                            }
                            Some(ScanEvent::Start) => (),
                            Some(ScanEvent::Stop) => {
                                // Wait out any temporary scan pause during connect().
                                let _guard = pause_lock.lock().await;
                                let a = adapter.clone();
                                if !blocking(move || a.scan_is_active().map_err(Into::into)).await.unwrap_or(false) {
                                    break;
                                }
                            }
                            None => break,
                        }
                    }
                }
            });

            Ok(Scan {
                rx,
                teardown: Teardown::new(task, move || {
                    let mut active = slot.blocking_lock();
                    if let Some(a) = active.take()
                        && a.scan_is_active().unwrap_or(false)
                    {
                        a.scan_stop()?;
                    }
                    Ok(())
                }),
                _runtime: PhantomData,
            })
        })
        .await
    }

    pub(crate) async fn start_peripheral(
        &self,
        options: PeripheralOptions,
    ) -> Result<Peripheral<R>> {
        let adapter = self.adapter().await?;
        let (tx, rx) = mpsc::channel(32);
        blocking(move || {
            let local = adapter.create_local_peripheral()?;
            let uuid = options.profile.service_uuid.to_string();
            local.add_advertised_service(&uuid)?;
            #[cfg(target_os = "linux")]
            if let Some((company_id, data)) = options.manufacturer_data {
                local.set_advertised_manufacturer_data(company_id, &data)?;
            }
            #[cfg(target_os = "linux")]
            use simplersble::advanced::linux as adv;
            #[cfg(target_os = "macos")]
            use simplersble::advanced::macos as adv;
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            if let Some(name) = options.local_name.as_deref() {
                adv::set_advertisement_local_name(&local, Some(name))?;
            }

            let service = local.add_service(&uuid)?;
            let request = service.add_characteristic(
                &options.profile.request_char_uuid.to_string(),
                &[CharacteristicCapability::WriteRequest],
            )?;
            let response = service.add_characteristic(
                &options.profile.response_char_uuid.to_string(),
                &[CharacteristicCapability::Indicate],
            )?;
            let mut clients = local.on_client_event();
            let mut writes = request.on_event();
            let mut subscriptions = response.on_event();
            let mut power = adapter.on_power_event();
            local.start()?;

            let task = spawn(async move {
                let _callbacks = (adapter, request);
                let mut client = None;
                loop {
                    let ev = tokio::select! {
                        biased;
                        p = power.next() => match p {
                            Some(PowerEvent::On) => continue,
                            _ => break,
                        },
                        c = clients.next() => match c {
                            Some(ClientEvent::Connected(a)) if client.is_none() => {
                                client = Some(a);
                                PeripheralEvent::Connected
                            }
                            // Writes carry no client address, so simultaneous clients cannot share a server.
                            Some(ClientEvent::Connected(a)) if client.as_deref() != Some(&a) => break,
                            Some(ClientEvent::Disconnected(a)) if client.as_deref() == Some(&a) => {
                                client = None;
                                PeripheralEvent::Disconnected
                            }
                            Some(_) => continue,
                            None => break,
                        },
                        s = subscriptions.next() => match s {
                            Some(LocalCharacteristicEvent::Subscribed) if client.is_some() => PeripheralEvent::Subscribed,
                            Some(_) => continue,
                            None => break,
                        },
                        w = writes.next() => match w {
                            Some(LocalCharacteristicEvent::Written(d)) if client.is_some() => PeripheralEvent::Write(d),
                            Some(_) => continue,
                            None => break,
                        },
                    };
                    if tx.send(ev).await.is_err() {
                        break;
                    }
                }
            });
            Ok(Peripheral {
                rx,
                response,
                teardown: Teardown::new(task, move || local.stop().map_err(Into::into)),
                _runtime: PhantomData,
            })
        })
        .await
    }

    pub(crate) async fn connect(
        &self,
        address: String,
        profile: GattProfile,
    ) -> Result<Connection<R>> {
        let active = self.active_scan.clone().lock_owned().await;
        let peripheral = self
            .peers
            .lock()
            .unwrap()
            .get(&address)
            .cloned()
            .ok_or(Error::PeerNotFound)?;
        let service = profile.service_uuid.to_string();
        let request = profile.request_char_uuid.to_string();
        let response = profile.response_char_uuid.to_string();

        // A cancelled caller drops the completed Connection, even if native connect is still running.
        blocking(move || {
            let mut events = peripheral.on_connection_event();
            let paused = active.as_ref().filter(|a| a.scan_is_active().unwrap_or(false) && a.scan_stop().is_ok());
            let opened = peripheral.connect().and_then(|()| peripheral.indicate(&service, &response));
            if opened.is_err() && peripheral.is_connected().unwrap_or(false) {
                let _ = peripheral.disconnect();
            }
            if let Some(a) = paused {
                let _ = a.scan_start();
            }
            let mut updates = Box::pin(opened?);
            let mtu = usize::from(peripheral.mtu().unwrap_or(0));
            let (tx, rx) = mpsc::channel(128);
            let task = spawn(async move {
                loop {
                    tokio::select! {
                        e = events.next() => if !matches!(e, Some(ConnectionEvent::Connected)) { break; },
                        u = updates.next() => match u {
                            Some(ValueChangedEvent::ValueUpdated(d)) => {
                                if tx.send(d).await.is_err() {
                                    break;
                                }
                            }
                            None => break,
                        }
                    }
                }
            });

            let target = peripheral.clone();
            Ok(Connection {
                writable_bytes: clamp_mtu(mtu),
                rx,
                peripheral,
                service,
                request,
                teardown: Teardown::new(task, move || {
                    if target.is_connected().unwrap_or(false) {
                        target.disconnect()?;
                    }
                    Ok(())
                }),
                _runtime: PhantomData,
            })
        })
        .await
    }
}

pub(crate) struct Scan<R: Runtime> {
    pub(crate) rx: mpsc::Receiver<ScanResult>,
    teardown: Teardown,
    _runtime: PhantomData<fn() -> R>,
}

impl<R: Runtime> Scan<R> {
    pub(crate) async fn stop(self) -> Result<()> {
        self.teardown.close().await
    }
}

pub(crate) struct Peripheral<R: Runtime> {
    pub(crate) rx: mpsc::Receiver<PeripheralEvent>,
    response: LocalCharacteristic,
    teardown: Teardown,
    _runtime: PhantomData<fn() -> R>,
}

impl<R: Runtime> Peripheral<R> {
    pub(crate) async fn indicate(&self, data: Vec<u8>) -> Result<()> {
        let response = self.response.clone();
        blocking(move || response.set_value(&data).map_err(Into::into)).await
    }

    pub(crate) async fn stop(self) -> Result<()> {
        self.teardown.close().await
    }
}

pub(crate) struct Connection<R: Runtime> {
    pub(crate) writable_bytes: usize,
    pub(crate) rx: mpsc::Receiver<Vec<u8>>,
    peripheral: simplersble::Peripheral,
    service: String,
    request: String,
    teardown: Teardown,
    _runtime: PhantomData<fn() -> R>,
}

impl<R: Runtime> Connection<R> {
    pub(crate) async fn write(&self, data: Vec<u8>) -> Result<()> {
        let (p, s, c) = (
            self.peripheral.clone(),
            self.service.clone(),
            self.request.clone(),
        );
        blocking(move || p.write_request(&s, &c, &data).map_err(Into::into)).await
    }

    pub(crate) async fn disconnect(self) -> Result<()> {
        self.teardown.close().await
    }
}
