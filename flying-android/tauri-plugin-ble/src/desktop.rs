use std::collections::HashMap;
use std::marker::PhantomData;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;

use futures_util::{Stream, StreamExt};
use simplersble::{
    Adapter, CharacteristicCapability, ClientEvent, ConnectionEvent, ErrorCode,
    LocalCharacteristic, LocalCharacteristicEvent, LocalPeripheral, Peripheral, PowerEvent,
    ScanEvent, ValueChangedEvent,
};
use tauri::Runtime;
use tauri::async_runtime::{JoinHandle, spawn, spawn_blocking};
use tauri::plugin::{PermissionState, PluginApi};
use tokio::sync::Mutex as AsyncMutex;
use tokio::time::{Instant, interval_at};
use uuid::Uuid;

use crate::{
    AdapterState, Capabilities, ConnectionId, Error, GattProfile, PeripheralId, PeripheralOptions,
    Permissions, Result, ScanOptions, ScanResult, protocol, session::Sink,
};

const HEALTH_INTERVAL: Duration = Duration::from_secs(5);

impl From<simplersble::Error> for Error {
    fn from(error: simplersble::Error) -> Self {
        match error.code() {
            ErrorCode::PeripheralNotConnected => Self::Disconnected,
            ErrorCode::OperationNotSupported => Self::Unsupported,
            _ => Self::Backend(error.to_string()),
        }
    }
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> Result<T> + Send + 'static) -> Result<T> {
    spawn_blocking(f)
        .await
        .map_err(|e| Error::Backend(format!("BLE worker failed: {e}")))?
}

async fn stop_task(task: JoinHandle<()>) {
    task.abort();
    let _ = task.await;
}

fn configure_once() {
    #[cfg(target_os = "linux")]
    {
        static INIT: std::sync::Once = std::sync::Once::new();
        INIT.call_once(|| {
            // SimpleBluez defaults to 2s connect / 1s disconnect, which is too short under active radio load.
            simplersble::config::simplebluez::set_connection_timeout(Duration::from_secs(10));
            simplersble::config::simplebluez::set_disconnection_timeout(Duration::from_secs(5));
        });
    }
}

fn powered(adapter: &Adapter) -> std::result::Result<bool, simplersble::Error> {
    match adapter.is_powered() {
        // WinRT can expose the BLE adapter without exposing its Radio object.
        Err(e) if e.code() == ErrorCode::OperationNotSupported => Adapter::bluetooth_enabled(),
        result => result,
    }
}

fn probe() -> Result<(Option<Adapter>, AdapterState)> {
    configure_once();
    let adapters = match Adapter::get_adapters() {
        Ok(adapters) => adapters,
        Err(e) if e.code() == ErrorCode::WinRtAccessDenied => {
            return Ok((None, AdapterState::Unauthorized));
        }
        Err(e) => return Err(e.into()),
    };
    let mut fallback = (None, AdapterState::Unavailable);
    for adapter in adapters {
        let state = match powered(&adapter) {
            Ok(true) => return Ok((Some(adapter), AdapterState::PoweredOn)),
            Ok(false) => AdapterState::PoweredOff,
            Err(e) if e.code() == ErrorCode::WinRtAccessDenied => AdapterState::Unauthorized,
            Err(_) => AdapterState::Unknown,
        };
        if fallback.0.is_none() {
            fallback = (Some(adapter), state);
        }
    }
    Ok(fallback)
}

async fn watch_adapter(sink: Sink, mut adapter: Option<Adapter>) {
    loop {
        // Keep the adapter alive for its callbacks. Only re-enumerate periodically
        // for hotplug and power changes missed during suspend.
        if let Some(owner) = adapter {
            let mut events = owner.on_power_event();
            let _ = tokio::time::timeout(Duration::from_secs(60), async {
                while let Some(event) = events.next().await {
                    sink.adapter(match event {
                        PowerEvent::On => AdapterState::PoweredOn,
                        PowerEvent::Off => AdapterState::PoweredOff,
                    });
                }
            })
            .await;
        } else {
            tokio::time::sleep(HEALTH_INTERVAL).await;
        }
        let (current, state) = blocking(probe)
            .await
            .unwrap_or((None, AdapterState::Unknown));
        adapter = current;
        sink.adapter(state);
    }
}

type Peers = Arc<Mutex<HashMap<PeripheralId, Peripheral>>>;

fn discovery(peripheral: &Peripheral) -> Option<ScanResult> {
    let address = peripheral.address().ok()?;
    if address.is_empty() {
        return None;
    }
    Some(ScanResult {
        peripheral_id: PeripheralId(address),
        name: peripheral
            .identifier()
            .ok()
            .filter(|s| !s.trim().is_empty()),
        rssi: peripheral.rssi().ok(),
        service_uuids: peripheral
            .services()
            .unwrap_or_default()
            .iter()
            .filter_map(|s| Uuid::parse_str(&s.uuid()).ok())
            .collect(),
        manufacturer_data: peripheral.manufacturer_data().unwrap_or_default(),
    })
}

struct Scan {
    epoch: u64,
    adapter: Adapter,
    task: JoinHandle<()>,
}

fn begin_scan(adapter: &Adapter) -> Result<()> {
    adapter.scan_start().map_err(|e| {
        // WinRT can mark its watcher active before Start returns an error.
        let _ = adapter.scan_stop();
        e.into()
    })
}

struct Server {
    epoch: u64,
    local: LocalPeripheral,
    response: LocalCharacteristic,
    task: JoinHandle<()>,
}

fn start_server(
    adapter: Adapter,
    epoch: u64,
    options: PeripheralOptions,
    sink: Sink,
) -> Result<Server> {
    let local = adapter.create_local_peripheral()?;
    let uuid = options.profile.service_uuid.to_string();
    local.add_advertised_service(&uuid)?;
    // CoreBluetooth allows only the name and UUIDs. WinRT's GATT provider
    // controls the name itself and cannot include manufacturer data.
    #[cfg(target_os = "linux")]
    if let Some(mfr) = options.manufacturer_data {
        local.set_advertised_manufacturer_data(mfr.company_id, &mfr.data)?;
    }
    #[cfg(target_os = "linux")]
    use simplersble::advanced::linux as platform;
    #[cfg(target_os = "macos")]
    use simplersble::advanced::macos as platform;
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    if let Some(name) = options.local_name.as_deref() {
        platform::set_advertisement_local_name(&local, Some(name))?;
    }

    let service = local.add_service(&uuid)?;
    let request = service.add_characteristic(
        &options.profile.request_char_uuid.to_string(),
        &[CharacteristicCapability::WriteRequest],
    )?;
    let response = service.add_characteristic(
        &options.profile.response_char_uuid.to_string(),
        &[
            CharacteristicCapability::Read,
            CharacteristicCapability::Notify,
        ],
    )?;
    let reader = sink.clone();
    response.set_callback_on_read(move || reader.read_local_response(epoch))?;

    let mut clients = local.on_client_event();
    let mut writes = request.on_event();
    local.start()?;

    let peripheral = local.clone();
    let task = spawn(async move {
        let mut health = interval_at(Instant::now() + HEALTH_INTERVAL, HEALTH_INTERVAL);
        let reason = loop {
            tokio::select! {
                biased;
                event = clients.next() => match event {
                    Some(ClientEvent::Connected(addr)) => sink.client_connected(epoch, addr),
                    Some(ClientEvent::Disconnected(addr)) => sink.client_disconnected(epoch, &addr),
                    None => break "BLE client event stream ended".to_owned(),
                },
                _ = health.tick() => {
                    let local = peripheral.clone();
                    let adapter = adapter.clone();
                    let connected = sink.has_clients(epoch);
                    let status = blocking(move || {
                        Ok(powered(&adapter)? && local.is_started()?
                            && (connected || local.is_advertising()?))
                    }).await;
                    match status {
                        Ok(true) => (),
                        Ok(false) => break "BLE peripheral stopped advertising".to_owned(),
                        Err(e) => break e.to_string(),
                    }
                }
                event = writes.next() => match event {
                    Some(LocalCharacteristicEvent::Written(chunk)) => sink.inbound(epoch, chunk),
                    Some(_) => (),
                    None => break "BLE write event stream ended".to_owned(),
                },
            }
        };
        sink.failed(epoch, reason);
    });
    Ok(Server {
        epoch,
        local,
        response,
        task,
    })
}

struct Gatt {
    peripheral: Peripheral,
    service: String,
    request: String,
    response: String,
}

impl Gatt {
    fn open(
        &self,
    ) -> Result<(
        usize,
        impl Stream<Item = ValueChangedEvent> + Send + 'static + use<>,
    )> {
        self.peripheral.connect()?;
        let services = self.peripheral.services()?;
        let service = services
            .iter()
            .find(|s| s.uuid().eq_ignore_ascii_case(&self.service))
            .ok_or(Error::Unsupported)?;
        let chars = service.characteristics();
        if !chars
            .iter()
            .any(|c| c.uuid().eq_ignore_ascii_case(&self.request) && c.can_write_request())
            || !chars.iter().any(|c| {
                c.uuid().eq_ignore_ascii_case(&self.response) && c.can_read() && c.can_notify()
            })
        {
            return Err(Error::Unsupported);
        }
        let updates = self.peripheral.notify(&self.service, &self.response)?;
        Ok((usize::from(self.peripheral.mtu().unwrap_or(0)), updates))
    }

    fn close(&self) -> Result<()> {
        if self.peripheral.is_connected().unwrap_or(true) {
            let _ = self.peripheral.unsubscribe(&self.service, &self.response);
            self.peripheral.disconnect()?;
        }
        Ok(())
    }
}

struct Connection {
    gatt: Arc<Gatt>,
    task: JoinHandle<()>,
}

pub(crate) struct Backend<R: Runtime> {
    _runtime: PhantomData<fn() -> R>,
    sink: Sink,
    monitor: Mutex<Option<JoinHandle<()>>>,
    scan: Arc<AsyncMutex<Option<Scan>>>,
    peers: Peers,
    server: Mutex<Option<Server>>,
    connections: Mutex<HashMap<ConnectionId, Connection>>,
}

impl<R: Runtime> Backend<R> {
    pub(crate) fn new(_api: PluginApi<R, ()>, sink: Sink) -> Result<Self> {
        Ok(Self {
            _runtime: PhantomData,
            sink,
            monitor: Mutex::new(None),
            scan: Arc::default(),
            peers: Arc::default(),
            server: Mutex::new(None),
            connections: Mutex::default(),
        })
    }

    async fn inspect(&self) -> Result<(Option<Adapter>, AdapterState)> {
        // Initializing CoreBluetooth can prompt the user. Wait for the first BLE call.
        let (adapter, state) = blocking(probe).await?;
        self.monitor
            .lock()
            .unwrap()
            .get_or_insert_with(|| spawn(watch_adapter(self.sink.clone(), adapter.clone())));
        Ok((adapter, state))
    }

    async fn adapter(&self) -> Result<Adapter> {
        match self.inspect().await? {
            (Some(adapter), AdapterState::PoweredOn | AdapterState::Unknown) => Ok(adapter),
            (_, state) => Err(Error::Backend(format!("Bluetooth adapter: {state:?}"))),
        }
    }

    pub(crate) async fn check_permissions(&self) -> Result<Permissions> {
        let permission = match self.adapter_state().await? {
            AdapterState::Unauthorized => PermissionState::Denied,
            _ => PermissionState::Granted,
        };
        Ok(Permissions {
            scan: permission,
            connect: permission,
            advertise: permission,
        })
    }

    pub(crate) async fn request_permissions(&self) -> Result<Permissions> {
        self.check_permissions().await
    }

    pub(crate) async fn capabilities(&self) -> Result<Capabilities> {
        let (adapter, state) = self.inspect().await?;
        let has_adapter = adapter.is_some();
        let absent = matches!(state, AdapterState::Unavailable);
        Ok(Capabilities {
            has_adapter,
            can_scan: (!matches!(state, AdapterState::Unauthorized)).then_some(has_adapter),
            can_advertise: absent.then_some(false),
            can_gatt_client: (!matches!(state, AdapterState::Unauthorized)).then_some(has_adapter),
            can_gatt_server: absent.then_some(false),
        })
    }

    pub(crate) async fn adapter_state(&self) -> Result<AdapterState> {
        Ok(self.inspect().await?.1)
    }

    pub(crate) async fn start_scan(&self, epoch: u64, _options: ScanOptions) -> Result<()> {
        let mut scan = self.scan.lock().await;
        // Internal scan resumes clear SimpleBLE's results. Keep handles only
        // for this user-initiated scan, including after stop_scan().
        let old_peers = std::mem::take(&mut *self.peers.lock().unwrap());
        let adapter = self.adapter().await?;
        let (adapter, mut events) = blocking(move || {
            drop(old_peers);
            let events = adapter.on_scan_event();
            begin_scan(&adapter)?;
            Ok((adapter, events))
        })
        .await?;
        let owner = Arc::downgrade(&self.scan);
        let peers = self.peers.clone();
        let sink = self.sink.clone();
        let task = spawn(async move {
            while let Some(event) = events.next().await {
                match event {
                    ScanEvent::Found(p) | ScanEvent::Updated(p) => {
                        if let Ok((Some(result), p)) =
                            blocking(move || Ok((discovery(&p), p))).await
                        {
                            let id = result.peripheral_id.clone();
                            sink.discovered_with(epoch, result, || {
                                peers.lock().unwrap().insert(id, p);
                            });
                        }
                    }
                    ScanEvent::Start => (),
                    ScanEvent::Stop => {
                        let Some(owner) = owner.upgrade() else { return };
                        let guard = owner.lock().await;
                        let Some(scan) = guard.as_ref() else { return };
                        let adapter = scan.adapter.clone();
                        if !blocking(move || adapter.scan_is_active().map_err(Into::into))
                            .await
                            .unwrap_or(false)
                        {
                            break;
                        }
                    }
                }
            }
            sink.failed(epoch, "BLE scan stopped unexpectedly".into());
        });
        *scan = Some(Scan {
            epoch,
            adapter,
            task,
        });
        Ok(())
    }

    pub(crate) async fn stop_scan(&self) -> Result<()> {
        let mut guard = self.scan.lock().await;
        let Some(scan) = guard.take() else {
            return Ok(());
        };
        stop_task(scan.task).await;
        blocking(move || {
            if scan.adapter.scan_is_active().unwrap_or(true) {
                scan.adapter.scan_stop()?;
            }
            Ok(())
        })
        .await
    }

    pub(crate) async fn start_peripheral(
        &self,
        epoch: u64,
        options: PeripheralOptions,
    ) -> Result<()> {
        let adapter = self.adapter().await?;
        let sink = self.sink.clone();
        let server = blocking(move || start_server(adapter, epoch, options, sink)).await?;
        *self.server.lock().unwrap() = Some(server);
        Ok(())
    }

    pub(crate) async fn stop_peripheral(&self) -> Result<()> {
        let Some(server) = self.server.lock().unwrap().take() else {
            return Ok(());
        };
        stop_task(server.task).await;
        blocking(move || {
            let _ = server.response.clear_callback_on_read();
            server.local.stop().map_err(Into::into)
        })
        .await
    }

    pub(crate) async fn stage(&self, epoch: u64, session: u64, frame: Vec<u8>) -> Result<()> {
        let response = {
            if !self.sink.can_reply(epoch, session) {
                return Err(Error::Disconnected);
            }
            self.server
                .lock()
                .unwrap()
                .as_ref()
                .filter(|srv| srv.epoch == epoch)
                .map(|srv| srv.response.clone())
                .ok_or(Error::Disconnected)?
        };
        let doorbell = frame[..protocol::REPLY_HEADER].to_vec();
        blocking(move || response.set_value(&doorbell).map_err(Into::into)).await
    }

    pub(crate) async fn connect(
        &self,
        id: ConnectionId,
        peer: PeripheralId,
        options: GattProfile,
    ) -> Result<usize> {
        let scan = self.scan.lock().await;
        let peripheral = self
            .peers
            .lock()
            .unwrap()
            .get(&peer)
            .cloned()
            .ok_or(Error::PeerNotFound)?;
        let gatt = Arc::new(Gatt {
            peripheral,
            service: options.service_uuid.to_string(),
            request: options.request_char_uuid.to_string(),
            response: options.response_char_uuid.to_string(),
        });
        let target = gatt.clone();
        let adapter = scan.as_ref().map(|s| s.adapter.clone());
        let (opened, mut events, resumed) = blocking(move || {
            let events = target.peripheral.on_connection_event();
            let paused =
                adapter.filter(|a| a.scan_is_active().unwrap_or(false) && a.scan_stop().is_ok());
            let opened = target.open();
            if opened.is_err() {
                let _ = target.close();
            }
            let resumed = paused.as_ref().map(begin_scan).transpose();
            Ok((opened, events, resumed))
        })
        .await?;
        if let (Some(scan), Err(e)) = (scan.as_ref(), resumed) {
            self.sink
                .failed(scan.epoch, format!("Failed to resume BLE scan: {e}"));
        }
        let (bytes, updates) = opened?;
        let mut updates = Box::pin(updates);
        let sink = self.sink.clone();
        let task = spawn(async move {
            loop {
                tokio::select! {
                    event = events.next() => {
                        if !matches!(event, Some(ConnectionEvent::Connected)) {
                            break;
                        }
                    }
                    Some(ValueChangedEvent::ValueUpdated(data)) = updates.next() => {
                        sink.notified(id, &data);
                    }
                }
            }
            sink.disconnected(id, "Remote BLE peripheral disconnected".into());
        });
        self.connections
            .lock()
            .unwrap()
            .insert(id, Connection { gatt, task });
        Ok(bytes)
    }

    pub(crate) async fn disconnect(&self, id: ConnectionId) -> Result<()> {
        let connection = self.connections.lock().unwrap().remove(&id);
        if let Some(connection) = connection {
            stop_task(connection.task).await;
            blocking(move || connection.gatt.close()).await?;
        }
        Ok(())
    }

    fn gatt(&self, id: ConnectionId) -> Result<Arc<Gatt>> {
        self.connections
            .lock()
            .unwrap()
            .get(&id)
            .map(|c| c.gatt.clone())
            .ok_or(Error::Disconnected)
    }

    pub(crate) async fn write_chunks(
        &self,
        id: ConnectionId,
        transfer: protocol::Transfer,
        cancelled: Arc<AtomicBool>,
    ) -> Result<()> {
        let gatt = self.gatt(id)?;
        blocking(move || {
            transfer.for_each_chunk(|chunk| {
                if cancelled.load(Ordering::Relaxed) {
                    return Err(Error::Disconnected);
                }
                Ok(gatt
                    .peripheral
                    .write_request(&gatt.service, &gatt.request, chunk)?)
            })
        })
        .await
    }

    pub(crate) async fn read(&self, id: ConnectionId) -> Result<Vec<u8>> {
        let gatt = self.gatt(id)?;
        blocking(move || {
            gatt.peripheral
                .read(&gatt.service, &gatt.response)
                .map_err(Into::into)
        })
        .await
    }

    pub(crate) async fn shutdown(&self) {
        let monitor = self.monitor.lock().unwrap().take();
        if let Some(task) = monitor {
            stop_task(task).await;
        }
        let _ = self.stop_scan().await;
        let _ = self.stop_peripheral().await;
        let peers = std::mem::take(&mut *self.peers.lock().unwrap());
        let _ = spawn_blocking(move || drop(peers)).await;
    }
}
