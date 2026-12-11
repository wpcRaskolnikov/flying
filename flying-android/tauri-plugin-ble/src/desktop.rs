use std::collections::HashMap;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use futures::StreamExt;
use serde::de::DeserializeOwned;
use simplersble::{
    Adapter, CharacteristicCapability, ClientEvent, LocalCharacteristic, LocalCharacteristicEvent,
    LocalPeripheral, Peripheral, ScanEvent, ValueChangedEvent,
};
use tauri::{plugin::PluginApi, AppHandle, Emitter, Runtime};
use tokio::sync::{mpsc, Mutex as AsyncMutex};
use tokio::task::JoinHandle;
use tracing::{debug, warn};

use crate::error::{Error, Result};
use crate::models::*;
use crate::protocol::{
    chunk_bytes, decode_manufacturer_data, encode_frame, encode_manufacturer_data,
    fallback_device_id_from_address, FrameAssembler, DEFAULT_NOTIFY_CHUNK_SIZE, FLYING_COMPANY_ID,
    FLYING_SERVICE_UUID, FLYING_SIGNAL_CHAR_UUID,
};

const DEFAULT_SIGNAL_TIMEOUT_MS: u64 = 65_000;
const NOTIFY_CHUNK_DELAY_MS: u64 = 20;

struct ActiveCentralSession {
    peripheral: Peripheral,
    notify_rx: mpsc::UnboundedReceiver<Vec<u8>>,
    notify_task: JoinHandle<()>,
    mtu: u16,
}

impl ActiveCentralSession {
    async fn close(self) {
        self.notify_task.abort();
        let peripheral = self.peripheral;
        let _ = tokio::task::spawn_blocking(move || {
            let service = FLYING_SERVICE_UUID.to_string();
            let characteristic = FLYING_SIGNAL_CHAR_UUID.to_string();
            let _ = peripheral.unsubscribe(&service, &characteristic);
            if peripheral.is_connected().unwrap_or(false) {
                let _ = peripheral.disconnect();
            }
        })
        .await;
    }
}

struct RunningState {
    adapter: Adapter,
    local_peripheral: LocalPeripheral,
    signal_char: LocalCharacteristic,
    scan_task: JoinHandle<()>,
    char_task: JoinHandle<()>,
    client_task: JoinHandle<()>,
}

struct BleInner {
    running: AsyncMutex<Option<RunningState>>,
    discovered: Arc<StdMutex<HashMap<String, (BlePeer, Peripheral)>>>,
    active_sessions: AsyncMutex<HashMap<String, ActiveCentralSession>>,
    inbound_assembler: Arc<StdMutex<FrameAssembler>>,
}

pub fn init<R: Runtime, C: DeserializeOwned>(
    app: &AppHandle<R>,
    _api: PluginApi<R, C>,
) -> Result<Ble<R>> {
    Ok(Ble {
        app: app.clone(),
        inner: Arc::new(BleInner {
            running: AsyncMutex::new(None),
            discovered: Arc::new(StdMutex::new(HashMap::new())),
            active_sessions: AsyncMutex::new(HashMap::new()),
            inbound_assembler: Arc::new(StdMutex::new(FrameAssembler::new())),
        }),
    })
}

/// Access to the desktop BLE APIs backed by `simplersble`.
pub struct Ble<R: Runtime> {
    app: AppHandle<R>,
    inner: Arc<BleInner>,
}

impl<R: Runtime> Ble<R> {
    pub async fn check_permissions(&self) -> Result<PermissionStatus> {
        let enabled = tokio::task::spawn_blocking(|| {
            Adapter::bluetooth_enabled().map_err(|e| Error::Ble(e.to_string()))
        })
        .await
        .map_err(|e| Error::Ble(format!("Task join error: {e}")))??;

        Ok(PermissionStatus {
            granted: true,
            bluetooth_enabled: enabled,
        })
    }

    pub async fn request_permissions(&self) -> Result<PermissionStatus> {
        self.check_permissions().await
    }

    pub async fn start(&self, config: LocalDeviceInfo) -> Result<()> {
        // Stop any previous instance cleanly before starting again.
        self.stop().await?;

        let local_device_id = config.device_id.to_ascii_lowercase();
        let config_clone = config.clone();

        let (adapter, local_peripheral, signal_char) = tokio::task::spawn_blocking(move || {
            let adapters = Adapter::get_adapters().map_err(|e| Error::Ble(e.to_string()))?;
            let adapter = adapters
                .into_iter()
                .next()
                .ok_or_else(|| Error::Ble("No Bluetooth adapter found".to_string()))?;

            let local_peripheral = adapter
                .create_local_peripheral()
                .map_err(|e| Error::Ble(format!("Failed to create local peripheral: {e}")))?;

            local_peripheral
                .add_advertised_service(FLYING_SERVICE_UUID)
                .map_err(|e| Error::Ble(format!("Failed to add advertised service: {e}")))?;

            // Platform-adaptive advertising metadata:
            // - Linux: supports both 6-byte ManufacturerData and custom LocalName alongside GATT services.
            // - macOS: CoreBluetooth forbids ManufacturerData; supports custom LocalName.
            // - Windows: WinRT GattServiceProvider forbids ManufacturerData; advertises Service UUID + OS host name.
            #[cfg(target_os = "linux")]
            {
                let mfr = encode_manufacturer_data(&config_clone.device_id, config_clone.device_kind);
                if let Err(e) = local_peripheral.set_advertised_manufacturer_data(FLYING_COMPANY_ID, &mfr) {
                    warn!("Failed to set Linux advertised manufacturer data: {e}");
                }
                if !config_clone.name.is_empty() {
                    if let Err(e) = simplersble::advanced::linux::set_advertisement_local_name(
                        &local_peripheral,
                        Some(&config_clone.name),
                    ) {
                        warn!("Failed to set Linux advertisement local name: {e}");
                    }
                }
            }

            #[cfg(target_os = "macos")]
            {
                if !config_clone.name.is_empty() {
                    if let Err(e) = simplersble::advanced::macos::set_advertisement_local_name(
                        &local_peripheral,
                        Some(&config_clone.name),
                    ) {
                        warn!("Failed to set macOS advertisement local name: {e}");
                    }
                }
            }

            let service = local_peripheral
                .add_service(FLYING_SERVICE_UUID)
                .map_err(|e| Error::Ble(format!("Failed to add GATT service: {e}")))?;

            let signal_char = service
                .add_characteristic(
                    FLYING_SIGNAL_CHAR_UUID,
                    &[
                        CharacteristicCapability::WriteRequest,
                        CharacteristicCapability::Notify,
                    ],
                )
                .map_err(|e| Error::Ble(format!("Failed to add signal characteristic: {e}")))?;

            local_peripheral
                .start()
                .map_err(|e| Error::Ble(format!("Failed to start local peripheral: {e}")))?;

            Ok::<_, Error>((adapter, local_peripheral, signal_char))
        })
        .await
        .map_err(|e| Error::Ble(format!("Task join error: {e}")))??;

        // Subscribe to streams BEFORE starting scan so no initial events are missed.
        let mut scan_stream = adapter.on_scan_event();
        let mut char_stream = signal_char.on_event();
        let mut client_stream = local_peripheral.on_client_event();

        let adapter_for_scan = adapter.clone();
        tokio::task::spawn_blocking(move || {
            adapter_for_scan
                .scan_start()
                .map_err(|e| Error::Ble(format!("Failed to start BLE scan: {e}")))
        })
        .await
        .map_err(|e| Error::Ble(format!("Task join error: {e}")))??;

        let app_scan = self.app.clone();
        let discovered_map = self.inner.discovered.clone();
        let self_id = local_device_id.clone();
        let scan_task = tokio::spawn(async move {
            while let Some(event) = scan_stream.next().await {
                let peripheral = match event {
                    ScanEvent::Found(p) | ScanEvent::Updated(p) => p,
                    ScanEvent::Start | ScanEvent::Stop => continue,
                };

                let self_id_ref = self_id.clone();
                let parsed = tokio::task::spawn_blocking(move || {
                    parse_discovered_peripheral(&peripheral, &self_id_ref).map(|peer| (peer, peripheral))
                })
                .await;

                if let Ok(Some((peer, peripheral))) = parsed {
                    let key = normalize_address(&peer.ble_address);
                    discovered_map
                        .lock()
                        .unwrap()
                        .insert(key, (peer.clone(), peripheral));
                    let _ = app_scan.emit(EVENT_PEER_DISCOVERED, peer);
                }
            }
        });

        let app_signal = self.app.clone();
        let assembler_for_writes = self.inner.inbound_assembler.clone();
        let char_task = tokio::spawn(async move {
            while let Some(event) = char_stream.next().await {
                match event {
                    LocalCharacteristicEvent::Written(chunk) => {
                        let result = assembler_for_writes.lock().unwrap().push(&chunk);
                        match result {
                            Ok(Some(payload)) => {
                                let _ = app_signal.emit(
                                    EVENT_SIGNAL_RECEIVED,
                                    IncomingSignalEvent { payload },
                                );
                            }
                            Ok(None) => {}
                            Err(e) => {
                                warn!("Failed to reassemble inbound BLE frame: {e}");
                            }
                        }
                    }
                    LocalCharacteristicEvent::Subscribed => {
                        debug!("Remote central subscribed to Flying signal characteristic");
                    }
                    LocalCharacteristicEvent::Unsubscribed => {
                        debug!("Remote central unsubscribed from Flying signal characteristic");
                        assembler_for_writes.lock().unwrap().reset();
                    }
                }
            }
        });

        let assembler_for_clients = self.inner.inbound_assembler.clone();
        let client_task = tokio::spawn(async move {
            while let Some(event) = client_stream.next().await {
                match event {
                    ClientEvent::Connected(addr) => {
                        debug!("BLE client connected: {addr}");
                    }
                    ClientEvent::Disconnected(addr) => {
                        debug!("BLE client disconnected: {addr}");
                        assembler_for_clients.lock().unwrap().reset();
                    }
                }
            }
        });

        let mut running = self.inner.running.lock().await;
        *running = Some(RunningState {
            adapter,
            local_peripheral,
            signal_char,
            scan_task,
            char_task,
            client_task,
        });

        Ok(())
    }

    pub async fn stop(&self) -> Result<()> {
        // Close any active outbound central sessions first.
        let sessions: Vec<ActiveCentralSession> = {
            let mut map = self.inner.active_sessions.lock().await;
            map.drain().map(|(_, s)| s).collect()
        };
        for session in sessions {
            session.close().await;
        }

        let prev = {
            let mut running = self.inner.running.lock().await;
            running.take()
        };

        if let Some(state) = prev {
            state.scan_task.abort();
            state.char_task.abort();
            state.client_task.abort();

            let adapter = state.adapter;
            let local_peripheral = state.local_peripheral;
            let _ = tokio::task::spawn_blocking(move || {
                if adapter.scan_is_active().unwrap_or(false) {
                    let _ = adapter.scan_stop();
                }
                if local_peripheral.is_started().unwrap_or(false) {
                    let _ = local_peripheral.stop();
                }
            })
            .await;
        }

        self.inner.discovered.lock().unwrap().clear();
        self.inner.inbound_assembler.lock().unwrap().reset();
        Ok(())
    }

    pub async fn get_discovered_peers(&self) -> Result<Vec<BlePeer>> {
        let peers = self
            .inner
            .discovered
            .lock()
            .unwrap()
            .values()
            .map(|(peer, _)| peer.clone())
            .collect();
        Ok(peers)
    }

    pub async fn reply_signal(&self, req: ReplySignalRequest) -> Result<()> {
        let signal_char = {
            let running = self.inner.running.lock().await;
            running
                .as_ref()
                .map(|s| s.signal_char.clone())
                .ok_or(Error::NotRunning)?
        };

        let framed = encode_frame(req.payload.as_bytes())?;
        let chunks = chunk_bytes(&framed, DEFAULT_NOTIFY_CHUNK_SIZE);
        let chunk_count = chunks.len();

        for (idx, chunk) in chunks.into_iter().enumerate() {
            let char_clone = signal_char.clone();
            tokio::task::spawn_blocking(move || {
                char_clone
                    .set_value(&chunk)
                    .map_err(|e| Error::Ble(format!("Failed to send GATT notification: {e}")))
            })
            .await
            .map_err(|e| Error::Ble(format!("Task join error: {e}")))??;

            if idx + 1 < chunk_count {
                tokio::time::sleep(Duration::from_millis(NOTIFY_CHUNK_DELAY_MS)).await;
            }
        }

        Ok(())
    }

    pub async fn disconnect_peer(&self, req: DisconnectPeerRequest) -> Result<()> {
        let key = normalize_address(&req.ble_address);
        let session = {
            let mut map = self.inner.active_sessions.lock().await;
            map.remove(&key)
        };
        if let Some(session) = session {
            session.close().await;
        }
        Ok(())
    }

    pub async fn send_signal(&self, req: SendSignalRequest) -> Result<SignalResponse> {
        let key = normalize_address(&req.ble_address);
        let timeout_ms = req.timeout_ms.unwrap_or(DEFAULT_SIGNAL_TIMEOUT_MS);
        let keep_alive = req.keep_alive.unwrap_or(false);

        // Reuse an existing keep-alive session if still connected; otherwise open a fresh one.
        let mut session = {
            let mut map = self.inner.active_sessions.lock().await;
            map.remove(&key)
        };

        let reusable = if let Some(ref s) = session {
            let p = s.peripheral.clone();
            tokio::task::spawn_blocking(move || p.is_connected().unwrap_or(false))
                .await
                .unwrap_or(false)
        } else {
            false
        };

        if !reusable {
            if let Some(stale) = session.take() {
                stale.close().await;
            }

            let peripheral = self
                .inner
                .discovered
                .lock()
                .unwrap()
                .get(&key)
                .map(|(_, p)| p.clone())
                .ok_or_else(|| Error::PeerNotFound(req.ble_address.clone()))?;

            session = Some(open_central_session(peripheral).await?);
        }

        let mut session = session.unwrap();
        let write_result = write_framed_request(&session.peripheral, session.mtu, &req.payload).await;
        if let Err(err) = write_result {
            session.close().await;
            return Err(err);
        }

        let response_result = read_framed_response(&mut session.notify_rx, timeout_ms).await;

        match response_result {
            Ok(payload) => {
                if keep_alive {
                    self.inner.active_sessions.lock().await.insert(key, session);
                } else {
                    session.close().await;
                }
                Ok(SignalResponse { payload })
            }
            Err(err) => {
                session.close().await;
                Err(err)
            }
        }
    }
}

async fn open_central_session(peripheral: Peripheral) -> Result<ActiveCentralSession> {
    let p_connect = peripheral.clone();
    let (mtu, mut notify_stream) = tokio::task::spawn_blocking(move || {
        p_connect
            .connect()
            .map_err(|e| Error::Ble(format!("Failed to connect BLE peripheral: {e}")))?;

        let mtu = p_connect.mtu().unwrap_or(23);
        let service = FLYING_SERVICE_UUID.to_string();
        let characteristic = FLYING_SIGNAL_CHAR_UUID.to_string();

        let stream = p_connect
            .notify(&service, &characteristic)
            .map_err(|e| Error::Ble(format!("Failed to subscribe to signal notifications: {e}")))?;

        Ok::<_, Error>((mtu, stream))
    })
    .await
    .map_err(|e| Error::Ble(format!("Task join error: {e}")))??;

    let (tx, rx) = mpsc::unbounded_channel();
    let notify_task = tokio::spawn(async move {
        while let Some(ValueChangedEvent::ValueUpdated(bytes)) = notify_stream.next().await {
            if tx.send(bytes).is_err() {
                break;
            }
        }
    });

    Ok(ActiveCentralSession {
        peripheral,
        notify_rx: rx,
        notify_task,
        mtu,
    })
}

async fn write_framed_request(peripheral: &Peripheral, mtu: u16, payload: &str) -> Result<()> {
    let framed = encode_frame(payload.as_bytes())?;
    let chunk_size = usize::from(mtu.saturating_sub(3)).clamp(20, DEFAULT_NOTIFY_CHUNK_SIZE);
    let chunks = chunk_bytes(&framed, chunk_size);
    let peripheral = peripheral.clone();

    tokio::task::spawn_blocking(move || {
        let service = FLYING_SERVICE_UUID.to_string();
        let characteristic = FLYING_SIGNAL_CHAR_UUID.to_string();
        for chunk in chunks {
            peripheral
                .write_request(&service, &characteristic, &chunk)
                .map_err(|e| Error::Ble(format!("Failed to write BLE signal chunk: {e}")))?;
        }
        Ok::<_, Error>(())
    })
    .await
    .map_err(|e| Error::Ble(format!("Task join error: {e}")))?
}

async fn read_framed_response(
    notify_rx: &mut mpsc::UnboundedReceiver<Vec<u8>>,
    timeout_ms: u64,
) -> Result<String> {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(timeout_ms);
    let mut assembler = FrameAssembler::new();

    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(Error::Timeout);
        }

        let maybe_chunk = tokio::time::timeout(remaining, notify_rx.recv())
            .await
            .map_err(|_| Error::Timeout)?;

        let Some(chunk) = maybe_chunk else {
            return Err(Error::Ble(
                "BLE notification stream closed before response completed".to_string(),
            ));
        };

        if let Some(payload) = assembler.push(&chunk)? {
            return Ok(payload);
        }
    }
}

fn parse_discovered_peripheral(peripheral: &Peripheral, local_device_id: &str) -> Option<BlePeer> {
    let services = peripheral.services().ok().unwrap_or_default();
    let has_service = services
        .iter()
        .any(|s| s.uuid().eq_ignore_ascii_case(FLYING_SERVICE_UUID));

    let mfr_decoded = peripheral
        .manufacturer_data()
        .ok()
        .and_then(|map| map.get(&FLYING_COMPANY_ID).cloned())
        .and_then(|bytes| decode_manufacturer_data(&bytes));

    if !has_service && mfr_decoded.is_none() {
        return None;
    }

    let ble_address = peripheral.address().ok()?;
    if ble_address.is_empty() {
        return None;
    }

    let (device_id, device_kind) = match mfr_decoded {
        Some((id, kind)) => (id, kind),
        None => (fallback_device_id_from_address(&ble_address), DeviceKind::Unknown),
    };

    if !local_device_id.is_empty() && device_id.eq_ignore_ascii_case(local_device_id) {
        return None;
    }

    let raw_name = peripheral.identifier().ok().unwrap_or_default();
    let name = if raw_name.trim().is_empty() {
        format!("Flying-{}", &device_id[..device_id.len().min(4)])
    } else {
        raw_name.trim().to_string()
    };

    let rssi = peripheral.rssi().ok().unwrap_or(-100);

    Some(BlePeer {
        device_id,
        name,
        device_kind,
        ble_address,
        rssi,
    })
}

fn normalize_address(address: &str) -> String {
    address.trim().to_ascii_lowercase()
}
