use std::collections::HashMap;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use futures::StreamExt;
use serde::de::DeserializeOwned;
use simplersble::{
    Adapter, CharacteristicCapability, ClientEvent, LocalCharacteristic, LocalCharacteristicEvent,
    LocalPeripheral, Peripheral, ScanEvent,
};
use tauri::{plugin::PluginApi, AppHandle, Emitter, Runtime};
use tokio::sync::Mutex as AsyncMutex;
use tokio::task::JoinHandle;
use tracing::{debug, warn};

use crate::error::{Error, Result};
use crate::models::*;
#[cfg(target_os = "linux")]
use crate::protocol::encode_manufacturer_data;
use crate::protocol::{
    chunk_bytes, decode_complete_frame, decode_manufacturer_data, encode_frame,
    fallback_device_id_from_address, FrameAssembler, DEFAULT_NOTIFY_CHUNK_SIZE, FLYING_COMPANY_ID,
    FLYING_RESPONSE_CHAR_UUID, FLYING_SERVICE_UUID, FLYING_SIGNAL_CHAR_UUID,
};

const DEFAULT_SIGNAL_TIMEOUT_MS: u64 = 65_000;
const RESPONSE_POLL_INTERVAL_MS: u64 = 200;
const MAX_GATT_READ_RESPONSE_LEN: usize = 512;

struct ActiveCentralSession {
    peripheral: Peripheral,
    chunk_size: usize,
}

impl ActiveCentralSession {
    async fn close(self) {
        let peripheral = self.peripheral;
        let _ = tokio::task::spawn_blocking(move || {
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
    _signal_char: LocalCharacteristic,
    _response_char: LocalCharacteristic,
    scan_task: JoinHandle<()>,
    char_task: JoinHandle<()>,
    client_task: JoinHandle<()>,
}

struct BleInner {
    running: AsyncMutex<Option<RunningState>>,
    discovered: Arc<StdMutex<HashMap<String, (BlePeer, Peripheral)>>>,
    active_sessions: AsyncMutex<HashMap<String, ActiveCentralSession>>,
    inbound_assembler: Arc<StdMutex<FrameAssembler>>,
    response_payload: Arc<StdMutex<Vec<u8>>>,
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
            response_payload: Arc::new(StdMutex::new(Vec::new())),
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
            overlay_granted: true,
        })
    }

    pub async fn request_permissions(&self) -> Result<PermissionStatus> {
        self.check_permissions().await
    }

    pub async fn start(&self, config: LocalDeviceInfo) -> Result<()> {
        // Stop any previous instance cleanly before starting again.
        self.stop().await?;

        let local_device_id = config.device_id.to_ascii_lowercase();
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        let config_clone = config.clone();
        let response_slot = self.inner.response_payload.clone();
        response_slot.lock().unwrap().clear();

        let (adapter, local_peripheral, signal_char, response_char) =
            tokio::task::spawn_blocking(move || {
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
                    let mfr =
                        encode_manufacturer_data(&config_clone.device_id, config_clone.device_kind);
                    if let Err(e) =
                        local_peripheral.set_advertised_manufacturer_data(FLYING_COMPANY_ID, &mfr)
                    {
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
                        &[CharacteristicCapability::WriteRequest],
                    )
                    .map_err(|e| {
                        Error::Ble(format!("Failed to add signal write characteristic: {e}"))
                    })?;

                let response_char = service
                    .add_characteristic(
                        FLYING_RESPONSE_CHAR_UUID,
                        &[CharacteristicCapability::Read],
                    )
                    .map_err(|e| {
                        Error::Ble(format!("Failed to add signal read characteristic: {e}"))
                    })?;

                response_char
                    .set_callback_on_read(move || response_slot.lock().unwrap().clone())
                    .map_err(|e| Error::Ble(format!("Failed to register read callback: {e}")))?;

                local_peripheral
                    .start()
                    .map_err(|e| Error::Ble(format!("Failed to start local peripheral: {e}")))?;

                Ok::<_, Error>((adapter, local_peripheral, signal_char, response_char))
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
                    parse_discovered_peripheral(&peripheral, &self_id_ref)
                        .map(|peer| (peer, peripheral))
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
        let response_for_writes = self.inner.response_payload.clone();
        let char_task = tokio::spawn(async move {
            while let Some(event) = char_stream.next().await {
                if let LocalCharacteristicEvent::Written(chunk) = event {
                    let result = {
                        let mut asm = assembler_for_writes.lock().unwrap();
                        asm.push(&chunk)
                    };
                    match result {
                        Ok(Some(payload)) => {
                            // Clear any previous reply immediately before delivering the new offer
                            // so the peer never reads a stale decision from an earlier transfer.
                            response_for_writes.lock().unwrap().clear();
                            eprintln!(
                                "[ble-desktop] received inbound BLE frame ({} bytes)",
                                payload.len()
                            );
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
            }
        });

        let assembler_for_clients = self.inner.inbound_assembler.clone();
        let response_for_clients = self.inner.response_payload.clone();
        let client_task = tokio::spawn(async move {
            while let Some(event) = client_stream.next().await {
                match event {
                    ClientEvent::Connected(addr) => {
                        debug!("BLE client connected: {addr}");
                        // Clear stale response on fresh connection
                        response_for_clients.lock().unwrap().clear();
                    }
                    ClientEvent::Disconnected(addr) => {
                        debug!("BLE client disconnected: {addr}");
                        assembler_for_clients.lock().unwrap().reset();
                        response_for_clients.lock().unwrap().clear();
                    }
                }
            }
        });

        let mut running = self.inner.running.lock().await;
        *running = Some(RunningState {
            adapter,
            local_peripheral,
            _signal_char: signal_char,
            _response_char: response_char,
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
        self.inner.response_payload.lock().unwrap().clear();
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
        let is_running = self.inner.running.lock().await.is_some();
        if !is_running {
            return Err(Error::NotRunning);
        }

        let framed = encode_frame(req.payload.as_bytes())?;
        if framed.len() > MAX_GATT_READ_RESPONSE_LEN {
            return Err(Error::Protocol(format!(
                "Response frame too large for GATT Read: {} bytes (max {})",
                framed.len(),
                MAX_GATT_READ_RESPONSE_LEN
            )));
        }

        eprintln!(
            "[ble-desktop] reply_signal ready on Read characteristic ({} bytes)",
            framed.len()
        );
        *self.inner.response_payload.lock().unwrap() = framed;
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
        self.ensure_scan_active().await;
        Ok(())
    }

    async fn ensure_scan_active(&self) {
        let adapter_opt = {
            let running = self.inner.running.lock().await;
            running.as_ref().map(|s| s.adapter.clone())
        };
        if let Some(adapter) = adapter_opt {
            let _ = tokio::task::spawn_blocking(move || {
                if !adapter.scan_is_active().unwrap_or(false) {
                    resume_scan_with_retry(&adapter);
                }
            })
            .await;
        }
    }

    pub async fn send_signal(&self, req: SendSignalRequest) -> Result<SignalResponse> {
        let key = normalize_address(&req.ble_address);
        let timeout_ms = req.timeout_ms.unwrap_or(DEFAULT_SIGNAL_TIMEOUT_MS);
        let keep_alive = req.keep_alive.unwrap_or(false);
        let wait_for_response = req.wait_for_response.unwrap_or(true);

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

            let adapter_opt = {
                let running = self.inner.running.lock().await;
                running.as_ref().map(|s| s.adapter.clone())
            };

            session = Some(open_central_session(peripheral, adapter_opt).await?);
        }

        let session = session.unwrap();
        let write_result =
            write_framed_request(&session.peripheral, session.chunk_size, &req.payload).await;
        if let Err(err) = write_result {
            session.close().await;
            self.ensure_scan_active().await;
            return Err(err);
        }

        if !wait_for_response {
            if keep_alive {
                self.inner.active_sessions.lock().await.insert(key, session);
            } else {
                session.close().await;
                self.ensure_scan_active().await;
            }
            return Ok(SignalResponse {
                payload: String::new(),
            });
        }

        let response_result = poll_framed_response(&session.peripheral, timeout_ms).await;

        match response_result {
            Ok(payload) => {
                if keep_alive {
                    self.inner.active_sessions.lock().await.insert(key, session);
                } else {
                    session.close().await;
                    self.ensure_scan_active().await;
                }
                Ok(SignalResponse { payload })
            }
            Err(err) => {
                session.close().await;
                self.ensure_scan_active().await;
                Err(err)
            }
        }
    }
}

async fn open_central_session(
    peripheral: Peripheral,
    adapter_opt: Option<Adapter>,
) -> Result<ActiveCentralSession> {
    let t0 = std::time::Instant::now();
    let p_connect = peripheral.clone();
    let chunk_size = tokio::task::spawn_blocking(move || {
        // Pause BLE scanning during connect() to avoid HCI radio contention on BlueZ/desktop controllers.
        let paused_scan = if let Some(ref adapter) = adapter_opt {
            if adapter.scan_is_active().unwrap_or(false) {
                let _ = adapter.scan_stop();
                true
            } else {
                false
            }
        } else {
            false
        };

        let result = (|| {
            p_connect
                .connect()
                .map_err(|e| Error::Ble(format!("Failed to connect BLE peripheral: {e}")))?;

            // Note: on Linux, SimpleBLE's `PeripheralLinux::mtu()` returns `bluez_mtu - 3`
            // and can underflow to 65533 when BlueZ reports 0.
            let raw_mtu = p_connect.mtu().unwrap_or(0);
            let chunk_size = if raw_mtu == 0 || raw_mtu > 517 {
                20usize
            } else {
                #[cfg(target_os = "linux")]
                {
                    usize::from(raw_mtu).clamp(20, DEFAULT_NOTIFY_CHUNK_SIZE)
                }
                #[cfg(not(target_os = "linux"))]
                {
                    usize::from(raw_mtu.saturating_sub(3)).clamp(20, DEFAULT_NOTIFY_CHUNK_SIZE)
                }
            };

            eprintln!(
                "[ble-desktop] connected in {}ms (raw_mtu={}, chunk_size={})",
                t0.elapsed().as_millis(),
                raw_mtu,
                chunk_size
            );

            Ok::<_, Error>(chunk_size)
        })();

        if paused_scan {
            if let Some(ref adapter) = adapter_opt {
                resume_scan_with_retry(adapter);
            }
        }

        result
    })
    .await
    .map_err(|e| Error::Ble(format!("Task join error: {e}")))??;

    Ok(ActiveCentralSession {
        peripheral,
        chunk_size,
    })
}

fn resume_scan_with_retry(adapter: &Adapter) {
    for attempt in 0..6u64 {
        match adapter.scan_start() {
            Ok(()) => return,
            Err(e) => {
                warn!(
                    "Failed to resume BLE scan (attempt {}/6): {e}",
                    attempt + 1
                );
                std::thread::sleep(Duration::from_millis(200 * (attempt + 1)));
                let _ = adapter.scan_stop();
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }
}

async fn write_framed_request(
    peripheral: &Peripheral,
    chunk_size: usize,
    payload: &str,
) -> Result<()> {
    let t0 = std::time::Instant::now();
    let framed = encode_frame(payload.as_bytes())?;
    let chunks = chunk_bytes(&framed, chunk_size);
    let chunk_count = chunks.len();
    let peripheral = peripheral.clone();

    tokio::task::spawn_blocking(move || {
        let service = FLYING_SERVICE_UUID.to_string();
        let characteristic = FLYING_SIGNAL_CHAR_UUID.to_string();
        for chunk in chunks {
            peripheral
                .write_request(&service, &characteristic, &chunk)
                .map_err(|e| Error::Ble(format!("Failed to write BLE signal chunk: {e}")))?;
        }
        eprintln!(
            "[ble-desktop] wrote {}B in {} chunk(s) ({}B/chunk) in {}ms",
            framed.len(),
            chunk_count,
            chunk_size,
            t0.elapsed().as_millis()
        );
        Ok::<_, Error>(())
    })
    .await
    .map_err(|e| Error::Ble(format!("Task join error: {e}")))?
}

async fn poll_framed_response(peripheral: &Peripheral, timeout_ms: u64) -> Result<String> {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(timeout_ms);
    let t0 = std::time::Instant::now();

    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(Error::Timeout);
        }

        let p = peripheral.clone();
        let read_res = tokio::task::spawn_blocking(move || {
            if !p.is_connected().unwrap_or(false) {
                return Err(Error::Ble(
                    "BLE peripheral disconnected while waiting for response".to_string(),
                ));
            }
            let service = FLYING_SERVICE_UUID.to_string();
            let characteristic = FLYING_RESPONSE_CHAR_UUID.to_string();
            p.read(&service, &characteristic)
                .map_err(|e| Error::Ble(format!("Failed to read BLE response: {e}")))
        })
        .await
        .map_err(|e| Error::Ble(format!("Task join error: {e}")))??;

        if let Some(payload) = decode_complete_frame(&read_res)? {
            eprintln!(
                "[ble-desktop] read complete response ({}B) after {}ms",
                payload.len(),
                t0.elapsed().as_millis()
            );
            return Ok(payload);
        }

        let sleep_dur = remaining.min(Duration::from_millis(RESPONSE_POLL_INTERVAL_MS));
        tokio::time::sleep(sleep_dur).await;
    }
}

fn parse_discovered_peripheral(peripheral: &Peripheral, local_device_id: &str) -> Option<BlePeer> {
    let services = peripheral.services().ok().unwrap_or_default();
    let has_service = services
        .iter()
        .any(|s| s.uuid().eq_ignore_ascii_case(FLYING_SERVICE_UUID));

    // Strictly require our fixed 128-bit Flying Service UUID to prevent false matches
    // from unrelated devices using private Company ID 0xFFFF.
    if !has_service {
        return None;
    }

    let mfr_decoded = peripheral
        .manufacturer_data()
        .ok()
        .and_then(|map| map.get(&FLYING_COMPANY_ID).cloned())
        .and_then(|bytes| decode_manufacturer_data(&bytes));

    let ble_address = peripheral.address().ok()?;
    if ble_address.is_empty() {
        return None;
    }

    let (device_id, device_kind) = match mfr_decoded {
        Some((id, kind)) => (id, kind),
        None => (
            fallback_device_id_from_address(&ble_address),
            DeviceKind::Unknown,
        ),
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
