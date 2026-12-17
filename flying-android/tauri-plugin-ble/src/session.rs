use crate::{
    AdapterState, Backend, Ble, ConnectionId, Error, InboundEvent, PeripheralId, PeripheralOptions,
    RequestId, Result, ScanOptions, ScanResult,
    connection::Link,
    protocol::{Inbox, notified_tag},
};
use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};
use tauri::{
    Runtime,
    async_runtime::{JoinHandle, spawn},
};
use tokio::sync::{Mutex as AsyncMutex, RwLock, mpsc, oneshot};

pub(crate) type Sink = Arc<SessionManager>;
type Results = Arc<Mutex<HashMap<PeripheralId, ScanResult>>>;

#[derive(Default)]
pub(crate) struct SessionManager {
    sequence: AtomicU64,
    // Shutdown waits for native workers; server teardown also drains any staged reply.
    pub(crate) workers: RwLock<()>,
    replies: AsyncMutex<()>,
    pub(crate) closed: AtomicBool,
    scan: Mutex<Slot<Scan>>,
    peripheral: Mutex<Slot<Peripheral>>,
    pub(crate) links: Mutex<HashMap<ConnectionId, Arc<Link>>>,
}

#[derive(Default)]
struct Scan {
    options: ScanOptions,
    results: Results,
    updates: Option<mpsc::Sender<ScanResult>>,
}

#[derive(Default)]
struct Peripheral {
    inbox: Inbox,
    inbound: Option<mpsc::Sender<InboundEvent>>,
}

// A stop request fences callbacks immediately, but the slot stays occupied until
// the worker has drained native startup and released the resource.
#[derive(Default)]
struct Slot<T> {
    epoch: Option<u64>,
    stop: Option<oneshot::Sender<Result<()>>>,
    data: T,
}

impl<T> Slot<T> {
    fn reserve(
        &mut self,
        manager: &SessionManager,
        data: T,
    ) -> Result<(u64, oneshot::Receiver<Result<()>>)> {
        if manager.closed.load(Ordering::Acquire) {
            return Err(Error::Closed);
        }
        if self.epoch.is_some() {
            return Err(Error::Busy);
        }
        let epoch = manager.next_id();
        let (tx, rx) = oneshot::channel();
        *self = Self {
            epoch: Some(epoch),
            stop: Some(tx),
            data,
        };
        Ok((epoch, rx))
    }
    fn active(&mut self, epoch: u64) -> Option<&mut T> {
        (self.epoch == Some(epoch) && self.stop.is_some()).then_some(&mut self.data)
    }
    fn stop(&mut self, result: Result<()>) {
        if let Some(tx) = self.stop.take() {
            let _ = tx.send(result);
        }
    }
}

#[derive(Clone, Copy)]
enum Role {
    Scan,
    Peripheral,
}

impl SessionManager {
    pub(crate) fn next_id(&self) -> u64 {
        self.sequence.fetch_add(1, Ordering::Relaxed) + 1
    }

    pub(crate) fn discovered(&self, peer: &PeripheralId) -> bool {
        self.scan
            .lock()
            .unwrap()
            .data
            .results
            .lock()
            .unwrap()
            .contains_key(peer)
    }

    pub(crate) fn discovered_with(&self, epoch: u64, result: ScanResult, cache: impl FnOnce()) {
        let mut slot = self.scan.lock().unwrap();
        let Some(scan) = slot.active(epoch) else {
            return;
        };
        if !scan.options.matches(&result) {
            return;
        }
        // Duplicate reports can still refresh the platform's native handle.
        cache();
        let mut results = scan.results.lock().unwrap();
        if !scan.options.allow_duplicates && results.get(&result.peripheral_id) == Some(&result) {
            return;
        }
        results.insert(result.peripheral_id.clone(), result.clone());
        if let Some(tx) = &scan.updates {
            let _ = tx.try_send(result);
        }
    }

    fn stop(&self, epoch: u64, result: Result<()>) {
        let mut scan = self.scan.lock().unwrap();
        if scan.epoch == Some(epoch) {
            scan.stop(result);
            return;
        }
        drop(scan);
        let mut server = self.peripheral.lock().unwrap();
        if server.epoch == Some(epoch) {
            server.stop(result);
        }
    }

    pub(crate) fn failed(&self, epoch: u64, reason: String) {
        self.stop(epoch, Err(Error::Backend(reason)));
    }

    pub(crate) fn adapter(&self, state: AdapterState) {
        if matches!(
            state,
            AdapterState::PoweredOff | AdapterState::Unavailable | AdapterState::Unauthorized
        ) {
            let reason = format!("adapter {state:?}");
            self.scan
                .lock()
                .unwrap()
                .stop(Err(Error::Backend(reason.clone())));
            self.peripheral
                .lock()
                .unwrap()
                .stop(Err(Error::Backend(reason.clone())));
            for link in self.links.lock().unwrap().values() {
                link.close(reason.clone());
            }
        }
    }

    pub(crate) fn shutdown(&self) -> Option<Vec<Arc<Link>>> {
        if self.closed.swap(true, Ordering::AcqRel) {
            return None;
        }
        self.scan.lock().unwrap().stop(Err(Error::Closed));
        self.peripheral.lock().unwrap().stop(Err(Error::Closed));
        let links = self.links.lock().unwrap();
        for link in links.values() {
            link.close("plugin shutdown".into());
        }
        Some(links.values().cloned().collect())
    }

    pub(crate) fn disconnected(&self, id: ConnectionId, reason: String) {
        if let Some(link) = self.links.lock().unwrap().get(&id) {
            link.close(reason);
        }
    }
    pub(crate) fn notified(&self, id: ConnectionId, data: &[u8]) {
        if let Some(tag) = notified_tag(data)
            && let Some(link) = self.links.lock().unwrap().get(&id)
        {
            link.notify_tag(tag);
        }
    }

    pub(crate) fn client_connected(&self, epoch: u64, address: String) {
        if let Some(server) = self.peripheral.lock().unwrap().active(epoch) {
            server.inbox.client_connected(address);
        }
    }
    pub(crate) fn client_disconnected(&self, epoch: u64, address: &str) {
        if let Some(server) = self.peripheral.lock().unwrap().active(epoch) {
            server.inbox.client_disconnected(address);
        }
    }
    pub(crate) fn inbound(&self, epoch: u64, chunk: Vec<u8>) {
        let mut slot = self.peripheral.lock().unwrap();
        let Some(server) = slot.active(epoch) else {
            return;
        };
        let Some(event) = server.inbox.push(&chunk) else {
            return;
        };
        if let Some(tx) = &server.inbound
            && let Err(err) = tx.try_send(event)
            && let InboundEvent::Request { request_id, .. } = err.into_inner()
        {
            server.inbox.discard_undelivered(request_id);
        }
    }
    #[cfg(desktop)]
    pub(crate) fn has_clients(&self, epoch: u64) -> bool {
        self.peripheral
            .lock()
            .unwrap()
            .active(epoch)
            .is_some_and(|s| s.inbox.has_clients())
    }
    #[cfg(desktop)]
    pub(crate) fn can_reply(&self, epoch: u64, session: u64) -> bool {
        self.peripheral
            .lock()
            .unwrap()
            .active(epoch)
            .is_some_and(|s| s.inbox.session == session)
    }
    #[cfg(desktop)]
    pub(crate) fn read_local_response(&self, epoch: u64) -> Vec<u8> {
        self.peripheral
            .lock()
            .unwrap()
            .active(epoch)
            .map(|s| s.inbox.read_local())
            .unwrap_or_default()
    }
    #[cfg(target_os = "android")]
    pub(crate) fn response_read(&self, epoch: u64, data: &[u8]) {
        if let Some(server) = self.peripheral.lock().unwrap().active(epoch) {
            server.inbox.read(data);
        }
    }
}

struct SessionLease {
    sink: Sink,
    epoch: u64,
    worker: JoinHandle<Result<()>>,
}

impl SessionLease {
    async fn stop(mut self) -> Result<()> {
        self.sink.stop(self.epoch, Ok(()));
        (&mut self.worker)
            .await
            .map_err(|e| Error::Backend(e.to_string()))?
    }
}
impl Drop for SessionLease {
    fn drop(&mut self) {
        self.sink.stop(self.epoch, Ok(()));
    }
}

impl<R: Runtime> Ble<R> {
    async fn start(
        &self,
        role: Role,
        epoch: u64,
        mut stop: oneshot::Receiver<Result<()>>,
        start: impl Future<Output = Result<()>> + Send + 'static,
    ) -> Result<SessionLease> {
        let sink = self.sink.clone();
        let backend = self.backend.clone();
        let (ready, started) = oneshot::channel();
        let worker = spawn(async move {
            let _worker = sink.workers.read().await;
            if sink.closed.load(Ordering::Acquire) {
                return Err(Error::Closed);
            }
            // Cancellation can win while the worker is still queued. Never start
            // the radio after shutdown, or drop an already-started native call.
            let result = if let Ok(result) = stop.try_recv() {
                result
            } else {
                match start.await {
                    Err(e) => Err(e),
                    Ok(()) => {
                        if stop.is_empty() {
                            let _ = ready.send(());
                        }
                        stop.await.unwrap_or(Err(Error::Closed))
                    }
                }
            };
            let released = match role {
                Role::Scan => {
                    let result = backend.stop_scan().await;
                    let mut scan = sink.scan.lock().unwrap();
                    scan.data.updates = None;
                    scan.epoch = None;
                    scan.stop = None;
                    result
                }
                Role::Peripheral => {
                    let _gate = sink.replies.lock().await;
                    let result = backend.stop_peripheral().await;
                    *sink.peripheral.lock().unwrap() = Slot::default();
                    result
                }
            };
            result.and(released)
        });
        let lease = SessionLease {
            sink: self.sink.clone(),
            epoch,
            worker,
        };
        if started.await.is_err() {
            lease.stop().await?;
            return Err(Error::Closed);
        }
        Ok(lease)
    }

    pub async fn start_scan(&self, options: ScanOptions) -> Result<BleScan> {
        let (updates, rx) = mpsc::channel(128);
        let results = Results::default();
        let scan = Scan {
            options: options.clone(),
            results: results.clone(),
            updates: Some(updates),
        };
        let (epoch, stop) = self.sink.scan.lock().unwrap().reserve(&self.sink, scan)?;
        let backend = self.backend.clone();
        let lease = self
            .start(Role::Scan, epoch, stop, async move {
                backend.start_scan(epoch, options).await
            })
            .await?;
        Ok(BleScan {
            lease,
            results,
            updates: rx,
        })
    }

    pub async fn start_peripheral(&self, options: PeripheralOptions) -> Result<BlePeripheral<R>> {
        options.profile.validate()?;
        let (tx, inbound) = mpsc::channel(32);
        let server = Peripheral {
            inbox: Inbox::default(),
            inbound: Some(tx),
        };
        let (epoch, stop) = self
            .sink
            .peripheral
            .lock()
            .unwrap()
            .reserve(&self.sink, server)?;
        let backend = self.backend.clone();
        let lease = self
            .start(Role::Peripheral, epoch, stop, async move {
                backend.start_peripheral(epoch, options).await
            })
            .await?;
        Ok(BlePeripheral {
            lease,
            inbound,
            backend: self.backend.clone(),
        })
    }
}

#[must_use = "dropping the scan stops discovery"]
pub struct BleScan {
    lease: SessionLease,
    results: Results,
    updates: mpsc::Receiver<ScanResult>,
}
impl BleScan {
    /// Bounded updates. If the consumer falls behind, results() retains the latest report per peer.
    pub async fn recv(&mut self) -> Option<ScanResult> {
        self.updates.recv().await
    }
    pub fn results(&self) -> Vec<ScanResult> {
        self.results.lock().unwrap().values().cloned().collect()
    }
    pub async fn stop(self) -> Result<()> {
        self.lease.stop().await
    }
}

#[must_use = "dropping the peripheral stops the local GATT server"]
pub struct BlePeripheral<R: Runtime> {
    lease: SessionLease,
    inbound: mpsc::Receiver<InboundEvent>,
    backend: Arc<Backend<R>>,
}
impl<R: Runtime> BlePeripheral<R> {
    pub async fn recv(&mut self) -> Option<InboundEvent> {
        self.inbound.recv().await
    }
    pub async fn reply(&self, id: RequestId, data: impl Into<Vec<u8>>) -> Result<()> {
        let epoch = self.lease.epoch;
        let sink = self.lease.sink.clone();
        let backend = self.backend.clone();
        let data = data.into();
        spawn(async move {
            let _gate = sink.replies.lock().await;
            let (session, frame) = sink
                .peripheral
                .lock()
                .unwrap()
                .active(epoch)
                .ok_or(Error::Superseded)?
                .inbox
                .reply(id, data)?;
            let result = backend.stage(epoch, session, frame).await;
            if let Err(e) = &result
                && !matches!(e, Error::Disconnected)
            {
                sink.failed(epoch, e.to_string());
            }
            result
        })
        .await
        .map_err(|e| Error::Backend(e.to_string()))?
    }
    pub async fn stop(self) -> Result<()> {
        self.lease.stop().await
    }
}
