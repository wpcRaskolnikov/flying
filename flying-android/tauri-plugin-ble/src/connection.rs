use crate::{Backend, Ble, ConnectionId, Error, GattProfile, PeripheralId, Result, protocol};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tauri::{Runtime, async_runtime::spawn};
use tokio::{
    sync::{Mutex, OwnedMutexGuard, oneshot, watch},
    time::timeout,
};
use uuid::Uuid;

const NOTIFY_FALLBACK: Duration = Duration::from_secs(2);

enum LinkState {
    Open,
    Closing(String),
    Closed {
        reason: String,
        error: Option<String>,
    },
}

pub(crate) struct Link {
    peer: PeripheralId,
    id: ConnectionId,
    io: Arc<Mutex<()>>,
    state: watch::Sender<LinkState>,
    notified: watch::Sender<Option<u64>>,
}

impl Link {
    fn new(peer: PeripheralId, id: ConnectionId) -> Self {
        Self {
            peer,
            id,
            io: Arc::default(),
            state: watch::channel(LinkState::Open).0,
            notified: watch::channel(None).0,
        }
    }
    fn open(&self) -> bool {
        matches!(*self.state.borrow(), LinkState::Open)
    }
    pub fn notify_tag(&self, tag: u64) {
        self.notified.send_replace(Some(tag));
    }
    fn clear_tag(&self, tag: u64) {
        self.notified.send_if_modified(|current| {
            if *current == Some(tag) {
                *current = None;
                true
            } else {
                false
            }
        });
    }
    async fn wait_for_response<F>(&self, tag: u64, mut read: impl FnMut() -> F) -> Result<Vec<u8>>
    where
        F: Future<Output = Result<Vec<u8>>>,
    {
        let mut notified = self.notified.subscribe();
        loop {
            tokio::select! {
                biased;
                _ = self.closing() => return Err(Error::Disconnected),
                _ = timeout(NOTIFY_FALLBACK, notified.wait_for(|&t| t == Some(tag))) => (),
            }
            self.clear_tag(tag);
            // Drain a read already handed to the backend, but never retry after close.
            let bytes = read().await?;
            if let Some(value) = protocol::response(tag, &bytes) {
                return Ok(value.to_vec());
            }
        }
    }
    pub fn close(&self, reason: String) {
        self.state.send_if_modified(|phase| {
            if !matches!(phase, LinkState::Open) {
                return false;
            }
            *phase = LinkState::Closing(reason);
            true
        });
    }
    async fn closing(&self) {
        let _ = self
            .state
            .subscribe()
            .wait_for(|s| !matches!(s, LinkState::Open))
            .await;
    }
    pub async fn closed(&self) -> Result<String> {
        let mut rx = self.state.subscribe();
        let status = rx
            .wait_for(|s| matches!(s, LinkState::Closed { .. }))
            .await
            .map_err(|_| Error::Closed)?;
        match &*status {
            LinkState::Closed { error: Some(e), .. } => Err(Error::Backend(e.clone())),
            LinkState::Closed { reason, .. } => Ok(reason.clone()),
            _ => unreachable!(),
        }
    }
}

/// One operation owns the native handle until its last in-flight call finishes.
/// Dropping the caller's future closes the link and drains native work in the background.
struct Operation {
    link: Arc<Link>,
    _guard: OwnedMutexGuard<()>,
    cancelled: Arc<AtomicBool>,
}

impl Operation {
    fn reserve(link: Arc<Link>) -> Result<Self> {
        if !link.open() {
            return Err(Error::Disconnected);
        }
        let guard = link.io.clone().try_lock_owned().map_err(|_| Error::Busy)?;
        Ok(Self {
            link,
            _guard: guard,
            cancelled: Arc::default(),
        })
    }
}

#[must_use = "dropping the connection initiates disconnect"]
pub struct BleConnection<R: Runtime> {
    backend: Arc<Backend<R>>,
    link: Arc<Link>,
    writable_bytes: usize,
}

impl<R: Runtime> Ble<R> {
    pub async fn connect(
        &self,
        peer: PeripheralId,
        profile: GattProfile,
    ) -> Result<BleConnection<R>> {
        profile.validate()?;
        if !self.sink.discovered(&peer) {
            return Err(Error::PeerNotFound);
        }
        let id = ConnectionId(self.sink.next_id());
        let link = Arc::new(Link::new(peer.clone(), id));
        let op = Operation::reserve(link.clone())?;
        {
            let mut links = self.sink.links.lock().unwrap();
            if self.sink.closed.load(Ordering::Acquire) {
                return Err(Error::Closed);
            }
            if links.values().any(|l| l.peer == peer) {
                return Err(Error::Busy);
            }
            links.insert(id, link.clone());
        }
        self.monitor(link.clone());
        let backend = self.backend.clone();
        let work = async move {
            let bytes = backend.connect(id, peer, profile).await?;
            // BlueZ may underflow a zero MTU. GATT attributes are capped at 512 bytes.
            let writable_bytes = if bytes > 517 {
                20
            } else {
                bytes.clamp(20, 512)
            };
            Ok(BleConnection {
                backend,
                link,
                writable_bytes,
            })
        };
        op.run(&self.backend, work).await
    }

    fn monitor(&self, link: Arc<Link>) {
        let backend = self.backend.clone();
        let sink = self.sink.clone();
        spawn(async move {
            link.closing().await;
            let _guard = link.io.lock().await;
            let error = backend
                .disconnect(link.id)
                .await
                .err()
                .map(|e| e.to_string());
            sink.links.lock().unwrap().remove(&link.id);
            link.state.send_modify(|state| {
                if let LinkState::Closing(reason) = state {
                    *state = LinkState::Closed {
                        reason: std::mem::take(reason),
                        error,
                    };
                }
            });
        });
    }
}

impl<R: Runtime> BleConnection<R> {
    pub fn peripheral_id(&self) -> &PeripheralId {
        &self.link.peer
    }
    pub fn writable_bytes(&self) -> usize {
        self.writable_bytes
    }
    pub async fn send(&self, data: impl Into<Vec<u8>>) -> Result<()> {
        self.exchange(data.into(), false).await.map(drop)
    }
    pub async fn request(&self, data: impl Into<Vec<u8>>) -> Result<Vec<u8>> {
        self.exchange(data.into(), true).await
    }
    /// Wait for native cleanup and return the disconnect reason.
    pub async fn wait_for_end(&self) -> Result<String> {
        self.link.closed().await
    }
    pub async fn disconnect(self) -> Result<()> {
        self.link.close("local disconnect".into());
        self.wait_for_end().await.map(drop)
    }

    async fn exchange(&self, data: Vec<u8>, request: bool) -> Result<Vec<u8>> {
        if data.len() > protocol::MAX_DATA {
            return Err(Error::Protocol("payload exceeds 16 KiB"));
        }
        let link = self.link.clone();
        let id = link.id;
        let op = Operation::reserve(link.clone())?;
        let cancelled = op.cancelled.clone();
        let backend = self.backend.clone();
        let mtu = self.writable_bytes;
        op.run(&self.backend, async move {
            let tag = Uuid::new_v4().as_u128() as u64;
            let transfer = protocol::Transfer {
                data,
                mtu,
                tag,
                request,
            };
            backend.write_chunks(id, transfer, cancelled).await?;
            if !request {
                return Ok(Vec::new());
            }
            link.wait_for_response(tag, || backend.read(id)).await
        })
        .await
    }
}

impl<R: Runtime> Drop for BleConnection<R> {
    fn drop(&mut self) {
        self.link.close("connection handle dropped".into());
    }
}

impl Operation {
    async fn run<R: Runtime, T: Send + 'static>(
        self,
        _backend: &Arc<Backend<R>>,
        work: impl Future<Output = Result<T>> + Send + 'static,
    ) -> Result<T> {
        #[cfg(target_os = "android")]
        let backend = _backend.clone();
        let op = self;
        let (mut tx, rx) = oneshot::channel();
        spawn(async move {
            // Cancellation can win before the first poll. Don't start native work while draining.
            let work = async {
                if !op.link.open() {
                    return Err(Error::Disconnected);
                }
                work.await
            };
            tokio::pin!(work);
            let reason = tokio::select! {
                biased;
                _ = op.link.closing() => "BLE connection closed",
                _ = tx.closed() => "caller dropped operation",
                result = &mut work => {
                    let result = if op.link.open() { result } else { Err(Error::Disconnected) };
                    if let Err(e) = &result {
                        op.link.close(e.to_string());
                    }
                    drop(op._guard);
                    if tx.send(result).is_err() {
                        op.link.close("caller dropped".into());
                    }
                    return;
                }
            };
            op.cancelled.store(true, Ordering::Relaxed);
            op.link.close(reason.into());
            let _ = tx.send(Err(Error::Disconnected));
            // Dropping a spawn_blocking/PluginHandle future would orphan its native work.
            #[cfg(target_os = "android")]
            let _ = backend.cancel_io(op.link.id).await;
            let _ = work.await;
        });
        rx.await.map_err(|_| Error::Closed)?
    }
}
