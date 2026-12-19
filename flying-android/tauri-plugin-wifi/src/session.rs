use crate::{Credentials, Error, Result, SessionData, WifiMode, platform::Connection};
use std::{
    net::Ipv4Addr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tauri::Runtime;
use tokio::sync::{oneshot, watch};
use tokio_util::sync::CancellationToken;

// Both the session manager and Android identify connections and hotspots by ID alone.
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

enum Phase {
    Starting(oneshot::Sender<Result<SessionData>>),
    Active { connection: Option<Arc<Connection>> },
    Cancelling,
    Stopping,
}

struct Session {
    id: u64,
    phase: Phase,
    cancel: CancellationToken,
    end_result: watch::Sender<Option<Result<()>>>,
}

impl Session {
    // Startup stays cancelled unless ready() successfully hands the session to the caller.
    fn take_starting(&mut self) -> Option<oneshot::Sender<Result<SessionData>>> {
        match std::mem::replace(&mut self.phase, Phase::Cancelling) {
            Phase::Starting(tx) => Some(tx),
            phase => {
                self.phase = phase;
                None
            }
        }
    }

    fn cancel_start(&mut self) {
        if let Some(tx) = self.take_starting() {
            self.cancel.cancel();
            let _ = tx.send(Err(Error::Cancelled));
        }
    }

    fn ready(&mut self, data: SessionData) -> Result<()> {
        let tx = self.take_starting().ok_or(Error::Cancelled)?;
        let connection = match &data {
            SessionData::Connection(connection) => Some(Arc::clone(connection)),
            #[cfg(not(target_os = "macos"))]
            SessionData::Hotspot(_) => None,
        };
        if tx.send(Ok(data)).is_err() {
            self.cancel.cancel();
            return Err(Error::Cancelled);
        }
        self.phase = Phase::Active { connection };
        Ok(())
    }

    fn active_connection(&self) -> Result<&Arc<Connection>> {
        match &self.phase {
            Phase::Active {
                connection: Some(connection),
            } => Ok(connection),
            _ => Err(Error::Lost),
        }
    }

    fn request_stop(&mut self) {
        match self.phase {
            Phase::Starting(_) => self.cancel_start(),
            Phase::Active { .. } => {
                self.phase = Phase::Stopping;
                self.cancel.cancel();
            }
            Phase::Cancelling | Phase::Stopping => {}
        }
    }

    fn finish(self, result: Result<()>) {
        // Losing the network also ends outstanding gateway queries.
        self.cancel.cancel();
        match self.phase {
            Phase::Starting(tx) => {
                let _ = tx.send(Err(result.err().unwrap_or(Error::Lost)));
            }
            Phase::Cancelling => {}
            Phase::Active { .. } | Phase::Stopping => {
                self.end_result.send_replace(Some(result));
            }
        }
    }
}

#[derive(Default)]
struct Slots {
    connection: Option<Session>,
    hotspot: Option<Session>,
}

impl Slots {
    fn slot_mut(&mut self, mode: WifiMode) -> &mut Option<Session> {
        match mode {
            WifiMode::Station => &mut self.connection,
            #[cfg(not(target_os = "macos"))]
            WifiMode::AccessPoint => &mut self.hotspot,
        }
    }

    fn try_insert(&mut self, mode: WifiMode, session: Session) -> Result<()> {
        let slot = self.slot_mut(mode);
        if slot.is_some() {
            return Err(Error::Busy);
        }

        *slot = Some(session);
        Ok(())
    }

    fn get_mut(&mut self, id: u64) -> Option<&mut Session> {
        self.iter_mut().find(|session| session.id == id)
    }

    fn remove(&mut self, id: u64) -> Option<Session> {
        self.connection
            .take_if(|session| session.id == id)
            .or_else(|| self.hotspot.take_if(|session| session.id == id))
    }

    fn connection(&self, id: u64) -> Option<&Session> {
        self.connection.as_ref().filter(|session| session.id == id)
    }

    fn iter_mut(&mut self) -> impl Iterator<Item = &mut Session> {
        self.connection.iter_mut().chain(self.hotspot.iter_mut())
    }
}

pub(crate) struct SessionManager {
    slots: Mutex<Slots>,
}

impl SessionManager {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            slots: Mutex::new(Slots::default()),
        })
    }

    fn connection(self: &Arc<Self>, id: u64) -> Result<(Arc<Connection>, Context)> {
        let slots = self.slots.lock().unwrap();
        let session = slots.connection(id).ok_or(Error::Lost)?;
        let connection = session.active_connection()?;
        let ctx = Context {
            id,
            sessions: self.clone(),
            cancel: session.cancel.clone(),
        };
        Ok((Arc::clone(connection), ctx))
    }

    #[cfg(target_os = "android")]
    fn bind_socket(self: &Arc<Self>, id: u64, socket: &impl std::os::fd::AsFd) -> Result<()> {
        let (connection, _) = self.connection(id)?;
        connection.bind_socket(socket)
    }

    pub(crate) async fn start<F, Fut>(
        self: &Arc<Self>,
        mode: WifiMode,
        timeout: Duration,
        run: F,
    ) -> Result<(SessionLease, SessionData)>
    where
        F: FnOnce(Context) -> Fut,
        Fut: Future<Output = Result<()>> + Send + 'static,
    {
        if timeout.is_zero() {
            return Err(Error::Invalid("timeout must be positive"));
        }

        let (tx, rx) = oneshot::channel();
        let cancel = CancellationToken::new();
        let (end_tx, end_rx) = watch::channel(None);

        let id = NEXT_ID
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
            .map_err(|_| Error::Platform("Wi-Fi session IDs exhausted".into()))?;
        let session = Session {
            id,
            phase: Phase::Starting(tx),
            cancel: cancel.clone(),
            end_result: end_tx,
        };
        self.slots.lock().unwrap().try_insert(mode, session)?;

        let lease = SessionLease {
            id,
            sessions: self.clone(),
            end_result: end_rx,
        };
        let worker = run(Context {
            id,
            sessions: self.clone(),
            cancel,
        });

        let sessions = self.clone();
        tokio::spawn(async move {
            let result = worker.await;
            sessions.finish(id, result);
        });

        let data = tokio::time::timeout(timeout, rx)
            .await
            .map_err(|_| Error::Timeout)?
            .map_err(|_| Error::Lost)??;
        Ok((lease, data))
    }

    fn ready(&self, id: u64, data: SessionData) -> Result<()> {
        let mut slots = self.slots.lock().unwrap();
        slots.get_mut(id).ok_or(Error::Cancelled)?.ready(data)
    }

    fn release(&self, id: u64) {
        let mut slots = self.slots.lock().unwrap();
        if let Some(session) = slots.get_mut(id) {
            session.request_stop();
        }
    }

    pub(crate) fn release_all(&self) {
        let mut slots = self.slots.lock().unwrap();
        for session in slots.iter_mut() {
            session.request_stop();
        }
    }

    fn finish(&self, id: u64, result: Result<()>) {
        let mut slots = self.slots.lock().unwrap();
        if let Some(session) = slots.remove(id) {
            session.finish(result);
        }
    }
}

pub(crate) struct Context {
    id: u64,
    sessions: Arc<SessionManager>,
    cancel: CancellationToken,
}

impl Context {
    #[cfg(target_os = "android")]
    pub(crate) fn id(&self) -> u64 {
        self.id
    }

    pub(crate) fn ready(&self, data: SessionData) -> Result<()> {
        self.sessions.ready(self.id, data)
    }

    pub(crate) fn is_cancelled(&self) -> bool {
        self.cancel.is_cancelled()
    }

    pub(crate) fn check_cancelled(&self) -> Result<()> {
        if self.is_cancelled() {
            return Err(Error::Cancelled);
        }
        Ok(())
    }

    // Only call from a spawn_blocking worker with an active Tokio time driver.
    #[cfg(any(target_os = "windows", target_os = "macos"))]
    pub(crate) fn sleep_or_cancel(&self, duration: Duration) -> bool {
        let _ = tokio::runtime::Handle::current()
            .block_on(async { self.run_until_cancelled(tokio::time::sleep(duration)).await });
        self.is_cancelled()
    }

    pub(crate) async fn run_until_cancelled<T>(
        &self,
        operation: impl Future<Output = T>,
    ) -> Option<T> {
        self.cancel.run_until_cancelled(operation).await
    }
}

pub(crate) struct SessionLease {
    id: u64,
    sessions: Arc<SessionManager>,
    end_result: watch::Receiver<Option<Result<()>>>,
}

impl SessionLease {
    async fn wait_for_end(&self) -> Result<()> {
        Self::wait_for_result(self.end_result.clone()).await
    }

    async fn close(self) -> Result<()> {
        let end_result = self.end_result.clone();
        drop(self);
        Self::wait_for_result(end_result).await
    }

    async fn wait_for_result(mut rx: watch::Receiver<Option<Result<()>>>) -> Result<()> {
        let result = rx
            .wait_for(Option::is_some)
            .await
            .map_err(|_| Error::Lost)?;

        result.as_ref().cloned().unwrap_or(Err(Error::Lost))
    }
}

impl Drop for SessionLease {
    fn drop(&mut self) {
        self.sessions.release(self.id);
    }
}

#[must_use = "dropping the connection requests disconnection"]
pub struct WifiConnection<R: Runtime> {
    pub(crate) lease: SessionLease,
    pub(crate) runtime: std::marker::PhantomData<fn() -> R>,
}

impl<R: Runtime> WifiConnection<R> {
    pub async fn gateway_ip(&self) -> Result<Option<Ipv4Addr>> {
        self.query_gateway(false).await
    }

    pub async fn wait_for_gateway(&self, timeout: Duration) -> Result<Ipv4Addr> {
        tokio::time::timeout(timeout, self.query_gateway(true))
            .await
            .map_err(|_| Error::GatewayUnavailable)??
            .ok_or(Error::GatewayUnavailable)
    }

    async fn query_gateway(&self, wait: bool) -> Result<Option<Ipv4Addr>> {
        let (connection, ctx) = self.lease.sessions.connection(self.lease.id)?;

        let query = async {
            loop {
                let ip = connection.gateway_ip().await?;
                if !wait || ip.is_some() {
                    return Ok(ip);
                }
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        };
        ctx.run_until_cancelled(query).await.ok_or(Error::Lost)?
    }

    pub async fn wait_for_end(&self) -> Result<()> {
        self.lease.wait_for_end().await
    }

    pub async fn disconnect(self) -> Result<()> {
        self.lease.close().await
    }

    #[cfg(target_os = "android")]
    pub fn bind_socket(&self, socket: &impl std::os::fd::AsFd) -> Result<()> {
        self.lease.sessions.bind_socket(self.lease.id, socket)
    }
}

#[must_use = "dropping the hotspot requests shutdown"]
pub struct WifiHotspot {
    pub(crate) lease: SessionLease,
    pub(crate) credentials: Credentials,
}

impl WifiHotspot {
    pub fn ssid(&self) -> &str {
        &self.credentials.ssid
    }
    pub fn password(&self) -> &str {
        &self.credentials.password
    }

    pub async fn wait_for_end(&self) -> Result<()> {
        self.lease.wait_for_end().await
    }

    pub async fn stop(self) -> Result<()> {
        self.lease.close().await
    }
}
