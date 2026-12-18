#[cfg(desktop)]
#[path = "desktop.rs"]
mod platform;
#[cfg(target_os = "android")]
#[path = "mobile.rs"]
mod platform;

use crate::{
    Capabilities, Error, GattProfile, PeripheralEvent, PeripheralOptions, PermissionState, Result,
    ScanResult, Uuid,
};
use futures_util::FutureExt;
use serde::de::DeserializeOwned;
#[cfg(desktop)]
use std::marker::PhantomData;
use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};
use tauri::async_runtime::{JoinHandle, spawn};
use tauri::{Runtime, plugin::PluginApi};
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;

const SCAN_CHANNEL_CAPACITY: usize = 128;
const CONNECTION_CHANNEL_CAPACITY: usize = 128;
#[cfg(desktop)]
const PERIPHERAL_CHANNEL_CAPACITY: usize = 32;
#[cfg(target_os = "android")]
const PERIPHERAL_CHANNEL_CAPACITY: usize = 64;

pub struct Ble<R: Runtime> {
    tasks: Arc<TaskManager>,
    #[cfg(target_os = "android")]
    backend: platform::Backend<R>,
    #[cfg(desktop)]
    backend: platform::Backend,
    #[cfg(desktop)]
    runtime: PhantomData<fn() -> R>,
}

impl<R: Runtime> Ble<R> {
    pub(crate) fn new<C: DeserializeOwned>(api: PluginApi<R, C>) -> Result<Self> {
        #[cfg(desktop)]
        let _ = api;

        Ok(Self {
            tasks: TaskManager::new(),
            #[cfg(target_os = "android")]
            backend: platform::Backend::new(api)?,
            #[cfg(desktop)]
            backend: platform::Backend::default(),
            #[cfg(desktop)]
            runtime: PhantomData,
        })
    }

    pub(crate) fn shutdown(&self) {
        self.tasks.shutdown();
    }

    pub async fn check_permissions(&self) -> Result<PermissionState> {
        self.backend.check_permissions().await
    }

    pub async fn request_permissions(&self) -> Result<PermissionState> {
        self.backend.request_permissions().await
    }

    pub async fn capabilities(&self) -> Result<Capabilities> {
        self.backend.capabilities().await
    }

    pub async fn start_scan(&self, service_uuids: &[Uuid]) -> Result<BleScan> {
        let (tx, rx) = mpsc::channel(SCAN_CHANNEL_CAPACITY);
        let backend = self.backend.clone();
        let services = service_uuids.to_vec();
        let (lease, ready) = self
            .tasks
            .start(TaskKind::Scan, move |ctx| async move {
                backend.scan(ctx, services, tx).await
            })
            .await?;
        let TaskReady::Scan = ready else {
            return Err(Error::Platform("Unexpected scan response".into()));
        };
        Ok(BleScan { lease, rx })
    }

    pub async fn start_peripheral(&self, options: PeripheralOptions) -> Result<BlePeripheral> {
        let (tx, rx) = mpsc::channel(PERIPHERAL_CHANNEL_CAPACITY);
        let backend = self.backend.clone();

        let (lease, ready) = self
            .tasks
            .start(TaskKind::Peripheral, move |ctx| async move {
                backend.start_peripheral(ctx, options, tx).await
            })
            .await?;
        let TaskReady::Peripheral = ready else {
            return Err(Error::Platform("Unexpected peripheral response".into()));
        };
        Ok(BlePeripheral { lease, rx })
    }

    pub async fn connect(&self, address: &str, profile: GattProfile) -> Result<BleConnection> {
        let (tx, rx) = mpsc::channel(CONNECTION_CHANNEL_CAPACITY);
        let backend = self.backend.clone();
        let address = address.to_owned();
        let (lease, ready) = self
            .tasks
            .start(
                TaskKind::Connection(address.clone()),
                move |ctx| async move { backend.connect(ctx, address, profile, tx).await },
            )
            .await?;
        let TaskReady::Connection { mtu } = ready else {
            return Err(Error::Platform("Unexpected connection response".into()));
        };
        Ok(BleConnection {
            lease,
            rx,
            writable_bytes: clamp_mtu(mtu),
        })
    }
}

fn clamp_mtu(mtu: usize) -> usize {
    // BlueZ may underflow a zero MTU; GATT attributes are capped at 512 bytes.
    if (20..=512).contains(&mtu) { mtu } else { 20 }
}

#[derive(PartialEq, Eq, Hash)]
enum TaskKind {
    Scan,
    Peripheral,
    Connection(String),
}

enum TaskReady {
    Scan,
    Peripheral,
    Connection { mtu: usize },
}

enum ActiveTask {
    Scan,
    Peripheral(Arc<platform::Peripheral>),
    Connection {
        connection: Arc<platform::Connection>,
        mtu: usize,
    },
}

impl ActiveTask {
    fn ready(&self) -> TaskReady {
        match self {
            Self::Scan => TaskReady::Scan,
            Self::Peripheral(_) => TaskReady::Peripheral,
            Self::Connection { mtu, .. } => TaskReady::Connection { mtu: *mtu },
        }
    }
}

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

enum Phase {
    Starting(oneshot::Sender<TaskReady>),
    Active(ActiveTask),
    Stopping,
}

struct Task {
    id: u64,
    phase: Phase,
    cancel: CancellationToken,
}

impl Task {
    fn ready(&mut self, data: ActiveTask) -> Result<()> {
        let tx = match std::mem::replace(&mut self.phase, Phase::Stopping) {
            Phase::Starting(tx) => tx,
            phase => {
                self.phase = phase;
                return Err(Error::Disconnected);
            }
        };
        if tx.send(data.ready()).is_err() {
            self.cancel.cancel();
            return Err(Error::Disconnected);
        }
        self.phase = Phase::Active(data);
        Ok(())
    }

    fn request_stop(&mut self) {
        self.phase = Phase::Stopping;
        self.cancel.cancel();
    }
}

struct TaskManager {
    tasks: Mutex<Option<HashMap<TaskKind, Task>>>,
}

impl TaskManager {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            tasks: Mutex::new(Some(HashMap::new())),
        })
    }

    fn reserve(
        self: &Arc<Self>,
        kind: TaskKind,
    ) -> Result<(Context, oneshot::Receiver<TaskReady>)> {
        let mut tasks = self.tasks.lock().unwrap();
        let tasks = tasks.as_mut().ok_or(Error::Disconnected)?;
        if tasks.contains_key(&kind) {
            return Err(Error::Busy);
        }
        let id = NEXT_ID
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
            .map_err(|_| Error::Platform("BLE task IDs exhausted".into()))?;
        let (ready, started) = oneshot::channel();
        let cancel = CancellationToken::new();
        tasks.insert(
            kind,
            Task {
                id,
                phase: Phase::Starting(ready),
                cancel: cancel.clone(),
            },
        );
        let ctx = Context {
            id,
            tasks: self.clone(),
            cancel,
        };
        Ok((ctx, started))
    }

    async fn start<F>(
        self: &Arc<Self>,
        kind: TaskKind,
        run: impl FnOnce(Context) -> F + Send + 'static,
    ) -> Result<(TaskLease, TaskReady)>
    where
        F: Future<Output = Result<()>> + Send + 'static,
    {
        let (ctx, started) = self.reserve(kind)?;
        let id = ctx.id;
        let handle = spawn(async move { run(ctx).await });
        // Dropping the start future also drops the lease and requests cancellation.
        let lease = TaskLease {
            id,
            manager: self.clone(),
            handle,
        };
        match started.await {
            Ok(data) => Ok((lease, data)),
            Err(_) => {
                lease.close().await?;
                Err(Error::Disconnected)
            }
        }
    }

    fn ready(&self, id: u64, data: ActiveTask) -> Result<()> {
        let mut tasks = self.tasks.lock().unwrap();
        let task = tasks
            .as_mut()
            .ok_or(Error::Disconnected)?
            .values_mut()
            .find(|task| task.id == id)
            .ok_or(Error::Disconnected)?;
        task.ready(data)
    }

    fn with_active<T>(&self, id: u64, get: impl FnOnce(&ActiveTask) -> Option<T>) -> Result<T> {
        let tasks = self.tasks.lock().unwrap();
        let task = tasks
            .as_ref()
            .and_then(|tasks| tasks.values().find(|task| task.id == id));
        match task.map(|task| &task.phase) {
            Some(Phase::Active(active)) => get(active).ok_or(Error::Disconnected),
            _ => Err(Error::Disconnected),
        }
    }

    fn release(&self, id: u64) {
        let mut tasks = self.tasks.lock().unwrap();
        if let Some(tasks) = tasks.as_mut()
            && let Some(task) = tasks.values_mut().find(|task| task.id == id)
        {
            task.request_stop();
        }
    }

    fn finish(&self, id: u64) {
        if let Some(tasks) = self.tasks.lock().unwrap().as_mut() {
            tasks.retain(|_, task| task.id != id);
        }
    }

    // Permanently close registration before waking workers. Cleanup runs asynchronously.
    fn shutdown(&self) {
        let tasks = self.tasks.lock().unwrap().take();
        if let Some(tasks) = tasks {
            for mut task in tasks.into_values() {
                task.request_stop();
            }
        }
    }
}

struct Context {
    id: u64,
    tasks: Arc<TaskManager>,
    cancel: CancellationToken,
}
impl Drop for Context {
    fn drop(&mut self) {
        self.tasks.finish(self.id);
    }
}

impl Context {
    #[cfg(target_os = "android")]
    fn id(&self) -> u64 {
        self.id
    }

    fn ready(&self, data: ActiveTask) -> Result<()> {
        self.tasks.ready(self.id, data)
    }

    #[cfg(desktop)]
    fn check_cancelled(&self) -> Result<()> {
        if self.cancel.is_cancelled() {
            return Err(Error::Disconnected);
        }
        Ok(())
    }

    // Startup and event delivery can be cancelled, but cleanup must finish before reuse.
    async fn run(
        &self,
        work: impl Future<Output = Result<()>>,
        cleanup: impl Future<Output = Result<()>>,
    ) -> Result<()> {
        let outcome = tokio::select! {
            biased;
            _ = self.cancel.cancelled() => Ok(Ok(())),
            result = std::panic::AssertUnwindSafe(work).catch_unwind() => result,
        };
        let result = cleanup.await;
        match outcome {
            Ok(status) => status.and(result),
            Err(payload) => std::panic::resume_unwind(payload),
        }
    }
}

struct TaskLease {
    id: u64,
    manager: Arc<TaskManager>,
    handle: JoinHandle<Result<()>>,
}

impl TaskLease {
    async fn close(mut self) -> Result<()> {
        self.manager.release(self.id);
        (&mut self.handle)
            .await
            .map_err(|e| Error::Platform(e.to_string()))?
    }
}

impl Drop for TaskLease {
    fn drop(&mut self) {
        self.manager.release(self.id);
    }
}

#[must_use = "dropping the scan stops discovery"]
pub struct BleScan {
    lease: TaskLease,
    rx: mpsc::Receiver<ScanResult>,
}

impl BleScan {
    pub async fn recv(&mut self) -> Option<ScanResult> {
        self.rx.recv().await
    }

    pub async fn stop(self) -> Result<()> {
        self.lease.close().await
    }
}

#[must_use = "dropping the peripheral stops the local GATT server"]
pub struct BlePeripheral {
    lease: TaskLease,
    rx: mpsc::Receiver<PeripheralEvent>,
}

impl BlePeripheral {
    pub async fn indicate(&self, data: Vec<u8>) -> Result<()> {
        let peripheral = self
            .lease
            .manager
            .with_active(self.lease.id, |active| match active {
                ActiveTask::Peripheral(peripheral) => Some(Arc::clone(peripheral)),
                _ => None,
            })?;
        peripheral.indicate(data).await
    }

    pub async fn recv(&mut self) -> Option<PeripheralEvent> {
        self.rx.recv().await
    }

    pub async fn stop(self) -> Result<()> {
        self.lease.close().await
    }
}

#[must_use = "dropping the connection initiates disconnect"]
pub struct BleConnection {
    lease: TaskLease,
    rx: mpsc::Receiver<Vec<u8>>,
    writable_bytes: usize,
}

impl BleConnection {
    pub async fn write(&self, data: Vec<u8>) -> Result<()> {
        let connection = self
            .lease
            .manager
            .with_active(self.lease.id, |active| match active {
                ActiveTask::Connection { connection, .. } => Some(Arc::clone(connection)),
                _ => None,
            })?;
        connection.write(data).await
    }

    pub fn writable_bytes(&self) -> usize {
        self.writable_bytes
    }

    pub async fn recv(&mut self) -> Option<Vec<u8>> {
        self.rx.recv().await
    }

    pub async fn disconnect(self) -> Result<()> {
        self.lease.close().await
    }
}

#[cfg(test)]
mod tests {
    use crate::task::*;
    use std::time::Duration;
    use tokio::time::timeout;

    const LIMIT: Duration = Duration::from_secs(5);

    #[test]
    fn reservations_are_exclusive_per_kind_and_address() {
        let tasks = TaskManager::new();
        let scan = tasks.reserve(TaskKind::Scan).unwrap();
        let _server = tasks.reserve(TaskKind::Peripheral).unwrap();
        let _first = tasks.reserve(TaskKind::Connection("A".into())).unwrap();
        let _second = tasks.reserve(TaskKind::Connection("B".into())).unwrap();
        assert!(matches!(tasks.reserve(TaskKind::Scan), Err(Error::Busy)));
        assert!(matches!(
            tasks.reserve(TaskKind::Peripheral),
            Err(Error::Busy)
        ));
        assert!(matches!(
            tasks.reserve(TaskKind::Connection("A".into())),
            Err(Error::Busy)
        ));
        drop(scan);
        assert!(tasks.reserve(TaskKind::Scan).is_ok());
    }

    async fn start_scan(
        tasks: &Arc<TaskManager>,
        events: impl Future<Output = ()> + Send + 'static,
        cleanup: impl Future<Output = Result<()>> + Send + 'static,
    ) -> BleScan {
        let (lease, data) = tasks
            .start(TaskKind::Scan, move |ctx| async move {
                ctx.run(
                    async {
                        ctx.ready(ActiveTask::Scan)?;
                        events.await;
                        Ok(())
                    },
                    cleanup,
                )
                .await
            })
            .await
            .unwrap();
        assert!(matches!(data, TaskReady::Scan));
        let (_, rx) = mpsc::channel(1);
        BleScan { lease, rx }
    }

    #[tokio::test]
    async fn cancellation_keeps_slot_until_cleanup_finishes() {
        let tasks = TaskManager::new();
        let (started, cleaning) = oneshot::channel();
        let (finish, wait) = oneshot::channel();
        let scan = start_scan(&tasks, std::future::pending(), async move {
            started.send(()).unwrap();
            wait.await.unwrap();
            Ok(())
        })
        .await;
        let close = tokio::spawn(scan.lease.close());
        timeout(LIMIT, cleaning).await.unwrap().unwrap();
        assert!(matches!(tasks.reserve(TaskKind::Scan), Err(Error::Busy)));
        finish.send(()).unwrap();
        timeout(LIMIT, close).await.unwrap().unwrap().unwrap();
        assert!(tasks.reserve(TaskKind::Scan).is_ok());
    }

    #[tokio::test]
    async fn stale_lease_cannot_cancel_replacement() {
        let tasks = TaskManager::new();
        let mut old = start_scan(&tasks, async {}, async { Ok(()) }).await;
        timeout(LIMIT, &mut old.lease.handle)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let (replacement, _started) = tasks.reserve(TaskKind::Scan).unwrap();
        drop(old);
        assert!(!replacement.cancel.is_cancelled());
    }

    #[test]
    fn lookup_only_exposes_active_tasks() {
        let tasks = TaskManager::new();
        let (ctx, mut started) = tasks.reserve(TaskKind::Scan).unwrap();
        let id = ctx.id;
        let scan = |active: &ActiveTask| matches!(active, ActiveTask::Scan).then_some(());

        assert!(matches!(
            tasks.with_active(id, scan),
            Err(Error::Disconnected)
        ));
        ctx.ready(ActiveTask::Scan).unwrap();
        assert!(matches!(started.try_recv(), Ok(TaskReady::Scan)));
        assert!(tasks.with_active(id, scan).is_ok());

        tasks.release(id);
        assert!(matches!(
            tasks.with_active(id, scan),
            Err(Error::Disconnected)
        ));
        drop(ctx);
        let (replacement, _) = tasks.reserve(TaskKind::Scan).unwrap();
        assert_ne!(replacement.id, id);
        assert!(matches!(
            tasks.with_active(id, scan),
            Err(Error::Disconnected)
        ));
    }

    #[test]
    fn ready_only_succeeds_once() {
        let tasks = TaskManager::new();
        let (ctx, mut started) = tasks.reserve(TaskKind::Scan).unwrap();
        ctx.ready(ActiveTask::Scan).unwrap();
        assert!(matches!(started.try_recv(), Ok(TaskReady::Scan)));
        assert!(matches!(
            ctx.ready(ActiveTask::Scan),
            Err(Error::Disconnected)
        ));
        assert!(!ctx.cancel.is_cancelled());
    }

    #[test]
    fn abandoned_ready_receiver_cancels_task() {
        let tasks = TaskManager::new();
        let (ctx, started) = tasks.reserve(TaskKind::Scan).unwrap();
        drop(started);
        assert!(matches!(
            ctx.ready(ActiveTask::Scan),
            Err(Error::Disconnected)
        ));
        assert!(ctx.cancel.is_cancelled());
        assert!(matches!(tasks.reserve(TaskKind::Scan), Err(Error::Busy)));
    }

    #[test]
    fn cancellation_prevents_late_ready_and_keeps_reservation() {
        let tasks = TaskManager::new();
        let (ctx, mut started) = tasks.reserve(TaskKind::Scan).unwrap();
        tasks.release(ctx.id);
        assert!(ctx.cancel.is_cancelled());
        assert!(matches!(
            ctx.ready(ActiveTask::Scan),
            Err(Error::Disconnected)
        ));
        assert!(matches!(
            started.try_recv(),
            Err(oneshot::error::TryRecvError::Closed)
        ));
        assert!(matches!(tasks.reserve(TaskKind::Scan), Err(Error::Busy)));
        drop(ctx);
        assert!(tasks.reserve(TaskKind::Scan).is_ok());
    }

    #[test]
    fn task_ids_are_unique_across_managers() {
        let first = TaskManager::new();
        let second = TaskManager::new();
        let (a, _) = first.reserve(TaskKind::Scan).unwrap();
        let (b, _) = second.reserve(TaskKind::Scan).unwrap();
        assert_ne!(a.id, b.id);
    }

    #[tokio::test]
    async fn shutdown_cancels_running_and_starting_tasks() {
        let tasks = TaskManager::new();
        let mut scan = start_scan(&tasks, std::future::pending(), async { Ok(()) }).await;
        let (entered, wait) = oneshot::channel();
        let manager = tasks.clone();
        let server = tokio::spawn(async move {
            manager
                .start(TaskKind::Peripheral, |ctx| async move {
                    ctx.run(
                        async {
                            entered.send(()).unwrap();
                            ctx.ready(std::future::pending().await)
                        },
                        async { Ok(()) },
                    )
                    .await
                })
                .await
        });
        timeout(LIMIT, wait).await.unwrap().unwrap();
        tasks.shutdown();
        assert!(matches!(
            tasks.reserve(TaskKind::Connection("A".into())),
            Err(Error::Disconnected)
        ));
        assert!(matches!(
            timeout(LIMIT, server).await.unwrap().unwrap(),
            Err(Error::Disconnected)
        ));
        timeout(LIMIT, &mut scan.lease.handle)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(matches!(
            tasks.reserve(TaskKind::Scan),
            Err(Error::Disconnected)
        ));
        assert!(matches!(
            tasks.reserve(TaskKind::Peripheral),
            Err(Error::Disconnected)
        ));
    }

    #[test]
    fn shutdown_is_idempotent_and_rejects_late_ready() {
        let tasks = TaskManager::new();
        let (ctx, mut started) = tasks.reserve(TaskKind::Scan).unwrap();
        tasks.shutdown();
        tasks.shutdown();
        assert!(ctx.cancel.is_cancelled());
        assert!(matches!(
            started.try_recv(),
            Err(oneshot::error::TryRecvError::Closed)
        ));
        assert!(matches!(
            ctx.ready(ActiveTask::Scan),
            Err(Error::Disconnected)
        ));
        drop(ctx);
        assert!(matches!(
            tasks.reserve(TaskKind::Scan),
            Err(Error::Disconnected)
        ));
    }

    #[tokio::test]
    async fn close_after_shutdown_waits_for_cleanup_and_reports_its_error() {
        let tasks = TaskManager::new();
        let (entered, cleaning) = oneshot::channel();
        let (finish, wait) = oneshot::channel();
        let scan = start_scan(&tasks, std::future::pending(), async move {
            entered.send(()).unwrap();
            wait.await.unwrap();
            Err(Error::PermissionDenied)
        })
        .await;
        tasks.shutdown();
        timeout(LIMIT, cleaning).await.unwrap().unwrap();
        let close = scan.lease.close();
        tokio::pin!(close);
        assert!(futures_util::poll!(&mut close).is_pending());
        finish.send(()).unwrap();
        assert!(matches!(
            timeout(LIMIT, close).await,
            Ok(Err(Error::PermissionDenied))
        ));
    }

    #[tokio::test]
    async fn stop_interrupts_a_blocked_send_and_returns_cleanup_error() {
        let tasks = TaskManager::new();
        let (ready, started) = oneshot::channel();
        let (tx, mut rx) = mpsc::channel(1);
        let (lease, data) = tasks
            .start(TaskKind::Scan, move |ctx| async move {
                ctx.run(
                    async {
                        ctx.ready(ActiveTask::Scan)?;
                        let result = ScanResult {
                            address: "A".into(),
                            name: None,
                            rssi: None,
                            service_uuids: vec![],
                            manufacturer_data: HashMap::new(),
                        };
                        tx.send(result.clone()).await.unwrap();
                        ready.send(()).unwrap();
                        let _ = tx.send(result).await;
                        Ok(())
                    },
                    async { Err(Error::Disconnected) },
                )
                .await
            })
            .await
            .unwrap();
        timeout(LIMIT, started).await.unwrap().unwrap();
        assert!(matches!(
            timeout(LIMIT, lease.close()).await,
            Ok(Err(Error::Disconnected))
        ));
        assert!(matches!(data, TaskReady::Scan));
        assert_eq!(rx.recv().await.unwrap().address, "A");
        assert!(rx.recv().await.is_none());
    }

    #[tokio::test]
    async fn dropping_task_requests_cleanup() {
        let tasks = TaskManager::new();
        let (done, cleaned) = oneshot::channel();
        let scan = start_scan(&tasks, std::future::pending(), async move {
            done.send(()).unwrap();
            Ok(())
        })
        .await;
        drop(scan);
        timeout(LIMIT, cleaned).await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn finished_loop_cleans_up_while_handle_is_alive() {
        let tasks = TaskManager::new();
        let (done, cleaned) = oneshot::channel();
        let scan = start_scan(&tasks, async {}, async move {
            done.send(()).unwrap();
            Ok(())
        })
        .await;
        timeout(LIMIT, cleaned).await.unwrap().unwrap();
        scan.lease.close().await.unwrap();
    }

    #[tokio::test]
    async fn panic_after_ready_runs_cleanup_before_releasing_slot() {
        let tasks = TaskManager::new();
        let manager = tasks.clone();
        let (done, cleaned) = oneshot::channel();
        let mut scan = start_scan(&tasks, async { panic!("event loop failed") }, async move {
            assert!(matches!(manager.reserve(TaskKind::Scan), Err(Error::Busy)));
            done.send(()).unwrap();
            Ok(())
        })
        .await;
        timeout(LIMIT, cleaned).await.unwrap().unwrap();
        assert!(
            timeout(LIMIT, &mut scan.lease.handle)
                .await
                .unwrap()
                .is_err()
        );
        assert!(tasks.reserve(TaskKind::Scan).is_ok());
    }

    #[tokio::test]
    async fn startup_failure_returns_original_error_and_releases_slot() {
        let tasks = TaskManager::new();
        let result = tasks
            .start(TaskKind::Scan, |ctx| async move {
                ctx.run(async { Err(Error::PermissionDenied) }, async {
                    Err(Error::Disconnected)
                })
                .await
            })
            .await;
        assert!(matches!(result, Err(Error::PermissionDenied)));
        assert!(tasks.reserve(TaskKind::Scan).is_ok());
    }

    #[tokio::test]
    async fn dropping_start_before_native_ready_still_cleans_up() {
        let tasks = TaskManager::new();
        let (entered, wait) = oneshot::channel();
        let (resume, paused) = oneshot::channel();
        let (done, cleaned) = oneshot::channel();
        let manager = tasks.clone();
        let start = tokio::spawn(async move {
            manager
                .start(TaskKind::Scan, |ctx| async move {
                    entered.send(()).unwrap();
                    paused.await.unwrap();
                    ctx.run(
                        async {
                            ctx.ready(ActiveTask::Scan)?;
                            std::future::pending().await
                        },
                        async move {
                            done.send(()).unwrap();
                            Ok(())
                        },
                    )
                    .await
                })
                .await
        });
        timeout(LIMIT, wait).await.unwrap().unwrap();
        start.abort();
        assert!(matches!(start.await, Err(e) if e.is_cancelled()));
        assert!(matches!(tasks.reserve(TaskKind::Scan), Err(Error::Busy)));
        resume.send(()).unwrap();
        timeout(LIMIT, cleaned).await.unwrap().unwrap();
    }
}
