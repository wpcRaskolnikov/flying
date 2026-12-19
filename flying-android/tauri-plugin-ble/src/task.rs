use crate::{Error, PeripheralEvent, Result, ScanResult, TaskData, TaskKind};
use futures_util::FutureExt;
use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};
use tauri::async_runtime::{JoinHandle, spawn};
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

enum Phase {
    Starting(oneshot::Sender<TaskData>),
    Active(TaskData),
    Stopping,
}

struct Task {
    id: u64,
    phase: Phase,
    cancel: CancellationToken,
}

impl Task {
    fn ready(&mut self, data: TaskData) -> Result<()> {
        let tx = match std::mem::replace(&mut self.phase, Phase::Stopping) {
            Phase::Starting(tx) => tx,
            phase => {
                self.phase = phase;
                return Err(Error::Disconnected);
            }
        };
        if tx.send(data.clone()).is_err() {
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

pub(crate) struct TaskManager {
    tasks: Mutex<Option<HashMap<TaskKind, Task>>>,
}

impl TaskManager {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            tasks: Mutex::new(Some(HashMap::new())),
        })
    }

    fn reserve(self: &Arc<Self>, kind: TaskKind) -> Result<(Context, oneshot::Receiver<TaskData>)> {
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

    pub(crate) async fn start<F>(
        self: &Arc<Self>,
        kind: TaskKind,
        run: impl FnOnce(Context) -> F + Send + 'static,
    ) -> Result<(TaskLease, TaskData)>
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

    fn ready(&self, id: u64, data: TaskData) -> Result<()> {
        let mut tasks = self.tasks.lock().unwrap();
        let task = tasks
            .as_mut()
            .ok_or(Error::Disconnected)?
            .values_mut()
            .find(|task| task.id == id)
            .ok_or(Error::Disconnected)?;
        task.ready(data)
    }

    fn with_active<T>(&self, id: u64, get: impl FnOnce(&TaskData) -> Option<T>) -> Result<T> {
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
    pub(crate) fn shutdown(&self) {
        let tasks = self.tasks.lock().unwrap().take();
        if let Some(tasks) = tasks {
            for mut task in tasks.into_values() {
                task.request_stop();
            }
        }
    }
}

pub(crate) struct Context {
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
    pub(crate) fn id(&self) -> u64 {
        self.id
    }

    pub(crate) fn ready(&self, data: TaskData) -> Result<()> {
        self.tasks.ready(self.id, data)
    }

    #[cfg(desktop)]
    pub(crate) fn check_cancelled(&self) -> Result<()> {
        if self.cancel.is_cancelled() {
            return Err(Error::Disconnected);
        }
        Ok(())
    }

    // Startup and event delivery can be cancelled, but cleanup must finish before reuse.
    pub(crate) async fn run(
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

pub(crate) struct TaskLease {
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
    pub(crate) lease: TaskLease,
    pub(crate) rx: mpsc::Receiver<ScanResult>,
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
    pub(crate) lease: TaskLease,
    pub(crate) rx: mpsc::Receiver<PeripheralEvent>,
}

impl BlePeripheral {
    pub async fn indicate(&self, data: Vec<u8>) -> Result<()> {
        let peripheral = self
            .lease
            .manager
            .with_active(self.lease.id, |active| match active {
                TaskData::Peripheral(peripheral) => Some(Arc::clone(peripheral)),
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
    pub(crate) lease: TaskLease,
    pub(crate) rx: mpsc::Receiver<Vec<u8>>,
    pub(crate) mtu: u16,
}

impl BleConnection {
    pub async fn write(&self, data: Vec<u8>) -> Result<()> {
        let connection = self
            .lease
            .manager
            .with_active(self.lease.id, |active| match active {
                TaskData::Connection { connection, .. } => Some(Arc::clone(connection)),
                _ => None,
            })?;
        connection.write(data).await
    }

    /// ATT MTU including the eader, estimated on platforms such as macOS.
    pub fn mtu(&self) -> u16 {
        self.mtu
    }

    pub fn max_write_value_length(&self) -> usize {
        usize::from(self.mtu - 3).min(512)
    }

    pub async fn recv(&mut self) -> Option<Vec<u8>> {
        self.rx.recv().await
    }

    pub async fn disconnect(self) -> Result<()> {
        self.lease.close().await
    }
}
