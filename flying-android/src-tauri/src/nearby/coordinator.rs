use std::sync::Arc;
use tokio::sync::{Mutex, MutexGuard, Notify, OwnedMutexGuard};

#[derive(Default)]
pub(super) struct BleCoordinator {
    transfer: Arc<Mutex<()>>,
    scanning: Mutex<()>,
    transfer_started: Notify,
}

impl BleCoordinator {
    pub(super) async fn acquire_scan(&self) -> (MutexGuard<'_, ()>, impl Future<Output = ()> + '_) {
        // Register before releasing the transfer lock so a transfer can't wake us too early.
        let _idle = self.transfer.lock().await;
        (self.scanning.lock().await, self.transfer_started.notified())
    }

    pub(super) async fn try_acquire_transfer(&self) -> Option<OwnedMutexGuard<()>> {
        let permit = self.transfer.clone().try_lock_owned().ok()?;
        self.transfer_started.notify_waiters();
        // Native scan cleanup must finish before the transfer can use BLE.
        drop(self.scanning.lock().await);
        Some(permit)
    }

    pub(super) fn try_acquire_recovery(&self) -> Option<MutexGuard<'_, ()>> {
        self.transfer.try_lock().ok()
    }
}
