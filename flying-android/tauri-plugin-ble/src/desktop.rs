use crate::{
    Capabilities, Error, GattProfile, PeripheralEvent, PeripheralOptions, PermissionState, Result,
    ScanResult, TaskData, task::Context,
};
use futures_util::{Stream, StreamExt};
use simplersble::{
    Adapter, CharacteristicCapability, ClientEvent, ConnectionEvent, LocalCharacteristic,
    LocalCharacteristicEvent, LocalPeripheral, PowerEvent, ScanEvent, ValueChangedEvent,
};
use std::sync::{Arc, Mutex};
use tauri::async_runtime::spawn_blocking;
use tokio::sync::mpsc;
use uuid::Uuid;

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> Result<T> + Send + 'static) -> Result<T> {
    spawn_blocking(f)
        .await
        .map_err(|e| Error::Platform(e.to_string()))?
}

impl ScanResult {
    fn from_peripheral(p: &simplersble::Peripheral) -> Option<Self> {
        let address = p.address().ok().filter(|a| !a.is_empty())?;
        let mut service_uuids = Vec::new();
        let mut service_data = std::collections::HashMap::new();
        for service in p.services().unwrap_or_default() {
            if let Ok(uuid) = Uuid::parse_str(&service.uuid()) {
                service_uuids.push(uuid);
                let data = service.data();
                if !data.is_empty() {
                    service_data.insert(uuid, data);
                }
            }
        }
        Some(Self {
            address,
            name: p.identifier().ok().filter(|s| !s.trim().is_empty()),
            rssi: p.rssi().ok(),
            service_uuids,
            service_data,
        })
    }
}

fn powered_adapter(adapters: Vec<Adapter>) -> Result<Option<Adapter>> {
    for adapter in adapters {
        if adapter.is_powered()? {
            return Ok(Some(adapter));
        }
    }
    Ok(None)
}

#[derive(Clone, Default)]
pub(crate) struct Backend {
    adapter: Arc<Mutex<Option<Adapter>>>,
}

impl Backend {
    pub(crate) async fn check_permissions(&self) -> Result<PermissionState> {
        Ok(PermissionState::Granted)
    }

    pub(crate) async fn request_permissions(&self) -> Result<PermissionState> {
        Ok(PermissionState::Granted)
    }

    pub(crate) async fn capabilities(&self) -> Result<Capabilities> {
        blocking(|| {
            let adapters = Adapter::get_adapters()?;
            Ok(Capabilities {
                has_adapter: !adapters.is_empty(),
                enabled: powered_adapter(adapters)?.is_some(),
            })
        })
        .await
    }

    async fn adapter(&self) -> Result<Adapter> {
        let cache = self.adapter.clone();
        blocking(move || {
            let mut cached = cache.lock().unwrap();
            if let Some(adapter) = cached.as_ref() {
                return Ok(adapter.clone());
            }

            let adapters = Adapter::get_adapters()?;
            if adapters.is_empty() {
                return Err(Error::NoAdapter);
            }
            let adapter = powered_adapter(adapters)?.ok_or(Error::Disabled)?;
            *cached = Some(adapter.clone());
            Ok(adapter)
        })
        .await
    }

    pub(crate) async fn start_peripheral(
        &self,
        ctx: Context,
        options: PeripheralOptions,
        tx: mpsc::Sender<PeripheralEvent>,
    ) -> Result<()> {
        Peripheral::start(ctx, self.adapter().await?, options, tx).await
    }

    pub(crate) async fn connect(
        &self,
        ctx: Context,
        address: String,
        profile: GattProfile,
        tx: mpsc::Sender<Vec<u8>>,
    ) -> Result<()> {
        Connection::connect(ctx, self.adapter().await?, address, profile, tx).await
    }

    pub(crate) async fn scan(
        &self,
        ctx: Context,
        services: Vec<Uuid>,
        tx: mpsc::Sender<ScanResult>,
    ) -> Result<()> {
        let adapter = self.adapter().await?;
        let target = adapter.clone();
        let (ctx, scan_events, power_events) = blocking(move || {
            ctx.check_cancelled()?;
            let scan_events = target.on_scan_event();
            let power_events = target.on_power_event();
            if let Err(error) = target.scan_start() {
                let _ = Self::stop_scan(&target);
                return Err(error.into());
            }
            Ok((ctx, scan_events, power_events))
        })
        .await?;

        ctx.run(
            async {
                ctx.ready(TaskData::Scan)?;
                Self::monitor_scan(scan_events, power_events, services, tx).await;
                Ok(())
            },
            blocking(move || Self::stop_scan(&adapter)),
        )
        .await
    }

    fn stop_scan(adapter: &Adapter) -> Result<()> {
        if !matches!(adapter.scan_is_active(), Ok(false)) {
            adapter.scan_stop()?;
        }
        Ok(())
    }

    async fn monitor_scan(
        scan_events: impl Stream<Item = ScanEvent>,
        power_events: impl Stream<Item = PowerEvent>,
        services: Vec<Uuid>,
        tx: mpsc::Sender<ScanResult>,
    ) {
        tokio::pin!(scan_events, power_events);

        loop {
            let peer = tokio::select! {
                state = power_events.next() => match state {
                    Some(PowerEvent::On) => continue,
                    _ => break,
                },
                event = scan_events.next() => match event {
                    Some(ScanEvent::Found(p) | ScanEvent::Updated(p)) => p,
                    Some(ScanEvent::Start) => continue,
                    Some(ScanEvent::Stop) | None => break,
                },
            };

            let Ok(Some(result)) = spawn_blocking(move || ScanResult::from_peripheral(&peer)).await
            else {
                continue;
            };

            if !services.is_empty()
                && !result
                    .service_uuids
                    .iter()
                    .any(|uuid| services.contains(uuid))
            {
                continue;
            }
            if tx.send(result).await.is_err() {
                break;
            }
        }
    }
}

pub(crate) struct Peripheral {
    indicate_char: LocalCharacteristic,
}

impl Peripheral {
    pub(crate) async fn indicate(self: Arc<Self>, data: Vec<u8>) -> Result<()> {
        blocking(move || self.indicate_char.set_value(&data).map_err(Into::into)).await
    }

    async fn start(
        ctx: Context,
        adapter: Adapter,
        options: PeripheralOptions,
        tx: mpsc::Sender<PeripheralEvent>,
    ) -> Result<()> {
        let (ctx, peripheral, events, local) = blocking(move || {
            ctx.check_cancelled()?;
            let local = adapter.create_local_peripheral()?;
            let (write_char, indicate_char) = Self::configure(&local, options)?;
            let events = Self::listen(
                local.on_client_event(),
                write_char.on_event(),
                indicate_char.on_event(),
                adapter.on_power_event(),
                tx,
            );
            let peripheral = Self { indicate_char };

            if let Err(error) = local.start() {
                let _ = local.stop();
                return Err(error.into());
            }
            Ok((ctx, peripheral, events, local))
        })
        .await?;

        ctx.run(
            async {
                ctx.ready(TaskData::Peripheral(Arc::new(peripheral)))?;
                events.await;
                Ok(())
            },
            blocking(move || local.stop().map_err(Into::into)),
        )
        .await
    }

    fn configure(
        local: &LocalPeripheral,
        options: PeripheralOptions,
    ) -> Result<(LocalCharacteristic, LocalCharacteristic)> {
        if !options.service_data.is_empty() {
            return Err(Error::Unsupported);
        }
        let uuid = options.profile.service_uuid.to_string();
        local.add_advertised_service(&uuid)?;

        #[cfg(target_os = "linux")]
        use simplersble::advanced::linux as adv;
        #[cfg(target_os = "macos")]
        use simplersble::advanced::macos as adv;
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        if let Some(name) = options.local_name.as_deref() {
            adv::set_advertisement_local_name(local, Some(name))?;
        }

        let service = local.add_service(&uuid)?;
        let write_char = service.add_characteristic(
            &options.profile.write_char_uuid.to_string(),
            &[CharacteristicCapability::WriteRequest],
        )?;
        let indicate_char = service.add_characteristic(
            &options.profile.indicate_char_uuid.to_string(),
            &[CharacteristicCapability::Indicate],
        )?;
        Ok((write_char, indicate_char))
    }

    async fn listen(
        clients: impl Stream<Item = ClientEvent>,
        writes: impl Stream<Item = LocalCharacteristicEvent>,
        subscriptions: impl Stream<Item = LocalCharacteristicEvent>,
        power: impl Stream<Item = PowerEvent>,
        tx: mpsc::Sender<PeripheralEvent>,
    ) {
        tokio::pin!(clients, writes, subscriptions, power);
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
    }
}

pub(crate) struct Connection {
    peripheral: simplersble::Peripheral,
    service_uuid: String,
    write_char_uuid: String,
}

impl Connection {
    pub(crate) async fn write(self: Arc<Self>, data: Vec<u8>) -> Result<()> {
        blocking(move || {
            self.peripheral
                .write_request(&self.service_uuid, &self.write_char_uuid, &data)
                .map_err(Into::into)
        })
        .await
    }

    async fn connect(
        ctx: Context,
        adapter: Adapter,
        address: String,
        profile: GattProfile,
        tx: mpsc::Sender<Vec<u8>>,
    ) -> Result<()> {
        let service_uuid = profile.service_uuid.to_string();
        let write_char_uuid = profile.write_char_uuid.to_string();
        let indicate_char_uuid = profile.indicate_char_uuid.to_string();

        let (ctx, connection, mtu, events, target) = blocking(move || {
            ctx.check_cancelled()?;
            let peripheral = adapter
                .scan_get_results()?
                .into_iter()
                .find(|peer| peer.address().is_ok_and(|a| a == address))
                .ok_or(Error::PeerNotFound)?;

            let events = peripheral.on_connection_event();
            let updates = peripheral
                .connect()
                .map_err(Error::from)
                .and_then(|()| {
                    ctx.check_cancelled()?;
                    peripheral
                        .indicate(&service_uuid, &indicate_char_uuid)
                        .map_err(Error::from)
                })
                .inspect_err(|_| {
                    let _ = Self::disconnect(&peripheral);
                })?;

            // SimpleRsBLE reports the payload length, excluding the ATT header.
            let mtu = match peripheral.mtu() {
                Ok(payload @ 20..=514) => payload + 3,
                _ => 23,
            };
            let events = Self::listen(events, updates, tx);

            let target = peripheral.clone();
            let connection = Self {
                peripheral,
                service_uuid,
                write_char_uuid,
            };
            Ok((ctx, connection, mtu, events, target))
        })
        .await?;

        ctx.run(
            async {
                ctx.ready(TaskData::Connection {
                    connection: Arc::new(connection),
                    mtu,
                })?;
                events.await;
                Ok(())
            },
            blocking(move || Self::disconnect(&target)),
        )
        .await
    }

    async fn listen(
        events: impl Stream<Item = ConnectionEvent>,
        updates: impl Stream<Item = ValueChangedEvent>,
        tx: mpsc::Sender<Vec<u8>>,
    ) {
        tokio::pin!(events, updates);

        loop {
            tokio::select! {
                e = events.next() => match e {
                    Some(ConnectionEvent::Connected) => continue,
                    _ => break,
                },
                u = updates.next() => match u {
                    Some(ValueChangedEvent::ValueUpdated(d)) => {
                        if tx.send(d).await.is_err() {
                            break;
                        }
                    }
                    None => break,
                },
            }
        }
    }

    fn disconnect(peripheral: &simplersble::Peripheral) -> Result<()> {
        if !matches!(peripheral.is_connected(), Ok(false)) {
            peripheral.disconnect()?;
        }
        Ok(())
    }
}
