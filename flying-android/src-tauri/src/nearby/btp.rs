//! One Matter BTP engine per Flying GATT session. Only the host knows about
//! signaling messages; the plugin exchanges opaque writes and indications.
use super::{SignalMessage, identity};
use rs_matter_transport::network::{BtAddr, MAX_RX_PACKET_SIZE, btp::Btp};
use std::time::Duration;
use tauri::AppHandle;
use tauri_plugin_ble::{BleConnection, BleExt, BlePeripheral, PeripheralEvent};
use tokio::{sync::mpsc, time::timeout};

// SimpleBLE identifiers are not necessarily MAC addresses. Each Btp has a
// single peer, so it only needs a stable nonzero local routing key.
const PEER: BtAddr = BtAddr([0, 0, 0, 0, 0, 1]);
const GATT_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const BTP_TIMEOUT: Duration = Duration::from_secs(15);

pub(super) struct Channel {
    tx: mpsc::Sender<Vec<u8>>,
    rx: mpsc::Receiver<SignalMessage>,
}

impl Channel {
    pub(super) async fn send(&self, msg: &SignalMessage) -> Result<(), String> {
        let bytes = serde_json::to_vec(msg).map_err(|e| e.to_string())?;
        self.tx
            .send(bytes)
            .await
            .map_err(|_| "BLE session ended".to_string())
    }

    pub(super) async fn recv(&mut self) -> Result<SignalMessage, String> {
        self.rx
            .recv()
            .await
            .ok_or_else(|| "BLE session ended".to_string())
    }

    pub(super) async fn closed(&self) {
        self.tx.closed().await;
    }
}

enum Gatt<'a> {
    Client(&'a mut BleConnection),
    Server {
        server: &'a mut BlePeripheral,
        subscribed: bool,
        mtu: Option<u16>,
    },
}

impl Gatt<'_> {
    fn mtu(&self) -> Option<u16> {
        match self {
            Self::Client(link) => Some(link.mtu()),
            Self::Server { mtu, .. } => *mtu,
        }
    }

    async fn receive(&mut self) -> Option<Vec<u8>> {
        match self {
            Self::Client(link) => link.recv().await,
            Self::Server {
                server,
                subscribed,
                mtu,
            } => loop {
                match server.recv().await? {
                    PeripheralEvent::Write { data, mtu: att_mtu } => {
                        *mtu = att_mtu;
                        return Some(data);
                    }
                    PeripheralEvent::Subscribed => *subscribed = true,
                    PeripheralEvent::Disconnected | PeripheralEvent::Connected => return None,
                }
            },
        }
    }

    async fn transmit(&mut self, data: Vec<u8>) -> Result<(), String> {
        match self {
            Self::Client(link) => link.write(data).await,
            Self::Server {
                server, subscribed, ..
            } => {
                // Android starts the indication collector asynchronously. C1 may
                // arrive before subscription; don't lose the handshake response.
                if !*subscribed {
                    match timeout(Duration::from_secs(2), server.recv()).await {
                        Ok(Some(PeripheralEvent::Subscribed)) | Err(_) => *subscribed = true,
                        Ok(_) => return Err("BLE session changed during subscription".into()),
                    }
                }
                server.indicate(data).await
            }
        }
        .map_err(|e| e.to_string())
    }
}

fn session(
    gatt: Gatt<'_>,
    on_first_sent: impl FnOnce(),
) -> (Channel, impl Future<Output = Result<(), String>>) {
    let (tx, outgoing) = mpsc::channel(1);
    let (incoming, rx) = mpsc::channel(2);
    (
        Channel { tx, rx },
        drive(gatt, outgoing, incoming, on_first_sent),
    )
}

async fn drive(
    mut gatt: Gatt<'_>,
    mut outgoing: mpsc::Receiver<Vec<u8>>,
    incoming: mpsc::Sender<SignalMessage>,
    on_first_sent: impl FnOnce(),
) -> Result<(), String> {
    let mut on_first_sent = Some(on_first_sent);
    let btp = Btp::new();
    if matches!(gatt, Gatt::Client(_)) {
        btp.set_initiator(true);
    }
    let handshake = tokio::time::sleep(BTP_TIMEOUT);
    tokio::pin!(handshake);
    let mut segment = [0; 512];
    let mut message = [0; MAX_RX_PACKET_SIZE];
    loop {
        if btp.timeout() {
            return Err("BTP acknowledgement timed out".into());
        }
        loop {
            let len = btp
                .process_outgoing(gatt.mtu(), &mut segment)
                .map_err(|e| e.to_string())?;
            if len == 0 {
                break;
            }
            timeout(BTP_TIMEOUT, gatt.transmit(segment[..len].to_vec()))
                .await
                .map_err(|_| "BLE GATT send timed out".to_string())??;
            // BTP handshakes also set ENDING_SEGMENT; only count a data message.
            const HANDSHAKE: u8 = 0x40;
            const ENDING_SEGMENT: u8 = 0x04;
            if segment[0] & (HANDSHAKE | ENDING_SEGMENT) == ENDING_SEGMENT
                && let Some(sent) = on_first_sent.take()
            {
                sent();
            }
        }
        tokio::select! {
            _ = &mut handshake, if !btp.is_session_established(PEER) => return Err("BTP handshake timed out".into()),
            packet = gatt.receive() => {
                let Some(packet) = packet else { return Ok(()) };
                btp.process_incoming(gatt.mtu(), PEER, &packet).map_err(|e| e.to_string())?;
            }
            _ = btp.wait_outgoing() => (),
            result = btp.recv(&mut message) => {
                let (len, _) = result.map_err(|e| e.to_string())?;
                let msg = serde_json::from_slice(&message[..len]).map_err(|e| format!("Invalid Nearby signal: {e}"))?;
                if let Err(mpsc::error::TrySendError::Full(_)) = incoming.try_send(msg) {
                    return Err("Too many pending Nearby signals".into());
                }
            }
            Some(data) = outgoing.recv(), if btp.is_session_established(PEER) => {
                btp.send(&data, PEER).await.map_err(|e| e.to_string())?;
            }
        }
    }
}

pub(super) async fn connect<T>(
    app: &AppHandle,
    address: &str,
    on_first_sent: impl FnOnce(),
    exchange: impl AsyncFnOnce(Channel) -> Result<T, String>,
) -> Result<T, String> {
    let mut link = timeout(
        GATT_CONNECT_TIMEOUT,
        app.ble().connect(address, identity::profile()),
    )
    .await
    .map_err(|_| "BLE connection timed out".to_string())?
    .map_err(|e| e.to_string())?;
    let result = {
        let (channel, driver) = session(Gatt::Client(&mut link), on_first_sent);
        tokio::select! {
            result = driver => Err(result.err().unwrap_or_else(|| "BLE peer disconnected".into())),
            result = exchange(channel) => result,
        }
    };
    let _ = link.stop().await;
    result
}

pub(super) async fn serve(server: &mut BlePeripheral, mut accept: impl FnMut(Channel)) {
    while let Some(event) = server.recv().await {
        if matches!(event, PeripheralEvent::Connected) {
            let (channel, driver) = session(
                Gatt::Server {
                    server,
                    subscribed: false,
                    mtu: None,
                },
                || {},
            );
            accept(channel);
            if let Err(error) = driver.await {
                tracing::warn!("Nearby BTP session ended: {error}");
            }
        }
    }
}
