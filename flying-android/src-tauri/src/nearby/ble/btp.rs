use super::profile;
use rs_matter_transport::network::{BtAddr, MAX_RX_PACKET_SIZE, btp::Btp};
use std::time::Duration;
use tauri::AppHandle;
use tauri_plugin_ble::{BleConnection, BleExt, BlePeripheral, PeripheralEvent};
use tokio::{sync::OwnedMutexGuard, time::timeout};

const PEER: BtAddr = BtAddr([0, 0, 0, 0, 0, 1]);
const GATT_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const BTP_TIMEOUT: Duration = Duration::from_secs(15);

enum Gatt {
    Client(BleConnection),
    Server {
        server: OwnedMutexGuard<BlePeripheral>,
        mtu: Option<u16>,
    },
}

impl Gatt {
    fn mtu(&self) -> Option<u16> {
        match self {
            Self::Client(link) => Some(link.mtu()),
            Self::Server { mtu, .. } => *mtu,
        }
    }

    async fn receive(&mut self) -> Option<Vec<u8>> {
        match self {
            Self::Client(link) => link.recv().await,

            Self::Server { server, mtu } => loop {
                match server.recv().await? {
                    PeripheralEvent::Write { data, mtu: att_mtu } => {
                        *mtu = att_mtu;
                        return Some(data);
                    }
                    PeripheralEvent::Subscribed => continue,
                    PeripheralEvent::Disconnected | PeripheralEvent::Connected => return None,
                }
            },
        }
    }

    async fn pump(&mut self, btp: &Btp) -> Result<(), String> {
        tokio::select! {
            packet = self.receive() => {
                let packet = packet.ok_or("BLE peer disconnected")?;
                let established = btp.is_session_established(PEER);
                btp.process_incoming(self.mtu(), PEER, &packet)
                    .map_err(|e| e.to_string())?;
                // The peripheral can reset a session on a malformed packet without returning an error.
                if established && !btp.is_session_established(PEER) {
                    return Err("BTP session reset".into());
                }
                Ok(())
            }
            _ = btp.wait_outgoing() => Ok(()),
        }
    }

    async fn transmit(&mut self, data: Vec<u8>) -> Result<(), String> {
        match self {
            Self::Client(link) => link.write(data).await,
            Self::Server { server, .. } => server.indicate(data).await,
        }
        .map_err(|e| e.to_string())
    }
}

pub struct Session {
    gatt: Gatt,
    btp: Btp,
}

impl Session {
    pub async fn connect(app: &AppHandle, address: &str) -> Result<Self, String> {
        let link = timeout(GATT_CONNECT_TIMEOUT, app.ble().connect(address, profile()))
            .await
            .map_err(|_| "BLE connection timed out".to_string())?
            .map_err(|e| e.to_string())?;
        let mut session = Self::new(Gatt::Client(link));
        if let Err(error) = session.handshake(BTP_TIMEOUT).await {
            let _ = session.close().await;
            return Err(error);
        }
        Ok(session)
    }

    fn new(gatt: Gatt) -> Self {
        let btp = Btp::new();
        if matches!(gatt, Gatt::Client(_)) {
            btp.set_initiator(true);
        }
        Self { gatt, btp }
    }

    pub(super) async fn accept(
        mut server: OwnedMutexGuard<BlePeripheral>,
    ) -> Result<Option<Self>, String> {
        while let Some(event) = server.recv().await {
            if matches!(event, PeripheralEvent::Connected) {
                let mut session = Self::new(Gatt::Server { server, mtu: None });
                session.handshake(BTP_TIMEOUT).await?;
                return Ok(Some(session));
            }
        }
        Ok(None)
    }

    async fn handshake(&mut self, limit: Duration) -> Result<(), String> {
        timeout(limit, async {
            loop {
                self.send_pending().await?;
                if self.btp.is_session_established(PEER) {
                    return Ok(());
                }
                self.gatt.pump(&self.btp).await?;
            }
        })
        .await
        .map_err(|_| "BTP handshake timed out".to_string())?
    }

    pub async fn send(&mut self, data: &[u8]) -> Result<(), String> {
        self.btp.send(data, PEER).await.map_err(|e| e.to_string())?;
        while !self.send_pending().await? {
            self.gatt.pump(&self.btp).await?;
        }
        Ok(())
    }

    pub async fn recv(&mut self) -> Result<Vec<u8>, String> {
        let mut message = vec![0; MAX_RX_PACKET_SIZE];
        loop {
            self.send_pending().await?;
            tokio::select! {
                biased;
                result = self.btp.recv(&mut message) => {
                    let (len, _) = result.map_err(|e| e.to_string())?;
                    message.truncate(len);
                    return Ok(message);
                }
                event = self.gatt.pump(&self.btp) => event?,
            }
        }
    }

    pub async fn wait<F: Future>(&mut self, future: F) -> Result<F::Output, String> {
        tokio::pin!(future);
        loop {
            self.send_pending().await?;
            tokio::select! {
                biased;
                result = &mut future => return Ok(result),
                event = self.gatt.pump(&self.btp) => event?,
            }
        }
    }

    pub async fn close(self) -> Result<(), String> {
        if let Gatt::Client(link) = self.gatt {
            link.stop().await.map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    async fn send_pending(&mut self) -> Result<bool, String> {
        fn is_final_data(flags: u8) -> bool {
            // BTP handshake packets also carry ENDING_SEGMENT.
            const HANDSHAKE: u8 = 0x40;
            const ENDING_SEGMENT: u8 = 0x04;
            flags & ENDING_SEGMENT != 0 && flags & HANDSHAKE == 0
        }

        if self.btp.timeout() {
            return Err("BTP acknowledgement timed out".into());
        }
        let mut segment = [0; 512];
        loop {
            let len = self
                .btp
                .process_outgoing(self.gatt.mtu(), &mut segment)
                .map_err(|e| e.to_string())?;
            if len == 0 {
                return Ok(false);
            }
            timeout(BTP_TIMEOUT, self.gatt.transmit(segment[..len].to_vec()))
                .await
                .map_err(|_| "BLE GATT send timed out".to_string())??;
            if is_final_data(segment[0]) {
                return Ok(true);
            }
        }
    }
}
