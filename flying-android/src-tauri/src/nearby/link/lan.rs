use ring::hmac;
use serde::{Deserialize, Serialize};
use std::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::{JoinHandle, JoinSet},
    time::timeout,
};

pub const PROBE_TIMEOUT: Duration = Duration::from_millis(1200);

const HEDGED_DELAY: Duration = Duration::from_millis(350);
const ACCEPT_TIMEOUT: Duration = Duration::from_secs(6);
const FINISH_TIMEOUT: Duration = Duration::from_secs(2);

const MAX_ADDRS: usize = 16;
const MAX_PENDING_ACCEPTS: usize = 16;
const CLIENT_ROLE: &[u8] = b"nearby-lan-client";
const SERVER_ROLE: &[u8] = b"nearby-lan-server";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Credentials {
    pub addrs: Vec<IpAddr>,
    pub port: u16,
}

pub struct Server {
    task: JoinHandle<Result<TcpStream, String>>,
}
impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Server {
    pub fn start(probe_key: [u8; 32]) -> Result<(Self, Credentials), String> {
        let addrs = collect_local_addrs()?;
        if addrs.is_empty() {
            return Err("No local network addresses available".into());
        }

        let listener = flying::create_listener(0).map_err(|e| format!("TCP listen failed: {e}"))?;
        let port = listener
            .local_addr()
            .map_err(|e| format!("Could not read LAN listener port: {e}"))?
            .port();

        let task = tokio::spawn(Self::listen(listener, probe_key));
        Ok((Self { task }, Credentials { addrs, port }))
    }

    pub async fn accept(mut self) -> Result<TcpStream, String> {
        timeout(FINISH_TIMEOUT, &mut self.task)
            .await
            .map_err(|_| "Timed out finalizing Nearby LAN connection".to_string())?
            .map_err(|e| format!("Nearby LAN listener task failed: {e}"))?
    }

    async fn listen(listener: TcpListener, probe_key: [u8; 32]) -> Result<TcpStream, String> {
        let key = hmac::Key::new(hmac::HMAC_SHA256, &probe_key);
        timeout(ACCEPT_TIMEOUT, async {
            let mut stream = Self::accept_candidate(listener, &key).await?;
            let server_tag = hmac::sign(&key, SERVER_ROLE);
            stream
                .write_all(server_tag.as_ref())
                .await
                .map_err(|e| format!("LAN probe write failed: {e}"))?;
            stream
                .flush()
                .await
                .map_err(|e| format!("LAN probe flush failed: {e}"))?;
            Ok(stream)
        })
        .await
        .map_err(|_| "Timed out waiting for LAN probe connection".to_string())?
    }

    async fn accept_candidate(listener: TcpListener, key: &hmac::Key) -> Result<TcpStream, String> {
        let mut candidates = JoinSet::new();
        loop {
            tokio::select! {
                biased;
                result = candidates.join_next(), if !candidates.is_empty() => {
                    if let Some(Ok(Some(stream))) = result {
                        return Ok(stream);
                    }
                }
                result = listener.accept(), if candidates.len() < MAX_PENDING_ACCEPTS => {
                    let (stream, _) = result.map_err(|e| format!("LAN accept failed: {e}"))?;
                    candidates.spawn(Self::verify_candidate(stream, key.clone()));
                }
            }
        }
    }

    async fn verify_candidate(mut stream: TcpStream, key: hmac::Key) -> Option<TcpStream> {
        let _ = stream.set_nodelay(true);
        let mut tag = [0u8; 32];
        timeout(PROBE_TIMEOUT, stream.read_exact(&mut tag))
            .await
            .ok()?
            .ok()?;
        hmac::verify(&key, CLIENT_ROLE, &tag).ok()?;
        Some(stream)
    }
}

pub async fn probe(creds: &Credentials, probe_key: [u8; 32]) -> Option<TcpStream> {
    if creds.addrs.is_empty() {
        return None;
    }

    let launch = |candidates: &mut JoinSet<_>| {
        for &ip in &creds.addrs {
            let addr = SocketAddr::new(ip, creds.port);
            candidates.spawn(connect_and_verify(addr, probe_key));
        }
    };

    timeout(PROBE_TIMEOUT, async {
        let mut candidates = JoinSet::new();
        launch(&mut candidates);

        match timeout(HEDGED_DELAY, first_verified(&mut candidates)).await {
            Ok(result) => result,
            Err(_) => {
                launch(&mut candidates);
                first_verified(&mut candidates).await
            }
        }
    })
    .await
    .ok()
    .flatten()
}

async fn first_verified(candidates: &mut JoinSet<Option<TcpStream>>) -> Option<TcpStream> {
    while let Some(result) = candidates.join_next().await {
        if let Ok(Some(stream)) = result {
            return Some(stream);
        }
    }
    None
}

async fn connect_and_verify(addr: SocketAddr, probe_key: [u8; 32]) -> Option<TcpStream> {
    let key = hmac::Key::new(hmac::HMAC_SHA256, &probe_key);
    let client_tag = hmac::sign(&key, CLIENT_ROLE);

    let mut stream = TcpStream::connect(addr).await.ok()?;
    let _ = stream.set_nodelay(true);
    stream.write_all(client_tag.as_ref()).await.ok()?;
    stream.flush().await.ok()?;

    let mut server_tag = [0u8; 32];
    stream.read_exact(&mut server_tag).await.ok()?;
    hmac::verify(&key, SERVER_ROLE, &server_tag)
        .ok()
        .map(|()| stream)
}

fn is_valid_ip(ip_addr: IpAddr) -> bool {
    if ip_addr.is_loopback() || ip_addr.is_unspecified() || ip_addr.is_multicast() {
        return false;
    }

    let is_link_local = match ip_addr {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_unicast_link_local(),
    };

    !is_link_local
}

fn collect_local_addrs() -> Result<Vec<IpAddr>, String> {
    let interfaces = if_addrs::get_if_addrs()
        .map_err(|e| format!("Could not enumerate network interfaces: {e}"))?;
    let mut addrs = Vec::new();
    for iface in interfaces {
        let ip = iface.ip();
        if is_valid_ip(ip) && !addrs.contains(&ip) {
            addrs.push(ip);
        }
    }

    addrs.sort_by_key(IpAddr::is_ipv6);
    addrs.truncate(MAX_ADDRS);
    Ok(addrs)
}
