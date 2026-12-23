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
    time::{sleep, timeout},
};
use tracing::warn;

pub(super) const LAN_PROBE_TIMEOUT: Duration = Duration::from_millis(1200);
const HEDGED_DELAY: Duration = Duration::from_millis(350);
const LAN_ACCEPT_TIMEOUT: Duration = Duration::from_secs(6);
const LAN_FINISH_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_LAN_ADDRS: usize = 16;
const MAX_PENDING_ACCEPTS: usize = 16;
const CLIENT_ROLE: &[u8] = b"nearby-lan-client";
const SERVER_ROLE: &[u8] = b"nearby-lan-server";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct LanCredentials {
    pub addrs: Vec<IpAddr>,
    pub port: u16,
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

pub(super) fn collect_local_addrs() -> Vec<IpAddr> {
    let Ok(interfaces) = if_addrs::get_if_addrs() else {
        return Vec::new();
    };
    let mut addrs = Vec::new();
    for iface in interfaces {
        let ip = iface.ip();
        if is_valid_ip(ip) && !addrs.contains(&ip) {
            addrs.push(ip);
        }
    }
    // Keep IPv4 addresses ahead of multiple SLAAC temporary IPv6 addresses before truncating.
    addrs.sort_by_key(IpAddr::is_ipv6);
    addrs.truncate(MAX_LAN_ADDRS);
    addrs
}

pub(super) fn has_local_addrs() -> bool {
    !collect_local_addrs().is_empty()
}

pub(super) struct LanListener {
    creds: LanCredentials,
    listener: TcpListener,
}

impl LanListener {
    pub fn bind() -> Option<Self> {
        let addrs = collect_local_addrs();
        if addrs.is_empty() {
            return None;
        }
        Self::bind_with_addrs(addrs)
    }

    fn bind_with_addrs(addrs: Vec<IpAddr>) -> Option<Self> {
        let listener = match flying::create_listener(0) {
            Ok(listener) => listener,
            Err(error) => {
                warn!("Could not bind Nearby LAN listener, falling back to hotspot: {error}");
                return None;
            }
        };
        let port = match listener.local_addr() {
            Ok(addr) => addr.port(),
            Err(error) => {
                warn!("Could not read Nearby LAN listener port: {error}");
                return None;
            }
        };
        Some(Self {
            creds: LanCredentials { addrs, port },
            listener,
        })
    }

    pub fn credentials(&self) -> &LanCredentials {
        &self.creds
    }

    pub fn spawn_accept(self, probe_key: [u8; 32]) -> LanAccept {
        LanAccept(tokio::spawn(accept_verified(self.listener, probe_key)))
    }
}

pub(super) struct LanAccept(JoinHandle<Result<TcpStream, String>>);

impl LanAccept {
    pub async fn finish(mut self) -> Result<TcpStream, String> {
        timeout(LAN_FINISH_TIMEOUT, &mut self.0)
            .await
            .map_err(|_| "Timed out finalizing Nearby LAN connection".to_string())?
            .map_err(|e| format!("Nearby LAN listener task failed: {e}"))?
    }
}

impl Drop for LanAccept {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub(super) async fn probe(creds: &LanCredentials, probe_key: [u8; 32]) -> Option<TcpStream> {
    if creds.addrs.is_empty() || !has_local_addrs() {
        return None;
    }
    probe_addrs(&creds.addrs, creds.port, probe_key).await
}

async fn probe_addrs(addrs: &[IpAddr], port: u16, probe_key: [u8; 32]) -> Option<TcpStream> {
    if addrs.is_empty() {
        return None;
    }
    timeout(LAN_PROBE_TIMEOUT, async {
        let mut set = JoinSet::new();
        for &ip in addrs {
            set.spawn(connect_and_verify(SocketAddr::new(ip, port), probe_key));
        }

        let hedge = sleep(HEDGED_DELAY);
        tokio::pin!(hedge);
        let mut hedged = false;

        loop {
            tokio::select! {
                biased;
                next = set.join_next() => match next {
                    Some(Ok(Some(stream))) => return Some(stream),
                    Some(_) => {
                        if set.is_empty() {
                            return None;
                        }
                    }
                    None => return None,
                },
                _ = &mut hedge, if !hedged => {
                    hedged = true;
                    for &ip in addrs {
                        set.spawn(connect_and_verify(SocketAddr::new(ip, port), probe_key));
                    }
                }
            }
        }
    })
    .await
    .ok()
    .flatten()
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

async fn accept_verified(listener: TcpListener, probe_key: [u8; 32]) -> Result<TcpStream, String> {
    let key = hmac::Key::new(hmac::HMAC_SHA256, &probe_key);
    timeout(LAN_ACCEPT_TIMEOUT, async {
        let mut candidates: JoinSet<Option<TcpStream>> = JoinSet::new();
        loop {
            tokio::select! {
                biased;
                verified = candidates.join_next(), if !candidates.is_empty() => {
                    if let Some(Ok(Some(mut stream))) = verified {
                        drop(listener);
                        drop(candidates);
                        let server_tag = hmac::sign(&key, SERVER_ROLE);
                        stream
                            .write_all(server_tag.as_ref())
                            .await
                            .map_err(|e| format!("LAN probe write failed: {e}"))?;
                        stream
                            .flush()
                            .await
                            .map_err(|e| format!("LAN probe flush failed: {e}"))?;
                        return Ok(stream);
                    }
                }
                accepted = listener.accept(), if candidates.len() < MAX_PENDING_ACCEPTS => {
                    let (stream, _) = accepted.map_err(|e| format!("LAN accept failed: {e}"))?;
                    candidates.spawn(read_client_tag(stream, key.clone()));
                }
            }
        }
    })
    .await
    .map_err(|_| "Timed out waiting for LAN probe connection".to_string())?
}

async fn read_client_tag(mut stream: TcpStream, key: hmac::Key) -> Option<TcpStream> {
    let _ = stream.set_nodelay(true);
    let mut tag = [0u8; 32];
    timeout(LAN_PROBE_TIMEOUT, stream.read_exact(&mut tag))
        .await
        .ok()?
        .ok()?;
    hmac::verify(&key, CLIENT_ROLE, &tag).ok().map(|()| stream)
}

#[cfg(test)]
mod tests {
    use super::{LanListener, is_valid_ip, probe_addrs};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn filters_loopback_unspecified_and_link_local_addresses() {
        assert!(!is_valid_ip(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert!(!is_valid_ip(IpAddr::V4(Ipv4Addr::UNSPECIFIED)));
        assert!(!is_valid_ip(IpAddr::V4(Ipv4Addr::new(169, 254, 1, 10))));
        assert!(!is_valid_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert!(!is_valid_ip(IpAddr::V6(Ipv6Addr::UNSPECIFIED)));
        assert!(!is_valid_ip("fe80::1".parse().unwrap()));

        assert!(is_valid_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20))));
        assert!(is_valid_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))));
        assert!(is_valid_ip("fd00::1234".parse().unwrap()));
    }

    #[tokio::test]
    async fn verifies_peer_tokens_and_ignores_impostor_connections() {
        let probe_key = [0x42; 32];
        let listener =
            LanListener::bind_with_addrs(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]).unwrap();
        let port = listener.credentials().port;
        let accept = listener.spawn_accept(probe_key);

        // An unrelated connection or fake proxy with wrong token must not hijack the listener.
        let mut impostor = tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .await
            .unwrap();
        impostor.write_all(&[0xFF; 32]).await.unwrap();

        let mut client = probe_addrs(&[IpAddr::V4(Ipv4Addr::LOCALHOST)], port, probe_key)
            .await
            .expect("probe should connect");
        let mut server = accept.finish().await.expect("listener should verify");

        // Ensure no leftover probe bytes remain on the stream.
        client.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        server.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
    }

    #[tokio::test]
    async fn rejects_server_with_mismatched_key() {
        let listener =
            LanListener::bind_with_addrs(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]).unwrap();
        let port = listener.credentials().port;
        let _accept = listener.spawn_accept([0x99; 32]);

        let result = probe_addrs(&[IpAddr::V4(Ipv4Addr::LOCALHOST)], port, [0x42; 32]).await;
        assert!(result.is_none());
    }
}
