use super::{HotspotCredentials, LanCredentials};
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use ring::{agreement, hkdf, rand as ring_rand};
use serde::{Serialize, de::DeserializeOwned};
use uuid::Uuid;

struct KeyLen(usize);

impl hkdf::KeyType for KeyLen {
    fn len(&self) -> usize {
        self.0
    }
}

pub(super) struct KeyExchange {
    private: agreement::EphemeralPrivateKey,
    public: [u8; 32],
}

impl KeyExchange {
    pub fn generate() -> Result<Self, String> {
        let rng = ring_rand::SystemRandom::new();
        let private = agreement::EphemeralPrivateKey::generate(&agreement::X25519, &rng)
            .map_err(|_| "Failed to generate X25519 private key".to_string())?;
        let pub_key = private
            .compute_public_key()
            .map_err(|_| "Failed to compute X25519 public key".to_string())?;
        let public = pub_key
            .as_ref()
            .try_into()
            .map_err(|_| "Invalid X25519 public key length")?;
        Ok(Self { private, public })
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.public
    }

    pub fn derive(self, peer_public: &[u8; 32], request_id: Uuid) -> Result<Secrets, String> {
        fn expand_32(prk: &hkdf::Prk, info: &'static [u8]) -> [u8; 32] {
            let mut out = [0u8; 32];
            prk.expand(&[info], KeyLen(32))
                .unwrap()
                .fill(&mut out)
                .unwrap();
            out
        }

        let peer_pub = agreement::UnparsedPublicKey::new(&agreement::X25519, peer_public);

        agreement::agree_ephemeral(self.private, &peer_pub, |shared_secret| {
            let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, request_id.to_string().as_bytes())
                .extract(shared_secret);

            let otp_bytes = expand_32(&prk, b"flying-nearby-otp-v1");
            let lan_key = expand_32(&prk, b"flying-nearby-lan-key-v1");
            let lan_probe_key = expand_32(&prk, b"flying-nearby-lan-probe-v1");
            let hotspot_key = expand_32(&prk, b"flying-nearby-hotspot-v1");

            let one_time_password = otp_bytes.iter().map(|b| format!("{b:02x}")).collect();
            Secrets {
                one_time_password,
                lan_key,
                lan_probe_key,
                hotspot_key,
            }
        })
        .map_err(|_| "X25519 key agreement failed".to_string())
    }
}

pub(super) struct Secrets {
    one_time_password: String,
    lan_key: [u8; 32],
    lan_probe_key: [u8; 32],
    hotspot_key: [u8; 32],
}

impl Secrets {
    pub fn seal_lan(&self, creds: &LanCredentials) -> Result<Vec<u8>, String> {
        encrypt_credentials(&self.lan_key, creds)
    }

    pub fn open_lan(&self, encrypted: Vec<u8>) -> Result<LanCredentials, String> {
        decrypt_credentials(&self.lan_key, encrypted)
    }

    pub fn seal_hotspot(&self, creds: &HotspotCredentials) -> Result<Vec<u8>, String> {
        encrypt_credentials(&self.hotspot_key, creds)
    }

    pub fn open_hotspot(&self, encrypted: Vec<u8>) -> Result<HotspotCredentials, String> {
        decrypt_credentials(&self.hotspot_key, encrypted)
    }

    pub fn lan_probe_key(&self) -> [u8; 32] {
        self.lan_probe_key
    }

    pub fn into_password(self) -> String {
        self.one_time_password
    }
}

fn encrypt_credentials<T: Serialize>(key_bytes: &[u8; 32], creds: &T) -> Result<Vec<u8>, String> {
    let mut in_out = postcard::to_allocvec(creds).map_err(|e| e.to_string())?;
    let key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, key_bytes).unwrap());

    let rng = ring_rand::SystemRandom::new();
    let mut nonce_bytes = [0u8; NONCE_LEN];
    ring_rand::SecureRandom::fill(&rng, &mut nonce_bytes)
        .map_err(|_| "Failed to generate AES-GCM nonce".to_string())?;

    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce_bytes),
        Aad::empty(),
        &mut in_out,
    )
    .map_err(|_| "Failed to encrypt transfer credentials".to_string())?;

    let mut combined = Vec::with_capacity(NONCE_LEN + in_out.len());
    combined.extend_from_slice(&nonce_bytes);
    combined.extend_from_slice(&in_out);
    Ok(combined)
}

fn decrypt_credentials<T: DeserializeOwned>(
    key_bytes: &[u8; 32],
    mut encrypted: Vec<u8>,
) -> Result<T, String> {
    let (nonce, cipher) = encrypted
        .split_first_chunk_mut::<NONCE_LEN>()
        .ok_or("Encrypted credentials payload is too short")?;

    let key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, key_bytes).unwrap());
    let plaintext = key
        .open_in_place(Nonce::assume_unique_for_key(*nonce), Aad::empty(), cipher)
        .map_err(|_| "Failed to decrypt transfer credentials".to_string())?;

    postcard::from_bytes(plaintext).map_err(|e| format!("Invalid transfer credentials: {e}"))
}

#[cfg(test)]
mod tests {
    use super::{HotspotCredentials, KeyExchange, LanCredentials};
    use std::net::{IpAddr, Ipv4Addr};
    use uuid::Uuid;

    #[test]
    fn derives_matching_domain_separated_session_secrets() {
        let request_id = Uuid::new_v4();
        let sender_kx = KeyExchange::generate().unwrap();
        let receiver_kx = KeyExchange::generate().unwrap();
        let sender_pub = sender_kx.public_key();
        let receiver_pub = receiver_kx.public_key();

        let sender = sender_kx.derive(&receiver_pub, request_id).unwrap();
        let receiver = receiver_kx.derive(&sender_pub, request_id).unwrap();

        assert_eq!(sender.lan_probe_key(), receiver.lan_probe_key());

        let lan = LanCredentials {
            addrs: vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))],
            port: 9000,
        };
        let lan_enc = receiver.seal_lan(&lan).unwrap();
        assert_eq!(sender.open_lan(lan_enc.clone()).unwrap(), lan);
        assert!(sender.open_hotspot(lan_enc).is_err());

        let hotspot = HotspotCredentials {
            ssid: "WiFi-test".into(),
            password: "password123".into(),
            port: 9001,
        };
        let hotspot_enc = sender.seal_hotspot(&hotspot).unwrap();
        assert_eq!(receiver.open_hotspot(hotspot_enc).unwrap(), hotspot);
        assert_eq!(sender.into_password(), receiver.into_password());
    }
}
