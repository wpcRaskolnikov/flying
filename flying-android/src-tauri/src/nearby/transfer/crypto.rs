use super::{HotspotCredentials, LanCredentials};

use ring::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use ring::{agreement, hkdf, rand as ring_rand};
use serde::{Serialize, de::DeserializeOwned};

pub(crate) struct DerivedSecrets {
    pub(crate) one_time_password: String,
    pub(crate) lan_key: [u8; 32],
    pub(crate) lan_probe_key: [u8; 32],
    pub(crate) hotspot_key: [u8; 32],
}

struct KeyLen(usize);

impl hkdf::KeyType for KeyLen {
    fn len(&self) -> usize {
        self.0
    }
}

fn expand_32(prk: &hkdf::Prk, info: &'static [u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    prk.expand(&[info], KeyLen(32))
        .unwrap()
        .fill(&mut out)
        .unwrap();
    out
}

pub(crate) fn generate_x25519_keypair() -> Result<(agreement::EphemeralPrivateKey, [u8; 32]), String>
{
    let rng = ring_rand::SystemRandom::new();
    let priv_key = agreement::EphemeralPrivateKey::generate(&agreement::X25519, &rng)
        .map_err(|_| "Failed to generate X25519 private key".to_string())?;
    let pub_key = priv_key
        .compute_public_key()
        .map_err(|_| "Failed to compute X25519 public key".to_string())?;
    let public = pub_key
        .as_ref()
        .try_into()
        .map_err(|_| "Invalid X25519 public key length")?;
    Ok((priv_key, public))
}

pub(crate) fn derive_session_secrets(
    priv_key: agreement::EphemeralPrivateKey,
    peer_public: &[u8; 32],
    request_id: uuid::Uuid,
) -> Result<DerivedSecrets, String> {
    let peer_pub = agreement::UnparsedPublicKey::new(&agreement::X25519, peer_public);

    agreement::agree_ephemeral(priv_key, &peer_pub, |shared_secret| {
        let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, request_id.to_string().as_bytes())
            .extract(shared_secret);

        let otp_bytes = expand_32(&prk, b"flying-nearby-otp-v1");
        let lan_key = expand_32(&prk, b"flying-nearby-lan-key-v1");
        let lan_probe_key = expand_32(&prk, b"flying-nearby-lan-probe-v1");
        let hotspot_key = expand_32(&prk, b"flying-nearby-hotspot-v1");

        let one_time_password = otp_bytes.iter().map(|b| format!("{b:02x}")).collect();
        DerivedSecrets {
            one_time_password,
            lan_key,
            lan_probe_key,
            hotspot_key,
        }
    })
    .map_err(|_| "X25519 key agreement failed".to_string())
}

fn encrypt_payload<T: Serialize>(
    key_bytes: &[u8; 32],
    value: &T,
    label: &str,
) -> Result<Vec<u8>, String> {
    let mut in_out = postcard::to_allocvec(value).map_err(|e| e.to_string())?;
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
    .map_err(|_| format!("Failed to encrypt {label}"))?;

    let mut combined = Vec::with_capacity(NONCE_LEN + in_out.len());
    combined.extend_from_slice(&nonce_bytes);
    combined.extend_from_slice(&in_out);
    Ok(combined)
}

fn decrypt_payload<T: DeserializeOwned>(
    key_bytes: &[u8; 32],
    mut encrypted: Vec<u8>,
    label: &str,
) -> Result<T, String> {
    let (nonce, cipher) = encrypted
        .split_first_chunk_mut::<NONCE_LEN>()
        .ok_or_else(|| format!("Encrypted {label} payload is too short"))?;

    let key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, key_bytes).unwrap());
    let plaintext = key
        .open_in_place(Nonce::assume_unique_for_key(*nonce), Aad::empty(), cipher)
        .map_err(|_| format!("Failed to decrypt {label}"))?;

    postcard::from_bytes(plaintext).map_err(|e| format!("Invalid {label}: {e}"))
}

pub(crate) fn encrypt_lan_credentials(
    key_bytes: &[u8; 32],
    creds: &LanCredentials,
) -> Result<Vec<u8>, String> {
    encrypt_payload(key_bytes, creds, "LAN credentials")
}

pub(crate) fn decrypt_lan_credentials(
    key_bytes: &[u8; 32],
    encrypted: Vec<u8>,
) -> Result<LanCredentials, String> {
    decrypt_payload(key_bytes, encrypted, "LAN credentials")
}

pub(crate) fn encrypt_hotspot_credentials(
    key_bytes: &[u8; 32],
    creds: &HotspotCredentials,
) -> Result<Vec<u8>, String> {
    encrypt_payload(key_bytes, creds, "hotspot credentials")
}

pub(crate) fn decrypt_hotspot_credentials(
    key_bytes: &[u8; 32],
    encrypted: Vec<u8>,
) -> Result<HotspotCredentials, String> {
    decrypt_payload(key_bytes, encrypted, "hotspot credentials")
}

#[cfg(test)]
mod tests {
    use super::{
        decrypt_hotspot_credentials, decrypt_lan_credentials, derive_session_secrets,
        encrypt_lan_credentials, generate_x25519_keypair,
    };
    use crate::nearby::transfer::LanCredentials;
    use std::net::{IpAddr, Ipv4Addr};
    use uuid::Uuid;

    #[test]
    fn derives_matching_domain_separated_secrets_and_encrypts_lan_credentials() {
        let (priv_a, pub_a) = generate_x25519_keypair().unwrap();
        let (priv_b, pub_b) = generate_x25519_keypair().unwrap();
        let request_id = Uuid::new_v4();

        let a = derive_session_secrets(priv_a, &pub_b, request_id).unwrap();
        let b = derive_session_secrets(priv_b, &pub_a, request_id).unwrap();

        assert_eq!(a.one_time_password, b.one_time_password);
        assert_eq!(a.lan_key, b.lan_key);
        assert_eq!(a.lan_probe_key, b.lan_probe_key);
        assert_eq!(a.hotspot_key, b.hotspot_key);
        assert_ne!(a.lan_key, a.hotspot_key);
        assert_ne!(a.lan_key, a.lan_probe_key);

        let creds = LanCredentials {
            addrs: vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42))],
            port: 3290,
        };
        let enc = encrypt_lan_credentials(&a.lan_key, &creds).unwrap();
        assert_eq!(decrypt_lan_credentials(&b.lan_key, enc.clone()).unwrap(), creds);
        assert!(decrypt_hotspot_credentials(&b.hotspot_key, enc).is_err());
    }
}
