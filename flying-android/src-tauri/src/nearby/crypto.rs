use crate::nearby::hotspot::HotspotCredentials;

use ring::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use ring::{agreement, hkdf, rand as ring_rand};

pub(crate) struct DerivedSecrets {
    pub(crate) one_time_password: String,
    pub(crate) hotspot_key: [u8; 32],
}

struct KeyLen(usize);

impl hkdf::KeyType for KeyLen {
    fn len(&self) -> usize {
        self.0
    }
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

        let mut otp_bytes = [0u8; 32];
        prk.expand(&[b"flying-nearby-otp-v1"], KeyLen(32))
            .unwrap()
            .fill(&mut otp_bytes)
            .unwrap();

        let mut hotspot_key = [0u8; 32];
        prk.expand(&[b"flying-nearby-hotspot-v1"], KeyLen(32))
            .unwrap()
            .fill(&mut hotspot_key)
            .unwrap();

        let one_time_password = otp_bytes.iter().map(|b| format!("{b:02x}")).collect();
        DerivedSecrets {
            one_time_password,
            hotspot_key,
        }
    })
    .map_err(|_| "X25519 key agreement failed".to_string())
}

pub(crate) fn encrypt_hotspot_credentials(
    key_bytes: &[u8; 32],
    creds: &HotspotCredentials,
) -> Result<Vec<u8>, String> {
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
    .map_err(|_| "Failed to encrypt hotspot credentials".to_string())?;

    let mut combined = Vec::with_capacity(NONCE_LEN + in_out.len());
    combined.extend_from_slice(&nonce_bytes);
    combined.extend_from_slice(&in_out);
    Ok(combined)
}

pub(crate) fn decrypt_hotspot_credentials(
    key_bytes: &[u8; 32],
    mut encrypted: Vec<u8>,
) -> Result<HotspotCredentials, String> {
    let (nonce, cipher) = encrypted
        .split_first_chunk_mut::<NONCE_LEN>()
        .ok_or("Encrypted hotspot payload is too short")?;

    let key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, key_bytes).unwrap());
    let plaintext = key
        .open_in_place(Nonce::assume_unique_for_key(*nonce), Aad::empty(), cipher)
        .map_err(|_| "Failed to decrypt hotspot credentials".to_string())?;

    postcard::from_bytes(plaintext).map_err(|e| format!("Invalid hotspot credentials: {e}"))
}
