use aes_gcm::{
    Aes256Gcm, KeyInit,
    aead::{Aead, OsRng, Payload, rand_core::RngCore},
};
use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::{Error, Result};

pub(crate) const FORMAT: i32 = 1;

// Format 1 uses Argon2id with 64 MiB, three passes, and four lanes.
pub(crate) fn wrapping_key(password: &str, salt: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let params = Params::new(65_536, 3, 4, Some(32)).map_err(|_| Error::Crypto)?;
    let mut key = Zeroizing::new([0; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password.as_bytes(), salt, key.as_mut())
        .map_err(|_| Error::Crypto)?;
    Ok(key)
}

pub(crate) fn random(bytes: &mut [u8]) -> Result<()> {
    OsRng.try_fill_bytes(bytes).map_err(|_| Error::Crypto)
}

pub(crate) fn entry_key(secret: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    if secret.len() != 32 {
        return Err(Error::Crypto);
    }
    let mut key = Zeroizing::new([0; 32]);
    Hkdf::<Sha256>::new(None, secret)
        .expand(b"pwdwallet/v1/entries", key.as_mut())
        .map_err(|_| Error::Crypto)?;
    Ok(key)
}

pub(crate) fn seal(key: &[u8; 32], aad: &[u8], bytes: &[u8]) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new(key.into());
    let mut nonce = aes_gcm::Nonce::default();
    random(&mut nonce)?;
    let ciphertext = cipher
        .encrypt(&nonce, Payload { msg: bytes, aad })
        .map_err(|_| Error::Crypto)?;
    let mut envelope = nonce.to_vec();
    envelope.extend(ciphertext);
    Ok(envelope)
}

pub(crate) fn open(key: &[u8; 32], aad: &[u8], envelope: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let (nonce, ciphertext) = envelope.split_at_checked(12).ok_or(Error::Crypto)?;
    Aes256Gcm::new(key.into())
        .decrypt(
            nonce.into(),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| Error::Crypto)
}

#[cfg(feature = "sync")]
pub(crate) fn signing_key(secret: &[u8]) -> Result<ed25519_dalek::SigningKey> {
    let mut seed = Zeroizing::new([0; 32]);
    Hkdf::<Sha256>::new(None, secret)
        .expand(b"pwdwallet/v1/account-signing", seed.as_mut())
        .map_err(|_| Error::Crypto)?;
    Ok(ed25519_dalek::SigningKey::from_bytes(&seed))
}
