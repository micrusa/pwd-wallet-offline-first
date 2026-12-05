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

/// Generate an independent Ed25519 signing key for a device.
/// The key is not derived from the shared vault secret.
#[cfg(feature = "sync")]
pub(crate) fn generate_device_signing_key() -> Result<ed25519_dalek::SigningKey> {
    let mut seed = Zeroizing::new([0u8; 32]);
    random(seed.as_mut())?;

    Ok(ed25519_dalek::SigningKey::from_bytes(&seed))
}

#[cfg(all(test, feature = "sync"))]
mod device_key_tests {
    use super::*;

    #[test]
    fn device_signing_keys_are_independent() {
        let first = generate_device_signing_key().unwrap();
        let second = generate_device_signing_key().unwrap();

        assert_ne!(
            first.verifying_key().to_bytes(),
            second.verifying_key().to_bytes()
        );
    }

    #[test]
    fn device_signature_requires_matching_public_key() {
        use ed25519_dalek::Signer;

        let first = generate_device_signing_key().unwrap();
        let second = generate_device_signing_key().unwrap();

        let message = b"device authentication test";
        let signature = first.sign(message);

        assert!(
            first
                .verifying_key()
                .verify_strict(message, &signature)
                .is_ok()
        );

        assert!(
            second
                .verifying_key()
                .verify_strict(message, &signature)
                .is_err()
        );
    }
}

/// Derive a dedicated key for encrypting the local
/// device signing key.
#[cfg(feature = "sync")]
pub(crate) fn device_wrapping_key(secret: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    if secret.len() != 32 {
        return Err(Error::Crypto);
    }

    let mut key = Zeroizing::new([0u8; 32]);

    Hkdf::<Sha256>::new(None, secret)
        .expand(b"pwdwallet/v1/device-wrapping", key.as_mut())
        .map_err(|_| Error::Crypto)?;

    Ok(key)
}

/// Encrypt a device signing key for local storage.
#[cfg(feature = "sync")]
pub(crate) fn wrap_device_signing_key(
    secret: &[u8],
    client_id: &str,
    signer: &ed25519_dalek::SigningKey,
) -> Result<Vec<u8>> {
    let key = device_wrapping_key(secret)?;
    let seed = Zeroizing::new(signer.to_bytes());

    let aad = format!("pwdwallet/v1/device-key/{client_id}");

    seal(&key, aad.as_bytes(), seed.as_ref())
}

/// Decrypt a locally stored device signing key.
#[cfg(feature = "sync")]
pub(crate) fn unwrap_device_signing_key(
    secret: &[u8],
    client_id: &str,
    envelope: &[u8],
) -> Result<ed25519_dalek::SigningKey> {
    let key = device_wrapping_key(secret)?;

    let aad = format!("pwdwallet/v1/device-key/{client_id}");

    let seed = open(&key, aad.as_bytes(), envelope)?;

    let bytes: &[u8; 32] = seed.as_slice().try_into().map_err(|_| Error::Crypto)?;

    Ok(ed25519_dalek::SigningKey::from_bytes(bytes))
}

#[cfg(all(test, feature = "sync"))]
mod device_storage_tests {
    use super::*;

    #[test]
    fn device_key_encryption_roundtrip() {
        let secret = [42u8; 32];
        let signer = generate_device_signing_key().unwrap();

        let encrypted = wrap_device_signing_key(&secret, "device-a", &signer).unwrap();

        let restored = unwrap_device_signing_key(&secret, "device-a", &encrypted).unwrap();

        assert_eq!(
            signer.verifying_key().to_bytes(),
            restored.verifying_key().to_bytes()
        );
    }

    #[test]
    fn wrong_master_key_cannot_decrypt_device_key() {
        let secret = [42u8; 32];
        let wrong_secret = [43u8; 32];

        let signer = generate_device_signing_key().unwrap();

        let encrypted = wrap_device_signing_key(&secret, "device-a", &signer).unwrap();

        assert!(unwrap_device_signing_key(&wrong_secret, "device-a", &encrypted,).is_err());
    }

    #[test]
    fn wrong_device_id_cannot_decrypt_device_key() {
        let secret = [42u8; 32];
        let signer = generate_device_signing_key().unwrap();

        let encrypted = wrap_device_signing_key(&secret, "device-a", &signer).unwrap();

        assert!(unwrap_device_signing_key(&secret, "device-b", &encrypted,).is_err());
    }

    #[test]
    fn tampered_device_key_is_rejected() {
        let secret = [42u8; 32];
        let signer = generate_device_signing_key().unwrap();

        let mut encrypted = wrap_device_signing_key(&secret, "device-a", &signer).unwrap();

        encrypted[20] ^= 1;

        assert!(unwrap_device_signing_key(&secret, "device-a", &encrypted,).is_err());
    }
}
