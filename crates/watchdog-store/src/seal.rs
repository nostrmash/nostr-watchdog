//! Seals a credential before it is written. The same function is used by the
//! native database and the Worker. The key is supplied by the caller and is
//! not derived from a storage or operator secret.

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce};
use sha2::{Digest, Sha256};

use crate::model::StoreError;

pub fn seal_secret(
    key: &[u8; 32],
    id: &str,
    secret: &str,
) -> Result<([u8; 12], Vec<u8>), StoreError> {
    let mut digest = Sha256::new();
    digest.update(b"watchdog-catalog-credential-v1");
    digest.update(id.as_bytes());
    digest.update(secret.as_bytes());
    let hashed = digest.finalize();
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&hashed[..12]);
    let cipher = ChaCha20Poly1305::new_from_slice(key).map_err(|_| StoreError::Invalid)?;
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: secret.as_bytes(),
                aad: id.as_bytes(),
            },
        )
        .map_err(|_| StoreError::Invalid)?;
    Ok((nonce, ciphertext))
}

pub fn open_secret(
    key: &[u8; 32],
    id: &str,
    nonce: &[u8],
    ciphertext: &[u8],
) -> Result<String, StoreError> {
    if nonce.len() != 12 {
        return Err(StoreError::Invalid);
    }
    let cipher = ChaCha20Poly1305::new_from_slice(key).map_err(|_| StoreError::Invalid)?;
    let plain = cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad: id.as_bytes(),
            },
        )
        .map_err(|_| StoreError::Invalid)?;
    String::from_utf8(plain).map_err(|_| StoreError::Invalid)
}
