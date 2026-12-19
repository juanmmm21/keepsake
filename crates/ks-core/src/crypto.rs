//! Clave maestra y cifrado autenticado (XChaCha20-Poly1305 con nonce aleatorio de 24 bytes).

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::{Error, Result};
use crate::id::ObjectId;

pub const KEY_LEN: usize = 32;
pub const MASTER_KEY_LEN: usize = 2 * KEY_LEN;
pub const NONCE_LEN: usize = 24;
pub const TAG_LEN: usize = 16;
/// Lo que crece un texto al cifrarlo: nonce delante y etiqueta de autenticación detrás.
pub const SEAL_OVERHEAD: usize = NONCE_LEN + TAG_LEN;

// Contexto fijo de BLAKE3 para derivar la semilla del troceado; cambiarlo cambia el formato.
const CHUNKER_SEED_CONTEXT: &str = "keepsake 2026-12-16 chunker gear seed";

/// Clave maestra del repositorio (ADR 0001): una mitad cifra, la otra da los ids de los trozos.
/// Se borra de memoria al soltarse y nunca se imprime.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MasterKey {
    encryption: [u8; KEY_LEN],
    id: [u8; KEY_LEN],
}

impl MasterKey {
    pub fn generate() -> Result<Self> {
        let mut bytes = Zeroizing::new([0u8; MASTER_KEY_LEN]);
        fill_random(bytes.as_mut_slice())?;
        Ok(Self::from_bytes(&bytes))
    }

    pub fn from_bytes(bytes: &[u8; MASTER_KEY_LEN]) -> Self {
        let mut key = Self {
            encryption: [0; KEY_LEN],
            id: [0; KEY_LEN],
        };
        key.encryption.copy_from_slice(&bytes[..KEY_LEN]);
        key.id.copy_from_slice(&bytes[KEY_LEN..]);
        key
    }

    pub fn to_bytes(&self) -> Zeroizing<[u8; MASTER_KEY_LEN]> {
        let mut bytes = Zeroizing::new([0u8; MASTER_KEY_LEN]);
        bytes[..KEY_LEN].copy_from_slice(&self.encryption);
        bytes[KEY_LEN..].copy_from_slice(&self.id);
        bytes
    }

    /// Id de un trozo: BLAKE3 con clave sobre el texto en claro, para que desde fuera no se
    /// pueda comprobar si un contenido conocido está en el repositorio.
    pub fn blob_id(&self, plaintext: &[u8]) -> ObjectId {
        ObjectId::from_bytes(*blake3::keyed_hash(&self.id, plaintext).as_bytes())
    }

    /// Semilla de la tabla gear de FastCDC, derivada de la clave para que los cortes no delaten
    /// ficheros conocidos por sus tamaños.
    pub fn chunker_seed(&self) -> u64 {
        let derived = Zeroizing::new(blake3::derive_key(CHUNKER_SEED_CONTEXT, &self.id));
        let mut seed = [0u8; 8];
        seed.copy_from_slice(&derived[..8]);
        u64::from_le_bytes(seed)
    }

    pub fn seal(&self, domain: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        seal(&self.encryption, domain, plaintext)
    }

    pub fn open(
        &self,
        domain: &[u8],
        sealed: &[u8],
        object: &dyn Fn() -> String,
    ) -> Result<Vec<u8>> {
        open(&self.encryption, domain, sealed, object)
    }
}

impl std::fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MasterKey(..)")
    }
}

pub(crate) fn fill_random(buffer: &mut [u8]) -> Result<()> {
    getrandom::fill(buffer).map_err(|error| Error::Random {
        reason: error.to_string(),
    })
}

/// Cifra `plaintext` y devuelve `nonce || texto cifrado || etiqueta`. `domain` va como datos
/// asociados: un objeto cifrado para un uso (un trozo, un índice) no se acepta en otro.
pub(crate) fn seal(key: &[u8; KEY_LEN], domain: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let mut nonce = [0u8; NONCE_LEN];
    fill_random(&mut nonce)?;
    let nonce = XNonce::from(nonce);
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad: domain,
            },
        )
        .map_err(|_| Error::encode("sealed object", "encryption failed"))?;
    let mut sealed = Vec::with_capacity(NONCE_LEN + ciphertext.len());
    sealed.extend_from_slice(nonce.as_slice());
    sealed.extend_from_slice(&ciphertext);
    Ok(sealed)
}

pub(crate) fn open(
    key: &[u8; KEY_LEN],
    domain: &[u8],
    sealed: &[u8],
    object: &dyn Fn() -> String,
) -> Result<Vec<u8>> {
    if sealed.len() < SEAL_OVERHEAD {
        return Err(Error::Authentication { object: object() });
    }
    let (nonce, ciphertext) = sealed.split_at(NONCE_LEN);
    let nonce = XNonce::try_from(nonce).map_err(|_| Error::Authentication { object: object() })?;
    XChaCha20Poly1305::new(key.into())
        .decrypt(
            &nonce,
            Payload {
                msg: ciphertext,
                aad: domain,
            },
        )
        .map_err(|_| Error::Authentication { object: object() })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn label() -> String {
        "test object".to_owned()
    }

    #[test]
    fn seal_round_trip() {
        let key = MasterKey::generate().unwrap();
        let sealed = key.seal(b"domain", b"secret data").unwrap();
        assert_eq!(sealed.len(), b"secret data".len() + SEAL_OVERHEAD);
        assert_eq!(
            key.open(b"domain", &sealed, &label).unwrap(),
            b"secret data"
        );
    }

    #[test]
    fn nonces_are_fresh() {
        let key = MasterKey::generate().unwrap();
        let first = key.seal(b"d", b"same").unwrap();
        let second = key.seal(b"d", b"same").unwrap();
        assert_ne!(first, second);
    }

    #[test]
    fn rejects_wrong_domain_key_and_tampering() {
        let key = MasterKey::generate().unwrap();
        let other = MasterKey::generate().unwrap();
        let sealed = key.seal(b"index", b"payload").unwrap();
        assert!(matches!(
            key.open(b"blob", &sealed, &label),
            Err(Error::Authentication { .. })
        ));
        assert!(other.open(b"index", &sealed, &label).is_err());
        for position in 0..sealed.len() {
            let mut tampered = sealed.clone();
            tampered[position] ^= 0x01;
            assert!(key.open(b"index", &tampered, &label).is_err());
        }
        assert!(
            key.open(b"index", &sealed[..SEAL_OVERHEAD - 1], &label)
                .is_err()
        );
        assert!(
            key.open(b"index", &sealed[..sealed.len() - 1], &label)
                .is_err()
        );
    }

    #[test]
    fn master_key_bytes_round_trip() {
        let key = MasterKey::generate().unwrap();
        let restored = MasterKey::from_bytes(&key.to_bytes());
        assert_eq!(restored.blob_id(b"x"), key.blob_id(b"x"));
        assert_eq!(restored.chunker_seed(), key.chunker_seed());
    }

    #[test]
    fn blob_ids_depend_on_the_key() {
        let first = MasterKey::generate().unwrap();
        let second = MasterKey::generate().unwrap();
        assert_ne!(first.blob_id(b"same"), second.blob_id(b"same"));
        assert_ne!(first.chunker_seed(), second.chunker_seed());
        assert!(!format!("{first:?}").contains(&format!("{:?}", first.encryption)));
    }
}
