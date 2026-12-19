//! Objeto `config`: versión del formato, id del repositorio y parámetros del troceado, cifrado
//! con la clave maestra.

use serde::{Deserialize, Serialize};

use crate::chunker::ChunkerParams;
use crate::crypto::{self, MasterKey};
use crate::encoding;
use crate::error::{Error, Result};
use crate::id::ObjectId;

pub const FORMAT_VERSION: u32 = 1;
const DOMAIN: &[u8] = b"keepsake/config";
const OBJECT: &str = "repository config";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoConfig {
    pub version: u32,
    /// Id aleatorio que no cambia nunca: separa las cachés locales de cada repositorio.
    pub id: ObjectId,
    pub chunker: ChunkerParams,
}

impl RepoConfig {
    pub fn new(chunker: ChunkerParams) -> Result<Self> {
        chunker.validate()?;
        let mut id = [0u8; crate::id::ID_LEN];
        crypto::fill_random(&mut id)?;
        Ok(Self {
            version: FORMAT_VERSION,
            id: ObjectId::from_bytes(id),
            chunker,
        })
    }

    /// `config` no se nombra por su hash, así que lo protege solo el cifrado autenticado.
    pub fn seal(&self, key: &MasterKey) -> Result<Vec<u8>> {
        let plain = encoding::to_cbor(self, OBJECT)?;
        key.seal(DOMAIN, &plain)
    }

    pub fn open(key: &MasterKey, bytes: &[u8]) -> Result<Self> {
        let plain = key.open(DOMAIN, bytes, &|| OBJECT.to_owned())?;
        let config: Self = encoding::from_cbor(&plain, OBJECT)?;
        if config.version != FORMAT_VERSION {
            return Err(Error::malformed(
                OBJECT,
                format!(
                    "format version {} is not supported by this keepsake",
                    config.version
                ),
            ));
        }
        config.chunker.validate()?;
        Ok(config)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_tamper_detection() {
        let key = MasterKey::generate().unwrap();
        let config = RepoConfig::new(ChunkerParams::default()).unwrap();
        let sealed = config.seal(&key).unwrap();
        assert_eq!(RepoConfig::open(&key, &sealed).unwrap(), config);
        let mut tampered = sealed.clone();
        tampered[30] ^= 0x80;
        assert!(RepoConfig::open(&key, &tampered).is_err());
        assert!(RepoConfig::open(&MasterKey::generate().unwrap(), &sealed).is_err());
    }

    #[test]
    fn rejects_unknown_versions() {
        let key = MasterKey::generate().unwrap();
        let mut config = RepoConfig::new(ChunkerParams::default()).unwrap();
        config.version = 99;
        let sealed = config.seal(&key).unwrap();
        assert!(RepoConfig::open(&key, &sealed).is_err());
    }
}
