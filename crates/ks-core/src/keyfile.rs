//! Ficheros `keys/<id>`: la clave maestra cifrada con una clave derivada de una frase con
//! Argon2id (ADR 0001). Puede haber varios, uno por frase, sin recifrar el repositorio.

use argon2::{Algorithm, Argon2, Params, Version};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::crypto::{self, KEY_LEN, MASTER_KEY_LEN, MasterKey};
use crate::encoding;
use crate::error::{Error, Result};
use crate::id::ObjectId;

pub const KEY_FILE_VERSION: u32 = 1;
const SALT_LEN: usize = 32;
const DOMAIN: &[u8] = b"keepsake/key";

// Topes para no obedecer a un fichero de clave manipulado que pida, por ejemplo, 4 TiB de
// memoria antes de que la autenticación pueda fallar.
const MAX_MEMORY_KIB: u32 = 4 * 1024 * 1024;
const MAX_ITERATIONS: u32 = 64;
const MAX_PARALLELISM: u32 = 16;

/// Frase de un fichero de clave. Se borra de memoria al soltarse y no se imprime.
pub struct Passphrase(Zeroizing<Vec<u8>>);

impl Passphrase {
    pub fn new(bytes: impl Into<Vec<u8>>) -> Self {
        Self(Zeroizing::new(bytes.into()))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl From<String> for Passphrase {
    fn from(text: String) -> Self {
        Self::new(text.into_bytes())
    }
}

impl std::fmt::Debug for Passphrase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Passphrase(..)")
    }
}

/// Coste de Argon2id, guardado en el propio fichero para poder subirlo con los años.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        Self {
            memory_kib: 64 * 1024,
            iterations: 3,
            parallelism: 1,
        }
    }
}

impl KdfParams {
    fn derive(
        &self,
        passphrase: &Passphrase,
        salt: &[u8],
        object: &str,
    ) -> Result<Zeroizing<[u8; KEY_LEN]>> {
        let invalid = |reason: String| Error::KeyDerivation {
            object: object.to_owned(),
            reason,
        };
        if self.memory_kib > MAX_MEMORY_KIB
            || self.iterations > MAX_ITERATIONS
            || self.parallelism > MAX_PARALLELISM
        {
            return Err(invalid(format!("{self:?} exceeds the accepted limits")));
        }
        let params = Params::new(
            self.memory_kib,
            self.iterations,
            self.parallelism,
            Some(KEY_LEN),
        )
        .map_err(|error| invalid(error.to_string()))?;
        let mut derived = Zeroizing::new([0u8; KEY_LEN]);
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into(passphrase.as_bytes(), salt, derived.as_mut_slice())
            .map_err(|error| invalid(error.to_string()))?;
        Ok(derived)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyFile {
    pub version: u32,
    pub created_unix: u64,
    pub kdf: KdfParams,
    #[serde(with = "serde_bytes")]
    salt: Vec<u8>,
    #[serde(with = "serde_bytes")]
    sealed_master: Vec<u8>,
}

impl KeyFile {
    pub fn create(
        master: &MasterKey,
        passphrase: &Passphrase,
        kdf: KdfParams,
        created_unix: u64,
    ) -> Result<Self> {
        let mut salt = vec![0u8; SALT_LEN];
        crypto::fill_random(&mut salt)?;
        let wrapping = kdf.derive(passphrase, &salt, "new key file")?;
        let sealed_master = crypto::seal(&wrapping, DOMAIN, master.to_bytes().as_slice())?;
        Ok(Self {
            version: KEY_FILE_VERSION,
            created_unix,
            kdf,
            salt,
            sealed_master,
        })
    }

    /// Abre la clave maestra. Con una frase equivocada o un fichero manipulado el resultado es
    /// el mismo, `WrongPassphrase`: el cifrado autenticado no permite distinguirlos.
    pub fn unlock(&self, passphrase: &Passphrase, object: &str) -> Result<MasterKey> {
        if self.version != KEY_FILE_VERSION {
            return Err(Error::malformed(
                object,
                format!("unsupported key file version {}", self.version),
            ));
        }
        let wrapping = self.kdf.derive(passphrase, &self.salt, object)?;
        let bytes = Zeroizing::new(
            crypto::open(&wrapping, DOMAIN, &self.sealed_master, &|| {
                object.to_owned()
            })
            .map_err(|_| Error::WrongPassphrase {
                object: object.to_owned(),
            })?,
        );
        let bytes: &[u8; MASTER_KEY_LEN] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| Error::malformed(object, "master key has the wrong length"))?;
        Ok(MasterKey::from_bytes(bytes))
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        encoding::to_cbor(self, "key file")
    }

    /// Lee `keys/<id>` comprobando antes que sus bytes son los que nombra el id.
    pub fn from_stored(id: &ObjectId, bytes: &[u8]) -> Result<Self> {
        let object = format!("key file {id}");
        encoding::verify_stored(id, bytes, &object)?;
        encoding::from_cbor(bytes, &object)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Parámetros mínimos: los tests comprueban el formato, no el coste.
    const FAST: KdfParams = KdfParams {
        memory_kib: 64,
        iterations: 1,
        parallelism: 1,
    };

    fn stored(file: &KeyFile) -> (ObjectId, Vec<u8>) {
        let bytes = file.to_bytes().unwrap();
        (ObjectId::of_stored(&bytes), bytes)
    }

    #[test]
    fn unlocks_with_the_right_passphrase() {
        let master = MasterKey::generate().unwrap();
        let file = KeyFile::create(&master, &Passphrase::new("correct horse"), FAST, 1).unwrap();
        let (id, bytes) = stored(&file);
        let reopened = KeyFile::from_stored(&id, &bytes).unwrap();
        let unlocked = reopened
            .unlock(&Passphrase::new("correct horse"), "k")
            .unwrap();
        assert_eq!(unlocked.to_bytes(), master.to_bytes());
    }

    #[test]
    fn rejects_a_wrong_passphrase() {
        let master = MasterKey::generate().unwrap();
        let file = KeyFile::create(&master, &Passphrase::new("right"), FAST, 1).unwrap();
        assert!(matches!(
            file.unlock(&Passphrase::new("wrong"), "k"),
            Err(Error::WrongPassphrase { .. })
        ));
    }

    #[test]
    fn several_key_files_open_the_same_master_key() {
        let master = MasterKey::generate().unwrap();
        let first = KeyFile::create(&master, &Passphrase::new("one"), FAST, 1).unwrap();
        let second = KeyFile::create(&master, &Passphrase::new("two"), FAST, 1).unwrap();
        assert_ne!(first.salt, second.salt);
        assert_eq!(
            first
                .unlock(&Passphrase::new("one"), "k")
                .unwrap()
                .to_bytes(),
            second
                .unlock(&Passphrase::new("two"), "k")
                .unwrap()
                .to_bytes()
        );
    }

    #[test]
    fn detects_any_tampered_byte() {
        let master = MasterKey::generate().unwrap();
        let file = KeyFile::create(&master, &Passphrase::new("pw"), FAST, 1).unwrap();
        let (id, bytes) = stored(&file);
        for position in 0..bytes.len() {
            let mut tampered = bytes.clone();
            tampered[position] ^= 0x01;
            assert!(KeyFile::from_stored(&id, &tampered).is_err());
        }
        // Manipulado y con el id recalculado: lo para la autenticación, no el hash.
        let mut forged = file.clone();
        let last = forged.sealed_master.len() - 1;
        forged.sealed_master[last] ^= 0x01;
        let (forged_id, forged_bytes) = stored(&forged);
        let reread = KeyFile::from_stored(&forged_id, &forged_bytes).unwrap();
        assert!(reread.unlock(&Passphrase::new("pw"), "k").is_err());
    }

    #[test]
    fn refuses_absurd_kdf_parameters() {
        let master = MasterKey::generate().unwrap();
        let mut file = KeyFile::create(&master, &Passphrase::new("pw"), FAST, 1).unwrap();
        file.kdf.memory_kib = u32::MAX;
        assert!(matches!(
            file.unlock(&Passphrase::new("pw"), "k"),
            Err(Error::KeyDerivation { .. })
        ));
    }

    #[test]
    fn default_cost_matches_adr() {
        let params = KdfParams::default();
        assert_eq!((params.memory_kib, params.iterations), (64 * 1024, 3));
    }
}
