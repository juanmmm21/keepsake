//! Bloqueos (ADR 0001): quién está usando el repositorio, desde dónde, de qué forma y cuándo
//! dio señales de vida por última vez. Van cifrados con la clave maestra en `locks/<id>`, como
//! todo lo demás: el almacén no sabe ni los nombres de los equipos.
//!
//! Un bloqueo nunca se modifica: renovarlo es escribir uno nuevo y borrar el viejo.

use serde::{Deserialize, Serialize};

use crate::crypto::MasterKey;
use crate::encoding::{self, StoredObject};
use crate::error::{Error, Result};
use crate::id::ObjectId;
use crate::tree::Timestamp;

pub const LOCK_VERSION: u32 = 1;
const DOMAIN: &[u8] = b"keepsake/lock";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lock {
    pub version: u32,
    /// Exclusivo (prune, repair) o compartido (backup, restore, check).
    pub exclusive: bool,
    pub hostname: String,
    pub pid: u32,
    /// Cuándo se cogió el bloqueo, con el reloj de quien lo tiene.
    pub created: Timestamp,
    /// Su última renovación; es lo que miran los demás para darlo por abandonado.
    pub refreshed: Timestamp,
}

impl Lock {
    pub fn new(exclusive: bool, hostname: String, pid: u32, now: Timestamp) -> Self {
        Self {
            version: LOCK_VERSION,
            exclusive,
            hostname,
            pid,
            created: now,
            refreshed: now,
        }
    }

    /// El mismo bloqueo con una renovación más.
    pub fn refreshed_at(&self, now: Timestamp) -> Self {
        Self {
            refreshed: now,
            ..self.clone()
        }
    }

    pub fn seal(&self, key: &MasterKey) -> Result<StoredObject> {
        encoding::seal_object(key, DOMAIN, self, "lock")
    }

    pub fn open(key: &MasterKey, id: &ObjectId, bytes: &[u8]) -> Result<Self> {
        let object = format!("lock {id}");
        let lock: Self = encoding::open_object(key, DOMAIN, id, bytes, &object)?;
        if lock.version != LOCK_VERSION {
            return Err(Error::malformed(
                object,
                format!("unsupported lock version {}", lock.version),
            ));
        }
        Ok(lock)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Lock {
        Lock::new(
            true,
            "laptop".to_owned(),
            4242,
            Timestamp {
                sec: 1_766_000_000,
                nsec: 7,
            },
        )
    }

    #[test]
    fn round_trip_and_refresh() {
        let key = MasterKey::generate().unwrap();
        let lock = sample();
        let stored = lock.seal(&key).unwrap();
        assert_eq!(Lock::open(&key, &stored.id, &stored.bytes).unwrap(), lock);

        let later = Timestamp {
            sec: 1_766_000_300,
            nsec: 0,
        };
        let refreshed = lock.refreshed_at(later);
        assert_eq!(refreshed.created, lock.created);
        assert_eq!(refreshed.refreshed, later);
        // Dos sellados del mismo bloqueo son objetos distintos: el nonce es aleatorio.
        assert_ne!(lock.seal(&key).unwrap().id, stored.id);
    }

    #[test]
    fn detects_any_changed_byte_wrong_key_and_other_domains() {
        let key = MasterKey::generate().unwrap();
        let stored = sample().seal(&key).unwrap();
        for position in 0..stored.bytes.len() {
            let mut tampered = stored.bytes.clone();
            tampered[position] ^= 0x01;
            let id = ObjectId::of_stored(&tampered);
            assert!(Lock::open(&key, &id, &tampered).is_err());
        }
        assert!(Lock::open(&MasterKey::generate().unwrap(), &stored.id, &stored.bytes).is_err());
        // Una instantánea no se puede hacer pasar por un bloqueo.
        let snapshot = crate::Snapshot::new(
            Timestamp { sec: 0, nsec: 0 },
            "laptop".to_owned(),
            vec![],
            vec![],
            ObjectId::of_stored(b"root"),
        )
        .seal(&key)
        .unwrap();
        assert!(Lock::open(&key, &snapshot.id, &snapshot.bytes).is_err());
    }
}
