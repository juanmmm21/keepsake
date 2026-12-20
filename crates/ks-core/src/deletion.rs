//! Borrados pendientes del prune (ADR 0001): qué paquetes e índices dejaron de hacer falta y
//! cuándo se decidió. Solo un prune posterior, pasado el margen y comprobando otra vez que siguen
//! sin usarse, los borra. Va cifrado en `deletions/<id>` porque lo puede rematar otro equipo.

use serde::{Deserialize, Serialize};

use crate::crypto::MasterKey;
use crate::encoding::{self, StoredObject};
use crate::error::{Error, Result};
use crate::id::ObjectId;
use crate::tree::Timestamp;

pub const DELETION_VERSION: u32 = 1;
const DOMAIN: &[u8] = b"keepsake/deletion";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingDeletion {
    pub version: u32,
    /// Cuándo se marcó, con el reloj de quien lo hizo: el margen se cuenta desde aquí.
    pub marked: Timestamp,
    pub hostname: String,
    /// Paquetes sin trozos vivos, reempaquetados o huérfanos.
    pub packs: Vec<ObjectId>,
    /// Índices que nombran esos paquetes; lo que tenían de los demás ya está en índices nuevos.
    pub indexes: Vec<ObjectId>,
}

impl PendingDeletion {
    pub fn new(
        marked: Timestamp,
        hostname: String,
        mut packs: Vec<ObjectId>,
        mut indexes: Vec<ObjectId>,
    ) -> Self {
        packs.sort();
        packs.dedup();
        indexes.sort();
        indexes.dedup();
        Self {
            version: DELETION_VERSION,
            marked,
            hostname,
            packs,
            indexes,
        }
    }

    pub fn seal(&self, key: &MasterKey) -> Result<StoredObject> {
        encoding::seal_object(key, DOMAIN, self, "pending deletion")
    }

    pub fn open(key: &MasterKey, id: &ObjectId, bytes: &[u8]) -> Result<Self> {
        let object = format!("pending deletion {id}");
        let deletion: Self = encoding::open_object(key, DOMAIN, id, bytes, &object)?;
        if deletion.version != DELETION_VERSION {
            return Err(Error::malformed(
                object,
                format!("unsupported pending deletion version {}", deletion.version),
            ));
        }
        Ok(deletion)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> PendingDeletion {
        let a = ObjectId::of_stored(b"a");
        let b = ObjectId::of_stored(b"b");
        PendingDeletion::new(
            Timestamp {
                sec: 1_766_000_000,
                nsec: 0,
            },
            "laptop".to_owned(),
            vec![b, a, b],
            vec![a],
        )
    }

    #[test]
    fn round_trip_sorted_and_without_repeats() {
        let key = MasterKey::generate().unwrap();
        let deletion = sample();
        assert_eq!(deletion.packs.len(), 2);
        assert!(deletion.packs.windows(2).all(|pair| pair[0] < pair[1]));
        let stored = deletion.seal(&key).unwrap();
        assert_eq!(
            PendingDeletion::open(&key, &stored.id, &stored.bytes).unwrap(),
            deletion
        );
    }

    #[test]
    fn detects_any_changed_byte_and_other_object_types() {
        let key = MasterKey::generate().unwrap();
        let stored = sample().seal(&key).unwrap();
        for position in 0..stored.bytes.len() {
            let mut tampered = stored.bytes.clone();
            tampered[position] ^= 0x01;
            let id = ObjectId::of_stored(&tampered);
            assert!(PendingDeletion::open(&key, &id, &tampered).is_err());
        }
        let lock = crate::Lock::new(true, "laptop".to_owned(), 1, sample().marked)
            .seal(&key)
            .unwrap();
        assert!(PendingDeletion::open(&key, &lock.id, &lock.bytes).is_err());
    }
}
