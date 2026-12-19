//! Instantáneas: qué se copió, desde qué equipo, cuándo y cuál es su árbol raíz. Van cifradas
//! con la clave maestra en `snapshots/<id>`.

use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;

use crate::crypto::MasterKey;
use crate::encoding::{self, StoredObject};
use crate::error::{Error, Result};
use crate::id::ObjectId;
use crate::tree::Timestamp;

pub const SNAPSHOT_VERSION: u32 = 1;
const DOMAIN: &[u8] = b"keepsake/snapshot";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    pub version: u32,
    pub time: Timestamp,
    pub hostname: String,
    /// Rutas de origen en bytes, como las dio el sistema.
    pub paths: Vec<ByteBuf>,
    pub tags: Vec<String>,
    pub tree: ObjectId,
    pub program_version: String,
}

impl Snapshot {
    pub fn new(
        time: Timestamp,
        hostname: String,
        paths: Vec<Vec<u8>>,
        tags: Vec<String>,
        tree: ObjectId,
    ) -> Self {
        Self {
            version: SNAPSHOT_VERSION,
            time,
            hostname,
            paths: paths.into_iter().map(ByteBuf::from).collect(),
            tags,
            tree,
            program_version: env!("CARGO_PKG_VERSION").to_owned(),
        }
    }

    pub fn seal(&self, key: &MasterKey) -> Result<StoredObject> {
        encoding::seal_object(key, DOMAIN, self, "snapshot")
    }

    pub fn open(key: &MasterKey, id: &ObjectId, bytes: &[u8]) -> Result<Self> {
        let object = format!("snapshot {id}");
        let snapshot: Self = encoding::open_object(key, DOMAIN, id, bytes, &object)?;
        if snapshot.version != SNAPSHOT_VERSION {
            return Err(Error::malformed(
                object,
                format!("unsupported snapshot version {}", snapshot.version),
            ));
        }
        Ok(snapshot)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Snapshot {
        Snapshot::new(
            Timestamp {
                sec: 1_766_000_000,
                nsec: 5,
            },
            "laptop".to_owned(),
            vec![
                b"/home/alice/Documents".to_vec(),
                b"/home/alice/\xff".to_vec(),
            ],
            vec!["daily".to_owned()],
            ObjectId::of_stored(b"root"),
        )
    }

    #[test]
    fn round_trip() {
        let key = MasterKey::generate().unwrap();
        let snapshot = sample();
        let stored = snapshot.seal(&key).unwrap();
        assert_eq!(
            Snapshot::open(&key, &stored.id, &stored.bytes).unwrap(),
            snapshot
        );
    }

    #[test]
    fn detects_any_changed_byte_and_wrong_key() {
        let key = MasterKey::generate().unwrap();
        let stored = sample().seal(&key).unwrap();
        for position in 0..stored.bytes.len() {
            let mut tampered = stored.bytes.clone();
            tampered[position] ^= 0x20;
            assert!(Snapshot::open(&key, &stored.id, &tampered).is_err());
        }
        assert!(
            Snapshot::open(&MasterKey::generate().unwrap(), &stored.id, &stored.bytes).is_err()
        );
    }
}
