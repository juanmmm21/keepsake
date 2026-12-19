//! Índices: qué trozo está en qué paquete. Los ficheros `index/<id>` van cifrados; en memoria se
//! juntan en un mapa (tipo, id) → ubicación.

use std::collections::HashMap;
use std::collections::hash_map::Entry;

use serde::{Deserialize, Serialize};

use crate::blob::BlobType;
use crate::crypto::MasterKey;
use crate::encoding::{self, StoredObject};
use crate::error::Result;
use crate::id::ObjectId;
use crate::pack::PackEntry;

const DOMAIN: &[u8] = b"keepsake/index";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexedPack {
    pub id: ObjectId,
    pub blobs: Vec<PackEntry>,
}

/// Contenido de un `index/<id>`: uno o varios paquetes con sus trozos.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexFile {
    pub packs: Vec<IndexedPack>,
}

impl IndexFile {
    pub fn seal(&self, key: &MasterKey) -> Result<StoredObject> {
        encoding::seal_object(key, DOMAIN, self, "index")
    }

    pub fn open(key: &MasterKey, id: &ObjectId, bytes: &[u8]) -> Result<Self> {
        encoding::open_object(key, DOMAIN, id, bytes, &format!("index {id}"))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlobLocation {
    pub pack: ObjectId,
    pub offset: u32,
    pub length: u32,
}

impl BlobLocation {
    pub fn range(&self) -> std::ops::Range<u64> {
        u64::from(self.offset)..u64::from(self.offset) + u64::from(self.length)
    }
}

/// Todos los índices cargados. El mismo contenido puede ser trozo de datos y de árbol a la vez,
/// así que la clave lleva el tipo.
#[derive(Clone, Debug, Default)]
pub struct Index {
    blobs: HashMap<(BlobType, ObjectId), BlobLocation>,
}

impl Index {
    pub fn new() -> Self {
        Self::default()
    }

    /// Añade los trozos de un paquete. Si un trozo ya estaba en otro (dos copias a la vez lo
    /// subieron), se queda la primera ubicación: las dos son válidas.
    pub fn insert_pack(&mut self, pack: &ObjectId, entries: &[PackEntry]) {
        for entry in entries {
            if let Entry::Vacant(slot) = self.blobs.entry((entry.blob_type, entry.id)) {
                slot.insert(BlobLocation {
                    pack: *pack,
                    offset: entry.offset,
                    length: entry.length,
                });
            }
        }
    }

    pub fn insert_file(&mut self, file: &IndexFile) {
        for pack in &file.packs {
            self.insert_pack(&pack.id, &pack.blobs);
        }
    }

    pub fn get(&self, blob_type: BlobType, id: &ObjectId) -> Option<&BlobLocation> {
        self.blobs.get(&(blob_type, *id))
    }

    pub fn contains(&self, blob_type: BlobType, id: &ObjectId) -> bool {
        self.blobs.contains_key(&(blob_type, *id))
    }

    pub fn len(&self) -> usize {
        self.blobs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.blobs.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blob::encode_blob;
    use crate::pack::PackWriter;

    fn key() -> MasterKey {
        MasterKey::from_bytes(&[5; crate::crypto::MASTER_KEY_LEN])
    }

    fn pack_with(
        key: &MasterKey,
        blob_type: BlobType,
        contents: &[&[u8]],
    ) -> crate::pack::FinishedPack {
        let mut writer = PackWriter::new(blob_type);
        for content in contents {
            writer
                .add(encode_blob(key, blob_type, content).unwrap())
                .unwrap();
        }
        writer.finish(key).unwrap()
    }

    #[test]
    fn index_file_round_trip_and_lookup() {
        let key = key();
        let data = pack_with(&key, BlobType::Data, &[b"a", b"b"]);
        let tree = pack_with(&key, BlobType::Tree, &[b"a"]);
        let file = IndexFile {
            packs: vec![
                IndexedPack {
                    id: data.id,
                    blobs: data.entries.clone(),
                },
                IndexedPack {
                    id: tree.id,
                    blobs: tree.entries.clone(),
                },
            ],
        };
        let stored = file.seal(&key).unwrap();
        let reopened = IndexFile::open(&key, &stored.id, &stored.bytes).unwrap();
        assert_eq!(reopened, file);

        let mut index = Index::new();
        index.insert_file(&reopened);
        assert_eq!(index.len(), 3);
        let a = key.blob_id(b"a");
        assert_eq!(index.get(BlobType::Data, &a).unwrap().pack, data.id);
        assert_eq!(index.get(BlobType::Tree, &a).unwrap().pack, tree.id);
        assert!(!index.contains(BlobType::Tree, &key.blob_id(b"b")));
        let location = index.get(BlobType::Data, &key.blob_id(b"b")).unwrap();
        assert_eq!(location.range(), data.entries[1].range());
    }

    #[test]
    fn keeps_the_first_location_of_a_duplicated_blob() {
        let key = key();
        let first = pack_with(&key, BlobType::Data, &[b"dup"]);
        let second = pack_with(&key, BlobType::Data, &[b"other", b"dup"]);
        let mut index = Index::new();
        index.insert_pack(&first.id, &first.entries);
        index.insert_pack(&second.id, &second.entries);
        assert_eq!(
            index
                .get(BlobType::Data, &key.blob_id(b"dup"))
                .unwrap()
                .pack,
            first.id
        );
        assert_eq!(index.len(), 2);
    }

    #[test]
    fn detects_tampering_and_wrong_ids() {
        let key = key();
        let stored = IndexFile::default().seal(&key).unwrap();
        let mut tampered = stored.bytes.clone();
        tampered[0] ^= 1;
        assert!(IndexFile::open(&key, &stored.id, &tampered).is_err());
        let other = ObjectId::of_stored(b"other");
        assert!(IndexFile::open(&key, &other, &stored.bytes).is_err());
        // Un índice válido no se acepta como otro tipo de objeto.
        assert!(
            encoding::open_object::<IndexFile>(
                &key,
                b"keepsake/snapshot",
                &stored.id,
                &stored.bytes,
                "x"
            )
            .is_err()
        );
    }
}
