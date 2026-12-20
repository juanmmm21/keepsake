//! Índices: qué trozo está en qué paquete. Los ficheros `index/<id>` van cifrados; en memoria se
//! juntan en un mapa (tipo, id) → ubicación.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};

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
///
/// Los paquetes pendientes de borrar (un prune ya los marcó) se guardan aparte: sirven para leer
/// mientras existan, pero no para deduplicar. Si una copia nueva se apoyara en ellos, el prune
/// que los borra tendría que darse cuenta a tiempo; así sube su propia copia del trozo.
#[derive(Clone, Debug, Default)]
pub struct Index {
    blobs: HashMap<(BlobType, ObjectId), BlobLocation>,
    /// Trozos que solo están en paquetes pendientes de borrar; nunca a la vez en `blobs`.
    doomed_blobs: HashMap<(BlobType, ObjectId), BlobLocation>,
    doomed_packs: HashSet<ObjectId>,
}

impl Index {
    pub fn new() -> Self {
        Self::default()
    }

    /// Un índice vacío que tratará estos paquetes como pendientes de borrar.
    pub fn with_doomed_packs(doomed_packs: HashSet<ObjectId>) -> Self {
        Self {
            doomed_packs,
            ..Self::default()
        }
    }

    /// Añade los trozos de un paquete. Si un trozo ya estaba en otro (dos copias a la vez lo
    /// subieron), se queda la primera ubicación: las dos son válidas. Una ubicación en un
    /// paquete que no va a borrarse siempre gana a una en uno que sí.
    pub fn insert_pack(&mut self, pack: &ObjectId, entries: &[PackEntry]) {
        let doomed = self.doomed_packs.contains(pack);
        for entry in entries {
            let key = (entry.blob_type, entry.id);
            let location = BlobLocation {
                pack: *pack,
                offset: entry.offset,
                length: entry.length,
            };
            if doomed {
                if !self.blobs.contains_key(&key) {
                    self.doomed_blobs.entry(key).or_insert(location);
                }
            } else if let Entry::Vacant(slot) = self.blobs.entry(key) {
                slot.insert(location);
                self.doomed_blobs.remove(&key);
            }
        }
    }

    pub fn insert_file(&mut self, file: &IndexFile) {
        for pack in &file.packs {
            self.insert_pack(&pack.id, &pack.blobs);
        }
    }

    /// Dónde leer un trozo, aunque sea de un paquete pendiente de borrar.
    pub fn get(&self, blob_type: BlobType, id: &ObjectId) -> Option<&BlobLocation> {
        let key = (blob_type, *id);
        self.blobs.get(&key).or_else(|| self.doomed_blobs.get(&key))
    }

    /// Si se puede reutilizar el trozo sin volver a subirlo: está en algún paquete que no va a
    /// borrarse.
    pub fn contains(&self, blob_type: BlobType, id: &ObjectId) -> bool {
        self.blobs.contains_key(&(blob_type, *id))
    }

    pub fn len(&self) -> usize {
        self.blobs.len() + self.doomed_blobs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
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

    #[test]
    fn doomed_packs_are_read_but_never_reused() {
        let key = key();
        let doomed = pack_with(&key, BlobType::Data, &[b"old", b"both"]);
        let kept = pack_with(&key, BlobType::Data, &[b"both"]);
        let mut index = Index::with_doomed_packs(HashSet::from([doomed.id]));
        index.insert_pack(&doomed.id, &doomed.entries);
        let old = key.blob_id(b"old");
        let both = key.blob_id(b"both");
        assert!(!index.contains(BlobType::Data, &old));
        assert_eq!(index.get(BlobType::Data, &old).unwrap().pack, doomed.id);
        assert_eq!(index.get(BlobType::Data, &both).unwrap().pack, doomed.id);
        // Lo que aparece en un paquete que se queda pasa a ser reutilizable y gana al leer.
        index.insert_pack(&kept.id, &kept.entries);
        assert!(index.contains(BlobType::Data, &both));
        assert_eq!(index.get(BlobType::Data, &both).unwrap().pack, kept.id);
        assert_eq!(index.len(), 2);

        // En el otro orden, igual.
        let mut index = Index::with_doomed_packs(HashSet::from([doomed.id]));
        index.insert_pack(&kept.id, &kept.entries);
        index.insert_pack(&doomed.id, &doomed.entries);
        assert_eq!(index.get(BlobType::Data, &both).unwrap().pack, kept.id);
        assert_eq!(index.len(), 2);
    }
}
