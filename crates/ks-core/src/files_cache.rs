//! Caché local de ficheros: lo que se sabía de cada fichero en la última copia del mismo equipo
//! y las mismas rutas, para no volver a leer los que no han cambiado. No va al almacén; se
//! guarda cifrada con la clave maestra para que no deje nombres de fichero a la vista en el disco
//! ni se pueda manipular sin que se note.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;

use crate::crypto::MasterKey;
use crate::encoding;
use crate::error::{Error, Result};
use crate::id::ObjectId;
use crate::tree::Timestamp;

pub const FILES_CACHE_VERSION: u32 = 1;
const DOMAIN: &[u8] = b"keepsake/files-cache";
const OBJECT: &str = "files cache";

/// Lo que identifica una versión de un fichero sin leerlo. `ctime` e inodo cubren los cambios
/// que dejan el tamaño y la fecha de modificación como estaban (`touch -r`, copiar encima).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileStamp {
    pub size: u64,
    pub mtime: Timestamp,
    pub ctime: Timestamp,
    pub inode: u64,
    pub device: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct CachedFile {
    path: ByteBuf,
    stamp: FileStamp,
    content: Vec<ObjectId>,
}

#[derive(Serialize, Deserialize)]
struct Stored {
    version: u32,
    snapshot: ObjectId,
    files: Vec<CachedFile>,
}

/// Ficheros de una instantánea, por ruta absoluta en bytes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FilesCache {
    files: HashMap<Vec<u8>, (FileStamp, Vec<ObjectId>)>,
}

impl FilesCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, path: Vec<u8>, stamp: FileStamp, content: Vec<ObjectId>) {
        self.files.insert(path, (stamp, content));
    }

    /// Los trozos del fichero si su sello es exactamente el guardado.
    pub fn lookup(&self, path: &[u8], stamp: &FileStamp) -> Option<&[ObjectId]> {
        match self.files.get(path) {
            Some((cached, content)) if cached == stamp => Some(content),
            _ => None,
        }
    }

    pub fn len(&self) -> usize {
        self.files.len()
    }

    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
    }

    /// Cifra la caché junto con la instantánea de la que sale: solo vale mientras esa
    /// instantánea siga en el repositorio.
    pub fn seal(&self, key: &MasterKey, snapshot: &ObjectId) -> Result<Vec<u8>> {
        let mut files: Vec<CachedFile> = self
            .files
            .iter()
            .map(|(path, (stamp, content))| CachedFile {
                path: ByteBuf::from(path.clone()),
                stamp: *stamp,
                content: content.clone(),
            })
            .collect();
        files.sort_by(|a, b| a.path.cmp(&b.path));
        let stored = Stored {
            version: FILES_CACHE_VERSION,
            snapshot: *snapshot,
            files,
        };
        let plain = zeroize::Zeroizing::new(encoding::to_cbor(&stored, OBJECT)?);
        key.seal(DOMAIN, &plain)
    }

    /// Descifra una caché y devuelve también la instantánea de la que salió.
    pub fn open(key: &MasterKey, bytes: &[u8]) -> Result<(ObjectId, Self)> {
        let plain = zeroize::Zeroizing::new(key.open(DOMAIN, bytes, &|| OBJECT.to_owned())?);
        let stored: Stored = encoding::from_cbor(&plain, OBJECT)?;
        if stored.version != FILES_CACHE_VERSION {
            return Err(Error::malformed(
                OBJECT,
                format!("unsupported files cache version {}", stored.version),
            ));
        }
        let files = stored
            .files
            .into_iter()
            .map(|file| (file.path.into_vec(), (file.stamp, file.content)))
            .collect();
        Ok((stored.snapshot, Self { files }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stamp(size: u64) -> FileStamp {
        FileStamp {
            size,
            mtime: Timestamp { sec: 10, nsec: 1 },
            ctime: Timestamp { sec: 11, nsec: 2 },
            inode: 42,
            device: 7,
        }
    }

    #[test]
    fn round_trip_and_exact_lookup() {
        let key = MasterKey::generate().unwrap();
        let snapshot = ObjectId::of_stored(b"snapshot");
        let chunk = key.blob_id(b"chunk");
        let mut cache = FilesCache::new();
        cache.insert(b"/home/alice/\xffodd".to_vec(), stamp(5), vec![chunk]);
        cache.insert(b"/home/alice/empty".to_vec(), stamp(0), vec![]);
        let sealed = cache.seal(&key, &snapshot).unwrap();
        let (from, reopened) = FilesCache::open(&key, &sealed).unwrap();
        assert_eq!(from, snapshot);
        assert_eq!(reopened, cache);
        assert_eq!(
            reopened.lookup(b"/home/alice/\xffodd", &stamp(5)),
            Some(&[chunk][..])
        );
        assert_eq!(reopened.lookup(b"/home/alice/\xffodd", &stamp(6)), None);
        let mut moved = stamp(5);
        moved.inode = 43;
        assert_eq!(reopened.lookup(b"/home/alice/\xffodd", &moved), None);
        assert_eq!(reopened.lookup(b"/home/alice/other", &stamp(5)), None);
    }

    #[test]
    fn tampering_and_other_keys_are_rejected() {
        let key = MasterKey::generate().unwrap();
        let mut cache = FilesCache::new();
        cache.insert(b"/a".to_vec(), stamp(1), vec![key.blob_id(b"a")]);
        let sealed = cache.seal(&key, &ObjectId::of_stored(b"s")).unwrap();
        for position in 0..sealed.len() {
            let mut tampered = sealed.clone();
            tampered[position] ^= 0x04;
            assert!(FilesCache::open(&key, &tampered).is_err());
        }
        assert!(FilesCache::open(&MasterKey::generate().unwrap(), &sealed).is_err());
    }
}
