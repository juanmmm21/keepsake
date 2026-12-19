//! Un repositorio abierto: clave, configuración e índice en memoria, y la escritura de trozos
//! en paquetes en el orden que nunca deja referencias rotas (paquete, índice, instantánea).

use std::collections::HashSet;
use std::path::Path;

use ks_core::{
    BlobType, ChunkerParams, FilesCache, Index, IndexFile, IndexedPack, KdfParams, KeyFile,
    MasterKey, ObjectId, PackWriter, Passphrase, RepoConfig, Snapshot, Tree, decode_blob,
    encode_blob,
};

use crate::backend::{Backend, BackendError};
use crate::cache::Cache;
use crate::error::{RepoError, RepoResult};
use crate::layout::{ObjectKind, ObjectRef};

/// Lo escrito en esta sesión, para el resumen de una copia.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WriteStats {
    pub new_blobs: u64,
    pub new_plain_bytes: u64,
    pub packs: u64,
    pub stored_bytes: u64,
}

pub struct Repository {
    backend: Box<dyn Backend>,
    key: MasterKey,
    config: RepoConfig,
    index: Index,
    data_pack: PackWriter,
    tree_pack: PackWriter,
    /// Trozos metidos en paquetes que aún no se han subido.
    pending: HashSet<(BlobType, ObjectId)>,
    /// Paquetes ya subidos que todavía no aparecen en ningún `index/`.
    unindexed: IndexFile,
    stats: WriteStats,
    cache: Option<Cache>,
    /// Problemas de la caché local: no cortan nada (se tira del almacén), pero se avisan.
    cache_warnings: Vec<String>,
}

impl Repository {
    fn assemble(backend: Box<dyn Backend>, key: MasterKey, config: RepoConfig) -> Self {
        Self {
            backend,
            key,
            config,
            index: Index::new(),
            data_pack: PackWriter::new(BlobType::Data),
            tree_pack: PackWriter::new(BlobType::Tree),
            pending: HashSet::new(),
            unindexed: IndexFile::default(),
            stats: WriteStats::default(),
            cache: None,
            cache_warnings: Vec::new(),
        }
    }

    /// Crea un repositorio vacío. `config` se escribe el último: es lo que marca que el
    /// repositorio existe.
    pub fn init(
        backend: Box<dyn Backend>,
        passphrase: &Passphrase,
        kdf: KdfParams,
        chunker: ChunkerParams,
        now_unix: u64,
    ) -> RepoResult<Self> {
        if backend.exists(&ObjectRef::Config)? {
            return Err(RepoError::AlreadyInitialized {
                location: backend.location(),
            });
        }
        let key = MasterKey::generate()?;
        let config = RepoConfig::new(chunker)?;
        let key_file = KeyFile::create(&key, passphrase, kdf, now_unix)?.to_bytes()?;
        backend.put(&ObjectRef::Key(ObjectId::of_stored(&key_file)), &key_file)?;
        backend.put(&ObjectRef::Config, &config.seal(&key)?)?;
        Ok(Self::assemble(backend, key, config))
    }

    /// Abre el repositorio con la primera clave que abra la frase y descifre `config` (una
    /// clave suelta de un `init` cortado no vale). Carga también los índices.
    pub fn open(backend: Box<dyn Backend>, passphrase: &Passphrase) -> RepoResult<Self> {
        Self::open_with_cache(backend, passphrase, None)
    }

    /// Como [`Repository::open`], con la caché local de este repositorio dentro de
    /// `cache_root`. Si la caché no se puede usar, se avisa y se sigue sin ella.
    pub fn open_with_cache(
        backend: Box<dyn Backend>,
        passphrase: &Passphrase,
        cache_root: Option<&Path>,
    ) -> RepoResult<Self> {
        let location = backend.location();
        let config_bytes = match backend.get(&ObjectRef::Config, None) {
            Ok(bytes) => bytes,
            Err(BackendError::NotFound { .. }) => {
                return Err(RepoError::NotARepository { location });
            }
            Err(error) => return Err(error.into()),
        };
        let mut opened = None;
        for object in backend.list(ObjectKind::Key)? {
            let Some(id) = object.id() else { continue };
            let bytes = backend.get(&object, None)?;
            let key = match KeyFile::from_stored(&id, &bytes)?
                .unlock(passphrase, &format!("key file {id}"))
            {
                Ok(key) => key,
                Err(ks_core::Error::WrongPassphrase { .. }) => continue,
                Err(error) => return Err(error.into()),
            };
            if let Ok(config) = RepoConfig::open(&key, &config_bytes) {
                opened = Some((key, config));
                break;
            }
        }
        let (key, config) = opened.ok_or(RepoError::WrongPassphrase { location })?;
        let mut repository = Self::assemble(backend, key, config);
        if let Some(root) = cache_root {
            match Cache::open(root, &repository.config.id) {
                Ok(cache) => repository.cache = Some(cache),
                Err(error) => repository
                    .cache_warnings
                    .push(format!("working without the local cache: {error}")),
            }
        }
        repository.load_index()?;
        Ok(repository)
    }

    fn load_index(&mut self) -> RepoResult<()> {
        let mut listed = HashSet::new();
        for object in self.backend.list(ObjectKind::Index)? {
            let Some(id) = object.id() else { continue };
            listed.insert(id);
            let file = match self.cached_index(&id) {
                Some(file) => file,
                None => {
                    let bytes = self.backend.get(&object, None)?;
                    let file = IndexFile::open(&self.key, &id, &bytes)?;
                    self.cache_index(&id, &bytes);
                    file
                }
            };
            self.index.insert_file(&file);
        }
        self.drop_stale_cached_indexes(&listed);
        Ok(())
    }

    /// El índice desde la caché, autenticado igual que si viniera del almacén. Uno dañado se
    /// avisa y se vuelve a bajar.
    fn cached_index(&mut self, id: &ObjectId) -> Option<IndexFile> {
        let cache = self.cache.as_ref()?;
        let bytes = match cache.read_index(id) {
            Ok(bytes) => bytes?,
            Err(error) => {
                self.cache_warnings.push(error.to_string());
                return None;
            }
        };
        match IndexFile::open(&self.key, id, &bytes) {
            Ok(file) => Some(file),
            Err(error) => {
                self.cache_warnings.push(format!(
                    "cached copy discarded, reading it from the repository again: {error}"
                ));
                None
            }
        }
    }

    fn cache_index(&mut self, id: &ObjectId, bytes: &[u8]) {
        if let Some(cache) = &self.cache
            && let Err(error) = cache.write_index(id, bytes)
        {
            self.cache_warnings.push(error.to_string());
        }
    }

    /// Los índices que ya no están en el almacén (los quitó un prune) salen de la caché.
    fn drop_stale_cached_indexes(&mut self, listed: &HashSet<ObjectId>) {
        let Some(cache) = &self.cache else { return };
        let result = cache.cached_indexes().and_then(|cached| {
            cached
                .iter()
                .filter(|id| !listed.contains(id))
                .try_for_each(|id| cache.remove_index(id))
        });
        if let Err(error) = result {
            self.cache_warnings.push(error.to_string());
        }
    }

    pub fn cache(&self) -> Option<&Cache> {
        self.cache.as_ref()
    }

    /// Avisos de la caché acumulados hasta ahora; quedan vacíos tras leerlos.
    pub fn take_cache_warnings(&mut self) -> Vec<String> {
        std::mem::take(&mut self.cache_warnings)
    }

    /// Caché de ficheros de un origen, solo si la instantánea de la que salió sigue en el
    /// repositorio: así sus trozos están referenciados y el prune no los quita.
    pub fn load_files_cache(&mut self, source: &ObjectId) -> RepoResult<Option<FilesCache>> {
        let Some(cache) = &self.cache else {
            return Ok(None);
        };
        let bytes = match cache.read_files(source) {
            Ok(Some(bytes)) => bytes,
            Ok(None) => return Ok(None),
            Err(error) => {
                self.cache_warnings.push(error.to_string());
                return Ok(None);
            }
        };
        let (snapshot, files) = match FilesCache::open(&self.key, &bytes) {
            Ok(opened) => opened,
            Err(error) => {
                self.cache_warnings.push(format!(
                    "files cache discarded, every file is read: {error}"
                ));
                return Ok(None);
            }
        };
        if !self.backend.exists(&ObjectRef::Snapshot(snapshot))? {
            return Ok(None);
        }
        Ok(Some(files))
    }

    pub fn save_files_cache(&mut self, source: &ObjectId, snapshot: &ObjectId, files: &FilesCache) {
        let Some(cache) = &self.cache else { return };
        let result = files
            .seal(&self.key, snapshot)
            .map_err(crate::error::RepoError::from)
            .and_then(|bytes| cache.write_files(source, &bytes));
        if let Err(error) = result {
            self.cache_warnings.push(error.to_string());
        }
    }

    pub fn location(&self) -> String {
        self.backend.location()
    }

    pub fn config(&self) -> &RepoConfig {
        &self.config
    }

    pub fn chunker(&self) -> ChunkerParams {
        self.config.chunker
    }

    pub fn chunker_seed(&self) -> u64 {
        self.key.chunker_seed()
    }

    pub fn index(&self) -> &Index {
        &self.index
    }

    pub fn stats(&self) -> WriteStats {
        self.stats
    }

    /// Guarda un trozo si no estaba ya (deduplicación) y devuelve su id.
    pub fn save_blob(&mut self, blob_type: BlobType, plaintext: &[u8]) -> RepoResult<ObjectId> {
        let id = self.key.blob_id(plaintext);
        if self.index.contains(blob_type, &id) || self.pending.contains(&(blob_type, id)) {
            return Ok(id);
        }
        let blob = encode_blob(&self.key, blob_type, plaintext)?;
        let writer = match blob_type {
            BlobType::Data => &mut self.data_pack,
            BlobType::Tree => &mut self.tree_pack,
        };
        writer.add(blob)?;
        let full = writer.is_full();
        self.pending.insert((blob_type, id));
        self.stats.new_blobs += 1;
        self.stats.new_plain_bytes += plaintext.len() as u64;
        if full {
            self.upload_pack(blob_type)?;
        }
        Ok(id)
    }

    fn upload_pack(&mut self, blob_type: BlobType) -> RepoResult<()> {
        let writer = match blob_type {
            BlobType::Data => &mut self.data_pack,
            BlobType::Tree => &mut self.tree_pack,
        };
        if writer.is_empty() {
            return Ok(());
        }
        let finished = std::mem::replace(writer, PackWriter::new(blob_type)).finish(&self.key)?;
        match self
            .backend
            .put(&ObjectRef::Pack(finished.id), &finished.bytes)
        {
            // El nombre es el hash de los bytes: si ya está, es el mismo paquete.
            Ok(()) | Err(BackendError::AlreadyExists { .. }) => {}
            Err(error) => return Err(error.into()),
        }
        self.stats.packs += 1;
        self.stats.stored_bytes += finished.bytes.len() as u64;
        self.index.insert_pack(&finished.id, &finished.entries);
        for entry in &finished.entries {
            self.pending.remove(&(entry.blob_type, entry.id));
        }
        self.unindexed.packs.push(IndexedPack {
            id: finished.id,
            blobs: finished.entries,
        });
        Ok(())
    }

    /// Sube los paquetes abiertos y después el índice que los referencia. Hasta que esto
    /// termina, nada apunta a esos trozos.
    pub fn flush(&mut self) -> RepoResult<()> {
        self.upload_pack(BlobType::Data)?;
        self.upload_pack(BlobType::Tree)?;
        if self.unindexed.packs.is_empty() {
            return Ok(());
        }
        let stored = std::mem::take(&mut self.unindexed).seal(&self.key)?;
        self.backend
            .put(&ObjectRef::Index(stored.id), &stored.bytes)?;
        self.stats.stored_bytes += stored.bytes.len() as u64;
        self.cache_index(&stored.id, &stored.bytes);
        Ok(())
    }

    /// Guarda una instantánea después de `flush`, para que todo lo que nombra ya esté indexado.
    pub fn save_snapshot(&mut self, snapshot: &Snapshot) -> RepoResult<ObjectId> {
        self.flush()?;
        let stored = snapshot.seal(&self.key)?;
        self.backend
            .put(&ObjectRef::Snapshot(stored.id), &stored.bytes)?;
        Ok(stored.id)
    }

    pub fn read_blob(&self, blob_type: BlobType, id: &ObjectId) -> RepoResult<Vec<u8>> {
        let location = self
            .index
            .get(blob_type, id)
            .ok_or(RepoError::MissingBlob { blob_type, id: *id })?;
        let bytes = self
            .backend
            .get(&ObjectRef::Pack(location.pack), Some(location.range()))?;
        Ok(decode_blob(&self.key, blob_type, id, &bytes)?)
    }

    pub fn load_tree(&self, id: &ObjectId) -> RepoResult<Tree> {
        let bytes = self.read_blob(BlobType::Tree, id)?;
        Ok(Tree::from_bytes(id, &bytes)?)
    }

    /// Todas las instantáneas, de la más antigua a la más reciente.
    pub fn snapshots(&self) -> RepoResult<Vec<(ObjectId, Snapshot)>> {
        let mut snapshots = Vec::new();
        for object in self.backend.list(ObjectKind::Snapshot)? {
            let Some(id) = object.id() else { continue };
            let bytes = self.backend.get(&object, None)?;
            snapshots.push((id, Snapshot::open(&self.key, &id, &bytes)?));
        }
        snapshots.sort_by(|(a_id, a), (b_id, b)| a.time.cmp(&b.time).then(a_id.cmp(b_id)));
        Ok(snapshots)
    }

    /// `latest` o el principio del id en hexadecimal, siempre que solo encaje una.
    pub fn find_snapshot(&self, query: &str) -> RepoResult<(ObjectId, Snapshot)> {
        let mut snapshots = self.snapshots()?;
        let not_found = || RepoError::SnapshotNotFound {
            query: query.to_owned(),
        };
        if query == "latest" {
            return snapshots.pop().ok_or_else(not_found);
        }
        let mut matches = snapshots
            .into_iter()
            .filter(|(id, _)| id.to_hex().starts_with(query));
        let first = matches.next().ok_or_else(not_found)?;
        if query.is_empty() || matches.next().is_some() {
            return Err(RepoError::AmbiguousSnapshot {
                query: query.to_owned(),
            });
        }
        Ok(first)
    }
}

#[cfg(test)]
mod tests {
    use ks_core::Timestamp;

    use super::*;
    use crate::memory::MemoryBackend;

    const FAST: KdfParams = KdfParams {
        memory_kib: 64,
        iterations: 1,
        parallelism: 1,
    };

    const SMALL: ChunkerParams = ChunkerParams {
        min_size: 1024,
        avg_size: 4096,
        max_size: 16384,
    };

    fn passphrase() -> Passphrase {
        Passphrase::new("test passphrase")
    }

    #[test]
    fn init_then_open_with_the_same_passphrase() {
        let backend = std::sync::Arc::new(MemoryBackend::new());
        let repo =
            Repository::init(Box::new(backend.clone()), &passphrase(), FAST, SMALL, 1).unwrap();
        let config = repo.config().clone();
        drop(repo);
        let reopened = Repository::open(Box::new(backend.clone()), &passphrase()).unwrap();
        assert_eq!(reopened.config(), &config);
        assert!(matches!(
            Repository::open(Box::new(backend.clone()), &Passphrase::new("nope")),
            Err(RepoError::WrongPassphrase { .. })
        ));
        assert!(matches!(
            Repository::init(Box::new(backend), &passphrase(), FAST, SMALL, 1),
            Err(RepoError::AlreadyInitialized { .. })
        ));
    }

    #[test]
    fn open_requires_a_repository() {
        assert!(matches!(
            Repository::open(Box::new(MemoryBackend::new()), &passphrase()),
            Err(RepoError::NotARepository { .. })
        ));
    }

    #[test]
    fn blobs_are_deduplicated_and_readable_after_reopening() {
        let backend = std::sync::Arc::new(MemoryBackend::new());
        let mut repo =
            Repository::init(Box::new(backend.clone()), &passphrase(), FAST, SMALL, 1).unwrap();
        let first = repo.save_blob(BlobType::Data, b"hello").unwrap();
        let again = repo.save_blob(BlobType::Data, b"hello").unwrap();
        let tree = repo.save_blob(BlobType::Tree, b"hello").unwrap();
        assert_eq!(first, again);
        assert_eq!(first, tree);
        assert_eq!(repo.stats().new_blobs, 2);
        let snapshot = Snapshot::new(
            Timestamp { sec: 5, nsec: 0 },
            "host".into(),
            vec![],
            vec![],
            tree,
        );
        let snapshot_id = repo.save_snapshot(&snapshot).unwrap();

        let mut reopened = Repository::open(Box::new(backend.clone()), &passphrase()).unwrap();
        assert_eq!(
            reopened.read_blob(BlobType::Data, &first).unwrap(),
            b"hello"
        );
        assert_eq!(reopened.find_snapshot("latest").unwrap().0, snapshot_id);
        assert_eq!(
            reopened
                .find_snapshot(&snapshot_id.to_hex()[..8])
                .unwrap()
                .0,
            snapshot_id
        );
        assert!(reopened.find_snapshot("zz").is_err());
        reopened.save_blob(BlobType::Data, b"hello").unwrap();
        assert_eq!(reopened.stats().new_blobs, 0);
        assert_eq!(backend.list(ObjectKind::Pack).unwrap().len(), 2);
        assert_eq!(backend.list(ObjectKind::Index).unwrap().len(), 1);
    }

    #[test]
    fn a_tampered_pack_is_an_error_not_wrong_data() {
        let backend = std::sync::Arc::new(MemoryBackend::new());
        let mut repo =
            Repository::init(Box::new(backend.clone()), &passphrase(), FAST, SMALL, 1).unwrap();
        let id = repo.save_blob(BlobType::Data, b"precious").unwrap();
        repo.flush().unwrap();
        let pack = backend.list(ObjectKind::Pack).unwrap()[0];
        backend.tamper(&pack, |bytes| bytes[30] ^= 1).unwrap();
        assert!(repo.read_blob(BlobType::Data, &id).is_err());
    }

    #[test]
    fn full_packs_are_uploaded_before_flush() {
        let backend = std::sync::Arc::new(MemoryBackend::new());
        let mut repo =
            Repository::init(Box::new(backend.clone()), &passphrase(), FAST, SMALL, 1).unwrap();
        let mut state = 1u64;
        for _ in 0..20 {
            let chunk: Vec<u8> = (0..1024 * 1024)
                .map(|_| {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    state as u8
                })
                .collect();
            repo.save_blob(BlobType::Data, &chunk).unwrap();
        }
        assert_eq!(backend.list(ObjectKind::Pack).unwrap().len(), 1);
        assert!(backend.list(ObjectKind::Index).unwrap().is_empty());
        repo.flush().unwrap();
        assert_eq!(backend.list(ObjectKind::Pack).unwrap().len(), 2);
        assert_eq!(backend.list(ObjectKind::Index).unwrap().len(), 1);
    }
}
