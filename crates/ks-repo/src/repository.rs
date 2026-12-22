//! Un repositorio abierto: clave, configuración e índice en memoria, y la escritura de trozos
//! en paquetes en el orden que nunca deja referencias rotas (paquete, índice, instantánea).

use std::collections::HashSet;
use std::path::Path;
use std::sync::Arc;

use ks_core::{
    BlobLocation, BlobType, ChunkerParams, EncodedBlob, FilesCache, Index, IndexFile, KdfParams,
    KeyFile, MasterKey, ObjectId, Passphrase, PendingDeletion, RepoConfig, Snapshot, Tree,
    decode_blob, encode_blob,
};

use crate::backend::{Backend, BackendError};
use crate::cache::Cache;
use crate::error::{RepoError, RepoResult};
use crate::layout::{ObjectKind, ObjectRef};
use crate::lock::{LockKind, RepoLock};
use crate::packer::{Packer, Uploader, WriteStats, write_stats};

/// Préstamos separados del repositorio para escribir desde varios hilos: el almacén, la clave y
/// el índice se leen a la vez; el `Packer` y el `Uploader` son cada uno de un solo dueño.
pub(crate) struct WriteParts<'a> {
    pub backend: &'a dyn Backend,
    pub key: &'a MasterKey,
    pub index: &'a Index,
    pub cache: Option<&'a Cache>,
    pub packer: &'a mut Packer,
    pub uploader: &'a mut Uploader,
}

pub struct Repository {
    /// Compartido con el hilo que renueva el bloqueo (`lock`).
    backend: Arc<dyn Backend>,
    key: MasterKey,
    /// El `keys/<id>` con el que se abrió: `key remove` no lo quita nunca.
    key_id: ObjectId,
    config: RepoConfig,
    index: Index,
    packer: Packer,
    uploader: Uploader,
    /// Trozos metidos en paquetes que aún no se han subido.
    pending: HashSet<(BlobType, ObjectId)>,
    cache: Option<Cache>,
    /// Problemas de la caché local: no cortan nada (se tira del almacén), pero se avisan.
    cache_warnings: Vec<String>,
    /// Otras cosas que no cortan nada pero conviene saber (un borrado pendiente ilegible).
    notes: Vec<String>,
}

impl Repository {
    fn assemble(
        backend: Box<dyn Backend>,
        key: MasterKey,
        key_id: ObjectId,
        config: RepoConfig,
    ) -> Self {
        Self {
            backend: Arc::from(backend),
            key,
            key_id,
            config,
            index: Index::new(),
            packer: Packer::new(),
            uploader: Uploader::default(),
            pending: HashSet::new(),
            cache: None,
            cache_warnings: Vec::new(),
            notes: Vec::new(),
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
        let key_id = ObjectId::of_stored(&key_file);
        backend.put(&ObjectRef::Key(key_id), &key_file)?;
        backend.put(&ObjectRef::Config, &config.seal(&key)?)?;
        Ok(Self::assemble(backend, key, key_id, config))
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
        let mut repository = Self::open_unindexed(backend, passphrase)?;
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

    /// Abre el repositorio sin caché y sin cargar los índices: para `check`, que lee cada
    /// índice por su cuenta y tiene que poder decir cuál está dañado en vez de no abrir.
    pub fn open_unindexed(backend: Box<dyn Backend>, passphrase: &Passphrase) -> RepoResult<Self> {
        let location = backend.location();
        let config_bytes = match backend.get(&ObjectRef::Config, None) {
            Ok(bytes) => bytes,
            Err(BackendError::NotFound { .. }) => {
                return Err(RepoError::NotARepository { location });
            }
            Err(error) => return Err(error.into()),
        };
        let mut opened = None;
        let mut notes = Vec::new();
        for object in backend.list(ObjectKind::Key)? {
            let Some(id) = object.id() else { continue };
            let bytes = backend.get(&object, None)?;
            // Un fichero de clave dañado no impide abrir con otro que esté bien: se avisa.
            let key_file = match KeyFile::from_stored(&id, &bytes) {
                Ok(key_file) => key_file,
                Err(error) => {
                    notes.push(format!("skipped an unreadable key file: {error}"));
                    continue;
                }
            };
            // Ya abierto, el resto solo se lee para avisar de los dañados: comprobar su hash es
            // barato y así el aviso no depende de en qué orden lista el almacén.
            if opened.is_some() {
                continue;
            }
            let key = match key_file.unlock(passphrase, &format!("key file {id}")) {
                Ok(key) => key,
                Err(ks_core::Error::WrongPassphrase { .. }) => continue,
                Err(error) => {
                    notes.push(format!("skipped an unreadable key file: {error}"));
                    continue;
                }
            };
            if let Ok(config) = RepoConfig::open(&key, &config_bytes) {
                opened = Some((key, id, config));
            }
        }
        let (key, key_id, config) = opened.ok_or(RepoError::WrongPassphrase {
            location,
            unreadable: notes.len(),
        })?;
        let mut repository = Self::assemble(backend, key, key_id, config);
        repository.notes = notes;
        Ok(repository)
    }

    /// Carga los índices. Los paquetes que un prune ya marcó para borrar quedan solo para leer
    /// (ver [`Index`]); un borrado pendiente ilegible se avisa y no corta nada: el prune que lo
    /// remate vuelve a comprobar lo que usa cada copia antes de borrar.
    fn load_index(&mut self) -> RepoResult<()> {
        let mut doomed = HashSet::new();
        for (id, deletion) in self.pending_deletions()? {
            match deletion {
                Ok(deletion) => doomed.extend(deletion.packs),
                Err(error) => self.notes.push(format!(
                    "pending deletion {} skipped, a prune will check it again: {error}",
                    &id.to_hex()[..8]
                )),
            }
        }
        let mut index = Index::with_doomed_packs(doomed);
        let mut packs = HashSet::new();
        for (_, file) in self.load_index_files()? {
            packs.extend(file.packs.iter().map(|pack| pack.id));
            index.insert_file(&file);
        }
        self.index = index;
        self.drop_stale_cached_packs(&packs);
        Ok(())
    }

    /// Vuelve a leer los índices del almacén (los de la caché, si están), para quien acaba de
    /// cambiarlos.
    pub(crate) fn reload_index(&mut self) -> RepoResult<()> {
        self.load_index()
    }

    /// Todos los `index/` con su contenido, autenticado.
    pub(crate) fn load_index_files(&mut self) -> RepoResult<Vec<(ObjectId, IndexFile)>> {
        let mut listed = HashSet::new();
        let mut files = Vec::new();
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
            files.push((id, file));
        }
        self.drop_stale_cached_indexes(&listed);
        files.sort_by_key(|(id, _)| *id);
        Ok(files)
    }

    /// Los `deletions/` del almacén, cada uno abierto o con el error que dio.
    pub(crate) fn pending_deletions(
        &self,
    ) -> RepoResult<Vec<(ObjectId, RepoResult<PendingDeletion>)>> {
        let mut found = Vec::new();
        for object in self.backend.list(ObjectKind::Deletion)? {
            let Some(id) = object.id() else { continue };
            let opened = self
                .backend
                .get(&object, None)
                .map_err(RepoError::from)
                .and_then(|bytes| Ok(PendingDeletion::open(&self.key, &id, &bytes)?));
            found.push((id, opened));
        }
        found.sort_by_key(|(id, _)| *id);
        Ok(found)
    }

    /// Escribe un índice entero (el prune, al reescribir los que nombran paquetes que se van).
    pub(crate) fn put_index(&mut self, file: &IndexFile) -> RepoResult<ObjectId> {
        let stored = file.seal(&self.key)?;
        match self
            .backend
            .put(&ObjectRef::Index(stored.id), &stored.bytes)
        {
            Ok(()) | Err(BackendError::AlreadyExists { .. }) => {}
            Err(error) => return Err(error.into()),
        }
        self.cache_index(&stored.id, &stored.bytes);
        Ok(stored.id)
    }

    /// Mete en un paquete nuevo un trozo ya cifrado, sin mirar si estaba (el prune decide).
    pub(crate) fn write_encoded_blob(
        &mut self,
        blob: EncodedBlob,
        plain_len: u64,
    ) -> RepoResult<()> {
        let written = self.write_blob(blob, plain_len);
        self.absorb_written();
        written
    }

    pub(crate) fn backend(&self) -> &dyn Backend {
        self.backend.as_ref()
    }

    /// Avisos que no son de la caché; quedan vacíos tras leerlos.
    pub fn take_notes(&mut self) -> Vec<String> {
        std::mem::take(&mut self.notes)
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

    /// Los paquetes que ya no nombra ningún índice (los quitó un prune) salen de la caché.
    fn drop_stale_cached_packs(&mut self, indexed: &HashSet<ObjectId>) {
        let Some(cache) = &self.cache else { return };
        let result = cache.cached_packs().and_then(|cached| {
            cached
                .iter()
                .filter(|id| !indexed.contains(id))
                .try_for_each(|id| cache.remove_pack(id))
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

    pub(crate) fn shared_backend(&self) -> Arc<dyn Backend> {
        self.backend.clone()
    }

    /// El `keys/<id>` que abrió este repositorio con la frase dada.
    pub fn key_id(&self) -> ObjectId {
        self.key_id
    }

    pub(crate) fn set_key_id(&mut self, id: ObjectId) {
        self.key_id = id;
    }

    pub(crate) fn key(&self) -> &MasterKey {
        &self.key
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
        write_stats(&self.packer, &self.uploader)
    }

    pub(crate) fn write_parts(&mut self) -> WriteParts<'_> {
        WriteParts {
            backend: self.backend.as_ref(),
            key: &self.key,
            index: &self.index,
            cache: self.cache.as_ref(),
            packer: &mut self.packer,
            uploader: &mut self.uploader,
        }
    }

    /// Recoge lo que el `Uploader` subió: sus trozos pasan al índice en memoria y los índices
    /// escritos, a la caché local.
    pub(crate) fn absorb_written(&mut self) {
        let (packs, indexes) = self.uploader.take_written();
        for pack in packs {
            self.index.insert_pack(&pack.id, &pack.blobs);
            for entry in &pack.blobs {
                self.pending.remove(&(entry.blob_type, entry.id));
            }
        }
        for stored in indexes {
            self.cache_index(&stored.id, &stored.bytes);
        }
    }

    /// Guarda un trozo si no estaba ya (deduplicación) y devuelve su id.
    pub fn save_blob(&mut self, blob_type: BlobType, plaintext: &[u8]) -> RepoResult<ObjectId> {
        let id = self.key.blob_id(plaintext);
        if self.index.contains(blob_type, &id) || self.pending.contains(&(blob_type, id)) {
            return Ok(id);
        }
        let blob = encode_blob(&self.key, blob_type, plaintext)?;
        self.pending.insert((blob_type, id));
        let written = self.write_blob(blob, plaintext.len() as u64);
        self.absorb_written();
        written.map(|()| id)
    }

    fn write_blob(&mut self, blob: ks_core::EncodedBlob, plain_len: u64) -> RepoResult<()> {
        if let Some(pack) = self.packer.add(&self.key, blob, plain_len)? {
            self.uploader
                .upload(self.backend.as_ref(), &self.key, pack)?;
        }
        Ok(())
    }

    /// Sube los paquetes abiertos y después el índice que los referencia. Hasta que esto
    /// termina, nada apunta a esos trozos.
    pub fn flush(&mut self) -> RepoResult<()> {
        let flushed = self.flush_open();
        self.absorb_written();
        flushed
    }

    fn flush_open(&mut self) -> RepoResult<()> {
        for pack in self.packer.close_open(&self.key)? {
            self.uploader
                .upload(self.backend.as_ref(), &self.key, pack)?;
        }
        self.uploader.write_index(self.backend.as_ref(), &self.key)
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
        read_blob(self.backend.as_ref(), &self.key, &self.index, blob_type, id)
    }

    pub fn load_tree(&self, id: &ObjectId) -> RepoResult<Tree> {
        load_tree(
            self.backend.as_ref(),
            &self.key,
            &self.index,
            self.cache.as_ref(),
            id,
        )
    }

    /// La última instantánea del mismo equipo con las mismas rutas (en cualquier orden): la
    /// copia con la que se compara una nueva. Una instantánea que no se puede abrir no corta
    /// nada, solo queda fuera de la búsqueda y se cuenta en `unreadable`.
    pub fn find_parent(
        &self,
        hostname: &str,
        paths: &[Vec<u8>],
        unreadable: &mut Vec<String>,
    ) -> RepoResult<Option<(ObjectId, Snapshot)>> {
        let mut wanted = paths.to_vec();
        wanted.sort();
        let mut parent: Option<(ObjectId, Snapshot)> = None;
        for object in self.backend.list(ObjectKind::Snapshot)? {
            let Some(id) = object.id() else { continue };
            let opened = self
                .backend
                .get(&object, None)
                .map_err(RepoError::from)
                .and_then(|bytes| Ok(Snapshot::open(&self.key, &id, &bytes)?));
            let snapshot = match opened {
                Ok(snapshot) => snapshot,
                Err(error) => {
                    unreadable.push(error.to_string());
                    continue;
                }
            };
            let mut paths: Vec<Vec<u8>> = snapshot.paths.iter().map(|p| p.to_vec()).collect();
            paths.sort();
            if snapshot.hostname != hostname || paths != wanted {
                continue;
            }
            let newer = parent
                .as_ref()
                .is_none_or(|(best_id, best)| (snapshot.time, id) > (best.time, *best_id));
            if newer {
                parent = Some((id, snapshot));
            }
        }
        Ok(parent)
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

    /// Quita instantáneas: solo `snapshots/<id>`, sus trozos siguen ahí hasta un prune. Exige el
    /// bloqueo exclusivo, que se mira antes de cada borrado, y avisa de cada una que quita (si
    /// algo falla a mitad, las anteriores ya no están). Una que ya no estaba cuenta como quitada.
    pub fn forget(
        &self,
        ids: &[ObjectId],
        lock: &RepoLock,
        on_removed: &mut dyn FnMut(&ObjectId),
    ) -> RepoResult<()> {
        if lock.kind() != LockKind::Exclusive {
            return Err(RepoError::NeedsExclusiveLock { action: "forget" });
        }
        for id in ids {
            lock.check()?;
            match self.backend.delete(&ObjectRef::Snapshot(*id)) {
                Ok(()) | Err(BackendError::NotFound { .. }) => on_removed(id),
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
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

/// Lee un trozo con las piezas sueltas del repositorio, para quien las tiene prestadas por
/// separado (la copia en marcha).
pub(crate) fn read_blob(
    backend: &dyn Backend,
    key: &MasterKey,
    index: &Index,
    blob_type: BlobType,
    id: &ObjectId,
) -> RepoResult<Vec<u8>> {
    let location = index
        .get(blob_type, id)
        .ok_or(RepoError::MissingBlob { blob_type, id: *id })?;
    let bytes = backend.get(&ObjectRef::Pack(location.pack), Some(location.range()))?;
    Ok(decode_blob(key, blob_type, id, &bytes)?)
}

/// Lee un árbol, de la copia local de su paquete si hay caché. Lo de la caché se autentica igual
/// que lo del almacén; si no vale, se quita y se lee del almacén.
pub(crate) fn load_tree(
    backend: &dyn Backend,
    key: &MasterKey,
    index: &Index,
    cache: Option<&Cache>,
    id: &ObjectId,
) -> RepoResult<Tree> {
    let location = index
        .get(BlobType::Tree, id)
        .ok_or(RepoError::MissingBlob {
            blob_type: BlobType::Tree,
            id: *id,
        })?;
    if let Some(cache) = cache
        && let Some(bytes) = cached_tree_bytes(backend, cache, location)
    {
        if let Ok(plain) = decode_blob(key, BlobType::Tree, id, &bytes) {
            return Ok(Tree::from_bytes(id, &plain)?);
        }
        // Copia local dañada. Si ni se puede quitar, cada lectura volverá a fallar aquí y a
        // tirar del almacén: más lento, nunca un árbol malo.
        let _ = cache.remove_pack(&location.pack);
    }
    let bytes = read_blob(backend, key, index, BlobType::Tree, id)?;
    Ok(Tree::from_bytes(id, &bytes)?)
}

/// Los bytes de un árbol desde la copia local de su paquete, bajándolo entero la primera vez
/// (los paquetes de árboles solo tienen árboles: lo que se baja de más es lo que se va a leer
/// después). `None` si no se puede: entonces se lee solo ese trozo del almacén, como siempre.
fn cached_tree_bytes(
    backend: &dyn Backend,
    cache: &Cache,
    location: &BlobLocation,
) -> Option<Vec<u8>> {
    if let Ok(Some(bytes)) = cache.read_pack_range(&location.pack, location.range()) {
        return Some(bytes);
    }
    let pack = backend.get(&ObjectRef::Pack(location.pack), None).ok()?;
    if ObjectId::of_stored(&pack) != location.pack {
        return None;
    }
    let range = location.range();
    let bytes = pack
        .get(usize::try_from(range.start).ok()?..usize::try_from(range.end).ok()?)?
        .to_vec();
    // Sin poder guardarla, este árbol sale igual de lo bajado; solo se pierde el atajo.
    let _ = cache.write_pack(&location.pack, &pack);
    Some(bytes)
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

    #[test]
    fn a_partial_index_is_written_every_few_packs() {
        let backend = std::sync::Arc::new(MemoryBackend::new());
        let mut repo =
            Repository::init(Box::new(backend.clone()), &passphrase(), FAST, SMALL, 1).unwrap();
        let mut state = 7u64;
        let mut chunk: Vec<u8> = (0..1024 * 1024)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state as u8
            })
            .collect();
        let mut saved = Vec::new();
        let mut counter = 0u64;
        while backend.list(ObjectKind::Pack).unwrap().len() < crate::packer::PACKS_PER_INDEX {
            // Mismo relleno aleatorio (no se comprime) con un contador delante: trozos distintos
            // sin generar cientos de MiB.
            counter += 1;
            chunk[..8].copy_from_slice(&counter.to_le_bytes());
            saved.push(repo.save_blob(BlobType::Data, &chunk).unwrap());
        }
        // Sin `flush`: lo que ya está en paquetes subidos se ve desde otra apertura.
        assert_eq!(backend.list(ObjectKind::Index).unwrap().len(), 1);
        let reopened = Repository::open(Box::new(backend.clone()), &passphrase()).unwrap();
        assert_eq!(reopened.index().len(), saved.len());
        assert!(
            saved
                .iter()
                .all(|id| reopened.index().contains(BlobType::Data, id))
        );
    }

    #[test]
    fn forget_removes_only_snapshots_and_needs_an_exclusive_lock() {
        let backend = std::sync::Arc::new(MemoryBackend::new());
        let mut repo =
            Repository::init(Box::new(backend.clone()), &passphrase(), FAST, SMALL, 1).unwrap();
        let tree = repo.save_blob(BlobType::Tree, b"tree").unwrap();
        let ids: Vec<ObjectId> = (0..3)
            .map(|sec| {
                let snapshot = Snapshot::new(
                    Timestamp { sec, nsec: 0 },
                    "host".into(),
                    vec![],
                    vec![],
                    tree,
                );
                repo.save_snapshot(&snapshot).unwrap()
            })
            .collect();
        let packs = backend.list(ObjectKind::Pack).unwrap();

        let shared = repo.lock(LockKind::Shared, "host").unwrap();
        assert!(matches!(
            repo.forget(&ids[..1], &shared, &mut |_| {}),
            Err(RepoError::NeedsExclusiveLock { .. })
        ));
        shared.release().unwrap();
        assert_eq!(repo.snapshots().unwrap().len(), 3);

        let exclusive = repo.lock(LockKind::Exclusive, "host").unwrap();
        let mut removed = Vec::new();
        // El segundo id repetido ya no está: cuenta como quitado, no es un error.
        repo.forget(&[ids[0], ids[1], ids[1]], &exclusive, &mut |id| {
            removed.push(*id)
        })
        .unwrap();
        exclusive.release().unwrap();
        assert_eq!(removed, [ids[0], ids[1], ids[1]]);
        let left: Vec<ObjectId> = repo
            .snapshots()
            .unwrap()
            .into_iter()
            .map(|(id, _)| id)
            .collect();
        assert_eq!(left, [ids[2]]);
        assert_eq!(backend.list(ObjectKind::Pack).unwrap(), packs);
        assert_eq!(repo.read_blob(BlobType::Tree, &tree).unwrap(), b"tree");
    }
}
