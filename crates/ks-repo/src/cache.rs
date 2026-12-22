//! Caché local por equipo, en una carpeta por repositorio (`<raíz>/<id del repositorio>`):
//! copia de los `index/` para no bajarlos en cada orden, de los paquetes de árboles (una copia
//! compara cada carpeta con la anterior, y leer miles de árboles de uno en uno de un almacén
//! remoto se va a minutos) y la caché de ficheros de la última copia de cada origen. Es solo un atajo: lo que contiene se vuelve a autenticar al leerlo, y si falta
//! o está dañada se reconstruye desde el almacén.

use std::fs::{self, DirBuilder, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::ops::Range;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};

use ks_core::ObjectId;

use crate::error::{RepoError, RepoResult};

/// Marca estándar (bford.info/cachedir) para que otras herramientas de copia, y la propia
/// `--exclude-caches`, se salten la caché.
const CACHEDIR_TAG: &str = "CACHEDIR.TAG";
const CACHEDIR_TAG_CONTENT: &str = "Signature: 8a477f597d28d172789f06886806bc55\n\
# This file is a cache directory tag created by keepsake.\n\
# For information about cache directory tags see https://bford.info/cachedir/\n";

const INDEX_DIR: &str = "index";
const FILES_DIR: &str = "files";
const PACKS_DIR: &str = "packs";

#[derive(Debug, Clone)]
pub struct Cache {
    dir: PathBuf,
}

/// Origen de una copia: el mismo equipo copiando las mismas rutas. Su caché de ficheros es la
/// que sirve de padre a la siguiente copia.
pub fn source_id(hostname: &str, absolute_paths: &[Vec<u8>]) -> ObjectId {
    let mut paths = absolute_paths.to_vec();
    paths.sort();
    paths.dedup();
    let mut material = b"keepsake files cache source\0".to_vec();
    material.extend_from_slice(&(hostname.len() as u64).to_le_bytes());
    material.extend_from_slice(hostname.as_bytes());
    for path in &paths {
        material.extend_from_slice(&(path.len() as u64).to_le_bytes());
        material.extend_from_slice(path);
    }
    ObjectId::of_stored(&material)
}

fn private_dir(path: &Path) -> RepoResult<()> {
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .map_err(|error| RepoError::fs("create the cache folder", path, error))
}

impl Cache {
    /// Abre (y crea si hace falta) la caché del repositorio `repo_id` dentro de `root`.
    pub fn open(root: &Path, repo_id: &ObjectId) -> RepoResult<Self> {
        let dir = root.join(repo_id.to_hex());
        private_dir(&dir.join(INDEX_DIR))?;
        private_dir(&dir.join(FILES_DIR))?;
        private_dir(&dir.join(PACKS_DIR))?;
        let tag = root.join(CACHEDIR_TAG);
        if !tag.exists() {
            write_atomic(root, &tag, CACHEDIR_TAG_CONTENT.as_bytes())?;
        }
        Ok(Self { dir })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn index_path(&self, id: &ObjectId) -> PathBuf {
        self.dir.join(INDEX_DIR).join(id.to_hex())
    }

    fn files_path(&self, source: &ObjectId) -> PathBuf {
        self.dir.join(FILES_DIR).join(source.to_hex())
    }

    pub(crate) fn read_index(&self, id: &ObjectId) -> RepoResult<Option<Vec<u8>>> {
        read_optional(&self.index_path(id))
    }

    pub(crate) fn write_index(&self, id: &ObjectId, bytes: &[u8]) -> RepoResult<()> {
        write_atomic(&self.dir.join(INDEX_DIR), &self.index_path(id), bytes)
    }

    /// Ids de los índices guardados; lo que no tiene nombre de id (temporales) se ignora.
    pub(crate) fn cached_indexes(&self) -> RepoResult<Vec<ObjectId>> {
        list_ids(&self.dir.join(INDEX_DIR))
    }

    pub(crate) fn remove_index(&self, id: &ObjectId) -> RepoResult<()> {
        remove_optional(&self.index_path(id))
    }

    fn pack_path(&self, id: &ObjectId) -> PathBuf {
        self.dir.join(PACKS_DIR).join(id.to_hex())
    }

    /// Un trozo de la copia local de un paquete; `None` si no está o se queda corta.
    pub(crate) fn read_pack_range(
        &self,
        id: &ObjectId,
        range: Range<u64>,
    ) -> RepoResult<Option<Vec<u8>>> {
        let path = self.pack_path(id);
        let mut file = match File::open(&path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(RepoError::fs("read the cache", path, error)),
        };
        let Ok(length) = usize::try_from(range.end.saturating_sub(range.start)) else {
            return Ok(None);
        };
        let mut bytes = vec![0; length];
        let read = file
            .seek(SeekFrom::Start(range.start))
            .and_then(|_| file.read_exact(&mut bytes));
        match read {
            Ok(()) => Ok(Some(bytes)),
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => Ok(None),
            Err(error) => Err(RepoError::fs("read the cache", path, error)),
        }
    }

    pub(crate) fn write_pack(&self, id: &ObjectId, bytes: &[u8]) -> RepoResult<()> {
        write_atomic(&self.dir.join(PACKS_DIR), &self.pack_path(id), bytes)
    }

    pub(crate) fn cached_packs(&self) -> RepoResult<Vec<ObjectId>> {
        list_ids(&self.dir.join(PACKS_DIR))
    }

    pub(crate) fn remove_pack(&self, id: &ObjectId) -> RepoResult<()> {
        remove_optional(&self.pack_path(id))
    }

    pub(crate) fn read_files(&self, source: &ObjectId) -> RepoResult<Option<Vec<u8>>> {
        read_optional(&self.files_path(source))
    }

    pub(crate) fn write_files(&self, source: &ObjectId, bytes: &[u8]) -> RepoResult<()> {
        write_atomic(&self.dir.join(FILES_DIR), &self.files_path(source), bytes)
    }
}

/// Los ids guardados en una carpeta de la caché; lo que no tiene nombre de id (temporales) se
/// ignora.
fn list_ids(dir: &Path) -> RepoResult<Vec<ObjectId>> {
    let entries = fs::read_dir(dir).map_err(|error| RepoError::fs("list the cache", dir, error))?;
    let mut ids = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|error| RepoError::fs("list the cache", dir, error))?;
        if let Some(id) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<ObjectId>().ok())
        {
            ids.push(id);
        }
    }
    Ok(ids)
}

fn remove_optional(path: &Path) -> RepoResult<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(RepoError::fs("remove from the cache", path, error)),
    }
}

fn read_optional(path: &Path) -> RepoResult<Option<Vec<u8>>> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(RepoError::fs("read the cache", path, error)),
    }
}

/// A diferencia del almacén, la caché sí se sobrescribe; se hace con un temporal y un rename
/// para que un corte no deje un fichero a medias que haya que descartar.
fn write_atomic(dir: &Path, path: &Path, bytes: &[u8]) -> RepoResult<()> {
    let mut temp = tempfile::Builder::new()
        .prefix(".")
        .suffix(".tmp")
        .tempfile_in(dir)
        .map_err(|error| RepoError::fs("write to the cache", dir, error))?;
    temp.write_all(bytes)
        .map_err(|error| RepoError::fs("write to the cache", path, error))?;
    temp.persist(path)
        .map_err(|error| RepoError::fs("write to the cache", path, error.error))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    #[test]
    fn layout_permissions_and_tag() {
        let root = tempfile::tempdir().unwrap();
        let repo = ObjectId::of_stored(b"repo");
        let cache = Cache::open(root.path(), &repo).unwrap();
        assert_eq!(cache.dir(), root.path().join(repo.to_hex()));
        let mode = fs::metadata(cache.dir()).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
        let tag = fs::read_to_string(root.path().join(CACHEDIR_TAG)).unwrap();
        assert!(tag.starts_with("Signature: 8a477f597d28d172789f06886806bc55"));
        Cache::open(root.path(), &repo).unwrap();
    }

    #[test]
    fn indexes_are_written_listed_and_removed() {
        let root = tempfile::tempdir().unwrap();
        let cache = Cache::open(root.path(), &ObjectId::of_stored(b"repo")).unwrap();
        let id = ObjectId::of_stored(b"index");
        assert_eq!(cache.read_index(&id).unwrap(), None);
        cache.write_index(&id, b"first").unwrap();
        cache.write_index(&id, b"second").unwrap();
        assert_eq!(cache.read_index(&id).unwrap().unwrap(), b"second");
        fs::write(cache.dir().join(INDEX_DIR).join(".stray.tmp"), b"x").unwrap();
        assert_eq!(cache.cached_indexes().unwrap(), vec![id]);
        cache.remove_index(&id).unwrap();
        cache.remove_index(&id).unwrap();
        assert!(cache.cached_indexes().unwrap().is_empty());
    }

    #[test]
    fn packs_are_read_by_range_listed_and_removed() {
        let root = tempfile::tempdir().unwrap();
        let cache = Cache::open(root.path(), &ObjectId::of_stored(b"repo")).unwrap();
        let id = ObjectId::of_stored(b"pack");
        assert_eq!(cache.read_pack_range(&id, 0..2).unwrap(), None);
        cache.write_pack(&id, b"abcdef").unwrap();
        assert_eq!(cache.read_pack_range(&id, 2..5).unwrap().unwrap(), b"cde");
        // Un rango que se sale del fichero (copia cortada) es como no tenerlo.
        assert_eq!(cache.read_pack_range(&id, 4..9).unwrap(), None);
        assert_eq!(cache.cached_packs().unwrap(), vec![id]);
        cache.remove_pack(&id).unwrap();
        assert!(cache.cached_packs().unwrap().is_empty());
    }

    #[test]
    fn source_ids_ignore_path_order_but_not_host_or_paths() {
        let a = b"/home/alice/a".to_vec();
        let b = b"/home/alice/b".to_vec();
        let base = source_id("laptop", &[a.clone(), b.clone()]);
        assert_eq!(base, source_id("laptop", &[b.clone(), a.clone()]));
        assert_ne!(base, source_id("desktop", &[a.clone(), b.clone()]));
        assert_ne!(base, source_id("laptop", std::slice::from_ref(&a)));
        // La longitud va delante de cada campo: partir el mismo texto de otra forma no choca.
        assert_ne!(
            source_id("lap", &[b"top/x".to_vec()]),
            source_id("laptop", &[b"/x".to_vec()])
        );
    }
}
