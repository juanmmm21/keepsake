//! Almacén en una carpeta local (otro disco, un NAS montado).

use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::ops::Range;
use std::path::{Path, PathBuf};

use crate::backend::{Backend, BackendError, BackendResult, check_range};
use crate::layout::{LISTED_DIRS, ObjectKind, ObjectRef};

/// Sufijo de los ficheros a medio escribir; un corte los deja ahí y el listado no los ve.
pub const TEMP_SUFFIX: &str = ".keepsake-tmp";

#[derive(Debug, Clone)]
pub struct LocalBackend {
    root: PathBuf,
}

impl LocalBackend {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn path_of(&self, object: &ObjectRef) -> PathBuf {
        self.root.join(object.path())
    }

    fn io_error(&self, location: &Path, source: io::Error) -> BackendError {
        BackendError::Io {
            location: location.display().to_string(),
            source,
        }
    }

    fn not_found_or(&self, object: &ObjectRef, path: &Path, error: io::Error) -> BackendError {
        if error.kind() == io::ErrorKind::NotFound {
            BackendError::NotFound { object: *object }
        } else {
            self.io_error(path, error)
        }
    }

    /// Entradas de una carpeta del repositorio, como rutas relativas. Una carpeta que no existe
    /// está vacía: S3 tampoco tiene carpetas.
    fn read_dir(&self, relative: &str) -> BackendResult<Vec<String>> {
        let dir = self.root.join(relative);
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(self.io_error(&dir, error)),
        };
        let mut names = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|error| self.io_error(&dir, error))?;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            // Temporales de una escritura cortada y ficheros ocultos que dejan los sistemas
            // (.DS_Store en un disco externo del Mac) no son objetos.
            if name.starts_with('.') || name.ends_with(TEMP_SUFFIX) {
                continue;
            }
            names.push(format!("{relative}/{name}"));
        }
        names.sort();
        Ok(names)
    }
}

impl Backend for LocalBackend {
    fn location(&self) -> String {
        self.root.display().to_string()
    }

    fn list(&self, kind: ObjectKind) -> BackendResult<Vec<ObjectRef>> {
        let Some((dir, _)) = LISTED_DIRS.iter().find(|(_, listed)| *listed == kind) else {
            return Ok(if self.root.join("config").exists() {
                vec![ObjectRef::Config]
            } else {
                Vec::new()
            });
        };
        let paths = if kind == ObjectKind::Pack {
            let mut paths = Vec::new();
            for shard in self.read_dir(dir)? {
                paths.extend(self.read_dir(&shard)?);
            }
            paths
        } else {
            self.read_dir(dir)?
        };
        paths
            .iter()
            .map(|path| ObjectRef::parse(path).map_err(BackendError::from))
            .collect()
    }

    fn size(&self, object: &ObjectRef) -> BackendResult<u64> {
        let path = self.path_of(object);
        fs::metadata(&path)
            .map(|metadata| metadata.len())
            .map_err(|error| self.not_found_or(object, &path, error))
    }

    fn get(&self, object: &ObjectRef, range: Option<Range<u64>>) -> BackendResult<Vec<u8>> {
        let path = self.path_of(object);
        let mut file =
            File::open(&path).map_err(|error| self.not_found_or(object, &path, error))?;
        let size = file
            .metadata()
            .map_err(|error| self.io_error(&path, error))?
            .len();
        let range = range.unwrap_or(0..size);
        check_range(object, size, &range)?;
        let mut bytes = vec![0u8; (range.end - range.start) as usize];
        file.seek(SeekFrom::Start(range.start))
            .and_then(|_| file.read_exact(&mut bytes))
            .map_err(|error| self.io_error(&path, error))?;
        Ok(bytes)
    }

    fn put(&self, object: &ObjectRef, bytes: &[u8]) -> BackendResult<()> {
        let path = self.path_of(object);
        let dir = path
            .parent()
            .ok_or_else(|| self.io_error(&path, io::Error::other("object path has no parent")))?;
        fs::create_dir_all(dir).map_err(|error| self.io_error(dir, error))?;
        if path.exists() {
            return Err(BackendError::AlreadyExists { object: *object });
        }
        // Se escribe a un temporal en la misma carpeta, se lleva al disco y se publica con un
        // enlace que falla si el nombre ya existe: el objeto aparece entero o no aparece, y
        // nunca pisa a otro.
        let mut temp = tempfile::Builder::new()
            .prefix(".")
            .suffix(TEMP_SUFFIX)
            .tempfile_in(dir)
            .map_err(|error| self.io_error(dir, error))?;
        temp.write_all(bytes)
            .and_then(|_| temp.as_file().sync_all())
            .map_err(|error| self.io_error(temp.path(), error))?;
        temp.persist_noclobber(&path).map_err(|error| {
            if error.error.kind() == io::ErrorKind::AlreadyExists {
                BackendError::AlreadyExists { object: *object }
            } else {
                self.io_error(&path, error.error)
            }
        })?;
        File::open(dir)
            .and_then(|handle| handle.sync_all())
            .map_err(|error| self.io_error(dir, error))
    }

    fn delete(&self, object: &ObjectRef) -> BackendResult<()> {
        let path = self.path_of(object);
        fs::remove_file(&path).map_err(|error| self.not_found_or(object, &path, error))
    }
}

#[cfg(test)]
mod tests {
    use ks_core::ObjectId;

    use super::*;

    #[test]
    fn satisfies_the_backend_contract() {
        let dir = tempfile::tempdir().unwrap();
        crate::backend::contract::run(&LocalBackend::new(dir.path()));
    }

    #[test]
    fn ignores_leftover_temporaries_and_hidden_files() {
        let dir = tempfile::tempdir().unwrap();
        let backend = LocalBackend::new(dir.path());
        let id = ObjectId::of_stored(b"x");
        backend.put(&ObjectRef::Index(id), b"x").unwrap();
        fs::write(
            dir.path().join(format!("index/.{id}{TEMP_SUFFIX}")),
            b"half",
        )
        .unwrap();
        fs::write(dir.path().join("index/.DS_Store"), b"").unwrap();
        assert_eq!(
            backend.list(ObjectKind::Index).unwrap(),
            vec![ObjectRef::Index(id)]
        );
    }

    #[test]
    fn unexpected_files_are_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let backend = LocalBackend::new(dir.path());
        fs::create_dir_all(dir.path().join("snapshots")).unwrap();
        fs::write(dir.path().join("snapshots/notes.txt"), b"").unwrap();
        assert!(matches!(
            backend.list(ObjectKind::Snapshot),
            Err(BackendError::Layout(_))
        ));
    }

    #[test]
    fn truncated_objects_are_detected_on_range_reads() {
        let dir = tempfile::tempdir().unwrap();
        let backend = LocalBackend::new(dir.path());
        let pack = ObjectRef::Pack(ObjectId::of_stored(b"p"));
        backend.put(&pack, &[1; 100]).unwrap();
        fs::write(dir.path().join(pack.path()), [1; 50]).unwrap();
        assert!(matches!(
            backend.get(&pack, Some(40..60)),
            Err(BackendError::OutOfRange { size: 50, .. })
        ));
    }
}
