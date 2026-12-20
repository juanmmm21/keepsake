//! Progreso de una copia en marcha, para quien quiera enseñarlo mientras dura.
//!
//! Lo escriben el recorrido y los hilos de ficheros con contadores atómicos sueltos (sin
//! cerrojo en el camino de los datos salvo el del fichero en curso, uno por fichero), y lo lee
//! quien pinta cuando quiere: copiar no espera nunca a quien mira.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};

#[derive(Debug, Default)]
pub struct BackupProgress {
    files: AtomicU64,
    bytes_read: AtomicU64,
    bytes_uploaded: AtomicU64,
    current: Mutex<Option<PathBuf>>,
}

/// Una foto del progreso. Los contadores se leen uno a uno, así que pueden ir un trozo
/// desacompasados entre sí; para enseñar en pantalla da igual.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProgressReport {
    /// Ficheros terminados: leídos o sacados de la caché.
    pub files: u64,
    /// Bytes leídos del disco hasta ahora, también de ficheros a medias.
    pub bytes_read: u64,
    /// Bytes de paquetes ya subidos al almacén.
    pub bytes_uploaded: u64,
    /// El último fichero que un hilo empezó a leer.
    pub current: Option<PathBuf>,
}

impl BackupProgress {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn report(&self) -> ProgressReport {
        ProgressReport {
            files: self.files.load(Ordering::Relaxed),
            bytes_read: self.bytes_read.load(Ordering::Relaxed),
            bytes_uploaded: self.bytes_uploaded.load(Ordering::Relaxed),
            current: self.lock_current().clone(),
        }
    }

    pub(crate) fn file_done(&self) {
        self.files.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn read(&self, bytes: u64) {
        self.bytes_read.fetch_add(bytes, Ordering::Relaxed);
    }

    pub(crate) fn uploaded(&self, bytes: u64) {
        self.bytes_uploaded.fetch_add(bytes, Ordering::Relaxed);
    }

    pub(crate) fn reading(&self, path: &Path) {
        *self.lock_current() = Some(path.to_path_buf());
    }

    fn lock_current(&self) -> std::sync::MutexGuard<'_, Option<PathBuf>> {
        // Cambiar la ruta es una sola asignación: un pánico a mitad no la deja rota.
        self.current.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counters_add_up() {
        let progress = BackupProgress::new();
        progress.file_done();
        progress.file_done();
        progress.read(10);
        progress.read(5);
        progress.uploaded(7);
        progress.reading(Path::new("/home/alice/a"));
        assert_eq!(
            progress.report(),
            ProgressReport {
                files: 2,
                bytes_read: 15,
                bytes_uploaded: 7,
                current: Some(PathBuf::from("/home/alice/a")),
            }
        );
    }
}
