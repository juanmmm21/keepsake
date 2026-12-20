//! El resumen de cada copia compara con la copia padre (mismo equipo y rutas): qué es nuevo,
//! qué cambió y qué sigue igual, con caché o sin ella; y el progreso cuadra con el resumen.

// Fichero de pruebas: las funciones auxiliares fuera de `#[test]` también pueden abortar.
#![allow(clippy::unwrap_used)]

use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use ks_core::{ChunkerParams, KdfParams, Passphrase, Timestamp};
use ks_repo::{
    Backend, BackupOptions, BackupProgress, BackupSummary, Changes, Exclusions, MemoryBackend,
    ObjectKind, Repository, backup,
};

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

fn generated(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed | 1;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u8
        })
        .collect()
}

fn write(path: &Path, content: &[u8], mtime: u64) {
    fs::write(path, content).unwrap();
    File::options()
        .write(true)
        .open(path)
        .unwrap()
        .set_modified(UNIX_EPOCH + Duration::from_secs(mtime))
        .unwrap();
}

fn changes(new: u64, changed: u64, unchanged: u64) -> Changes {
    Changes {
        new,
        changed,
        unchanged,
    }
}

struct Setup {
    _dir: tempfile::TempDir,
    source: PathBuf,
    backend: Arc<MemoryBackend>,
}

impl Setup {
    /// `source/{a, b, sub/c}` con fechas fijas, en un repositorio en memoria y sin caché: la
    /// comparación con la copia padre no puede depender de ella.
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let source = fs::canonicalize(dir.path()).unwrap().join("source");
        fs::create_dir_all(source.join("sub")).unwrap();
        write(&source.join("a"), b"alpha", 1_600_000_000);
        write(&source.join("b"), &generated(50_000, 1), 1_600_000_000);
        write(&source.join("sub/c"), &generated(30_000, 2), 1_600_000_000);
        let backend = Arc::new(MemoryBackend::new());
        Repository::init(
            Box::new(backend.clone()),
            &Passphrase::new("summary test"),
            FAST,
            SMALL,
            1,
        )
        .unwrap();
        Self {
            _dir: dir,
            source,
            backend,
        }
    }

    fn open(&self) -> Repository {
        Repository::open(
            Box::new(self.backend.clone()),
            &Passphrase::new("summary test"),
        )
        .unwrap()
    }

    fn backup_as(
        &self,
        host: &str,
        sec: i64,
        progress: Option<Arc<BackupProgress>>,
    ) -> BackupSummary {
        let options = BackupOptions {
            hostname: host.to_owned(),
            tags: vec![],
            time: Timestamp { sec, nsec: 0 },
            threads: None,
            exclusions: Exclusions::default(),
            progress,
            lock: None,
        };
        let summary = backup(
            &mut self.open(),
            std::slice::from_ref(&self.source),
            options,
        )
        .unwrap();
        assert!(summary.warnings.is_empty(), "{:?}", summary.warnings);
        summary
    }

    fn backup(&self, sec: i64) -> BackupSummary {
        self.backup_as("laptop", sec, None)
    }
}

#[test]
fn the_first_backup_is_all_new() {
    let setup = Setup::new();
    let first = setup.backup(10);
    assert_eq!(first.parent, None);
    assert_eq!(first.file_changes, changes(3, 0, 0));
    assert_eq!(first.dir_changes, changes(2, 0, 0));
    assert!(first.notes.is_empty(), "{:?}", first.notes);
}

#[test]
fn a_backup_without_changes_is_all_unchanged_even_without_the_cache() {
    let setup = Setup::new();
    let first = setup.backup(10);
    let second = setup.backup(20);
    assert_eq!(second.parent, first.snapshot);
    assert_eq!(second.file_changes, changes(0, 0, 3));
    assert_eq!(second.dir_changes, changes(0, 0, 2));
    // Sin caché se lee todo otra vez, pero la comparación es con lo guardado, no con la caché.
    assert_eq!(second.cached_files, 0);
    assert_eq!(second.bytes_read, 5 + 50_000 + 30_000);
}

#[test]
fn new_changed_and_unchanged_files_and_folders_are_told_apart() {
    let setup = Setup::new();
    setup.backup(10);
    // Mismo tamaño y misma fecha, otro contenido: sin caché se lee y se nota igual.
    write(
        &setup.source.join("sub/c"),
        &generated(30_000, 4),
        1_600_000_000,
    );
    write(&setup.source.join("d"), b"delta", 1_600_000_000);
    let third = setup.backup(20);
    assert_eq!(third.file_changes, changes(1, 1, 2));
    // `source` tiene una entrada más y `sub`, un fichero distinto.
    assert_eq!(third.dir_changes, changes(0, 2, 0));
}

#[test]
fn a_file_turned_into_a_folder_counts_as_new() {
    let setup = Setup::new();
    setup.backup(10);
    fs::remove_file(setup.source.join("a")).unwrap();
    fs::create_dir(setup.source.join("a")).unwrap();
    let second = setup.backup(20);
    assert_eq!(second.file_changes, changes(0, 0, 2));
    assert_eq!(second.dir_changes.new, 1);
}

#[test]
fn another_host_does_not_use_the_parent() {
    let setup = Setup::new();
    setup.backup(10);
    let other = setup.backup_as("desktop", 20, None);
    assert_eq!(other.parent, None);
    assert_eq!(other.file_changes, changes(3, 0, 0));
    // El padre es la copia más reciente de ese equipo, aunque haya otras después.
    let latest = setup.backup(30);
    let again = setup.backup(40);
    assert_eq!(again.parent, latest.snapshot);
}

#[test]
fn an_unreadable_snapshot_is_a_note_not_a_failed_backup() {
    let setup = Setup::new();
    let first = setup.backup(10);
    let snapshot = setup.backend.list(ObjectKind::Snapshot).unwrap()[0];
    setup
        .backend
        .tamper(&snapshot, |bytes| bytes[20] ^= 1)
        .unwrap();
    let second = setup.backup(20);
    assert_ne!(second.parent, first.snapshot);
    assert_eq!(second.file_changes, changes(3, 0, 0));
    assert_eq!(second.notes.len(), 1, "{:?}", second.notes);
}

#[test]
fn progress_matches_the_summary() {
    let setup = Setup::new();
    let progress = Arc::new(BackupProgress::new());
    let summary = setup.backup_as("laptop", 10, Some(progress.clone()));
    let report = progress.report();
    assert_eq!(report.files, summary.files);
    assert_eq!(report.bytes_read, summary.bytes_read);
    // Lo subido son los paquetes; lo guardado cuenta también los índices.
    assert!(report.bytes_uploaded > 0);
    assert!(report.bytes_uploaded < summary.written.stored_bytes);
    assert!(
        report
            .current
            .is_some_and(|path| path.starts_with(&setup.source))
    );
}
