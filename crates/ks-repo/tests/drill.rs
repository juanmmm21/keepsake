//! `drill` sobre un almacén en memoria y una carpeta temporal: lo que sigue igual se compara
//! byte a byte, lo que cambió o desapareció no es un fallo, y un trozo dañado o un fichero que
//! no coincide con su copia sí lo son.

// Fichero de pruebas: las funciones auxiliares fuera de `#[test]` también pueden abortar.
#![allow(clippy::unwrap_used)]

use std::fs::{self, File};
use std::io::{Seek, SeekFrom, Write};
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ks_core::{BlobType, ChunkerParams, KdfParams, NodeKind, Passphrase, Snapshot, Timestamp};
use ks_repo::{
    Backend, BackupOptions, DrillOptions, DrillOutcome, DrillReport, DrillSample, Exclusions,
    LockKind, MemoryBackend, ObjectKind, ObjectRef, RepoError, Repository, backup, drill, walk,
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

struct Setup {
    _dir: tempfile::TempDir,
    source: PathBuf,
    backend: Arc<MemoryBackend>,
    repo: Repository,
    snapshot: Snapshot,
}

impl Setup {
    /// Una carpeta con un fichero grande (varios trozos), dos pequeños y uno vacío, ya copiada.
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let source = fs::canonicalize(dir.path()).unwrap().join("source");
        fs::create_dir_all(source.join("nested")).unwrap();
        fs::write(source.join("big"), generated(100_000, 7)).unwrap();
        fs::write(source.join("nested/small"), b"small file").unwrap();
        fs::write(source.join("other"), b"another small file").unwrap();
        fs::write(source.join("empty"), b"").unwrap();
        let backend = Arc::new(MemoryBackend::new());
        let passphrase = Passphrase::new("drill test");
        Repository::init(Box::new(backend.clone()), &passphrase, FAST, SMALL, 1).unwrap();
        let mut repo = Repository::open(Box::new(backend.clone()), &passphrase).unwrap();
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap() + Duration::from_secs(5);
        let options = BackupOptions {
            hostname: "laptop".to_owned(),
            tags: vec![],
            time: Timestamp {
                sec: i64::try_from(now.as_secs()).unwrap(),
                nsec: now.subsec_nanos(),
            },
            threads: None,
            exclusions: Exclusions::default(),
            progress: None,
            lock: None,
        };
        backup(&mut repo, std::slice::from_ref(&source), options).unwrap();
        let (_, snapshot) = repo.find_snapshot("latest").unwrap();
        Self {
            _dir: dir,
            source,
            backend,
            repo,
            snapshot,
        }
    }

    fn drill_all(&self) -> DrillReport {
        let options = DrillOptions {
            sample: DrillSample::Share(1.0),
            compare: true,
        };
        drill(&self.repo, &self.snapshot, None, &options).unwrap()
    }

    fn outcome(&self, report: &DrillReport, name: &str) -> DrillOutcome {
        let path = self.source.join(name);
        report
            .files
            .iter()
            .find(|file| file.path == path.as_os_str().as_bytes())
            .unwrap_or_else(|| panic!("{name} is not in the drill"))
            .outcome
            .clone()
    }
}

/// Escribe en el fichero sin cambiar su tamaño y le devuelve la fecha que tenía.
fn overwrite_keeping_stamp(path: &std::path::Path, at: u64, bytes: &[u8]) {
    let modified = fs::metadata(path).unwrap().modified().unwrap();
    let mut file = fs::OpenOptions::new().write(true).open(path).unwrap();
    file.seek(SeekFrom::Start(at)).unwrap();
    file.write_all(bytes).unwrap();
    file.set_modified(modified).unwrap();
}

#[test]
fn an_untouched_folder_is_identical_and_empty_files_are_left_out() {
    let setup = Setup::new();
    let report = setup.drill_all();
    assert_eq!(report.candidates, 3);
    assert_eq!(report.files.len(), 3);
    assert_eq!(report.failures(), 0);
    assert!(
        report
            .files
            .iter()
            .all(|file| file.outcome == DrillOutcome::Identical),
        "{report:?}"
    );
    assert_eq!(report.bytes_restored, 100_000 + 10 + 18);
    let mut paths: Vec<_> = report.files.iter().map(|file| file.path.clone()).collect();
    paths.sort();
    assert_eq!(
        paths,
        report
            .files
            .iter()
            .map(|file| file.path.clone())
            .collect::<Vec<_>>()
    );
}

#[test]
fn the_sample_takes_the_asked_number_of_files() {
    let setup = Setup::new();
    for (sample, expected) in [
        (DrillSample::Files(1), 1),
        (DrillSample::Files(2), 2),
        (DrillSample::Files(50), 3),
        (DrillSample::Share(0.5), 2),
    ] {
        let options = DrillOptions {
            sample,
            compare: true,
        };
        let report = drill(&setup.repo, &setup.snapshot, None, &options).unwrap();
        assert_eq!(report.files.len(), expected, "{sample:?}");
        assert_eq!(report.failures(), 0);
    }
    let zero = DrillOptions {
        sample: DrillSample::Files(0),
        compare: true,
    };
    assert!(matches!(
        drill(&setup.repo, &setup.snapshot, None, &zero),
        Err(RepoError::InvalidDrill { .. })
    ));
}

#[test]
fn changed_and_removed_files_are_restored_but_not_failures() {
    let setup = Setup::new();
    fs::write(
        setup.source.join("other"),
        b"rewritten, now longer than before",
    )
    .unwrap();
    fs::remove_file(setup.source.join("nested/small")).unwrap();
    // Mismo tamaño, otra fecha: también cambiado.
    let big = setup.source.join("big");
    let file = File::options().write(true).open(&big).unwrap();
    file.set_modified(UNIX_EPOCH + Duration::from_secs(1_000_000))
        .unwrap();
    let report = setup.drill_all();
    assert_eq!(report.failures(), 0, "{report:?}");
    assert_eq!(setup.outcome(&report, "other"), DrillOutcome::Changed);
    assert_eq!(setup.outcome(&report, "big"), DrillOutcome::Changed);
    assert_eq!(
        setup.outcome(&report, "nested/small"),
        DrillOutcome::Missing
    );
    // Aun así se restauraron enteros desde el repositorio.
    assert_eq!(report.bytes_restored, 100_000 + 10 + 18);
}

#[test]
fn same_size_and_date_with_other_content_is_a_failure_at_the_first_different_byte() {
    let setup = Setup::new();
    let big = setup.source.join("big");
    let original = fs::read(&big).unwrap();
    overwrite_keeping_stamp(&big, 70_000, &[!original[70_000]]);
    let report = setup.drill_all();
    assert_eq!(report.failures(), 1);
    assert_eq!(
        setup.outcome(&report, "big"),
        DrillOutcome::Differs { offset: 70_000 }
    );
    assert_eq!(setup.outcome(&report, "other"), DrillOutcome::Identical);
}

#[test]
fn a_damaged_chunk_makes_the_file_unrestorable() {
    let setup = Setup::new();
    let big = setup.source.join("big");
    let mut first_chunk = None;
    walk(&setup.repo, &setup.snapshot.tree, &mut |path, node| {
        if path == big.as_os_str().as_bytes()
            && let NodeKind::File { content, .. } = &node.kind
        {
            first_chunk = Some(content[1]);
        }
    })
    .unwrap();
    let location = *setup
        .repo
        .index()
        .get(BlobType::Data, &first_chunk.unwrap())
        .unwrap();
    setup
        .backend
        .tamper(&ObjectRef::Pack(location.pack), |bytes| {
            bytes[location.offset as usize + 20] ^= 1;
        })
        .unwrap();
    let report = setup.drill_all();
    assert_eq!(report.failures(), 1, "{report:?}");
    let DrillOutcome::Unrestorable { error } = setup.outcome(&report, "big") else {
        panic!("{report:?}");
    };
    assert!(!error.is_empty());
    assert_eq!(setup.outcome(&report, "other"), DrillOutcome::Identical);
}

#[test]
fn without_comparing_files_are_only_restored() {
    let setup = Setup::new();
    let big = setup.source.join("big");
    let original = fs::read(&big).unwrap();
    overwrite_keeping_stamp(&big, 5, &[!original[5]]);
    let options = DrillOptions {
        sample: DrillSample::Share(1.0),
        compare: false,
    };
    let report = drill(&setup.repo, &setup.snapshot, None, &options).unwrap();
    assert_eq!(report.failures(), 0);
    assert!(
        report
            .files
            .iter()
            .all(|file| matches!(file.outcome, DrillOutcome::NotCompared { .. }))
    );
    assert_eq!(report.bytes_restored, 100_000 + 10 + 18);
}

/// Todo lo guardado menos los bloqueos, con sus bytes.
fn stored(backend: &MemoryBackend) -> Vec<(ObjectRef, Vec<u8>)> {
    let kinds = [
        ObjectKind::Config,
        ObjectKind::Key,
        ObjectKind::Pack,
        ObjectKind::Index,
        ObjectKind::Snapshot,
        ObjectKind::Deletion,
    ];
    kinds
        .into_iter()
        .flat_map(|kind| backend.list(kind).unwrap())
        .map(|object| (object, backend.get(&object, None).unwrap()))
        .collect()
}

#[test]
fn drilling_under_a_shared_lock_leaves_the_repository_as_it_was() {
    let setup = Setup::new();
    let before = stored(&setup.backend);
    let held = setup.repo.lock(LockKind::Shared, "laptop").unwrap();
    let options = DrillOptions {
        sample: DrillSample::Share(1.0),
        compare: true,
    };
    let report = drill(
        &setup.repo,
        &setup.snapshot,
        Some(&held.monitor()),
        &options,
    )
    .unwrap();
    held.release().unwrap();
    assert_eq!(report.failures(), 0);
    assert_eq!(stored(&setup.backend), before);
}
