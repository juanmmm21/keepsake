//! Copias incrementales con la caché local: lo que no cambió no se vuelve a leer, lo que cambió
//! sí, y una caché dañada, vieja o huérfana nunca da una copia equivocada.

// Fichero de pruebas: las funciones auxiliares fuera de `#[test]` también pueden abortar.
#![allow(clippy::unwrap_used)]

use std::fs::{self, File};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ks_core::{ChunkerParams, KdfParams, Passphrase, Timestamp};
use ks_repo::{
    Backend, BackupOptions, BackupSummary, Exclusions, MemoryBackend, ObjectKind, ObjectRef,
    Repository, backup, restore,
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

struct Setup {
    _dir: tempfile::TempDir,
    source: PathBuf,
    cache: PathBuf,
    scratch: PathBuf,
    backend: Arc<MemoryBackend>,
}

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

fn passphrase() -> Passphrase {
    Passphrase::new("incremental test")
}

impl Setup {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        let source = root.join("source");
        fs::create_dir_all(source.join("nested")).unwrap();
        fs::write(source.join("big"), generated(200_000, 1)).unwrap();
        fs::write(source.join("nested/small"), b"small file").unwrap();
        fs::write(source.join("empty"), b"").unwrap();
        let backend = Arc::new(MemoryBackend::new());
        Repository::init(Box::new(backend.clone()), &passphrase(), FAST, SMALL, 1).unwrap();
        Self {
            cache: root.join("cache"),
            scratch: root.join("scratch"),
            source,
            backend,
            _dir: dir,
        }
    }

    fn open(&self) -> Repository {
        Repository::open_with_cache(
            Box::new(self.backend.clone()),
            &passphrase(),
            Some(&self.cache),
        )
        .unwrap()
    }

    /// Copia con la hora de inicio unos segundos por delante: los ficheros recién escritos ya
    /// no cuentan como tocados durante la copia y entran en la caché.
    fn backup_at(&self, repo: &mut Repository, started: Timestamp) -> BackupSummary {
        let options = BackupOptions {
            hostname: "laptop".to_owned(),
            tags: vec![],
            time: started,
            threads: None,
            exclusions: Exclusions::default(),
            progress: None,
            lock: None,
        };
        let summary = backup(repo, std::slice::from_ref(&self.source), options).unwrap();
        assert!(summary.warnings.is_empty(), "{:?}", summary.warnings);
        summary
    }

    fn backup(&self, repo: &mut Repository) -> BackupSummary {
        self.backup_at(repo, later())
    }

    fn restored(&self, repo: &Repository, file: &str) -> Vec<u8> {
        if self.scratch.exists() {
            fs::remove_dir_all(&self.scratch).unwrap();
        }
        let (_, snapshot) = repo.find_snapshot("latest").unwrap();
        restore(repo, &snapshot, &self.scratch).unwrap();
        let relative = self.source.join(file);
        fs::read(self.scratch.join(relative.strip_prefix("/").unwrap())).unwrap()
    }
}

fn later() -> Timestamp {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap() + Duration::from_secs(5);
    Timestamp {
        sec: i64::try_from(now.as_secs()).unwrap(),
        nsec: now.subsec_nanos(),
    }
}

fn cached_files(cache: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for repo in fs::read_dir(cache).unwrap() {
        let repo = repo.unwrap().path();
        if repo.is_dir() {
            for file in fs::read_dir(repo.join("files")).unwrap() {
                found.push(file.unwrap().path());
            }
        }
    }
    found
}

#[test]
fn unchanged_files_are_not_read_again() {
    let setup = Setup::new();
    let mut repo = setup.open();
    let first = setup.backup(&mut repo);
    assert_eq!(first.files, 3);
    assert_eq!(first.cached_files, 0);
    assert_eq!(first.bytes_read, 200_010);
    drop(repo);

    let mut repo = setup.open();
    let second = setup.backup(&mut repo);
    assert_eq!(second.files, 3);
    assert_eq!(second.cached_files, 3);
    assert_eq!(second.bytes_read, 0);
    assert_eq!(second.bytes_cached, 200_010);
    // Sin datos nuevos; solo puede cambiar algún árbol de las carpetas padre (su fecha cambia
    // cuando otras pruebas crean carpetas temporales al lado).
    assert!(second.written.new_plain_bytes < 1024);
    assert!(repo.take_cache_warnings().is_empty());
    assert_eq!(setup.restored(&repo, "big"), generated(200_000, 1));
}

#[test]
fn a_change_that_keeps_size_and_mtime_is_still_read() {
    let setup = Setup::new();
    let small = setup.source.join("nested/small");
    let mut repo = setup.open();
    setup.backup(&mut repo);

    // El ctime del núcleo va a saltos de unos milisegundos: se deja pasar alguno antes de
    // tocar el fichero para que el cambio se vea en su sello.
    std::thread::sleep(Duration::from_millis(50));
    let mtime = fs::metadata(&small).unwrap().modified().unwrap();
    fs::write(&small, b"SMALL FILE").unwrap();
    File::options()
        .write(true)
        .open(&small)
        .unwrap()
        .set_modified(mtime)
        .unwrap();

    let second = setup.backup(&mut repo);
    assert_eq!(second.cached_files, 2);
    assert_eq!(second.bytes_read, 10);
    assert_eq!(setup.restored(&repo, "nested/small"), b"SMALL FILE");
}

#[test]
fn files_touched_during_the_backup_second_are_not_cached() {
    let setup = Setup::new();
    let ctime = fs::metadata(setup.source.join("big")).unwrap().ctime();
    let mut repo = setup.open();
    setup.backup_at(
        &mut repo,
        Timestamp {
            sec: ctime,
            nsec: 0,
        },
    );
    let second = setup.backup(&mut repo);
    assert_eq!(second.cached_files, 0);
    assert_eq!(second.bytes_read, 200_010);
}

#[test]
fn a_cache_whose_snapshot_is_gone_is_not_trusted() {
    let setup = Setup::new();
    let mut repo = setup.open();
    let first = setup.backup(&mut repo);
    setup
        .backend
        .delete(&ObjectRef::Snapshot(first.snapshot.unwrap()))
        .unwrap();
    let second = setup.backup(&mut repo);
    assert_eq!(second.cached_files, 0);
    assert_eq!(second.bytes_read, 200_010);
}

#[test]
fn a_damaged_files_cache_is_discarded_with_a_warning() {
    let setup = Setup::new();
    let mut repo = setup.open();
    setup.backup(&mut repo);
    let files = cached_files(&setup.cache);
    assert_eq!(files.len(), 1);
    let mut bytes = fs::read(&files[0]).unwrap();
    bytes[40] ^= 1;
    fs::write(&files[0], bytes).unwrap();

    let second = setup.backup(&mut repo);
    assert_eq!(second.cached_files, 0);
    let warnings = repo.take_cache_warnings();
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(warnings[0].contains("files cache"));
    // La copia nueva deja una caché buena otra vez.
    assert_eq!(setup.backup(&mut repo).cached_files, 3);
}

#[test]
fn other_paths_and_hosts_do_not_share_a_parent() {
    let setup = Setup::new();
    let mut repo = setup.open();
    setup.backup(&mut repo);
    let options = BackupOptions {
        hostname: "desktop".to_owned(),
        tags: vec![],
        time: later(),
        threads: None,
        exclusions: Exclusions::default(),
        progress: None,
        lock: None,
    };
    let other_host = backup(&mut repo, std::slice::from_ref(&setup.source), options).unwrap();
    assert_eq!(other_host.cached_files, 0);
    assert_eq!(cached_files(&setup.cache).len(), 2);
}

#[test]
fn the_index_cache_follows_the_repository() {
    let setup = Setup::new();
    let mut repo = setup.open();
    setup.backup(&mut repo);
    let cache_dir = repo.cache().unwrap().dir().to_path_buf();
    let cached = |dir: &Path| fs::read_dir(dir.join("index")).unwrap().count();
    let listed = setup.backend.list(ObjectKind::Index).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(cached(&cache_dir), 1);
    drop(repo);

    // Una copia dañada en la caché se descarta y se vuelve a bajar del almacén.
    let entry = cache_dir
        .join("index")
        .join(listed[0].id().unwrap().to_hex());
    fs::write(&entry, b"garbage").unwrap();
    let mut repo = setup.open();
    let warnings = repo.take_cache_warnings();
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert_eq!(setup.restored(&repo, "big"), generated(200_000, 1));
    drop(repo);
    let mut repo = setup.open();
    assert!(repo.take_cache_warnings().is_empty());
    drop(repo);

    // Un índice que el almacén ya no tiene sale de la caché al abrir.
    setup.backend.delete(&listed[0]).unwrap();
    let repo = setup.open();
    assert_eq!(cached(&cache_dir), 0);
    assert!(repo.index().is_empty());
}

#[test]
fn without_a_cache_everything_is_read_every_time() {
    let setup = Setup::new();
    let mut repo = Repository::open(Box::new(setup.backend.clone()), &passphrase()).unwrap();
    setup.backup(&mut repo);
    let second = setup.backup(&mut repo);
    assert_eq!(second.cached_files, 0);
    assert!(repo.cache().is_none());
    assert!(!setup.cache.exists());
}

fn cached_packs(cache_dir: &Path) -> Vec<PathBuf> {
    fs::read_dir(cache_dir.join("packs"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect()
}

#[test]
fn parent_trees_come_from_the_local_copy_of_their_packs() {
    let setup = Setup::new();
    let mut repo = setup.open();
    setup.backup(&mut repo);
    let cache_dir = repo.cache().unwrap().dir().to_path_buf();
    // La primera copia no tiene padre: no ha leído ningún árbol.
    assert!(cached_packs(&cache_dir).is_empty());

    let second = setup.backup(&mut repo);
    assert!(second.parent.is_some());
    let packs = cached_packs(&cache_dir);
    assert!(!packs.is_empty());
    // Solo paquetes de árboles: los datos (200 KB en `big`) nunca se bajan para comparar.
    let cached_bytes: u64 = packs.iter().map(|p| fs::metadata(p).unwrap().len()).sum();
    assert!(cached_bytes < 20_000, "{cached_bytes} bytes cached");
    for pack in &packs {
        let id = pack.file_name().unwrap().to_str().unwrap().parse().unwrap();
        assert_eq!(
            fs::read(pack).unwrap(),
            setup.backend.get(&ObjectRef::Pack(id), None).unwrap()
        );
    }

    // Una copia local dañada no cambia nada: se descarta y se lee del almacén.
    for pack in &packs {
        let mut bytes = fs::read(pack).unwrap();
        for byte in &mut bytes {
            *byte ^= 0xff;
        }
        fs::write(pack, bytes).unwrap();
    }
    let third = setup.backup(&mut repo);
    assert_eq!(third.file_changes.unchanged, second.file_changes.unchanged);
    assert!(third.notes.is_empty(), "{:?}", third.notes);
    assert_eq!(third.file_changes.new + third.file_changes.changed, 0);
    assert_eq!(setup.restored(&repo, "big"), generated(200_000, 1));
    drop(repo);

    // Lo que ya no nombra ningún índice sale de la caché al abrir.
    for index in setup.backend.list(ObjectKind::Index).unwrap() {
        setup.backend.delete(&index).unwrap();
    }
    let _repo = setup.open();
    assert!(cached_packs(&cache_dir).is_empty());
}
