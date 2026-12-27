//! La copia en varios hilos: da el mismo árbol que en uno, no guarda dos veces un trozo que ven
//! dos hilos a la vez, restaura byte a byte y, si el almacén falla, devuelve ese error sin
//! quedarse colgada ni escribir instantánea.

// Fichero de pruebas: las funciones auxiliares fuera de `#[test]` también pueden abortar.
#![allow(clippy::unwrap_used)]

use std::fs;
use std::num::NonZeroUsize;
use std::ops::Range;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use ks_core::{ChunkerParams, KdfParams, NodeKind, Passphrase, Timestamp};
use ks_repo::{
    Backend, BackendError, BackendResult, BackupOptions, BackupSummary, Exclusions, MemoryBackend,
    ObjectKind, ObjectRef, RepoError, Repository, backup, restore,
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

fn passphrase() -> Passphrase {
    Passphrase::new("parallel test")
}

/// Un árbol con muchos ficheros en varias carpetas, y contenidos repetidos entre ficheros para
/// que varios hilos se encuentren el mismo trozo a la vez.
fn populate(source: &Path) {
    for dir in 0..12u64 {
        let folder = source.join(format!("dir-{dir:02}"));
        fs::create_dir_all(&folder).unwrap();
        for file in 0..25u64 {
            let len = usize::try_from((dir * 7 + file * 13) % 9 * 6_000).unwrap();
            let seed = if file % 3 == 0 { 42 } else { dir * 100 + file };
            fs::write(folder.join(format!("file-{file:02}")), generated(len, seed)).unwrap();
        }
    }
    fs::write(source.join("large"), generated(600_000, 7)).unwrap();
    fs::write(source.join("large-copy"), generated(600_000, 7)).unwrap();
}

fn options(threads: usize) -> BackupOptions {
    BackupOptions {
        hostname: "laptop".to_owned(),
        tags: vec![],
        time: Timestamp { sec: 1, nsec: 0 },
        threads: NonZeroUsize::new(threads),
        exclusions: Exclusions::default(),
        progress: None,
        lock: None,
    }
}

fn run(repo: &mut Repository, source: &Path, threads: usize) -> BackupSummary {
    let summary = backup(repo, &[source.to_path_buf()], options(threads)).unwrap();
    assert!(summary.warnings.is_empty(), "{:?}", summary.warnings);
    summary
}

fn source_dir() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let source = fs::canonicalize(dir.path()).unwrap().join("source");
    populate(&source);
    (dir, source)
}

/// El árbol de la carpeta copiada en esa instantánea. El raíz no vale para comparar: guarda
/// también la fecha de las carpetas del camino (`/tmp`), que otro proceso puede cambiar.
fn source_tree(repo: &Repository, summary: &BackupSummary, source: &Path) -> ks_core::ObjectId {
    let snapshot = summary.snapshot.unwrap().to_hex();
    let root = repo.find_snapshot(&snapshot).unwrap().1.tree;
    source.components().skip(1).fold(root, |tree, component| {
        let tree = repo.load_tree(&tree).unwrap();
        let name = component.as_os_str().as_bytes();
        let node = tree.nodes().iter().find(|node| node.name == name).unwrap();
        match node.kind {
            NodeKind::Dir { subtree } => subtree,
            _ => panic!("{component:?} is not a folder"),
        }
    })
}

#[test]
fn the_tree_does_not_depend_on_the_thread_count() {
    let (_dir, source) = source_dir();
    let backend = Arc::new(MemoryBackend::new());
    Repository::init(Box::new(backend.clone()), &passphrase(), FAST, SMALL, 1).unwrap();

    let mut repo = Repository::open(Box::new(backend.clone()), &passphrase()).unwrap();
    let parallel = run(&mut repo, &source, 8);
    let parallel_tree = source_tree(&repo, &parallel, &source);
    // Si dos hilos hubieran guardado el mismo trozo, habría más trozos escritos que en el índice.
    assert_eq!(parallel.written.new_blobs, repo.index().len() as u64);
    assert_eq!(parallel.files, 12 * 25 + 2);

    let mut reopened = Repository::open(Box::new(backend), &passphrase()).unwrap();
    let serial = run(&mut reopened, &source, 1);
    assert_eq!(source_tree(&reopened, &serial, &source), parallel_tree);
    // Nada nuevo de la carpeta copiada; como mucho, los árboles del camino hasta ella.
    let above = source.components().count() as u64 - 1;
    assert!(
        serial.written.new_blobs <= above,
        "{} new blobs",
        serial.written.new_blobs
    );
    assert_eq!(serial.bytes_read, parallel.bytes_read);
}

#[test]
fn a_parallel_backup_restores_every_byte() {
    let (dir, source) = source_dir();
    let backend = Arc::new(MemoryBackend::new());
    let mut repo =
        Repository::init(Box::new(backend.clone()), &passphrase(), FAST, SMALL, 1).unwrap();
    run(&mut repo, &source, 6);

    let target = dir.path().join("restored");
    let (_, snapshot) = repo.find_snapshot("latest").unwrap();
    restore(&repo, &snapshot, &target).unwrap();
    let restored = target.join(source.strip_prefix("/").unwrap());
    let mut compared = 0;
    for entry in walk_files(&source) {
        let relative = entry.strip_prefix(&source).unwrap();
        assert_eq!(
            fs::read(&entry).unwrap(),
            fs::read(restored.join(relative)).unwrap(),
            "{}",
            relative.display()
        );
        compared += 1;
    }
    assert_eq!(compared, 12 * 25 + 2);
}

fn walk_files(root: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for entry in fs::read_dir(root).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            found.extend(walk_files(&path));
        } else {
            found.push(path);
        }
    }
    found
}

/// Un almacén que deja de aceptar paquetes cuando se le pide.
struct FailingPacks {
    inner: Arc<MemoryBackend>,
    fail: AtomicBool,
}

impl Backend for FailingPacks {
    fn location(&self) -> String {
        self.inner.location()
    }

    fn list(&self, kind: ObjectKind) -> BackendResult<Vec<ObjectRef>> {
        self.inner.list(kind)
    }

    fn size(&self, object: &ObjectRef) -> BackendResult<u64> {
        self.inner.size(object)
    }

    fn get(&self, object: &ObjectRef, range: Option<Range<u64>>) -> BackendResult<Vec<u8>> {
        self.inner.get(object, range)
    }

    fn put(&self, object: &ObjectRef, bytes: &[u8]) -> BackendResult<()> {
        if self.fail.load(Ordering::SeqCst) && matches!(object, ObjectRef::Pack(_)) {
            return Err(BackendError::Io {
                location: self.location(),
                source: std::io::Error::other("disk full"),
            });
        }
        self.inner.put(object, bytes)
    }

    fn delete(&self, object: &ObjectRef) -> BackendResult<()> {
        self.inner.delete(object)
    }
}

#[test]
fn a_storage_failure_is_reported_and_leaves_no_snapshot() {
    let dir = tempfile::tempdir().unwrap();
    let source = fs::canonicalize(dir.path()).unwrap().join("source");
    fs::create_dir_all(&source).unwrap();
    // Más de un paquete de datos: el fallo llega con los hilos de ficheros aún mandando trozos.
    for file in 0..3u64 {
        fs::write(
            source.join(format!("part-{file}")),
            generated(8 * 1024 * 1024, file + 1),
        )
        .unwrap();
    }
    let inner = Arc::new(MemoryBackend::new());
    Repository::init(Box::new(inner.clone()), &passphrase(), FAST, SMALL, 1).unwrap();
    let failing = Arc::new(FailingPacks {
        inner: inner.clone(),
        fail: AtomicBool::new(true),
    });
    let mut repo = Repository::open(Box::new(failing.clone()), &passphrase()).unwrap();
    let error = backup(&mut repo, std::slice::from_ref(&source), options(4)).unwrap_err();
    assert!(
        matches!(&error, RepoError::Backend(BackendError::Io { .. })),
        "{error}"
    );
    assert!(inner.list(ObjectKind::Snapshot).unwrap().is_empty());

    // Con el almacén arreglado, la copia siguiente sale entera.
    failing.fail.store(false, Ordering::SeqCst);
    let mut repo = Repository::open(Box::new(failing), &passphrase()).unwrap();
    let summary = run(&mut repo, &source, 4);
    assert_eq!(summary.files, 3);
    assert_eq!(inner.list(ObjectKind::Snapshot).unwrap().len(), 1);
}
