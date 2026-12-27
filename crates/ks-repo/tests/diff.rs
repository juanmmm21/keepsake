//! `diff` entre dos copias de una carpeta generada: cada tipo de cambio sale con su ruta, los
//! bytes cuadran, las ramas iguales no se abren y los nombres se comparan en bytes.

// Fichero de pruebas: las funciones auxiliares fuera de `#[test]` también pueden abortar.
#![allow(clippy::unwrap_used)]

use std::fs::{self, File};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, UNIX_EPOCH};

use ks_core::{ChunkerParams, KdfParams, NodeKind, ObjectId, Passphrase, Timestamp};
use ks_repo::{
    BackupOptions, DiffChange, DiffReport, Exclusions, LockKind, LockPolicy, MemoryBackend,
    RepoError, Repository, backup, diff,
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
    repo: Repository,
    backups: i64,
}

impl Setup {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let source = fs::canonicalize(dir.path()).unwrap().join("source");
        fs::create_dir_all(&source).unwrap();
        let backend = Arc::new(MemoryBackend::new());
        let passphrase = Passphrase::new("diff test");
        Repository::init(Box::new(backend.clone()), &passphrase, FAST, SMALL, 1).unwrap();
        let repo = Repository::open(Box::new(backend), &passphrase).unwrap();
        Self {
            _dir: dir,
            source,
            repo,
            backups: 0,
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.source.join(name)
    }

    /// Copia la carpeta y devuelve el árbol raíz. Antes deja todas las carpetas con la misma
    /// fecha, para que dar de alta o de baja algo no saque además un cambio de fecha en ellas.
    fn backup(&mut self) -> ObjectId {
        settle_folders(&self.source);
        self.backups += 1;
        let options = BackupOptions {
            hostname: "laptop".to_owned(),
            tags: vec![],
            time: Timestamp {
                sec: 1_800_000_000 + self.backups,
                nsec: 0,
            },
            threads: None,
            exclusions: Exclusions::default(),
            progress: None,
            lock: None,
        };
        backup(&mut self.repo, std::slice::from_ref(&self.source), options).unwrap();
        self.repo.find_snapshot("latest").unwrap().1.tree
    }

    /// Los cambios dentro de la carpeta copiada, con la ruta relativa a ella. Las carpetas que
    /// llevan hasta ella cambian de fecha por su cuenta (son del sistema temporal).
    fn changes(&self, report: &DiffReport) -> Vec<(DiffChange, String)> {
        let prefix = self.source.as_os_str().as_bytes();
        report
            .entries
            .iter()
            .filter_map(|entry| {
                let rest = entry.path.strip_prefix(prefix)?.strip_prefix(b"/")?;
                Some((entry.change, String::from_utf8_lossy(rest).into_owned()))
            })
            .collect()
    }

    /// El árbol de la carpeta copiada dentro del árbol raíz `root`. El raíz guarda también la
    /// fecha de las carpetas del camino (`/tmp`), que otro proceso puede cambiar en cualquier
    /// momento; este solo depende de lo que hay en la carpeta.
    fn source_tree(&self, root: &ObjectId) -> ObjectId {
        self.source
            .components()
            .skip(1)
            .fold(*root, |tree, component| {
                let tree = self.repo.load_tree(&tree).unwrap();
                let name = component.as_os_str().as_bytes();
                let node = tree.nodes().iter().find(|node| node.name == name).unwrap();
                match node.kind {
                    NodeKind::Dir { subtree } => subtree,
                    _ => panic!("{component:?} is not a folder"),
                }
            })
    }

    /// Carpetas en el camino desde la raíz hasta la carpeta copiada, ella incluida.
    fn depth(&self) -> u64 {
        self.source.components().count() as u64 - 1
    }
}

fn settle_folders(folder: &Path) {
    for entry in fs::read_dir(folder).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_dir() {
            settle_folders(&entry.path());
        }
    }
    File::open(folder)
        .unwrap()
        .set_modified(UNIX_EPOCH + Duration::from_secs(1_700_000_000))
        .unwrap();
}

fn set_mode(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

#[test]
fn the_same_tree_has_no_changes_and_opens_nothing() {
    let mut setup = Setup::new();
    fs::write(setup.path("a"), b"same").unwrap();
    let first = setup.backup();
    let second = setup.backup();
    let (first, second) = (setup.source_tree(&first), setup.source_tree(&second));
    assert_eq!(first, second);
    let report = diff(&setup.repo, &first, &second, None).unwrap();
    assert!(report.is_empty(), "{report:?}");
    assert_eq!(report.trees_read, 0);
    assert_eq!((report.added_bytes, report.removed_bytes), (0, 0));
}

#[test]
fn every_kind_of_change_comes_out_in_path_order_with_its_bytes() {
    let mut setup = Setup::new();
    fs::create_dir_all(setup.path("docs")).unwrap();
    fs::write(setup.path("docs/gone.txt"), b"bye").unwrap();
    fs::write(setup.path("docs/grows.txt"), b"small").unwrap();
    fs::write(setup.path("docs/mode.sh"), b"#!/bin/sh\n").unwrap();
    set_mode(&setup.path("docs/mode.sh"), 0o644);
    fs::write(setup.path("docs/same.txt"), b"unchanged").unwrap();
    fs::write(setup.path("becomes-dir"), b"was a file").unwrap();
    fs::create_dir_all(setup.path("becomes-file")).unwrap();
    fs::write(setup.path("becomes-file/inside"), b"12345").unwrap();
    symlink("docs/same.txt", setup.path("link")).unwrap();
    fs::create_dir_all(setup.path("old-dir/sub")).unwrap();
    fs::write(setup.path("old-dir/sub/deep"), b"deep data").unwrap();
    let first = setup.backup();

    fs::remove_file(setup.path("docs/gone.txt")).unwrap();
    fs::write(setup.path("docs/grows.txt"), generated(50_000, 3)).unwrap();
    set_mode(&setup.path("docs/mode.sh"), 0o755);
    fs::write(setup.path("docs/new.txt"), b"hello").unwrap();
    fs::remove_file(setup.path("becomes-dir")).unwrap();
    fs::create_dir_all(setup.path("becomes-dir")).unwrap();
    fs::write(setup.path("becomes-dir/child"), b"abc").unwrap();
    fs::remove_dir_all(setup.path("becomes-file")).unwrap();
    fs::write(setup.path("becomes-file"), b"now a file").unwrap();
    fs::remove_file(setup.path("link")).unwrap();
    symlink("docs/new.txt", setup.path("link")).unwrap();
    fs::remove_dir_all(setup.path("old-dir")).unwrap();
    fs::create_dir_all(setup.path("new-dir/sub")).unwrap();
    fs::write(setup.path("new-dir/sub/file"), b"fresh").unwrap();
    let second = setup.backup();

    let report = diff(&setup.repo, &first, &second, None).unwrap();
    use DiffChange::*;
    let expected: Vec<(DiffChange, String)> = [
        (TypeChanged, "becomes-dir"),
        (Added, "becomes-dir/child"),
        (TypeChanged, "becomes-file"),
        (Removed, "becomes-file/inside"),
        (Removed, "docs/gone.txt"),
        (Modified, "docs/grows.txt"),
        (Metadata, "docs/mode.sh"),
        (Added, "docs/new.txt"),
        (Modified, "link"),
        (Added, "new-dir"),
        (Added, "new-dir/sub"),
        (Added, "new-dir/sub/file"),
        (Removed, "old-dir"),
        (Removed, "old-dir/sub"),
        (Removed, "old-dir/sub/deep"),
    ]
    .into_iter()
    .map(|(change, path)| (change, path.to_owned()))
    .collect();
    assert_eq!(setup.changes(&report), expected);
    let dir_of = |name: &str| {
        let path = setup.path(name);
        report
            .entries
            .iter()
            .find(|entry| entry.path == path.as_os_str().as_bytes())
            .unwrap()
            .dir
    };
    assert!(dir_of("becomes-dir") && dir_of("new-dir") && dir_of("old-dir"));
    assert!(!dir_of("becomes-file") && !dir_of("docs/grows.txt"));

    // Nuevo: child 3 + grows 50000 + new 5 + becomes-file 10 + file 5. Quitado: was a file 10 +
    // inside 5 + gone 3 + grows 5 + deep 9.
    assert_eq!(report.added_bytes, 3 + 50_000 + 5 + 10 + 5);
    assert_eq!(report.removed_bytes, 10 + 5 + 3 + 5 + 9);

    // Al revés, las altas son bajas y los bytes se cruzan.
    let back = diff(&setup.repo, &second, &first, None).unwrap();
    assert_eq!(back.count(Added), report.count(Removed));
    assert_eq!(back.count(Removed), report.count(Added));
    assert_eq!(back.count(Modified), report.count(Modified));
    assert_eq!(
        (back.added_bytes, back.removed_bytes),
        (report.removed_bytes, report.added_bytes)
    );
}

#[test]
fn branches_with_the_same_tree_are_not_opened() {
    let mut setup = Setup::new();
    for folder in 0..20 {
        let path = setup.path(&format!("untouched/{folder}/deeper"));
        fs::create_dir_all(&path).unwrap();
        fs::write(path.join("file"), generated(100, folder)).unwrap();
    }
    fs::create_dir_all(setup.path("changed")).unwrap();
    fs::write(setup.path("changed/file"), b"before").unwrap();
    let first = setup.backup();
    fs::write(setup.path("changed/file"), b"after!").unwrap();
    let second = setup.backup();

    let report = diff(&setup.repo, &first, &second, None).unwrap();
    assert_eq!(
        setup.changes(&report),
        vec![(DiffChange::Modified, "changed/file".to_owned())]
    );
    // Un par de árboles por carpeta del camino (la raíz y cada una hasta la copiada) y otro
    // para `changed`; nada de `untouched`, con sus 41 carpetas.
    assert_eq!(report.trees_read, 2 * (setup.depth() + 1) + 2);
}

// APFS no admite nombres que no sean UTF-8 y trata igual las dos formas de «é»: solo en Linux.
#[cfg(target_os = "linux")]
#[test]
fn names_are_compared_as_raw_bytes() {
    use std::ffi::OsStr;

    let mut setup = Setup::new();
    let nfc = OsStr::from_bytes(b"caf\xc3\xa9");
    let nfd = OsStr::from_bytes(b"cafe\xcc\x81");
    let latin1 = OsStr::from_bytes(b"na\xefve");
    fs::write(setup.source.join(nfc), b"composed").unwrap();
    fs::write(setup.source.join(latin1), b"not utf-8").unwrap();
    let first = setup.backup();
    fs::remove_file(setup.source.join(nfc)).unwrap();
    fs::write(setup.source.join(nfd), b"composed").unwrap();
    let second = setup.backup();

    let report = diff(&setup.repo, &first, &second, None).unwrap();
    let paths: Vec<_> = report
        .entries
        .iter()
        .filter(|entry| entry.path.starts_with(setup.source.as_os_str().as_bytes()))
        .map(|entry| (entry.change, entry.path.clone()))
        .collect();
    assert_eq!(
        paths,
        vec![
            // En bytes, `cafe` + acento va antes que `caf\xc3\xa9`.
            (
                DiffChange::Added,
                setup.source.join(nfd).as_os_str().as_bytes().to_vec()
            ),
            (
                DiffChange::Removed,
                setup.source.join(nfc).as_os_str().as_bytes().to_vec()
            ),
        ]
    );
}

#[test]
fn a_lost_lock_stops_the_diff() {
    let mut setup = Setup::new();
    fs::write(setup.path("a"), b"one").unwrap();
    let first = setup.backup();
    fs::write(setup.path("a"), b"two").unwrap();
    let second = setup.backup();
    let quick = LockPolicy {
        refresh_every: Duration::from_millis(50),
        give_up_after: Duration::from_millis(400),
        stale_after: Duration::from_millis(600),
    };
    let held = setup
        .repo
        .lock_with(LockKind::Shared, "laptop", quick)
        .unwrap();
    let monitor = held.monitor();
    // Otro proceso quita todos los bloqueos: la siguiente renovación lo da por perdido.
    setup.repo.unlock("laptop", true).unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    while held.check().is_ok() {
        assert!(Instant::now() < deadline, "the lock was never seen as lost");
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(matches!(
        diff(&setup.repo, &first, &second, Some(&monitor)),
        Err(RepoError::LockLost { .. })
    ));
}
