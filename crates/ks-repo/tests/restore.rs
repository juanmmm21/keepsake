//! `restore` con filtros y sobre un destino con cosas: sin `overwrite` no se pisa nada (y no se
//! escribe nada si algo choca), con `overwrite` lo igual se deja y lo distinto se sustituye de
//! golpe, una carpeta nunca se quita y un enlace en el destino nunca desvía la restauración.

// Fichero de pruebas: las funciones auxiliares fuera de `#[test]` también pueden abortar.
#![allow(clippy::unwrap_used)]

use std::fs::{self, File};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ks_core::{ChunkerParams, KdfParams, Passphrase, Snapshot, Timestamp};
use ks_repo::{
    BackupOptions, ConflictReason, EntryKind, Exclusions, MemoryBackend, RepoError, Repository,
    RestoreAction, RestoreFilter, RestoreOptions, backup, plan_restore, restore_with,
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

/// Una fecha vieja para las carpetas de origen: si una carpeta restaurada la tiene, se le
/// pusieron los metadatos de la copia.
const OLD: u64 = 1_500_000_000;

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

fn set_old_mtime(path: &Path) {
    File::open(path)
        .unwrap()
        .set_modified(UNIX_EPOCH + Duration::from_secs(OLD))
        .unwrap();
}

fn mtime(path: &Path) -> i64 {
    fs::symlink_metadata(path).unwrap().mtime()
}

struct Setup {
    dir: tempfile::TempDir,
    source: PathBuf,
    repo: Repository,
    snapshot: Snapshot,
}

impl Setup {
    /// `source/` con `big` (varios trozos), `notes.txt`, `scratch.tmp`, `docs/report.txt`,
    /// `docs/drafts/draft.txt` y un enlace `docs/latest -> report.txt`.
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let source = fs::canonicalize(dir.path()).unwrap().join("source");
        fs::create_dir_all(source.join("docs/drafts")).unwrap();
        fs::write(source.join("big"), generated(100_000, 7)).unwrap();
        fs::write(source.join("notes.txt"), b"notes").unwrap();
        fs::write(source.join("scratch.tmp"), b"scratch").unwrap();
        fs::write(source.join("docs/report.txt"), b"the report").unwrap();
        fs::write(source.join("docs/drafts/draft.txt"), b"a draft").unwrap();
        symlink("report.txt", source.join("docs/latest")).unwrap();
        fs::set_permissions(source.join("docs"), fs::Permissions::from_mode(0o750)).unwrap();
        for folder in ["docs/drafts", "docs", ""] {
            set_old_mtime(&source.join(folder));
        }
        let backend = Arc::new(MemoryBackend::new());
        let passphrase = Passphrase::new("restore test");
        Repository::init(Box::new(backend.clone()), &passphrase, FAST, SMALL, 1).unwrap();
        let mut repo = Repository::open(Box::new(backend), &passphrase).unwrap();
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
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
            dir,
            source,
            repo,
            snapshot,
        }
    }

    fn target(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// Dónde queda `relative` (dentro de `source/`) al restaurar en `target`.
    fn restored(&self, target: &Path, relative: &str) -> PathBuf {
        let inside = target.join(self.source.strip_prefix("/").unwrap());
        if relative.is_empty() {
            inside
        } else {
            inside.join(relative)
        }
    }

    fn pattern(&self, relative: &str) -> String {
        format!("{}/{relative}", self.source.display())
    }

    fn options(&self, include: &[String], exclude: &[String], overwrite: bool) -> RestoreOptions {
        RestoreOptions {
            filter: RestoreFilter::new(include, exclude).unwrap(),
            overwrite,
        }
    }

    fn restore(
        &self,
        target: &Path,
        options: &RestoreOptions,
    ) -> ks_repo::RepoResult<ks_repo::RestoreSummary> {
        restore_with(&self.repo, &self.snapshot, target, None, options)
    }
}

#[test]
fn a_full_restore_brings_everything_back_with_its_metadata() {
    let setup = Setup::new();
    let target = setup.target("out");
    let summary = setup.restore(&target, &RestoreOptions::default()).unwrap();
    assert_eq!(summary.files, 5);
    assert_eq!(summary.symlinks, 1);
    assert_eq!(summary.replaced, 0);
    for file in [
        "big",
        "notes.txt",
        "scratch.tmp",
        "docs/report.txt",
        "docs/drafts/draft.txt",
    ] {
        assert_eq!(
            fs::read(setup.restored(&target, file)).unwrap(),
            fs::read(setup.source.join(file)).unwrap(),
            "{file}"
        );
    }
    assert_eq!(
        fs::read_link(setup.restored(&target, "docs/latest")).unwrap(),
        PathBuf::from("report.txt")
    );
    let docs = setup.restored(&target, "docs");
    assert_eq!(fs::metadata(&docs).unwrap().mode() & 0o7777, 0o750);
    assert_eq!(mtime(&docs), OLD as i64);
}

#[test]
fn include_brings_a_folder_whole_and_only_creates_the_folders_leading_to_it() {
    let setup = Setup::new();
    let target = setup.target("out");
    let options = setup.options(&[setup.pattern("docs")], &[], false);
    let summary = setup.restore(&target, &options).unwrap();
    assert_eq!(summary.files, 2);
    assert!(setup.restored(&target, "docs/drafts/draft.txt").is_file());
    assert!(setup.restored(&target, "docs/latest").is_symlink());
    assert!(!setup.restored(&target, "big").exists());
    assert!(!setup.restored(&target, "notes.txt").exists());
    // La carpeta incluida, con sus metadatos; la que solo lleva hasta ella, sin los de la copia.
    assert_eq!(mtime(&setup.restored(&target, "docs")), OLD as i64);
    assert_ne!(mtime(&setup.restored(&target, "")), OLD as i64);
}

#[test]
fn include_and_exclude_patterns_combine() {
    let setup = Setup::new();
    let target = setup.target("out");
    let options = setup.options(
        &["*.txt".to_owned()],
        &[setup.pattern("docs/drafts/")],
        false,
    );
    setup.restore(&target, &options).unwrap();
    assert!(setup.restored(&target, "notes.txt").is_file());
    assert!(setup.restored(&target, "docs/report.txt").is_file());
    assert!(!setup.restored(&target, "docs/drafts").exists());
    assert!(!setup.restored(&target, "scratch.tmp").exists());
    assert!(!setup.restored(&target, "big").exists());
    assert!(!setup.restored(&target, "docs/latest").exists());

    let nothing = setup.target("nothing");
    let options = setup.options(&["*.pdf".to_owned()], &[], false);
    let summary = setup.restore(&nothing, &options).unwrap();
    assert_eq!(summary, ks_repo::RestoreSummary::default());
}

#[test]
fn without_overwrite_existing_folders_are_reused_and_clashes_stop_everything() {
    let setup = Setup::new();
    let target = setup.target("out");
    let docs = setup.restored(&target, "docs");
    fs::create_dir_all(&docs).unwrap();
    fs::write(target.join("unrelated"), b"mine").unwrap();
    fs::write(docs.join("report.txt"), b"my own report").unwrap();

    let error = setup
        .restore(&target, &RestoreOptions::default())
        .unwrap_err();
    let RepoError::RestoreConflicts { conflicts, .. } = &error else {
        panic!("{error}");
    };
    assert_eq!(conflicts.len(), 1);
    assert_eq!(conflicts[0].path, docs.join("report.txt"));
    assert_eq!(conflicts[0].reason, ConflictReason::Exists);
    assert!(
        error.to_string().contains("report.txt already exists"),
        "{error}"
    );
    // Nada escrito: ni lo que no chocaba.
    assert!(!setup.restored(&target, "big").exists());
    assert_eq!(fs::read(docs.join("report.txt")).unwrap(), b"my own report");

    // Sin lo que choca, se restaura dentro sin tocar lo que había ni la carpeta que ya estaba.
    let options = setup.options(&[], &[setup.pattern("docs/report.txt")], false);
    let docs_mtime = mtime(&docs);
    setup.restore(&target, &options).unwrap();
    assert!(setup.restored(&target, "big").is_file());
    assert_eq!(fs::read(target.join("unrelated")).unwrap(), b"mine");
    assert_eq!(fs::read(docs.join("report.txt")).unwrap(), b"my own report");
    assert_ne!(fs::metadata(&docs).unwrap().mode() & 0o7777, 0o750);
    assert_eq!(mtime(&docs), docs_mtime);
}

#[test]
fn overwrite_replaces_what_differs_and_keeps_what_is_identical() {
    let setup = Setup::new();
    let target = setup.target("out");
    setup.restore(&target, &RestoreOptions::default()).unwrap();
    let big = setup.restored(&target, "big");
    let notes = setup.restored(&target, "notes.txt");
    let latest = setup.restored(&target, "docs/latest");
    fs::write(&notes, b"edited notes").unwrap();
    fs::remove_file(&latest).unwrap();
    symlink("elsewhere", &latest).unwrap();
    fs::set_permissions(&big, fs::Permissions::from_mode(0o600)).unwrap();
    let big_inode = fs::metadata(&big).unwrap().ino();
    let notes_inode = fs::metadata(&notes).unwrap().ino();

    let options = setup.options(&[], &[], true);
    let summary = setup.restore(&target, &options).unwrap();
    assert_eq!(summary.replaced, 2);
    assert_eq!(summary.unchanged, 4);
    assert_eq!(summary.bytes_written, 5);

    assert_eq!(fs::read(&notes).unwrap(), b"notes");
    assert_ne!(fs::metadata(&notes).unwrap().ino(), notes_inode);
    assert_eq!(fs::read_link(&latest).unwrap(), PathBuf::from("report.txt"));
    // Igual: no se reescribe, pero recupera los permisos de la copia.
    assert_eq!(fs::metadata(&big).unwrap().ino(), big_inode);
    assert_eq!(
        fs::metadata(&big).unwrap().mode() & 0o7777,
        fs::metadata(setup.source.join("big")).unwrap().mode() & 0o7777
    );
    // Ningún temporal olvidado.
    for folder in ["", "docs"] {
        for entry in fs::read_dir(setup.restored(&target, folder)).unwrap() {
            let name = entry.unwrap().file_name();
            assert!(
                !name.to_string_lossy().starts_with(".keepsake-restore-"),
                "{name:?}"
            );
        }
    }
}

#[test]
fn a_folder_in_the_way_is_never_removed_even_with_overwrite() {
    let setup = Setup::new();
    let target = setup.target("out");
    let notes = setup.restored(&target, "notes.txt");
    fs::create_dir_all(notes.join("inside")).unwrap();
    let error = setup
        .restore(&target, &setup.options(&[], &[], true))
        .unwrap_err();
    let RepoError::RestoreConflicts { conflicts, .. } = &error else {
        panic!("{error}");
    };
    assert_eq!(conflicts.len(), 1);
    assert_eq!(conflicts[0].reason, ConflictReason::FolderInTheWay);
    assert!(notes.join("inside").is_dir());
    assert!(!setup.restored(&target, "big").exists());
}

#[test]
fn a_link_in_the_target_never_leads_the_restore_elsewhere() {
    let setup = Setup::new();
    let target = setup.target("out");
    let outside = setup.target("outside");
    fs::create_dir_all(&outside).unwrap();
    let docs = setup.restored(&target, "docs");
    fs::create_dir_all(docs.parent().unwrap()).unwrap();
    symlink(&outside, &docs).unwrap();

    let error = setup
        .restore(&target, &RestoreOptions::default())
        .unwrap_err();
    assert!(
        matches!(error, RepoError::RestoreConflicts { .. }),
        "{error}"
    );

    setup
        .restore(&target, &setup.options(&[], &[], true))
        .unwrap();
    assert!(fs::symlink_metadata(&docs).unwrap().is_dir());
    assert!(docs.join("report.txt").is_file());
    assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);
}

#[test]
fn the_plan_says_what_would_happen_without_writing_anything() {
    let setup = Setup::new();
    let target = setup.target("out");
    let plan = plan_restore(
        &setup.repo,
        &setup.snapshot,
        &target,
        &setup.options(&[setup.pattern("docs")], &[], false),
    )
    .unwrap();
    assert!(!target.exists());
    assert!(plan.conflicts().is_empty());
    let entries = plan.entries();
    assert!(
        entries
            .iter()
            .all(|entry| entry.action == RestoreAction::Create)
    );
    let report = entries
        .iter()
        .find(|entry| entry.path == setup.restored(&target, "docs/report.txt"))
        .unwrap();
    assert_eq!(report.kind, EntryKind::File { size: 10 });

    setup.restore(&target, &RestoreOptions::default()).unwrap();
    fs::write(setup.restored(&target, "notes.txt"), b"edited").unwrap();
    let plan = plan_restore(
        &setup.repo,
        &setup.snapshot,
        &target,
        &setup.options(&[], &[], true),
    )
    .unwrap();
    let actions: Vec<_> = plan
        .entries()
        .into_iter()
        .filter(|entry| !matches!(entry.kind, EntryKind::Dir))
        .map(|entry| (entry.path, entry.action))
        .collect();
    assert!(actions.contains(&(setup.restored(&target, "notes.txt"), RestoreAction::Replace)));
    assert!(actions.contains(&(setup.restored(&target, "big"), RestoreAction::Unchanged)));
    assert_eq!(
        fs::read(setup.restored(&target, "notes.txt")).unwrap(),
        b"edited"
    );

    let plan = plan_restore(
        &setup.repo,
        &setup.snapshot,
        &target,
        &RestoreOptions::default(),
    )
    .unwrap();
    assert_eq!(plan.conflicts().len(), 6);
}

#[test]
fn a_target_that_is_a_file_is_refused() {
    let setup = Setup::new();
    let target = setup.target("a-file");
    fs::write(&target, b"x").unwrap();
    let error = setup
        .restore(&target, &RestoreOptions::default())
        .unwrap_err();
    assert!(
        matches!(error, RepoError::InvalidRestoreTarget { .. }),
        "{error}"
    );
}
