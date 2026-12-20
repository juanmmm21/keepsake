//! Exclusiones en una copia de verdad: patrones tipo gitignore, carpetas de caché y marcadas,
//! no cruzar sistemas de ficheros, y que una ruta elegida a mano nunca se deja fuera.

// Fichero de pruebas: las funciones auxiliares fuera de `#[test]` también pueden abortar.
#![allow(clippy::unwrap_used)]

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use ks_core::{ChunkerParams, KdfParams, Passphrase, Timestamp};
use ks_repo::{
    BackupOptions, BackupSummary, CACHEDIR_TAG, Exclusions, ExclusionsBuilder, MemoryBackend,
    Repository, backup, walk,
};

const FAST: KdfParams = KdfParams {
    memory_kib: 64,
    iterations: 1,
    parallelism: 1,
};

const SIGNED_TAG: &str = "Signature: 8a477f597d28d172789f06886806bc55\n# keepsake test cache\n";

fn repository() -> Repository {
    let backend = Arc::new(MemoryBackend::new());
    let passphrase = Passphrase::new("exclude test");
    Repository::init(
        Box::new(backend.clone()),
        &passphrase,
        FAST,
        ChunkerParams::default(),
        1,
    )
    .unwrap();
    Repository::open(Box::new(backend), &passphrase).unwrap()
}

fn write(path: &Path, content: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, content).unwrap();
}

fn source() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let source = fs::canonicalize(dir.path()).unwrap().join("source");
    write(&source.join("notes.txt"), "notes");
    write(&source.join("scratch.tmp"), "scratch");
    write(&source.join("logs/app.log"), "log");
    write(&source.join("logs/keep.log"), "kept log");
    write(&source.join("project/build/out.bin"), "artifact");
    write(&source.join("project/src/build"), "a file named build");
    write(&source.join("project/src/main.rs"), "fn main() {}");
    write(&source.join("cache/data.bin"), "cached");
    write(&source.join(format!("cache/{CACHEDIR_TAG}")), SIGNED_TAG);
    write(&source.join("fake-cache/data.bin"), "not a cache");
    write(
        &source.join(format!("fake-cache/{CACHEDIR_TAG}")),
        "no signature\n",
    );
    write(&source.join("private/.nobackup"), "");
    write(&source.join("private/secret.txt"), "secret");
    (dir, source)
}

/// Rutas de la última instantánea relativas a `base`, con `/` al final las carpetas.
fn contents(repo: &Repository, base: &Path) -> BTreeSet<String> {
    let tree = repo.find_snapshot("latest").unwrap().1.tree;
    let base = format!("{}/", base.display());
    let mut paths = BTreeSet::new();
    walk(repo, &tree, &mut |path, node| {
        let path = String::from_utf8_lossy(path).into_owned();
        if let Some(relative) = path.strip_prefix(&base) {
            let dir = matches!(node.kind, ks_core::NodeKind::Dir { .. });
            paths.insert(format!("{relative}{}", if dir { "/" } else { "" }));
        }
    })
    .unwrap();
    paths
}

fn run(
    repo: &mut Repository,
    paths: &[PathBuf],
    rules: impl FnOnce(&mut ExclusionsBuilder),
) -> BackupSummary {
    let mut builder = Exclusions::builder();
    rules(&mut builder);
    let options = BackupOptions {
        hostname: "laptop".to_owned(),
        tags: vec![],
        time: Timestamp { sec: 1, nsec: 0 },
        threads: None,
        exclusions: builder.build().unwrap(),
    };
    backup(repo, paths, options).unwrap()
}

fn set(paths: &[&str]) -> BTreeSet<String> {
    paths.iter().map(|path| (*path).to_owned()).collect()
}

#[test]
fn without_rules_everything_is_backed_up() {
    let (_dir, source) = source();
    let mut repo = repository();
    let summary = run(&mut repo, std::slice::from_ref(&source), |_| {});
    assert_eq!(summary.excluded, 0);
    assert_eq!(summary.files, 13);
    assert!(contents(&repo, &source).contains("private/secret.txt"));
}

#[test]
fn patterns_leave_out_what_they_match() {
    let (_dir, source) = source();
    let mut repo = repository();
    let anchored = format!("{}/logs/*.log", source.display());
    let summary = run(&mut repo, std::slice::from_ref(&source), |rules| {
        rules
            .pattern("*.tmp")
            .unwrap()
            .pattern("build/")
            .unwrap()
            .pattern(&anchored)
            .unwrap()
            .pattern("!keep.log")
            .unwrap();
    });
    let paths = contents(&repo, &source);
    assert!(!paths.contains("scratch.tmp"));
    assert!(!paths.contains("project/build/"));
    assert!(!paths.contains("project/build/out.bin"));
    // `build/` solo deja fuera carpetas.
    assert!(paths.contains("project/src/build"));
    assert!(!paths.contains("logs/app.log"));
    assert!(paths.contains("logs/keep.log"));
    assert!(paths.contains("notes.txt"));
    // El fichero temporal, la carpeta `build` y el log: lo de dentro de `build` no cuenta.
    assert_eq!(summary.excluded, 3);
}

#[test]
fn a_path_given_by_hand_is_never_excluded() {
    let (_dir, source) = source();
    let mut repo = repository();
    let paths = [
        source.join("scratch.tmp"),
        source.join("project/build"),
        source.join("cache"),
    ];
    let summary = run(&mut repo, &paths, |rules| {
        rules.pattern("*.tmp").unwrap().pattern("build/").unwrap();
        rules.exclude_caches(true);
    });
    assert_eq!(summary.excluded, 0);
    let paths = contents(&repo, &source);
    for kept in [
        "scratch.tmp",
        "project/build/out.bin",
        "cache/data.bin",
        "cache/CACHEDIR.TAG",
    ] {
        assert!(paths.contains(kept), "{kept} missing from {paths:?}");
    }
}

#[test]
fn signed_caches_and_marked_folders_keep_only_their_marker() {
    let (_dir, source) = source();
    let mut repo = repository();
    let summary = run(&mut repo, std::slice::from_ref(&source), |rules| {
        rules.exclude_caches(true);
        rules.marker(OsStr::new(".nobackup")).unwrap();
    });
    let paths = contents(&repo, &source);
    let inside = |prefix: &str| -> BTreeSet<String> {
        paths
            .iter()
            .filter(|path| path.starts_with(prefix))
            .cloned()
            .collect()
    };
    assert_eq!(inside("cache/"), set(&["cache/", "cache/CACHEDIR.TAG"]));
    assert_eq!(inside("private/"), set(&["private/", "private/.nobackup"]));
    // Sin la firma, un `CACHEDIR.TAG` no marca nada.
    assert_eq!(
        inside("fake-cache/"),
        set(&[
            "fake-cache/",
            "fake-cache/CACHEDIR.TAG",
            "fake-cache/data.bin"
        ])
    );
    assert_eq!(summary.excluded, 2);
}

#[test]
fn a_bad_pattern_is_refused_before_anything_is_read() {
    let error = Exclusions::builder().pattern("{a,b").err().unwrap();
    assert!(error.to_string().contains("{a,b"), "{error}");
}

/// En Linux, `/dev/shm` suele ser otro sistema de ficheros (tmpfs) dentro de `/dev`: con
/// `one_file_system` queda como carpeta vacía. Donde no lo es (macOS, algunos contenedores), la
/// prueba no tiene nada que comprobar.
#[cfg(target_os = "linux")]
#[test]
fn one_file_system_keeps_other_mounts_as_empty_folders() {
    use std::os::unix::fs::MetadataExt;

    let dev = Path::new("/dev");
    let shm = dev.join("shm");
    let (Ok(dev_meta), Ok(shm_meta)) = (fs::metadata(dev), fs::metadata(&shm)) else {
        return;
    };
    if dev_meta.dev() == shm_meta.dev() {
        return;
    }
    let marker = tempfile::Builder::new()
        .prefix("keepsake-test-")
        .tempfile_in(&shm);
    let Ok(marker) = marker else { return };

    let mut repo = repository();
    let summary = run(&mut repo, &[dev.to_path_buf()], |rules| {
        rules.one_file_system(true);
    });
    let paths = contents(&repo, dev);
    assert!(paths.contains("shm/"), "{paths:?}");
    assert!(
        !paths
            .iter()
            .any(|path| path.starts_with("shm/") && path != "shm/")
    );
    assert!(summary.excluded >= 1);
    drop(marker);
}
