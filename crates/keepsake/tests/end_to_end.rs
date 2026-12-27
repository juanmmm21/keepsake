//! De punta a punta con el binario: init, backup, snapshots, ls y restore sobre un árbol
//! generado, comparando bytes y metadatos de lo restaurado con el original.

// Fichero de pruebas: las funciones auxiliares fuera de `#[test]` también pueden abortar.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File, Permissions};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, UNIX_EPOCH};

struct Env {
    _dir: tempfile::TempDir,
    root: PathBuf,
    repo: OsString,
    password: PathBuf,
    cache: PathBuf,
    /// Opciones globales de más (las del almacén).
    extra: Vec<OsString>,
}

impl Env {
    /// Un repositorio en un bucket S3 compatible: `scripts/s3-test.sh` levanta el servidor y da
    /// `KEEPSAKE_TEST_S3_URL` y las credenciales. Cada prueba usa su propio prefijo.
    fn on_s3() -> Self {
        let mut env = Self::new();
        let base = std::env::var("KEEPSAKE_TEST_S3_URL")
            .expect("KEEPSAKE_TEST_S3_URL (run scripts/s3-test.sh)");
        let unique = env
            .root
            .file_name()
            .unwrap()
            .to_string_lossy()
            .replace('.', "");
        env.repo = OsString::from(format!("{base}/e2e-{unique}"));
        env
    }

    /// Un repositorio en un servidor SFTP: `scripts/sftp-test.sh` levanta OpenSSH y da la URL,
    /// la clave y el `known_hosts`. Cada prueba usa su propia carpeta.
    fn on_sftp() -> Self {
        let mut env = Self::new();
        let base = std::env::var("KEEPSAKE_TEST_SFTP_URL")
            .expect("KEEPSAKE_TEST_SFTP_URL (run scripts/sftp-test.sh)");
        let unique = env
            .root
            .file_name()
            .unwrap()
            .to_string_lossy()
            .replace('.', "");
        env.repo = OsString::from(format!("{base}/e2e-{unique}"));
        env.extra = vec![
            OsString::from("--sftp-key"),
            std::env::var_os("KEEPSAKE_TEST_SFTP_KEY").unwrap(),
            OsString::from("--sftp-known-hosts"),
            std::env::var_os("KEEPSAKE_TEST_SFTP_KNOWN_HOSTS").unwrap(),
        ];
        env
    }

    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        let password = root.join("passphrase");
        fs::write(&password, "a long test passphrase\n").unwrap();
        fs::set_permissions(&password, Permissions::from_mode(0o600)).unwrap();
        Self {
            repo: root.join("repo").into_os_string(),
            cache: root.join("cache"),
            root,
            password,
            extra: Vec::new(),
            _dir: dir,
        }
    }

    fn keepsake(&self, args: &[&OsStr]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_keepsake"))
            .arg("--repo")
            .arg(&self.repo)
            .arg("--password-file")
            .arg(&self.password)
            .args(&self.extra)
            .args(args)
            .env_remove("KEEPSAKE_REPOSITORY")
            .env_remove("KEEPSAKE_PASSWORD_FILE")
            .env_remove("KEEPSAKE_PROFILE")
            .env_remove("KEEPSAKE_CONFIG")
            // Nunca la caché real de quien lance las pruebas.
            .env("KEEPSAKE_CACHE_DIR", &self.cache)
            // Los periodos de `forget` se cuentan en la zona local: fija para que no dependa de
            // dónde se lancen.
            .env("TZ", "UTC")
            .output()
            .unwrap()
    }

    fn ok(&self, args: &[&OsStr]) -> String {
        let output = self.keepsake(args);
        assert!(
            output.status.success(),
            "keepsake {args:?} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    }
}

fn os(text: &str) -> &OsStr {
    OsStr::new(text)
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

fn set_mtime(path: &Path, sec: u64, nsec: u32) {
    File::open(path)
        .unwrap()
        .set_modified(UNIX_EPOCH + Duration::new(sec, nsec))
        .unwrap();
}

fn write(path: &Path, content: &[u8], mode: u32, sec: u64) {
    fs::write(path, content).unwrap();
    set_mtime(path, sec, 123_456_789);
    fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
}

/// Árbol con lo que suele romper una copia: vacíos, grandes, permisos raros, enlaces rotos y
/// nombres que no son ASCII o ni siquiera UTF-8.
fn build_source(src: &Path) {
    fs::create_dir_all(src.join("nested/deep")).unwrap();
    fs::create_dir(src.join("empty dir")).unwrap();
    fs::create_dir(src.join("read-only dir")).unwrap();
    write(&src.join("empty.txt"), b"", 0o644, 1_600_000_000);
    write(
        &src.join("small.txt"),
        b"hello keepsake\n",
        0o644,
        1_600_000_001,
    );
    write(
        &src.join("big.bin"),
        &generated(20 * 1024 * 1024, 11),
        0o600,
        1_600_000_002,
    );
    write(
        &src.join("nested/deep/notes.md"),
        &generated(300_000, 12),
        0o640,
        1_600_000_003,
    );
    write(
        &src.join("script.sh"),
        b"#!/bin/sh\necho hi\n",
        0o755,
        1_600_000_004,
    );
    write(
        &src.join("read-only.txt"),
        b"do not touch",
        0o444,
        1_600_000_005,
    );
    write(
        &src.join("read-only dir/inside.txt"),
        b"inside",
        0o644,
        1_600_000_006,
    );
    write(
        &src.join("with space and\nnewline"),
        b"odd name",
        0o644,
        1_600_000_007,
    );
    write(&src.join("émoji 🎉"), b"unicode", 0o644, 1_600_000_008);
    write(
        &src.join("cafe\u{301}"),
        b"decomposed",
        0o644,
        1_600_000_009,
    );
    // APFS no admite nombres que no sean UTF-8 y trata igual las dos formas de «é»: estos dos
    // solo se prueban en Linux.
    if cfg!(target_os = "linux") {
        write(&src.join("caf\u{e9}"), b"composed", 0o644, 1_600_000_010);
        write(
            &src.join(OsStr::from_bytes(b"latin1 \xe9\xff")),
            b"not utf-8",
            0o644,
            1_600_000_011,
        );
    }
    symlink("small.txt", src.join("link")).unwrap();
    symlink("../nowhere/at all", src.join("dangling")).unwrap();
    for (dir, sec) in [("nested/deep", 3), ("nested", 2), ("empty dir", 1)] {
        set_mtime(&src.join(dir), 1_500_000_000 + sec, 42);
    }
    fs::set_permissions(src.join("read-only dir"), Permissions::from_mode(0o555)).unwrap();
    set_mtime(&src.join("read-only dir"), 1_500_000_010, 7);
    set_mtime(src, 1_500_000_020, 9);
}

#[derive(Debug, PartialEq, Eq)]
enum Entry {
    File {
        mode: u32,
        mtime: (i64, i64),
        content: Vec<u8>,
    },
    Dir {
        mode: u32,
        mtime: (i64, i64),
    },
    Link {
        target: Vec<u8>,
    },
}

fn snapshot_of(root: &Path) -> BTreeMap<Vec<u8>, Entry> {
    let mut entries = BTreeMap::new();
    collect(root, b"", &mut entries);
    entries
}

fn collect(path: &Path, relative: &[u8], entries: &mut BTreeMap<Vec<u8>, Entry>) {
    let metadata = fs::symlink_metadata(path).unwrap();
    let mode = metadata.mode() & 0o7777;
    let mtime = (metadata.mtime(), metadata.mtime_nsec());
    let entry = if metadata.file_type().is_symlink() {
        Entry::Link {
            target: fs::read_link(path).unwrap().as_os_str().as_bytes().to_vec(),
        }
    } else if metadata.is_dir() {
        for child in fs::read_dir(path).unwrap() {
            let child = child.unwrap();
            let mut child_relative = relative.to_vec();
            child_relative.push(b'/');
            child_relative.extend_from_slice(child.file_name().as_bytes());
            collect(&child.path(), &child_relative, entries);
        }
        Entry::Dir { mode, mtime }
    } else {
        Entry::File {
            mode,
            mtime,
            content: fs::read(path).unwrap(),
        }
    };
    entries.insert(relative.to_vec(), entry);
}

fn restored_path(target: &Path, original: &Path) -> PathBuf {
    target.join(original.strip_prefix("/").unwrap())
}

/// Devuelve el permiso de escritura a la carpeta de solo lectura para que se pueda borrar.
fn make_writable(root: &Path) {
    let dir = root.join("read-only dir");
    if dir.exists() {
        fs::set_permissions(&dir, Permissions::from_mode(0o755)).unwrap();
    }
}

#[test]
fn backup_and_restore_round_trip() {
    round_trip(&Env::new());
}

#[test]
#[ignore = "needs an S3 server: scripts/s3-test.sh"]
fn backup_and_restore_round_trip_on_s3() {
    let env = Env::on_s3();
    let original = round_trip(&env);
    // Sin caché, todo (índices, árboles, paquetes) sale del bucket.
    let target = env.root.join("restore-no-cache");
    env.ok(&[
        os("--no-cache"),
        os("restore"),
        os("latest"),
        os("--target"),
        target.as_os_str(),
    ]);
    let src = env.root.join("src");
    let restored = restored_path(&target, &src);
    assert_eq!(snapshot_of(&restored), original);
    make_writable(&restored);
}

#[test]
#[ignore = "needs an SFTP server: scripts/sftp-test.sh"]
fn backup_and_restore_round_trip_on_sftp() {
    let env = Env::on_sftp();
    let original = round_trip(&env);
    // Sin caché, todo (índices, árboles, paquetes) sale del servidor.
    let target = env.root.join("restore-no-cache");
    env.ok(&[
        os("--no-cache"),
        os("restore"),
        os("latest"),
        os("--target"),
        target.as_os_str(),
    ]);
    let src = env.root.join("src");
    let restored = restored_path(&target, &src);
    assert_eq!(snapshot_of(&restored), original);
    make_writable(&restored);
}

#[test]
#[ignore = "needs an SFTP server: scripts/sftp-test.sh"]
fn an_unknown_sftp_server_is_refused_before_asking_anything() {
    let mut env = Env::on_sftp();
    let empty = env.root.join("empty_known_hosts");
    fs::write(&empty, "").unwrap();
    env.extra[3] = empty.into_os_string();
    let output = env.keepsake(&[os("snapshots")]);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("host key verification failed"), "{stderr}");
}

#[test]
fn malformed_sftp_urls_fail_before_asking_anything() {
    let mut env = Env::new();
    env.repo = OsString::from("sftp://alice:secret@backup.example.com/srv");
    let output = env.keepsake(&[os("snapshots")]);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("must not carry a password"), "{stderr}");
}

#[test]
fn malformed_s3_urls_fail_before_asking_anything() {
    let mut env = Env::new();
    env.repo = OsString::from("s3:https://backup.example.com");
    let output = env.keepsake(&[os("snapshots")]);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("has no bucket"), "{stderr}");
}

/// Devuelve cómo era el árbol copiado, antes de abrirle los permisos para poder borrarlo.
fn round_trip(env: &Env) -> BTreeMap<Vec<u8>, Entry> {
    let src = env.root.join("src");
    fs::create_dir(&src).unwrap();
    build_source(&src);
    let original = snapshot_of(&src);

    assert!(env.ok(&[os("init")]).contains("created repository"));
    let first = env.ok(&[
        os("backup"),
        os("--tag"),
        os("first"),
        os("--host"),
        os("laptop"),
        src.as_os_str(),
    ]);
    assert!(first.contains("snapshot"), "{first}");

    let listed = env.ok(&[os("ls"), os("latest")]);
    assert!(listed.contains("/src/big.bin  20.0 MiB"), "{listed}");
    assert!(listed.contains("/src/link -> small.txt"), "{listed}");

    let target = env.root.join("restore");
    env.ok(&[
        os("restore"),
        os("latest"),
        os("--target"),
        target.as_os_str(),
    ]);
    let restored = restored_path(&target, &src);
    assert_eq!(snapshot_of(&restored), original);

    // Segunda copia sin cambios: no se guarda ningún dato. Solo cambian unos bytes de árbol,
    // los de las carpetas padre del temporal, cuya fecha cambia al crear `restore` a su lado.
    let second = env.ok(&[os("backup"), src.as_os_str()]);
    assert!(second.contains("B of new data"), "{second}");
    // Otro nombre de equipo (el de esta máquina, no `laptop`): no hay copia con la que comparar.
    assert!(second.contains("no previous backup"), "{second}");
    let snapshots = env.ok(&[os("snapshots")]);
    assert_eq!(snapshots.lines().count(), 2, "{snapshots}");
    assert!(
        snapshots.contains("laptop") && snapshots.contains("[first]"),
        "{snapshots}"
    );

    // Restaurar encima de algo es un error: keepsake no pisa nada.
    let again = env.keepsake(&[
        os("restore"),
        os("latest"),
        os("--target"),
        target.as_os_str(),
    ]);
    assert!(!again.status.success());
    let stderr = String::from_utf8_lossy(&again.stderr);
    assert!(stderr.contains("already exists"), "{stderr}");

    // Ninguna orden deja su bloqueo atrás.
    let unlocked = env.ok(&[os("unlock"), os("--all")]);
    assert!(unlocked.contains("0 locks removed"), "{unlocked}");

    make_writable(&src);
    make_writable(&restored);
    original
}

#[test]
fn an_edited_file_only_uploads_what_changed() {
    // Los cortes salen de una semilla al azar por repositorio, así que lo que se vuelve a subir
    // cambia en cada ejecución. Lo que vale para cualquier semilla: un corte solo depende de lo
    // que tiene detrás y ningún trozo pasa de 8 MiB, así que todo lo que quede a más de eso por
    // delante del cambio se reutiliza. Que tras el cambio los cortes vuelvan a coincidir lo
    // prueba ks-core con semilla fija (`an_insertion_only_changes_nearby_chunks`).
    const MIB: usize = 1024 * 1024;
    const MAX_CHUNK: usize = 8 * MIB;
    const LEN: usize = 24 * MIB;
    const EDIT_AT: usize = 20 * MIB;
    const REUSED: usize = EDIT_AT - MAX_CHUNK;
    // Cabeceras, índice, árboles e instantánea de la segunda copia: unos pocos KiB.
    const OVERHEAD: usize = 64 * 1024;

    let env = Env::new();
    let src = env.root.join("src");
    fs::create_dir(&src).unwrap();
    let mut content = generated(LEN, 5);
    fs::write(src.join("large.bin"), &content).unwrap();
    env.ok(&[os("init")]);
    env.ok(&[os("backup"), src.as_os_str()]);
    let size_before = dir_size(Path::new(&env.repo));

    content.splice(
        EDIT_AT..EDIT_AT,
        b"a few new bytes in the middle".iter().copied(),
    );
    fs::write(src.join("large.bin"), &content).unwrap();
    env.ok(&[os("backup"), src.as_os_str()]);
    let growth = dir_size(Path::new(&env.repo)) - size_before;
    assert!(
        growth <= (LEN - REUSED + OVERHEAD) as u64,
        "a small edit in a {LEN} byte file grew the repository by {growth} bytes"
    );

    let target = env.root.join("restore");
    env.ok(&[
        os("restore"),
        os("latest"),
        os("--target"),
        target.as_os_str(),
    ]);
    assert_eq!(
        fs::read(restored_path(&target, &src).join("large.bin")).unwrap(),
        content
    );
}

#[test]
fn a_second_backup_reads_only_what_changed() {
    let env = Env::new();
    let src = env.root.join("src");
    fs::create_dir(&src).unwrap();
    fs::write(src.join("large.bin"), generated(3 * 1024 * 1024, 9)).unwrap();
    fs::write(src.join("notes.txt"), b"first version").unwrap();
    fs::write(src.join("other.txt"), b"left alone").unwrap();
    // Lo tocado en el mismo segundo en que empieza una copia no entra en la caché (podría
    // volver a cambiar sin que se note): se deja pasar ese segundo.
    std::thread::sleep(Duration::from_millis(1100));
    env.ok(&[os("init")]);
    let first = env.ok(&[os("backup"), src.as_os_str()]);
    assert!(first.contains("no previous backup"), "{first}");
    assert!(
        first.contains("files:    3 new, 0 changed, 0 unchanged"),
        "{first}"
    );
    assert!(env.cache.join("CACHEDIR.TAG").is_file());

    let second = env.ok(&[os("backup"), src.as_os_str()]);
    assert!(
        second.contains("files:    0 new, 0 changed, 3 unchanged"),
        "{second}"
    );
    assert!(
        second.contains("read:     0 B from 0 files, 3 files not read"),
        "{second}"
    );

    fs::write(src.join("notes.txt"), b"second version, longer").unwrap();
    let third = env.ok(&[os("backup"), src.as_os_str()]);
    assert!(
        third.contains("files:    0 new, 1 changed, 2 unchanged"),
        "{third}"
    );
    assert!(
        third.contains("read:     22 B from 1 file, 2 files not read"),
        "{third}"
    );

    // Sin caché se lee todo, pero se sigue comparando con la copia anterior.
    let uncached = env.ok(&[os("--no-cache"), os("backup"), src.as_os_str()]);
    assert!(
        uncached.contains("files:    0 new, 0 changed, 3 unchanged"),
        "{uncached}"
    );
    assert!(uncached.contains("0 files not read"), "{uncached}");

    let target = env.root.join("restore");
    env.ok(&[
        os("restore"),
        os("latest"),
        os("--target"),
        target.as_os_str(),
    ]);
    let restored = restored_path(&target, &src);
    assert_eq!(snapshot_of(&restored), snapshot_of(&src));
}

#[test]
fn the_json_summary_is_one_object_for_scripts() {
    let env = Env::new();
    let src = env.root.join("src");
    fs::create_dir(&src).unwrap();
    fs::write(src.join("a.txt"), b"alpha").unwrap();
    env.ok(&[os("init")]);
    let first = env.ok(&[os("backup"), os("--json"), src.as_os_str()]);
    fs::write(src.join("b.txt"), b"beta").unwrap();
    let second = env.ok(&[os("backup"), os("--json"), src.as_os_str()]);
    assert_eq!(second.lines().count(), 1, "{second}");
    let first: serde_json::Value = serde_json::from_str(&first).unwrap();
    let second: serde_json::Value = serde_json::from_str(&second).unwrap();
    assert_eq!(first["parent"], serde_json::Value::Null);
    assert_eq!(second["parent"], first["snapshot"]);
    assert_eq!(second["snapshot"].as_str().unwrap().len(), 64);
    assert_eq!(second["files"]["total"], 2);
    assert_eq!(second["files"]["new"], 1);
    assert_eq!(second["files"]["unchanged"], 1);
    assert_eq!(second["dirs"]["changed"], 1);
    assert_eq!(second["warnings"], serde_json::json!([]));
    assert!(second["data_stored"].as_u64().unwrap() > 0);
    assert!(second["seconds"].as_f64().is_some());
}

#[test]
fn exclusions_from_flags_and_files_leave_things_out() {
    let env = Env::new();
    let src = env.root.join("src");
    for dir in ["src/build", "src/cache", "src/private", "src/keep"] {
        fs::create_dir_all(env.root.join(dir)).unwrap();
    }
    fs::write(src.join("notes.txt"), b"notes").unwrap();
    fs::write(src.join("scratch.tmp"), b"scratch").unwrap();
    fs::write(src.join("build/out.bin"), b"artifact").unwrap();
    fs::write(src.join("cache/blob"), b"cached").unwrap();
    fs::write(
        src.join("cache/CACHEDIR.TAG"),
        b"Signature: 8a477f597d28d172789f06886806bc55\n",
    )
    .unwrap();
    fs::write(src.join("private/.nobackup"), b"").unwrap();
    fs::write(src.join("private/secret.txt"), b"secret").unwrap();
    fs::write(src.join("keep/file.tmp"), b"brought back").unwrap();
    let list = env.root.join("excludes");
    fs::write(&list, "# artefactos\nbuild/\n!/**/keep/*.tmp\n").unwrap();

    env.ok(&[os("init")]);
    let summary = env.ok(&[
        os("backup"),
        src.as_os_str(),
        os("--exclude"),
        os("*.tmp"),
        os("--exclude-file"),
        list.as_os_str(),
        os("--exclude-caches"),
        os("--exclude-if-present"),
        os(".nobackup"),
        os("--one-file-system"),
    ]);
    assert!(summary.contains(", 4 excluded"), "{summary}");
    let listing = env.ok(&[os("ls"), os("latest")]);
    for kept in [
        "notes.txt",
        "cache/CACHEDIR.TAG",
        "private/.nobackup",
        "keep/file.tmp",
    ] {
        assert!(listing.contains(kept), "{kept} missing from {listing}");
    }
    for gone in ["scratch.tmp", "out.bin", "cache/blob", "secret.txt"] {
        assert!(!listing.contains(gone), "{gone} in {listing}");
    }
}

#[test]
fn restore_filters_previews_and_only_overwrites_when_asked() {
    let env = Env::new();
    let src = env.root.join("src");
    fs::create_dir_all(src.join("docs")).unwrap();
    fs::write(src.join("docs/report.txt"), b"the report").unwrap();
    fs::write(src.join("docs/scratch.tmp"), b"scratch").unwrap();
    fs::write(src.join("music.bin"), generated(50_000, 3)).unwrap();
    env.ok(&[os("init")]);
    env.ok(&[os("backup"), src.as_os_str()]);

    let target = env.root.join("restored");
    let docs = format!("{}/docs", src.display());
    let only_docs = [
        os("restore"),
        os("latest"),
        os("--target"),
        target.as_os_str(),
        os("--include"),
        os(&docs),
        os("--exclude"),
        os("*.tmp"),
    ];
    let preview = env.ok(&[&only_docs[..], &[os("--dry-run")]].concat());
    assert!(
        preview.contains("+ ") && preview.contains("docs/report.txt  10 B"),
        "{preview}"
    );
    assert!(
        !preview.contains("scratch.tmp") && !preview.contains("music.bin"),
        "{preview}"
    );
    assert!(!target.exists());

    let restored = env.ok(&only_docs);
    assert!(restored.contains("1 files"), "{restored}");
    let report = restored_path(&target, &src).join("docs/report.txt");
    assert_eq!(fs::read(&report).unwrap(), b"the report");
    assert!(!restored_path(&target, &src).join("music.bin").exists());

    // Encima: sin --overwrite, se dice qué choca y no se toca; con él, se sustituye.
    fs::write(&report, b"edited").unwrap();
    let clash = env.keepsake(&only_docs);
    assert!(!clash.status.success());
    let stderr = String::from_utf8_lossy(&clash.stderr);
    assert!(stderr.contains("report.txt already exists"), "{stderr}");
    assert!(stderr.contains("--overwrite"), "{stderr}");
    let clash_preview = env.keepsake(&[&only_docs[..], &[os("--dry-run")]].concat());
    assert!(!clash_preview.status.success());
    assert!(String::from_utf8_lossy(&clash_preview.stdout).contains("! "));
    assert_eq!(fs::read(&report).unwrap(), b"edited");

    let replaced = env.ok(&[&only_docs[..], &[os("--overwrite")]].concat());
    assert!(replaced.contains("1 replaced"), "{replaced}");
    assert_eq!(fs::read(&report).unwrap(), b"the report");
    let again = env.ok(&[&only_docs[..], &[os("--overwrite")]].concat());
    assert!(again.contains("1 already identical"), "{again}");

    let unlocked = env.ok(&[os("unlock"), os("--all")]);
    assert!(unlocked.contains("0 locks removed"), "{unlocked}");
}

/// El id corto que imprime `backup` («snapshot 1a2b3c4d saved...»).
fn saved_id(output: &str) -> String {
    let start = output.find("snapshot ").unwrap() + "snapshot ".len();
    output[start..start + 8].to_owned()
}

#[test]
fn diff_lists_what_changed_between_two_backups() {
    let env = Env::new();
    let src = env.root.join("src");
    fs::create_dir_all(src.join("docs")).unwrap();
    fs::write(src.join("docs/report.txt"), b"the report").unwrap();
    fs::write(src.join("docs/old.txt"), b"old").unwrap();
    fs::write(src.join("song.bin"), generated(20_000, 5)).unwrap();
    env.ok(&[os("init")]);
    let first = saved_id(&env.ok(&[os("backup"), src.as_os_str()]));

    fs::remove_file(src.join("docs/old.txt")).unwrap();
    fs::write(src.join("docs/report.txt"), b"the report, longer").unwrap();
    fs::create_dir_all(src.join("photos")).unwrap();
    fs::write(src.join("photos/a.jpg"), generated(1_000, 9)).unwrap();
    let second = saved_id(&env.ok(&[os("backup"), src.as_os_str()]));

    let out = env.ok(&[os("diff"), os(&first), os(&second)]);
    let src = src.display();
    for line in [
        format!("- {src}/docs/old.txt"),
        format!("M {src}/docs/report.txt"),
        format!("+ {src}/photos/"),
        format!("+ {src}/photos/a.jpg"),
    ] {
        assert!(
            out.lines().any(|candidate| candidate == line),
            "{line}\n{out}"
        );
    }
    assert!(!out.contains("song.bin"), "{out}");
    assert!(out.contains(&format!("from snapshot {first} (")), "{out}");
    assert!(
        out.contains("1018 B of files added or changed, 13 B removed or replaced"),
        "{out}"
    );

    let same = env.ok(&[os("diff"), os(&second), os("latest")]);
    assert!(same.ends_with("no differences\n"), "{same}");
    let missing = env.keepsake(&[os("diff"), os(&first), os("ffffffff")]);
    assert!(!missing.status.success());

    let unlocked = env.ok(&[os("unlock"), os("--all")]);
    assert!(unlocked.contains("0 locks removed"), "{unlocked}");
}

#[test]
fn a_bad_exclude_pattern_fails_before_asking_anything() {
    let env = Env::new();
    // Sin repositorio: el patrón se revisa antes de abrirlo y de pedir la frase.
    let output = env.keepsake(&[
        os("backup"),
        env.root.as_os_str(),
        os("--exclude"),
        os("{a,b"),
    ]);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("invalid exclusion \"{a,b\""), "{stderr}");
}

#[test]
fn wrong_passphrase_and_tampered_packs_fail_loudly() {
    let env = Env::new();
    let src = env.root.join("src");
    fs::create_dir(&src).unwrap();
    fs::write(src.join("data.txt"), generated(100_000, 9)).unwrap();
    env.ok(&[os("init")]);
    env.ok(&[os("backup"), src.as_os_str()]);

    let wrong = env.root.join("wrong");
    fs::write(&wrong, "not the passphrase").unwrap();
    fs::set_permissions(&wrong, Permissions::from_mode(0o600)).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_keepsake"))
        .args([
            os("--repo"),
            env.repo.as_os_str(),
            os("--password-file"),
            wrong.as_os_str(),
            os("snapshots"),
        ])
        .env_remove("KEEPSAKE_REPOSITORY")
        .env_remove("KEEPSAKE_PASSWORD_FILE")
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("passphrase"));

    for shard in fs::read_dir(Path::new(&env.repo).join("data")).unwrap() {
        for pack in fs::read_dir(shard.unwrap().path()).unwrap() {
            let path = pack.unwrap().path();
            let mut bytes = fs::read(&path).unwrap();
            bytes[10] ^= 0x01;
            fs::write(&path, bytes).unwrap();
        }
    }
    let target = env.root.join("restore");
    let output = env.keepsake(&[
        os("restore"),
        os("latest"),
        os("--target"),
        target.as_os_str(),
    ]);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("authentication"));
}

#[test]
fn the_passphrase_file_must_be_private() {
    let env = Env::new();
    fs::set_permissions(&env.password, Permissions::from_mode(0o644)).unwrap();
    let output = env.keepsake(&[os("init")]);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("chmod 600"));
    assert!(!Path::new(&env.repo).join("config").exists());
}

fn dir_size(path: &Path) -> u64 {
    let mut total = 0;
    for entry in fs::read_dir(path).unwrap() {
        let entry = entry.unwrap();
        let metadata = entry.metadata().unwrap();
        total += if metadata.is_dir() {
            dir_size(&entry.path())
        } else {
            metadata.len()
        };
    }
    total
}

#[test]
fn the_upload_limit_paces_a_backup() {
    let env = Env::new();
    let src = env.root.join("src");
    fs::create_dir(&src).unwrap();
    // Aleatorio: no se comprime, así que se suben unos 4 MiB.
    fs::write(src.join("random.bin"), generated(4 << 20, 7)).unwrap();
    env.ok(&[os("init")]);
    let summary = env.ok(&[
        os("--limit-upload"),
        os("4096"),
        os("--limit-download"),
        os("4096"),
        os("backup"),
        os("--json"),
        src.as_os_str(),
    ]);
    let summary: serde_json::Value = serde_json::from_str(&summary).unwrap();
    let stored = summary["data_stored"].as_u64().unwrap();
    assert!(stored >= 4 << 20, "{summary}");
    // A 4 MiB/s, 4 MiB no se suben en menos de un segundo (con algo de margen por los
    // índices y la instantánea, que también cuentan).
    let seconds = summary["seconds"].as_f64().unwrap();
    assert!(seconds >= 0.95, "the backup took only {seconds} s");

    let target = env.root.join("restored");
    env.ok(&[
        os("--limit-download"),
        os("8192"),
        os("restore"),
        os("latest"),
        os("--target"),
        target.as_os_str(),
    ]);
    assert_eq!(
        fs::read(restored_path(&target, &src.join("random.bin"))).unwrap(),
        generated(4 << 20, 7)
    );
}

#[test]
fn a_locked_repository_refuses_backups_until_released() {
    use ks_core::Passphrase;
    use ks_repo::{LocalBackend, LockKind, Repository};

    let env = Env::new();
    let src = env.root.join("src");
    fs::create_dir(&src).unwrap();
    fs::write(src.join("file"), b"content").unwrap();
    env.ok(&[os("init")]);
    env.ok(&[os("backup"), src.as_os_str()]);

    let repo = Repository::open(
        Box::new(LocalBackend::new(&env.repo)),
        &Passphrase::new("a long test passphrase"),
    )
    .unwrap();
    let host = gethostname::gethostname().to_string_lossy().into_owned();
    let exclusive = repo.lock(LockKind::Exclusive, &host).unwrap();

    let refused = env.keepsake(&[os("backup"), src.as_os_str()]);
    assert!(!refused.status.success());
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(stderr.contains("exclusive lock"), "{stderr}");
    assert!(
        stderr.contains(&format!("process {}", std::process::id())),
        "{stderr}"
    );
    assert!(stderr.contains("keepsake unlock --all"), "{stderr}");
    assert_eq!(env.ok(&[os("snapshots")]).lines().count(), 1);

    // Un proceso vivo no cuenta como abandonado: `unlock` sin más no lo quita.
    assert!(env.ok(&[os("unlock")]).contains("0 locks removed"));
    let target = env.root.join("restore");
    let refused = env.keepsake(&[
        os("restore"),
        os("latest"),
        os("--target"),
        target.as_os_str(),
    ]);
    assert!(!refused.status.success());
    env.ok(&[
        os("restore"),
        os("latest"),
        os("--no-lock"),
        os("--target"),
        target.as_os_str(),
    ]);

    exclusive.release().unwrap();
    env.ok(&[os("backup"), src.as_os_str()]);
    assert_eq!(env.ok(&[os("snapshots")]).lines().count(), 2);
}

#[test]
fn forget_shows_its_plan_and_removes_only_with_apply() {
    use ks_core::{Passphrase, Timestamp};
    use ks_repo::{LocalBackend, Repository};

    let env = Env::new();
    let src = env.root.join("src");
    fs::create_dir(&src).unwrap();
    fs::write(src.join("file"), b"content").unwrap();
    env.ok(&[os("init")]);
    env.ok(&[os("backup"), src.as_os_str()]);

    // Copias antiguas con el mismo árbol: dos al día del 1 al 3 de marzo de 2026 (UTC), la del
    // día 1 por la mañana con una etiqueta que se guarda.
    let mut repo = Repository::open(
        Box::new(LocalBackend::new(&env.repo)),
        &Passphrase::new("a long test passphrase"),
    )
    .unwrap();
    let (_, latest) = repo.find_snapshot("latest").unwrap();
    let march_first_8h = 1_772_352_000;
    for (offset, tags) in [
        (0, vec!["yearly".to_owned()]),
        (12 * 3600, vec![]),
        (86_400, vec![]),
        (86_400 + 12 * 3600, vec![]),
        (2 * 86_400, vec![]),
    ] {
        let mut old = latest.clone();
        old.time = Timestamp {
            sec: march_first_8h + offset,
            nsec: 0,
        };
        old.tags = tags;
        repo.save_snapshot(&old).unwrap();
    }
    drop(repo);
    assert_eq!(env.ok(&[os("snapshots")]).lines().count(), 6);

    let refused = env.keepsake(&[os("forget")]);
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("no retention rule"));
    let refused = env.keepsake(&[
        os("forget"),
        os("--keep-last"),
        os("1"),
        os("--group-by"),
        os("disk"),
    ]);
    assert!(!refused.status.success());

    let policy = [os("--keep-daily"), os("2"), os("--keep-tag"), os("yearly")];
    let dry = env.ok(&[&[os("forget")][..], &policy].concat());
    assert!(dry.contains("2026-03-03 08:00:00 +00:00  daily"), "{dry}");
    assert!(dry.contains("[yearly]  tag yearly"), "{dry}");
    assert!(
        dry.contains("3 snapshots to keep, 3 to remove (dry run, nothing removed, add --apply"),
        "{dry}"
    );
    assert_eq!(
        dry.lines()
            .filter(|line| line.contains("  remove  "))
            .count(),
        3
    );
    assert_eq!(env.ok(&[os("snapshots")]).lines().count(), 6);

    let applied = env.ok(&[&[os("forget"), os("--apply")][..], &policy].concat());
    assert!(
        applied.contains("3 snapshots kept, 3 snapshots removed"),
        "{applied}"
    );
    let left = env.ok(&[os("snapshots")]);
    assert_eq!(left.lines().count(), 3, "{left}");
    assert!(left.contains("2026-03-01 08:00"), "{left}");
    assert!(left.contains("2026-03-03 08:00"), "{left}");

    // Lo que queda se sigue restaurando y otra pasada ya no quita nada.
    let target = env.root.join("restore");
    env.ok(&[
        os("restore"),
        os("latest"),
        os("--target"),
        target.as_os_str(),
    ]);
    assert_eq!(
        fs::read(restored_path(&target, &src.join("file"))).unwrap(),
        b"content"
    );
    let again = env.ok(&[&[os("forget"), os("--apply")][..], &policy].concat());
    assert!(again.contains("0 snapshots removed"), "{again}");
}

fn packs_on_disk(repo: &Path) -> usize {
    fs::read_dir(repo.join("data"))
        .unwrap()
        .map(|shard| fs::read_dir(shard.unwrap().path()).unwrap().count())
        .sum()
}

#[test]
fn prune_marks_first_and_frees_the_space_one_margin_later() {
    let env = Env::new();
    let src = env.root.join("src");
    fs::create_dir(&src).unwrap();
    fs::write(src.join("small"), b"stays").unwrap();
    fs::write(src.join("big"), generated(600 * 1024, 11)).unwrap();
    let repo = PathBuf::from(&env.repo);
    env.ok(&[os("init")]);
    env.ok(&[os("backup"), src.as_os_str()]);
    fs::remove_file(src.join("big")).unwrap();
    env.ok(&[os("backup"), src.as_os_str()]);
    env.ok(&[os("forget"), os("--keep-last"), os("1"), os("--apply")]);
    let packs = packs_on_disk(&repo);

    let dry = env.ok(&[os("prune"), os("--dry-run")]);
    assert!(dry.contains("would mark"), "{dry}");
    assert!(
        dry.contains("dry run: nothing deleted, marked or written"),
        "{dry}"
    );
    assert!(
        !repo.join("deletions").exists()
            || fs::read_dir(repo.join("deletions")).unwrap().count() == 0
    );

    let marked = env.ok(&[os("prune")]);
    assert!(marked.contains("checked 1 snapshot"), "{marked}");
    assert!(marked.contains("marked "), "{marked}");
    assert!(
        marked.contains("can be deleted by a prune from"),
        "{marked}"
    );
    assert!(
        packs_on_disk(&repo) >= packs,
        "nothing is deleted when marking"
    );

    // Antes del margen no se borra nada; con margen cero, la pasada siguiente lo remata.
    let early = env.ok(&[os("prune")]);
    assert!(
        !early.contains("deleted 2") && !early.contains("from 1 earlier"),
        "{early}"
    );
    let swept = env.ok(&[os("prune"), os("--margin"), os("0s")]);
    assert!(swept.starts_with("deleted "), "{swept}");
    assert!(swept.contains("from 1 earlier prune"), "{swept}");
    assert!(packs_on_disk(&repo) < packs, "{swept}");
    assert_eq!(fs::read_dir(repo.join("deletions")).unwrap().count(), 0);

    let target = env.root.join("restore");
    env.ok(&[
        os("restore"),
        os("latest"),
        os("--target"),
        target.as_os_str(),
    ]);
    assert_eq!(
        fs::read(restored_path(&target, &src.join("small"))).unwrap(),
        b"stays"
    );
    assert!(!restored_path(&target, &src.join("big")).exists());
    let idle = env.ok(&[os("prune")]);
    assert!(idle.contains("nothing new to mark"), "{idle}");

    let refused = env.keepsake(&[os("prune"), os("--max-unused"), os("101")]);
    assert!(!refused.status.success());
}

#[test]
fn check_passes_on_a_healthy_repository_and_fails_on_a_damaged_pack() {
    let env = Env::new();
    let src = env.root.join("src");
    fs::create_dir(&src).unwrap();
    fs::write(src.join("data.bin"), generated(300 * 1024, 21)).unwrap();
    fs::write(src.join("note.txt"), b"hello").unwrap();
    env.ok(&[os("init")]);
    env.ok(&[os("backup"), src.as_os_str()]);
    let packs = packs_on_disk(Path::new(&env.repo));

    let quick = env.ok(&[os("check")]);
    assert!(quick.contains("checked 1 snapshot"), "{quick}");
    assert!(quick.contains("no data read"), "{quick}");
    assert!(quick.trim_end().ends_with("no errors found"), "{quick}");
    let full = env.ok(&[os("check"), os("--read-data")]);
    assert!(full.contains(&format!("{packs} packs read")), "{full}");
    let sample = env.ok(&[os("check"), os("--read-data=1%")]);
    assert!(sample.contains("1 pack read"), "{sample}");
    for bad in ["--read-data=0", "--read-data=101", "--read-data=lots"] {
        let refused = env.keepsake(&[os("check"), os(bad)]);
        assert!(!refused.status.success(), "{bad}");
    }

    // Se rompe un byte del paquete más grande (el de datos): sin bajar datos no se ve; con
    // --read-data sale con su id y el código de salida es de fallo.
    let mut biggest: Option<(u64, PathBuf)> = None;
    for shard in fs::read_dir(Path::new(&env.repo).join("data")).unwrap() {
        for pack in fs::read_dir(shard.unwrap().path()).unwrap() {
            let path = pack.unwrap().path();
            let size = fs::metadata(&path).unwrap().len();
            if biggest.as_ref().is_none_or(|(best, _)| size > *best) {
                biggest = Some((size, path));
            }
        }
    }
    let (_, path) = biggest.unwrap();
    let mut bytes = fs::read(&path).unwrap();
    bytes[100] ^= 0x01;
    fs::write(&path, bytes).unwrap();
    let name = path.file_name().unwrap().to_string_lossy().into_owned();

    env.ok(&[os("check")]);
    let damaged = env.keepsake(&[os("check"), os("--read-data")]);
    assert_eq!(damaged.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&damaged.stdout);
    assert!(
        stdout.contains(&format!("error: pack {name} is damaged")),
        "{stdout}"
    );
    assert!(stdout.contains("1 error found"), "{stdout}");

    // Sin el paquete, ya se ve sin bajar datos.
    fs::remove_file(&path).unwrap();
    let missing = env.keepsake(&[os("check")]);
    assert_eq!(missing.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&missing.stdout);
    assert!(
        stdout.contains(&format!("error: pack {name} is missing")),
        "{stdout}"
    );
    // El bloqueo compartido se soltó al acabar, también con errores.
    assert_eq!(
        fs::read_dir(Path::new(&env.repo).join("locks"))
            .unwrap()
            .count(),
        0
    );
}

/// Como `Env::keepsake`, pero con otra frase.
fn with_password(env: &Env, password: &Path, args: &[&OsStr]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_keepsake"))
        .arg("--repo")
        .arg(&env.repo)
        .arg("--password-file")
        .arg(password)
        .args(args)
        .env_remove("KEEPSAKE_REPOSITORY")
        .env_remove("KEEPSAKE_PASSWORD_FILE")
        .env("KEEPSAKE_CACHE_DIR", &env.cache)
        .output()
        .unwrap()
}

fn private_file(path: &Path, text: &str) {
    fs::write(path, text).unwrap();
    fs::set_permissions(path, Permissions::from_mode(0o600)).unwrap();
}

#[test]
fn keys_are_added_replaced_exported_and_imported() {
    let env = Env::new();
    let src = env.root.join("src");
    fs::create_dir(&src).unwrap();
    fs::write(src.join("note.txt"), b"keys test").unwrap();
    env.ok(&[os("init")]);
    env.ok(&[os("backup"), src.as_os_str()]);
    let keys_dir = Path::new(&env.repo).join("keys");

    // Otra frase: las dos abren y la lista marca la que se usó.
    let laptop = env.root.join("laptop");
    private_file(&laptop, "laptop passphrase\n");
    let added = env.ok(&[
        os("key"),
        os("add"),
        os("--new-password-file"),
        laptop.as_os_str(),
    ]);
    assert!(added.starts_with("added key "), "{added}");
    let list = env.ok(&[os("key"), os("list")]);
    assert_eq!(
        list.lines().filter(|line| line.starts_with("* ")).count(),
        1,
        "{list}"
    );
    assert_eq!(
        list.lines()
            .filter(|line| line.contains("argon2id 64 MiB, 3 passes"))
            .count(),
        2,
        "{list}"
    );
    let as_laptop = |args: &[&OsStr]| with_password(&env, &laptop, args);
    assert!(as_laptop(&[os("snapshots")]).status.success());

    // La que se está usando no se quita; la otra, sí.
    let current = list.lines().find(|line| line.starts_with("* ")).unwrap()[2..10].to_owned();
    let other = list.lines().find(|line| line.starts_with("  ")).unwrap()[2..10].to_owned();
    let refused = env.keepsake(&[os("key"), os("remove"), os(&current)]);
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("key passwd"));
    env.ok(&[os("key"), os("remove"), os(&other)]);
    assert!(!as_laptop(&[os("snapshots")]).status.success());
    assert_eq!(fs::read_dir(&keys_dir).unwrap().count(), 1);

    // Cambiar la frase: la vieja deja de abrir y la nueva abre.
    let renewed = env.root.join("renewed");
    private_file(&renewed, "renewed passphrase\n");
    let changed = env.ok(&[
        os("key"),
        os("passwd"),
        os("--new-password-file"),
        renewed.as_os_str(),
    ]);
    assert!(
        changed.contains(&format!("replaces {current}")),
        "{changed}"
    );
    assert!(!env.keepsake(&[os("snapshots")]).status.success());
    fs::copy(&renewed, &env.password).unwrap();
    env.ok(&[os("snapshots")]);

    // Exportar a un fichero privado que no se pisa nunca.
    let paper = env.root.join("paper");
    private_file(&paper, "paper passphrase\n");
    let exported = env.root.join("exported.key");
    let export = [
        os("key"),
        os("export"),
        os("--output"),
        exported.as_os_str(),
        os("--new-password-file"),
        paper.as_os_str(),
    ];
    env.ok(&export);
    assert_eq!(
        fs::metadata(&exported).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(
        fs::read_to_string(&exported)
            .unwrap()
            .contains("-----BEGIN KEEPSAKE KEY-----")
    );
    assert!(!env.keepsake(&export).status.success());
    assert_eq!(
        fs::read_dir(&keys_dir).unwrap().count(),
        1,
        "export writes nothing"
    );

    // Sin ninguna clave en el almacén, la exportada lo devuelve con su frase.
    for key in fs::read_dir(&keys_dir).unwrap() {
        fs::remove_file(key.unwrap().path()).unwrap();
    }
    assert!(!env.keepsake(&[os("snapshots")]).status.success());
    let wrong = env.keepsake(&[os("key"), os("import"), exported.as_os_str()]);
    assert!(!wrong.status.success());
    assert!(
        String::from_utf8_lossy(&wrong.stderr).contains("wrong passphrase for the exported key")
    );
    let import = || {
        let output = with_password(
            &env,
            &paper,
            &[os("key"), os("import"), exported.as_os_str()],
        );
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    };
    assert!(import().starts_with("imported the key"));
    assert!(import().starts_with("the key was already there"));
    fs::copy(&paper, &env.password).unwrap();
    let restored = env.root.join("restored");
    env.ok(&[
        os("restore"),
        os("latest"),
        os("--target"),
        restored.as_os_str(),
    ]);
    assert_eq!(
        fs::read(restored_path(&restored, &src.join("note.txt"))).unwrap(),
        b"keys test"
    );
}

#[test]
fn repair_index_brings_back_a_repository_that_lost_its_indexes() {
    let env = Env::new();
    let src = env.root.join("src");
    fs::create_dir(&src).unwrap();
    let data = generated(300 * 1024, 31);
    fs::write(src.join("data.bin"), &data).unwrap();
    env.ok(&[os("init")]);
    env.ok(&[os("backup"), src.as_os_str()]);
    let clean = env.ok(&[os("repair"), os("index")]);
    assert!(clean.trim_end().ends_with("nothing to repair"), "{clean}");

    // Se pierden todos los índices: la copia ya no se puede comprobar ni restaurar.
    let index_dir = Path::new(&env.repo).join("index");
    let lost: Vec<PathBuf> = fs::read_dir(&index_dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert!(!lost.is_empty());
    for path in &lost {
        fs::remove_file(path).unwrap();
    }
    assert_eq!(env.keepsake(&[os("check")]).status.code(), Some(1));

    let dry = env.ok(&[os("repair"), os("index"), os("--dry-run")]);
    assert!(dry.contains("would write 1 new index"), "{dry}");
    assert_eq!(fs::read_dir(&index_dir).unwrap().count(), 0);

    let packs = packs_on_disk(Path::new(&env.repo));
    let repaired = env.ok(&[os("repair"), os("index")]);
    assert!(
        repaired.contains(&format!("wrote 1 new index for {packs} packs and ")),
        "{repaired}"
    );
    assert!(
        repaired.contains(&format!("({packs} read from pack headers)")),
        "{repaired}"
    );
    let checked = env.ok(&[os("check"), os("--read-data")]);
    assert!(checked.trim_end().ends_with("no errors found"), "{checked}");

    let target = env.root.join("restored");
    env.ok(&[
        os("restore"),
        os("latest"),
        os("--target"),
        target.as_os_str(),
    ]);
    assert_eq!(
        fs::read(restored_path(&target, &src).join("data.bin")).unwrap(),
        data
    );
    let again = env.ok(&[os("repair"), os("index")]);
    assert!(again.trim_end().ends_with("nothing to repair"), "{again}");
}

/// Solo con el perfil: ni `--repo`, ni frase, ni rutas en la línea de órdenes.
fn with_profile(env: &Env, config: &Path, args: &[&OsStr]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_keepsake"))
        .arg("--config")
        .arg(config)
        .arg("--profile")
        .arg("daily")
        .args(args)
        .env_remove("KEEPSAKE_REPOSITORY")
        .env_remove("KEEPSAKE_PASSWORD_FILE")
        .env_remove("KEEPSAKE_PROFILE")
        .env_remove("KEEPSAKE_RETRIES")
        .env("KEEPSAKE_CACHE_DIR", &env.cache)
        .env("TZ", "UTC")
        .output()
        .unwrap()
}

#[test]
fn a_profile_drives_backup_forget_and_check() {
    let env = Env::new();
    let src = env.root.join("src");
    fs::create_dir_all(src.join("build")).unwrap();
    fs::write(src.join("notes.txt"), b"notes").unwrap();
    fs::write(src.join("build/out.bin"), b"artifact").unwrap();
    fs::write(src.join("scratch.tmp"), b"scratch").unwrap();
    let config = env.root.join("config.toml");
    fs::write(
        &config,
        format!(
            "[profiles.daily]\n\
             repository = {repo:?}\n\
             password-file = {password:?}\n\
             \n\
             [profiles.daily.backup]\n\
             paths = [{src:?}]\n\
             tags = [\"scheduled\"]\n\
             exclude = [\"build/\"]\n\
             \n\
             [profiles.daily.forget]\n\
             keep-last = 1\n\
             \n\
             [profiles.daily.check]\n\
             read-data = 100\n",
            repo = env.repo.to_str().unwrap(),
            password = env.password.to_str().unwrap(),
            src = src.to_str().unwrap(),
        ),
    )
    .unwrap();
    let ok = |args: &[&OsStr]| {
        let output = with_profile(&env, &config, args);
        assert!(
            output.status.success(),
            "keepsake {args:?} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    };

    ok(&[os("init")]);
    ok(&[os("backup")]);
    // Una exclusión de la línea de órdenes se suma a las del perfil.
    ok(&[os("backup"), os("--exclude"), os("*.tmp")]);
    let snapshots = ok(&[os("snapshots")]);
    assert_eq!(snapshots.lines().count(), 2, "{snapshots}");
    assert!(snapshots.contains("[scheduled]"), "{snapshots}");
    let listing = ok(&[os("ls"), os("latest")]);
    assert!(listing.contains("notes.txt"), "{listing}");
    assert!(!listing.contains("out.bin"), "{listing}");
    assert!(!listing.contains("scratch.tmp"), "{listing}");

    let plan = ok(&[os("forget")]);
    assert!(plan.contains("1 snapshot to keep, 1 to remove"), "{plan}");
    // Una regla dada a mano sustituye a toda la política del perfil.
    let plan = ok(&[os("forget"), os("--keep-last"), os("2")]);
    assert!(plan.contains("2 snapshots to keep, 0 to remove"), "{plan}");

    let checked = ok(&[os("check")]);
    assert!(
        checked.contains("packs read") || checked.contains("pack read"),
        "{checked}"
    );
    assert!(checked.trim_end().ends_with("no errors found"), "{checked}");

    let output = with_profile(&env, &env.root.join("missing.toml"), &[os("snapshots")]);
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("missing.toml"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn a_broken_configuration_names_the_file_and_line() {
    let env = Env::new();
    let config = env.root.join("config.toml");
    fs::write(
        &config,
        "[profiles.daily]\nrepository = \"/srv/r\"\nkeep-daily = 7\n",
    )
    .unwrap();
    let output = with_profile(&env, &config, &[os("snapshots")]);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("config.toml"), "{stderr}");
    assert!(stderr.contains("line 3"), "{stderr}");
    assert!(stderr.contains("keep-daily"), "{stderr}");

    let output = Command::new(env!("CARGO_BIN_EXE_keepsake"))
        .arg("--config")
        .arg(&config)
        .arg("snapshots")
        .env_remove("KEEPSAKE_PROFILE")
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("needs --profile"), "{stderr}");
}

/// Como `Env::keepsake`, pero sin `--password-file`: la frase sale de donde digan `args`.
/// Un perfil con avisos: la orden falsa apunta cada aviso en una línea de `notices` y escribe
/// algo en su salida, que no puede acabar en la de keepsake.
fn notifying_profile(env: &Env, stale_after: &str) -> (PathBuf, PathBuf) {
    let src = env.root.join("src");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("notes.txt"), b"notes").unwrap();
    let notices = env.root.join("notices");
    let script = env.root.join("notify.sh");
    fs::write(
        &script,
        format!(
            "#!/bin/sh\necho 'from the notify command'\n\
             printf '%s|%s|%s|%s|%s\\n' \"$KEEPSAKE_EVENT\" \"$KEEPSAKE_PROFILE\" \
             \"$KEEPSAKE_COMMAND\" \"$KEEPSAKE_LAST_BACKUP\" \"$KEEPSAKE_MESSAGE\" >> {}\n",
            notices.display()
        ),
    )
    .unwrap();
    let config = env.root.join("config.toml");
    fs::write(
        &config,
        format!(
            "[profiles.daily]\n\
             repository = {:?}\n\
             password-file = {:?}\n\
             [profiles.daily.backup]\n\
             paths = [{:?}]\n\
             [profiles.daily.notify]\n\
             command = [\"/bin/sh\", {:?}]\n\
             {stale_after}",
            env.repo.to_str().unwrap(),
            env.password.to_str().unwrap(),
            src.to_str().unwrap(),
            script.to_str().unwrap(),
        ),
    )
    .unwrap();
    (config, notices)
}

fn notices_of(path: &Path) -> Vec<String> {
    match fs::read_to_string(path) {
        Ok(text) => text.lines().map(str::to_owned).collect(),
        Err(_) => Vec::new(),
    }
}

#[test]
fn a_failing_run_with_a_profile_runs_the_notify_command() {
    let env = Env::new();
    let (config, notices) = notifying_profile(&env, "");
    assert!(with_profile(&env, &config, &[os("init")]).status.success());
    let output = with_profile(&env, &config, &[os("backup"), os("--json")]);
    assert!(output.status.success());
    // Todo bien: ningún aviso.
    assert!(notices_of(&notices).is_empty());

    // Un fichero que no se puede leer: la copia termina (salida 3), cuenta como buena y avisa.
    let locked = env.root.join("src").join("locked.txt");
    fs::write(&locked, b"secret").unwrap();
    fs::set_permissions(&locked, Permissions::from_mode(0o000)).unwrap();
    // Como root se lee igual: entonces no hay copia parcial que probar.
    if File::open(&locked).is_err() {
        let state = env.cache.join("profiles").join("daily.json");
        fs::write(&state, "{\"last_backup\": 1000}").unwrap();
        let output = with_profile(&env, &config, &[os("backup")]);
        assert_eq!(output.status.code(), Some(3));
        let seen = notices_of(&notices);
        assert_eq!(seen.len(), 1, "{seen:?}");
        assert!(seen[0].starts_with("partial|daily|backup|"), "{seen:?}");
        assert!(!fs::read_to_string(&state).unwrap().contains(": 1000"));
        fs::remove_file(&notices).unwrap();
    }
    fs::remove_file(&locked).unwrap();

    // Sin repositorio la copia falla y avisa, con el error y la hora de la última buena.
    fs::rename(&env.repo, env.root.join("moved")).unwrap();
    let output = with_profile(&env, &config, &[os("backup"), os("--json")]);
    assert!(!output.status.success());
    assert!(output.stdout.is_empty(), "{:?}", output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("from the notify command"), "{stderr}");
    let seen = notices_of(&notices);
    assert_eq!(seen.len(), 1, "{seen:?}");
    let fields: Vec<&str> = seen[0].splitn(5, '|').collect();
    assert_eq!(&fields[..3], ["failure", "daily", "backup"]);
    assert!(
        fields[3].ends_with('Z') && fields[3].len() == 20,
        "{seen:?}"
    );
    assert!(fields[4].contains("repo"), "{seen:?}");

    let output = with_profile(&env, &config, &[os("check")]);
    assert!(!output.status.success());
    assert!(notices_of(&notices)[1].starts_with("failure|daily|check|"));

    // Una orden de aviso que falla se cuenta, pero no cambia la salida de la orden.
    fs::rename(env.root.join("moved"), &env.repo).unwrap();
    fs::write(env.root.join("notify.sh"), "#!/bin/sh\nexit 7\n").unwrap();
    let output = with_profile(&env, &config, &[os("snapshots")]);
    assert!(output.status.success());
    fs::rename(&env.repo, env.root.join("moved")).unwrap();
    let output = with_profile(&env, &config, &[os("prune")]);
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("notify command") && stderr.contains("failed"),
        "{stderr}"
    );
}

#[test]
fn last_backup_warns_once_a_day_while_no_backup_is_recent() {
    let env = Env::new();
    let (config, notices) = notifying_profile(&env, "stale-after = \"2d\"\n");
    let state = env.cache.join("profiles").join("daily.json");

    // Sin copias todavía: el plazo empieza ahora.
    let out = stdout_of(&with_profile(&env, &config, &[os("last-backup")]));
    assert!(
        out.contains("no good backup of profile daily recorded"),
        "{out}"
    );
    assert!(out.contains("within the limit of 2d 00h"), "{out}");

    assert!(with_profile(&env, &config, &[os("init")]).status.success());
    assert!(
        with_profile(&env, &config, &[os("backup")])
            .status
            .success()
    );
    let out = stdout_of(&with_profile(&env, &config, &[os("last-backup")]));
    assert!(out.contains("last good backup of profile daily: "), "{out}");
    // Una copia de otras rutas no cuenta como copia del perfil.
    let recorded = fs::read_to_string(&state).unwrap();
    let other = env.root.join("other");
    fs::create_dir_all(&other).unwrap();
    assert!(
        with_profile(&env, &config, &[os("backup"), other.as_os_str()])
            .status
            .success()
    );
    assert_eq!(fs::read_to_string(&state).unwrap(), recorded);

    // Tres días atrás: atrasado, avisa una vez y no repite en la siguiente pasada.
    let now = std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let old = now - 3 * 86_400;
    fs::write(
        &state,
        format!("{{\"watching_since\": {old}, \"last_backup\": {old}}}"),
    )
    .unwrap();
    let output = with_profile(&env, &config, &[os("last-backup")]);
    assert_eq!(output.status.code(), Some(1));
    let out = String::from_utf8_lossy(&output.stdout);
    assert!(
        out.contains("(3d 00h ago)") && out.contains("overdue"),
        "{out}"
    );
    assert!(out.contains("notified"), "{out}");
    let seen = notices_of(&notices);
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert!(seen[0].starts_with("stale|daily|last-backup|"), "{seen:?}");
    assert!(seen[0].ends_with("(limit 2d 00h)"), "{seen:?}");

    let output = with_profile(&env, &config, &[os("last-backup")]);
    assert_eq!(output.status.code(), Some(1));
    assert!(!String::from_utf8_lossy(&output.stdout).contains("notified"));
    assert_eq!(notices_of(&notices).len(), 1);

    // Una copia buena lo pone al día.
    assert!(
        with_profile(&env, &config, &[os("backup")])
            .status
            .success()
    );
    let out = stdout_of(&with_profile(&env, &config, &[os("last-backup")]));
    assert!(out.contains("within the limit"), "{out}");

    let output = Command::new(env!("CARGO_BIN_EXE_keepsake"))
        .arg("last-backup")
        .env_remove("KEEPSAKE_PROFILE")
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("needs --profile"));
}

fn without_password_file(env: &Env, args: &[&OsStr]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_keepsake"))
        .arg("--repo")
        .arg(&env.repo)
        .args(&env.extra)
        .args(args)
        .env_remove("KEEPSAKE_REPOSITORY")
        .env_remove("KEEPSAKE_PASSWORD_FILE")
        .env_remove("KEEPSAKE_PASSWORD_COMMAND")
        .env_remove("KEEPSAKE_KEYRING")
        .env_remove("KEEPSAKE_PROFILE")
        .env_remove("KEEPSAKE_CONFIG")
        .env("KEEPSAKE_CACHE_DIR", &env.cache)
        .output()
        .unwrap()
}

#[test]
fn the_passphrase_can_come_from_a_command() {
    let env = Env::new();
    env.ok(&[os("init")]);
    let command = format!("cat {}", env.password.display());
    let output = without_password_file(
        &env,
        &[os("--password-command"), os(&command), os("snapshots")],
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    // Una orden que falla para antes de tocar nada y dice cuál era.
    let output = without_password_file(
        &env,
        &[os("--password-command"), os("false"), os("snapshots")],
    );
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("password command `false` failed"),
        "{stderr}"
    );

    // Dos fuentes a la vez es un error, no una elección en silencio.
    let output = env.keepsake(&[os("--password-command"), os(&command), os("snapshots")]);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("one way only"), "{stderr}");
}

#[test]
#[ignore = "needs an S3 server: scripts/s3-test.sh"]
fn s3_credentials_can_come_from_a_private_file_instead_of_the_environment() {
    let env = Env::on_s3();
    let credentials = env.root.join("s3.credentials");
    private_file(
        &credentials,
        &format!(
            "# test server\nexport AWS_ACCESS_KEY_ID={}\nAWS_SECRET_ACCESS_KEY=\"{}\"\n",
            std::env::var("AWS_ACCESS_KEY_ID").unwrap(),
            std::env::var("AWS_SECRET_ACCESS_KEY").unwrap()
        ),
    );
    let run = |file: &Path, args: &[&OsStr]| {
        Command::new(env!("CARGO_BIN_EXE_keepsake"))
            .arg("--repo")
            .arg(&env.repo)
            .arg("--password-file")
            .arg(&env.password)
            .arg("--s3-credentials-file")
            .arg(file)
            .arg("--retries")
            .arg("0")
            .args(args)
            .env_remove("AWS_ACCESS_KEY_ID")
            .env_remove("AWS_SECRET_ACCESS_KEY")
            .env_remove("KEEPSAKE_REPOSITORY")
            .env_remove("KEEPSAKE_PASSWORD_FILE")
            .env("KEEPSAKE_CACHE_DIR", &env.cache)
            .output()
            .unwrap()
    };
    let src = env.root.join("src");
    fs::create_dir(&src).unwrap();
    fs::write(src.join("note.txt"), b"credentials from a file").unwrap();
    for args in [&[os("init")][..], &[os("backup"), src.as_os_str()][..]] {
        let output = run(&credentials, args);
        assert!(
            output.status.success(),
            "keepsake {args:?} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    // Un fichero que otros pueden leer se rechaza, y unas credenciales malas no entran.
    fs::set_permissions(&credentials, Permissions::from_mode(0o644)).unwrap();
    let output = run(&credentials, &[os("snapshots")]);
    assert!(String::from_utf8_lossy(&output.stderr).contains("chmod 600"));
    let wrong = env.root.join("wrong.credentials");
    private_file(
        &wrong,
        "AWS_ACCESS_KEY_ID=keepsake-nobody\nAWS_SECRET_ACCESS_KEY=not-the-secret\n",
    );
    let output = run(&wrong, &[os("snapshots")]);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stderr.contains("not-the-secret"), "{stderr}");
}

/// `keepsake schedule` con una carpeta de casa y de configuración falsas: nunca toca los
/// temporizadores de quien lanza las pruebas.
fn schedule(env: &Env, config: &Path, args: &[&OsStr], path: Option<&OsStr>) -> Output {
    let home = env.root.join("home");
    fs::create_dir_all(&home).unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_keepsake"));
    command
        .arg("--config")
        .arg(config)
        .arg("--profile")
        .arg("daily")
        .arg("schedule")
        .args(args)
        .env_remove("KEEPSAKE_REPOSITORY")
        .env_remove("KEEPSAKE_PASSWORD_FILE")
        .env_remove("KEEPSAKE_PROFILE")
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", home.join(".config"));
    if let Some(path) = path {
        command.env("PATH", path);
    }
    command.output().unwrap()
}

fn scheduled_profile(env: &Env, extra: &str) -> PathBuf {
    let src = env.root.join("src");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("notes.txt"), b"notes").unwrap();
    let config = env.root.join("config.toml");
    fs::write(
        &config,
        format!(
            "[profiles.daily]\n\
             repository = {:?}\n\
             password-file = {:?}\n\
             cache-dir = {:?}\n\
             [profiles.daily.backup]\n\
             paths = [{:?}]\n\
             [profiles.daily.forget]\n\
             keep-last = 1\n\
             {extra}",
            env.repo.to_str().unwrap(),
            env.password.to_str().unwrap(),
            env.cache.to_str().unwrap(),
            src.to_str().unwrap(),
        ),
    )
    .unwrap();
    config
}

fn stdout_of(output: &Output) -> String {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout.clone()).unwrap()
}

/// Los `ExecStart=` de una unidad, partidos en palabras (las rutas de las pruebas no llevan
/// espacios, así que no hay comillas).
fn exec_starts(unit: &str) -> Vec<Vec<String>> {
    unit.lines()
        .filter_map(|line| line.strip_prefix("ExecStart="))
        .map(|line| line.split(' ').map(str::to_owned).collect())
        .collect()
}

#[test]
fn schedule_writes_units_whose_commands_back_up_and_maintain() {
    let env = Env::new();
    env.ok(&[os("init")]);
    let config = scheduled_profile(
        &env,
        "[profiles.daily.schedule]\nbackup = \"daily 02:30\"\nmaintenance = \"weekly sun 04:00\"\n\
         [profiles.daily.notify]\ncommand = \"true\"\nstale-after = \"2d\"\n\
         [profiles.daily.drill]\nsample = 5\n",
    );
    let dir = env.root.join("units");
    let args = [os("--system"), os("systemd"), os("--dir"), dir.as_os_str()];
    let first = stdout_of(&schedule(&env, &config, &args, None));
    assert!(first.contains("wrote"), "{first}");
    assert!(first.contains("backup: daily at 02:30"), "{first}");
    assert!(
        first.contains("maintenance: weekly on Sun at 04:00"),
        "{first}"
    );
    assert!(first.contains("watch: hourly at :15"), "{first}");
    let again = stdout_of(&schedule(&env, &config, &args, None));
    assert_eq!(again.matches("unchanged").count(), 6, "{again}");
    assert!(!again.contains("wrote"), "{again}");

    let backup = fs::read_to_string(dir.join("keepsake-daily-backup.service")).unwrap();
    let maintenance = fs::read_to_string(dir.join("keepsake-daily-maintenance.service")).unwrap();
    let timer = fs::read_to_string(dir.join("keepsake-daily-maintenance.timer")).unwrap();
    assert!(timer.contains("OnCalendar=Sun *-*-* 04:00:00"), "{timer}");

    let watch = fs::read_to_string(dir.join("keepsake-daily-watch.service")).unwrap();

    // Lo que lanzaría systemd, lanzado a mano: una copia, después forget, prune, check y el
    // simulacro, y la vigilancia, que ve la copia recién hecha.
    let mut commands = exec_starts(&backup);
    commands.extend(exec_starts(&maintenance));
    commands.extend(exec_starts(&watch));
    assert_eq!(commands.len(), 6, "{backup}{maintenance}{watch}");
    assert_eq!(
        exec_starts(&maintenance)
            .iter()
            .map(|words| words[5..].join(" "))
            .collect::<Vec<_>>(),
        ["forget --apply", "prune", "check", "drill"]
    );
    for words in commands {
        let output = Command::new(&words[0])
            .args(&words[1..])
            .env_remove("KEEPSAKE_REPOSITORY")
            .env_remove("KEEPSAKE_PASSWORD_FILE")
            .env_remove("KEEPSAKE_CACHE_DIR")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{words:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let snapshots = env.ok(&[os("snapshots")]);
    assert_eq!(snapshots.matches("src").count(), 1, "{snapshots}");

    // systemd los entiende: ni errores ni avisos sobre estos ficheros.
    #[cfg(target_os = "linux")]
    {
        let files: Vec<PathBuf> = fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        match Command::new("systemd-analyze")
            .arg("verify")
            .args(&files)
            .output()
        {
            Ok(output) => {
                let stderr = String::from_utf8_lossy(&output.stderr);
                assert!(output.status.success(), "{stderr}");
                assert!(
                    !stderr.contains(dir.to_str().unwrap()) && !stderr.contains("keepsake-daily"),
                    "{stderr}"
                );
            }
            Err(error) => eprintln!("systemd-analyze not available ({error}), not verified"),
        }
    }

    // Otro fichero con el mismo nombre que no escribió keepsake no se pisa.
    fs::write(dir.join("keepsake-daily-backup.timer"), "[Timer]\n").unwrap();
    let output = schedule(&env, &config, &args, None);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("did not write it"));
    assert_eq!(
        fs::read_to_string(dir.join("keepsake-daily-backup.timer")).unwrap(),
        "[Timer]\n"
    );
}

#[test]
fn launchd_agents_are_printed_and_lint_clean() {
    let env = Env::new();
    let config = scheduled_profile(
        &env,
        "[profiles.daily.schedule]\nbackup = [\"hourly :10\", \"daily 12:00\"]\n\
         maintenance = \"monthly 1 05:00\"\n\
         [profiles.daily.notify]\ncommand = \"true\"\nstale-after = \"36h\"\n",
    );
    let printed = stdout_of(&schedule(
        &env,
        &config,
        &[os("--system"), os("launchd"), os("--print")],
        None,
    ));
    assert!(
        printed.contains("# keepsake.daily.backup.plist\n"),
        "{printed}"
    );
    assert!(printed.contains("<string>/bin/sh</string>"), "{printed}");
    assert!(printed.contains(&format!(
        "<string>{}</string>",
        fs::canonicalize(&config).unwrap().display()
    )));
    // --print no escribe nada, ni la carpeta del registro.
    assert!(!env.root.join("home").join("Library").exists());

    let dir = env.root.join("agents");
    stdout_of(&schedule(
        &env,
        &config,
        &[os("--system"), os("launchd"), os("--dir"), dir.as_os_str()],
        None,
    ));
    #[cfg(target_os = "macos")]
    for name in [
        "keepsake.daily.backup.plist",
        "keepsake.daily.maintenance.plist",
        "keepsake.daily.watch.plist",
    ] {
        let output = Command::new("plutil")
            .arg("-lint")
            .arg(dir.join(name))
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );
    }
    let agent = fs::read_to_string(dir.join("keepsake.daily.backup.plist")).unwrap();
    assert!(agent.starts_with("<?xml"), "{agent}");
    assert_eq!(agent.matches("<dict>").count(), 4, "{agent}");
    let watch = fs::read_to_string(dir.join("keepsake.daily.watch.plist")).unwrap();
    assert!(watch.contains("<string>last-backup</string>"), "{watch}");
    assert!(watch.contains("<key>RunAtLoad</key>"), "{watch}");
}

#[test]
fn schedule_refuses_a_profile_that_would_wait_for_a_passphrase() {
    let env = Env::new();
    let config = scheduled_profile(&env, "[profiles.daily.schedule]\nbackup = \"daily\"\n");
    let text = fs::read_to_string(&config).unwrap();
    let without_password: String = text
        .lines()
        .filter(|line| !line.starts_with("password-file"))
        .map(|line| format!("{line}\n"))
        .collect();
    fs::write(&config, without_password).unwrap();
    let dir = env.root.join("units");
    let output = schedule(&env, &config, &[os("--dir"), dir.as_os_str()], None);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("password-file"), "{stderr}");
    assert!(!dir.exists());

    let output = Command::new(env!("CARGO_BIN_EXE_keepsake"))
        .arg("schedule")
        .env_remove("KEEPSAKE_PROFILE")
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("needs --profile"));
}

#[test]
fn schedule_enable_starts_the_timers_with_the_system_tool() {
    let env = Env::new();
    let config = scheduled_profile(
        &env,
        "[profiles.daily.schedule]\nbackup = \"daily 02:30\"\nmaintenance = \"weekly\"\n",
    );
    // Un systemctl o launchctl falso que solo apunta con qué se le llamó.
    let tool = if cfg!(target_os = "macos") {
        "launchctl"
    } else {
        "systemctl"
    };
    let bin = env.root.join("bin");
    fs::create_dir_all(&bin).unwrap();
    let calls = env.root.join("calls");
    fs::write(
        bin.join(tool),
        format!("#!/bin/sh\necho \"$@\" >> {}\n", calls.display()),
    )
    .unwrap();
    fs::set_permissions(bin.join(tool), Permissions::from_mode(0o755)).unwrap();
    let mut path = OsString::from(&bin);
    path.push(":");
    path.push(std::env::var_os("PATH").unwrap_or_default());

    let out = stdout_of(&schedule(&env, &config, &[os("--enable")], Some(&path)));
    assert!(out.contains("started"), "{out}");
    let calls = fs::read_to_string(calls).unwrap();
    let home = env.root.join("home");
    if cfg!(target_os = "macos") {
        let agents = home.join("Library").join("LaunchAgents");
        assert!(agents.join("keepsake.daily.backup.plist").exists());
        assert!(
            calls.contains(&format!(
                "{}",
                agents.join("keepsake.daily.maintenance.plist").display()
            )),
            "{calls}"
        );
        assert!(calls.contains("bootstrap gui/"), "{calls}");
    } else {
        let units = home.join(".config").join("systemd").join("user");
        assert!(units.join("keepsake-daily-backup.service").exists());
        assert_eq!(
            calls,
            "--user daemon-reload\n--user enable --now keepsake-daily-backup.timer \
             keepsake-daily-maintenance.timer\n"
        );
    }
}

/// Escribe en el fichero sin cambiar su tamaño y le devuelve la fecha que tenía: lo que una
/// copia incremental no vería, y el simulacro sí.
fn overwrite_keeping_stamp(path: &Path, content: &[u8]) {
    let before = fs::metadata(path).unwrap();
    assert_eq!(before.len(), content.len() as u64);
    fs::write(path, content).unwrap();
    File::options()
        .write(true)
        .open(path)
        .unwrap()
        .set_modified(before.modified().unwrap())
        .unwrap();
}

#[test]
fn drill_compares_a_sample_with_the_disk_and_fails_on_a_mismatch() {
    let env = Env::new();
    let src = env.root.join("src");
    fs::create_dir_all(src.join("nested")).unwrap();
    fs::write(src.join("big.bin"), generated(300_000, 3)).unwrap();
    fs::write(src.join("nested/notes.txt"), b"some notes").unwrap();
    fs::write(src.join("gone.txt"), b"soon removed").unwrap();
    fs::write(src.join("empty"), b"").unwrap();
    env.ok(&[os("init")]);
    env.ok(&[os("backup"), src.as_os_str()]);

    let out = env.ok(&[os("drill"), os("--sample"), os("100%")]);
    assert!(
        out.contains("restored 3 of 3 files in memory") && out.contains("3 identical"),
        "{out}"
    );
    assert!(out.ends_with("no errors found\n"), "{out}");
    let out = env.ok(&[os("drill"), os("--sample=1")]);
    assert!(out.contains("restored 1 of 3 files"), "{out}");

    // Lo cambiado o borrado desde la copia se restaura, pero no es un fallo.
    fs::remove_file(src.join("gone.txt")).unwrap();
    let out = env.ok(&[os("drill"), os("--sample=100%")]);
    assert!(out.contains("gone.txt is no longer on disk"), "{out}");
    assert!(out.contains("1 gone from disk"), "{out}");

    // Mismo tamaño y fecha, otro contenido: fallo con la ruta y el byte.
    overwrite_keeping_stamp(&src.join("nested/notes.txt"), b"some NOTES");
    let output = env.keepsake(&[os("drill"), os("--sample=100%")]);
    assert_eq!(output.status.code(), Some(1));
    let out = String::from_utf8_lossy(&output.stdout);
    assert!(
        out.contains("error: ")
            && out.contains("nested/notes.txt differs from the backup from byte 5"),
        "{out}"
    );
    assert!(out.contains("1 file failed the drill"), "{out}");

    // Una instantánea de otro equipo solo se restaura en memoria.
    let output = env.keepsake(&[
        os("drill"),
        os("latest"),
        os("--host"),
        os("another-machine"),
        os("--sample=100%"),
    ]);
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("not compared with this disk"));
    assert!(String::from_utf8_lossy(&output.stdout).contains("3 not compared"));
    // Sin instantánea dada, la última de ese equipo, que no hay.
    let output = env.keepsake(&[os("drill"), os("--host"), os("another-machine")]);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("no snapshot of host"));

    let output = env.keepsake(&[os("drill"), os("--sample=0")]);
    assert!(!output.status.success());
    let output = env.keepsake(&[os("drill"), os("--sample=many")]);
    assert!(!output.status.success());
}

#[test]
fn a_failed_drill_with_a_profile_runs_the_notify_command() {
    let env = Env::new();
    let (config, notices) = notifying_profile(&env, "[profiles.daily.drill]\nsample = \"100%\"\n");
    assert!(with_profile(&env, &config, &[os("init")]).status.success());
    assert!(
        with_profile(&env, &config, &[os("backup")])
            .status
            .success()
    );
    let out = stdout_of(&with_profile(&env, &config, &[os("drill")]));
    assert!(out.contains("restored 1 of 1 file"), "{out}");
    assert!(notices_of(&notices).is_empty());

    overwrite_keeping_stamp(&env.root.join("src").join("notes.txt"), b"NOTES");
    let output = with_profile(&env, &config, &[os("drill")]);
    assert_eq!(output.status.code(), Some(1));
    let seen = notices_of(&notices);
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert!(seen[0].starts_with("failure|daily|drill|"), "{seen:?}");
}
