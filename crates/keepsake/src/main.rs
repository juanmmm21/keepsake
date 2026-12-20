mod format;
mod passphrase;

use std::ffi::OsString;
use std::io::Write;
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand};
use ks_core::{ChunkerParams, KdfParams, NodeKind, Passphrase, Timestamp};
use ks_repo::{BackupOptions, Exclusions, LocalBackend, Repository};

/// Encrypted, deduplicated backups to a local folder, SFTP or S3-compatible storage.
#[derive(Debug, Parser)]
#[command(name = "keepsake", version, about)]
struct Cli {
    /// Repository location (a local folder).
    #[arg(short, long, env = "KEEPSAKE_REPOSITORY", global = true)]
    repo: Option<PathBuf>,

    /// File holding the passphrase, readable only by its owner. Without it, keepsake asks on
    /// the terminal. The passphrase itself is never accepted as an argument.
    #[arg(long, env = "KEEPSAKE_PASSWORD_FILE", global = true)]
    password_file: Option<PathBuf>,

    /// Folder for the local cache (indexes and what each file looked like in the last backup).
    /// Defaults to $XDG_CACHE_HOME/keepsake or ~/.cache/keepsake (~/Library/Caches/keepsake on
    /// macOS).
    #[arg(long, env = "KEEPSAKE_CACHE_DIR", global = true)]
    cache_dir: Option<PathBuf>,

    /// Work without the local cache: every index is downloaded and every file is read.
    /// Takes precedence over --cache-dir and KEEPSAKE_CACHE_DIR.
    #[arg(long, global = true)]
    no_cache: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Create a new, empty repository.
    Init,
    /// Back up files and folders into a new snapshot.
    Backup {
        /// Files or folders to back up.
        #[arg(required = true)]
        paths: Vec<PathBuf>,
        /// Tag for the snapshot (can be repeated).
        #[arg(long = "tag")]
        tags: Vec<String>,
        /// Host name stored in the snapshot (defaults to this machine's).
        #[arg(long)]
        host: Option<String>,
        /// Threads that read, chunk, compress and encrypt files (defaults to one per CPU core).
        #[arg(long, env = "KEEPSAKE_THREADS")]
        threads: Option<NonZeroUsize>,
        #[command(flatten)]
        exclude: ExcludeArgs,
    },
    /// List the snapshots in the repository.
    Snapshots,
    /// List the contents of a snapshot.
    Ls {
        /// Snapshot id (or a unique prefix of it), or `latest`.
        snapshot: String,
    },
    /// Restore a snapshot into a new or empty folder.
    Restore {
        /// Snapshot id (or a unique prefix of it), or `latest`.
        snapshot: String,
        /// Folder to restore into; it must not exist or be empty.
        #[arg(long)]
        target: PathBuf,
    },
}

/// What to leave out of a backup. The paths given on the command line are never excluded: the
/// rules apply to what is inside them.
#[derive(Debug, clap::Args)]
struct ExcludeArgs {
    /// Leave out what matches this pattern, with .gitignore syntax against the absolute path:
    /// `*.tmp` in any folder, `/home/alice/tmp` only there, `build/` only folders, `!` brings
    /// something back (can be repeated).
    #[arg(short = 'e', long = "exclude", value_name = "PATTERN")]
    patterns: Vec<String>,
    /// Read exclude patterns from a file, one per line; blank lines and lines starting with `#`
    /// are ignored (can be repeated).
    #[arg(long = "exclude-file", value_name = "FILE")]
    files: Vec<PathBuf>,
    /// Leave out the contents of folders holding a valid CACHEDIR.TAG (the folder and its tag
    /// are kept).
    #[arg(long)]
    exclude_caches: bool,
    /// Leave out the contents of folders holding a file with this name, such as `.nobackup`
    /// (the folder and that file are kept; can be repeated).
    #[arg(long = "exclude-if-present", value_name = "NAME")]
    markers: Vec<OsString>,
    /// Stay on the file system of each path given: other mount points are kept as empty
    /// folders.
    #[arg(short = 'x', long)]
    one_file_system: bool,
}

impl ExcludeArgs {
    fn exclusions(&self) -> Result<Exclusions, String> {
        let mut builder = Exclusions::builder();
        for pattern in &self.patterns {
            builder
                .pattern(pattern)
                .map_err(|error| error.to_string())?;
        }
        for file in &self.files {
            builder
                .pattern_file(file)
                .map_err(|error| error.to_string())?;
        }
        for marker in &self.markers {
            builder.marker(marker).map_err(|error| error.to_string())?;
        }
        builder
            .exclude_caches(self.exclude_caches)
            .one_file_system(self.one_file_system)
            .build()
            .map_err(|error| error.to_string())
    }
}

/// Salida cuando la copia terminó pero se saltó algo (mismo criterio que restic).
const EXIT_PARTIAL: u8 = 3;

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => code,
        Err(message) => {
            eprintln!("keepsake: {message}");
            ExitCode::FAILURE
        }
    }
}

fn now() -> Result<Timestamp, String> {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "the system clock is set before 1970".to_owned())?;
    Ok(Timestamp {
        sec: i64::try_from(elapsed.as_secs())
            .map_err(|_| "the system clock is out of range".to_owned())?,
        nsec: elapsed.subsec_nanos(),
    })
}

fn passphrase(cli: &Cli, confirm: bool) -> Result<Passphrase, String> {
    match &cli.password_file {
        Some(path) => passphrase::from_file(path),
        None => passphrase::prompt(confirm),
    }
}

fn backend(cli: &Cli) -> Result<Box<LocalBackend>, String> {
    cli.repo
        .as_ref()
        .map(|path| Box::new(LocalBackend::new(path)))
        .ok_or_else(|| "no repository given: use --repo or KEEPSAKE_REPOSITORY".to_owned())
}

fn default_cache_root() -> Option<PathBuf> {
    let home = || {
        std::env::var_os("HOME")
            .filter(|home| !home.is_empty())
            .map(PathBuf::from)
    };
    let base = if cfg!(target_os = "macos") {
        home()?.join("Library/Caches")
    } else {
        match std::env::var_os("XDG_CACHE_HOME").filter(|dir| !dir.is_empty()) {
            Some(dir) => PathBuf::from(dir),
            None => home()?.join(".cache"),
        }
    };
    Some(base.join("keepsake"))
}

fn cache_root(cli: &Cli) -> Option<PathBuf> {
    if cli.no_cache {
        return None;
    }
    let root = cli.cache_dir.clone().or_else(default_cache_root);
    if root.is_none() {
        eprintln!("note: no HOME to place the cache in, working without it (see --cache-dir)");
    }
    root
}

fn print_cache_warnings(repo: &mut Repository) {
    for warning in repo.take_cache_warnings() {
        eprintln!("note: cache: {warning}");
    }
}

fn open(cli: &Cli) -> Result<Repository, String> {
    let backend = backend(cli)?;
    let passphrase = passphrase(cli, false)?;
    let mut repo = Repository::open_with_cache(backend, &passphrase, cache_root(cli).as_deref())
        .map_err(|error| error.to_string())?;
    print_cache_warnings(&mut repo);
    Ok(repo)
}

fn run(cli: Cli) -> Result<ExitCode, String> {
    let mut out = std::io::stdout().lock();
    let print_error = |error: std::io::Error| format!("cannot write the output: {error}");
    match &cli.command {
        Command::Init => {
            let backend = backend(&cli)?;
            let passphrase = passphrase(&cli, true)?;
            let now = u64::try_from(now()?.sec).unwrap_or(0);
            let repo = Repository::init(
                backend,
                &passphrase,
                KdfParams::default(),
                ChunkerParams::default(),
                now,
            )
            .map_err(|error| error.to_string())?;
            writeln!(
                out,
                "created repository {} at {}",
                repo.config().id,
                repo.location()
            )
            .map_err(print_error)?;
            writeln!(
                out,
                "keep the passphrase safe: without it the backups cannot be read by anyone, you included"
            )
            .map_err(print_error)?;
        }
        Command::Backup {
            paths,
            tags,
            host,
            threads,
            exclude,
        } => {
            // Las reglas se comprueban antes de pedir la frase: un patrón mal escrito no debería
            // costar teclearla para nada.
            let exclusions = exclude.exclusions()?;
            let mut repo = open(&cli)?;
            let hostname = match host {
                Some(host) => host.clone(),
                None => gethostname::gethostname().to_string_lossy().into_owned(),
            };
            let options = BackupOptions {
                hostname,
                tags: tags.clone(),
                time: now()?,
                threads: *threads,
                exclusions,
                progress: None,
            };
            let summary =
                ks_repo::backup(&mut repo, paths, options).map_err(|error| error.to_string())?;
            print_cache_warnings(&mut repo);
            for warning in &summary.warnings {
                eprintln!("warning: {warning}");
            }
            let snapshot = summary.snapshot.map(|id| id.to_hex()).unwrap_or_default();
            writeln!(
                out,
                "snapshot {} saved: {} files ({} unchanged), {} folders, {} links, {} excluded, {} read, {} new ({} stored in {} packs)",
                &snapshot[..snapshot.len().min(8)],
                summary.files,
                summary.cached_files,
                summary.dirs,
                summary.symlinks,
                summary.excluded,
                format::bytes(summary.bytes_read),
                format::bytes(summary.written.new_plain_bytes),
                format::bytes(summary.written.stored_bytes),
                summary.written.packs,
            )
            .map_err(print_error)?;
            if !summary.warnings.is_empty() {
                return Ok(ExitCode::from(EXIT_PARTIAL));
            }
        }
        Command::Snapshots => {
            let repo = open(&cli)?;
            for (id, snapshot) in repo.snapshots().map_err(|error| error.to_string())? {
                let paths: Vec<String> = snapshot
                    .paths
                    .iter()
                    .map(|path| String::from_utf8_lossy(path).into_owned())
                    .collect();
                let tags = if snapshot.tags.is_empty() {
                    String::new()
                } else {
                    format!("  [{}]", snapshot.tags.join(", "))
                };
                writeln!(
                    out,
                    "{}  {}  {}  {}{tags}",
                    &id.to_hex()[..8],
                    format::utc(snapshot.time.sec),
                    snapshot.hostname,
                    paths.join(" ")
                )
                .map_err(print_error)?;
            }
        }
        Command::Ls { snapshot } => {
            let repo = open(&cli)?;
            let (_, snapshot) = repo
                .find_snapshot(snapshot)
                .map_err(|error| error.to_string())?;
            let mut lines = Vec::new();
            ks_repo::walk(&repo, &snapshot.tree, &mut |path, node| {
                let path = String::from_utf8_lossy(path);
                lines.push(match &node.kind {
                    NodeKind::Dir { .. } => format!("{path}/"),
                    NodeKind::File { size, .. } => format!("{path}  {}", format::bytes(*size)),
                    NodeKind::Symlink { target } => {
                        format!("{path} -> {}", String::from_utf8_lossy(target))
                    }
                });
            })
            .map_err(|error| error.to_string())?;
            for line in lines {
                writeln!(out, "{line}").map_err(print_error)?;
            }
        }
        Command::Restore { snapshot, target } => {
            let repo = open(&cli)?;
            let (id, snapshot) = repo
                .find_snapshot(snapshot)
                .map_err(|error| error.to_string())?;
            let summary =
                ks_repo::restore(&repo, &snapshot, target).map_err(|error| error.to_string())?;
            writeln!(
                out,
                "restored snapshot {} into {}: {} files, {} folders, {} links, {}",
                &id.to_hex()[..8],
                target.display(),
                summary.files,
                summary.dirs,
                summary.symlinks,
                format::bytes(summary.bytes_written)
            )
            .map_err(print_error)?;
            if summary.ownership_skipped > 0 {
                eprintln!(
                    "note: owner not restored on {} entries (only root can change it)",
                    summary.ownership_skipped
                );
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}
