mod awake;
mod config;
mod format;
mod key;
mod keyring;
mod live;
mod notify;
mod passphrase;
mod schedule;
mod secrets;

use std::ffi::OsString;
use std::io::{IsTerminal, Write};
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand};
use ks_core::{ChunkerParams, KdfParams, NodeKind, Passphrase, Snapshot, Timestamp};
use ks_repo::{
    Backend, BackupOptions, BackupProgress, BackupSummary, CheckOptions, CheckReport, DiffChange,
    DiffReport, DrillOptions, DrillOutcome, DrillReport, DrillSample, EntryKind, Exclusions,
    GroupBy, GroupKey, GroupPlan, IndexProblem, LocalBackend, LockKind, PruneOptions, PruneReport,
    Rate, ReadData, RepairOptions, RepairReport, RepoError, RepoLock, Repository, RestoreAction,
    RestoreFilter, RestoreOptions, RestorePlan, RetentionPolicy, RetryEvent, RetryPolicy,
    RetryingBackend, S3Backend, S3Config, S3Credentials, SftpBackend, SftpConfig, ThrottledBackend,
};

/// Encrypted, deduplicated backups to a local folder, SFTP or S3-compatible storage.
#[derive(Debug, Parser)]
#[command(name = "keepsake", version, about)]
struct Cli {
    /// Take the settings not given on the command line from this profile of the configuration
    /// file. Command-line options and environment variables take precedence over the profile;
    /// exclusions from both apply.
    #[arg(short = 'p', long, env = "KEEPSAKE_PROFILE", global = true)]
    profile: Option<String>,

    /// Configuration file with the profiles. Defaults to $XDG_CONFIG_HOME/keepsake/config.toml
    /// or ~/.config/keepsake/config.toml.
    #[arg(long, env = "KEEPSAKE_CONFIG", global = true)]
    config: Option<PathBuf>,

    /// Repository location: a local folder; an SFTP server as
    /// sftp://user@backup.example.com[:port]/path or sftp:user@backup.example.com:path; or an
    /// S3-compatible bucket as s3:https://backup.example.com/example-bucket[/prefix]. S3
    /// credentials come from --s3-credentials-file, then the keyring (with --keyring), then the
    /// standard AWS environment (AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, AWS_PROFILE...).
    #[arg(short, long, env = "KEEPSAKE_REPOSITORY", global = true)]
    repo: Option<OsString>,

    /// Signing region for S3. Defaults to AWS_REGION or AWS_DEFAULT_REGION, then us-east-1.
    #[arg(long, env = "KEEPSAKE_S3_REGION", global = true)]
    s3_region: Option<String>,

    /// Address the bucket as https://bucket.endpoint/ instead of https://endpoint/bucket/.
    /// Path style, the default, is the one every S3-compatible service understands.
    #[arg(long, env = "KEEPSAKE_S3_VIRTUAL_HOST", global = true)]
    s3_virtual_host: bool,

    /// SSH private key for SFTP, without a passphrase. Without it, keepsake uses the SSH agent,
    /// then ~/.ssh/id_ed25519, id_ecdsa and id_rsa. Keys with a passphrase go in the agent.
    #[arg(long, env = "KEEPSAKE_SFTP_KEY", global = true)]
    sftp_key: Option<PathBuf>,

    /// known_hosts file with the SFTP server's key. Defaults to ~/.ssh/known_hosts and
    /// /etc/ssh/ssh_known_hosts. Unknown or changed server keys are always refused.
    #[arg(long, env = "KEEPSAKE_SFTP_KNOWN_HOSTS", global = true)]
    sftp_known_hosts: Option<PathBuf>,

    /// How many times to retry an SFTP or S3 operation that failed for a passing reason (network
    /// down, timeout, server busy), waiting 1, 2, 4... seconds in between. 0 disables retries.
    /// Defaults to 5.
    #[arg(long, env = "KEEPSAKE_RETRIES", global = true)]
    retries: Option<u32>,

    /// Upload limit in KiB/s, shared by every thread. 0 or unset means no limit.
    #[arg(
        long,
        env = "KEEPSAKE_LIMIT_UPLOAD",
        value_name = "KIB_PER_SECOND",
        global = true
    )]
    limit_upload: Option<u64>,

    /// Download limit in KiB/s, shared by every thread. 0 or unset means no limit.
    #[arg(
        long,
        env = "KEEPSAKE_LIMIT_DOWNLOAD",
        value_name = "KIB_PER_SECOND",
        global = true
    )]
    limit_download: Option<u64>,

    /// File holding the passphrase, readable only by its owner. Without it (or
    /// --password-command, or a passphrase stored for --keyring), keepsake asks on the
    /// terminal. The passphrase itself is never accepted as an argument.
    #[arg(long, env = "KEEPSAKE_PASSWORD_FILE", global = true)]
    password_file: Option<PathBuf>,

    /// Program that prints the passphrase on its output, such as "pass show keepsake". It runs
    /// without a shell: its words are split on spaces (in the configuration file, a list keeps
    /// spaces inside an argument).
    #[arg(
        long,
        env = "KEEPSAKE_PASSWORD_COMMAND",
        value_name = "COMMAND",
        value_parser = passphrase::CommandLine::parse,
        global = true
    )]
    password_command: Option<passphrase::CommandLine>,

    /// Take the passphrase and the S3 credentials stored for this repository in the system
    /// keyring (Secret Service on Linux, the Keychain on macOS), where `keepsake keyring store`
    /// puts them. A passphrase file or command still comes first.
    #[arg(long, env = "KEEPSAKE_KEYRING", global = true)]
    keyring: bool,

    /// File holding the S3 credentials, readable only by its owner: lines
    /// AWS_ACCESS_KEY_ID=... and AWS_SECRET_ACCESS_KEY=... (and AWS_SESSION_TOKEN=... if
    /// needed). Takes precedence over the keyring and the AWS environment.
    #[arg(long, env = "KEEPSAKE_S3_CREDENTIALS_FILE", global = true)]
    s3_credentials_file: Option<PathBuf>,

    /// Folder for the local cache (indexes and what each file looked like in the last backup).
    /// Defaults to $XDG_CACHE_HOME/keepsake or ~/.cache/keepsake (~/Library/Caches/keepsake on
    /// macOS).
    #[arg(long, env = "KEEPSAKE_CACHE_DIR", global = true)]
    cache_dir: Option<PathBuf>,

    /// Work without the local cache: every index is downloaded and every file is read.
    /// Takes precedence over --cache-dir and KEEPSAKE_CACHE_DIR.
    #[arg(long, global = true)]
    no_cache: bool,

    /// Keep macOS from sleeping until this command ends. On battery with the lid closed macOS
    /// sleeps anyway. Does nothing on other systems.
    #[arg(long, global = true)]
    keep_awake: bool,

    #[command(subcommand)]
    command: Command,

    /// Lo que el perfil dice de los avisos; lo rellena `Config::apply`.
    #[arg(skip)]
    watch: Option<notify::ProfileWatch>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Create a new, empty repository.
    Init,
    /// Back up files and folders into a new snapshot.
    Backup {
        /// Files or folders to back up (or the profile's `paths`).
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
        /// Print the summary as one JSON object on stdout, for scripts. No live progress.
        #[arg(long)]
        json: bool,
    },
    /// List the snapshots in the repository.
    Snapshots,
    /// List the contents of a snapshot.
    Ls {
        /// Snapshot id (or a unique prefix of it), or `latest`.
        snapshot: String,
    },
    /// Restore a snapshot, or part of it, into a folder. Nothing already there is touched unless
    /// --overwrite is given: folders already in place are reused, and anything else in the way
    /// stops the restore before a single file is written.
    ///
    /// Files keep their full path from the snapshot under the target: /home/alice/a.txt
    /// restored into /tmp/r lands at /tmp/r/home/alice/a.txt (use --target / to put files back
    /// where they were, with --overwrite).
    Restore {
        /// Snapshot id (or a unique prefix of it), or `latest`.
        snapshot: String,
        /// Folder to restore into. It is created if it does not exist.
        #[arg(long)]
        target: PathBuf,
        /// Only restore what matches this pattern (gitignore syntax, on the path in the
        /// snapshot, such as `/home/alice/docs` or `*.pdf`; can be repeated). A matching folder
        /// brings all its contents; the folders leading to it are created without the snapshot's
        /// permissions and times.
        #[arg(long = "include", value_name = "PATTERN")]
        include: Vec<String>,
        /// Leave out what matches this pattern (same syntax as --include; can be repeated).
        #[arg(long = "exclude", value_name = "PATTERN")]
        exclude: Vec<String>,
        /// Replace files and links already in the target. Each one is written next to it and
        /// renamed over it, so it is never left half written; files already identical are not
        /// rewritten, only given the snapshot's permissions and time. Folders are never replaced.
        #[arg(long)]
        overwrite: bool,
        /// Only list what would be written (+ new, ~ replaced, = already identical) and what is
        /// in the way (!), without writing anything.
        #[arg(long)]
        dry_run: bool,
        /// Do not lock the repository, for one that cannot be written to (a read-only copy).
        /// A prune running at the same time could then remove data this restore needs.
        #[arg(long)]
        no_lock: bool,
    },
    /// Show what changed between two snapshots: + added, - removed, M modified contents, U
    /// only permissions, owner or time, T another type (a file that became a folder...). Folders
    /// end in /. Only trees are read, never file data, and branches that did not change are not
    /// even opened, so comparing two backups of a large folder is quick.
    ///
    /// The bytes added and removed are file sizes: a modified file counts its old size as
    /// removed and its new size as added, whatever part of it changed.
    Diff {
        /// The older snapshot: id (or a unique prefix of it), or `latest`.
        old: String,
        /// The newer snapshot: id (or a unique prefix of it), or `latest`.
        new: String,
        /// Do not lock the repository, for one that cannot be written to (a read-only copy).
        /// A prune running at the same time could then make trees look missing.
        #[arg(long)]
        no_lock: bool,
    },
    /// Remove snapshots according to a retention policy. Only shows what it would do unless
    /// --apply is given. Removing a snapshot does not free space: its data stays until a prune.
    ///
    /// Snapshots are grouped (by default by host and paths) and, within each group from newest to
    /// oldest, each --keep-hourly/daily/weekly/monthly/yearly rule keeps the newest snapshot of
    /// each hour, day, week... until its count runs out, counted in the local time zone (set TZ to
    /// change it). The newest snapshot of each group always stays.
    Forget {
        #[command(flatten)]
        policy: PolicyArgs,
        /// Only consider snapshots of this host (can be repeated). Others are left alone.
        #[arg(long = "host", value_name = "HOST")]
        hosts: Vec<String>,
        /// Only consider snapshots with this tag (can be repeated: any of them). Others are left
        /// alone.
        #[arg(long = "tag", value_name = "TAG")]
        tags: Vec<String>,
        /// What snapshots must share to be counted together: a comma-separated list of host,
        /// paths and tags, or `none` to count them all as one group. Defaults to host,paths.
        #[arg(long, value_name = "FIELDS", value_parser = parse_group_by)]
        group_by: Option<GroupBy>,
        /// Remove the snapshots. Without it, nothing is removed.
        #[arg(long)]
        apply: bool,
    },
    /// Free the space of data that no snapshot uses any more, without ever breaking one.
    ///
    /// It works in two passes. Each run first deletes what an earlier run marked at least
    /// --margin ago, after checking again that no snapshot has started using it, and then marks
    /// what is unused now: packs with no data in use, packs left behind by interrupted backups,
    /// and packs with more than --max-unused percent unused, whose data in use is first copied
    /// to new packs. Marked data can still be read but new backups never reuse it. Running prune
    /// regularly (after forget, for instance) gives the space back one margin later.
    Prune {
        /// Only show what would be deleted and marked.
        #[arg(long)]
        dry_run: bool,
        /// How long marked data waits before a later prune deletes it, such as 24h, 90m or 48h.
        /// A backup that was already running when the data was marked has this long to finish.
        /// Defaults to 24h.
        #[arg(long, value_name = "DURATION", value_parser = parse_margin)]
        margin: Option<std::time::Duration>,
        /// Repack packs with more than this percentage of unused space (0 to 100). Lower frees
        /// more space and downloads and uploads more data. Defaults to 25.
        #[arg(
            long,
            value_name = "PERCENT",
            value_parser = clap::value_parser!(u8).range(0..=100)
        )]
        max_unused: Option<u8>,
    },
    /// Check that every snapshot can be restored: indexes, snapshots and trees open, every
    /// pack they name is there with the right size, and every blob in use is indexed. Packs of
    /// file data are not downloaded unless --read-data is given. Exits with 1 if anything is damaged.
    Check {
        /// Also download packs, verify their hash and header and decrypt every blob in them. With
        /// a percentage (--read-data=10), only a random sample of that share of the packs, at
        /// least one: checking a part each time ends up covering them all.
        #[arg(
            long,
            value_name = "PERCENT",
            num_args = 0..=1,
            require_equals = true,
            default_missing_value = "100",
            value_parser = parse_percent
        )]
        read_data: Option<f64>,
        /// Do not lock the repository, for one that cannot be written to (a read-only copy).
        /// A prune running at the same time could then make data look missing.
        #[arg(long)]
        no_lock: bool,
    },
    /// Restore drill: restore a random sample of a snapshot's files in memory and compare them
    /// byte by byte with the files on disk. Nothing is written, to the disk or to the repository.
    ///
    /// Every chosen file is read back from the repository, decrypted and checked as a restore
    /// would. A file that changed on disk since the backup (other size or modification time) or
    /// that is gone is only restored, not compared, and is not an error. Errors are files that
    /// would not restore: missing or damaged data, or a file with the same size and time on disk
    /// but other contents. Exits with 1 if there is any.
    Drill {
        /// Snapshot id (or a unique prefix of it), or `latest`. Defaults to the newest snapshot
        /// of --host.
        snapshot: Option<String>,
        /// How many files to restore: a number of files (20) or a percentage of them ("5%").
        /// Empty files are left out. Defaults to 20.
        #[arg(long, value_name = "FILES|PERCENT%", value_parser = parse_sample)]
        sample: Option<DrillSample>,
        /// Host whose snapshots were taken on this machine, so their files can be compared with
        /// the disk (defaults to this machine's name, or the profile's backup host). Snapshots
        /// of other hosts are only restored in memory.
        #[arg(long)]
        host: Option<String>,
        /// Do not lock the repository, for one that cannot be written to (a read-only copy).
        /// A prune running at the same time could then make data look missing.
        #[arg(long)]
        no_lock: bool,
    },
    /// Manage the passphrases that open the repository, and export or import its key.
    Key {
        #[command(subcommand)]
        action: key::KeyCommand,
    },
    /// Keep the passphrase or the S3 credentials in the system keyring, for --keyring.
    Keyring {
        #[command(subcommand)]
        action: keyring::KeyringCommand,
    },
    /// Write the systemd timers or launchd agents that run a profile's backups at set times.
    ///
    /// The times come from the profile's `schedule` section: `backup = "daily 02:30"` and,
    /// optionally, `maintenance = "weekly sun 04:00"` (forget --apply, prune and check, one after
    /// the other, then drill if the profile has a `drill` section). Each can be a list; the forms are hourly [:MM], daily [HH:MM], weekly [DAY]
    /// [HH:MM] and monthly [1-28] [HH:MM], in local time. systemd catches up on a run missed while
    /// the machine was off; launchd only on one missed while it was asleep. systemd user timers
    /// only run while you are logged in, unless lingering is on (loginctl enable-linger).
    ///
    /// The files only run `keepsake --config FILE --profile NAME ...`, so everything else keeps
    /// coming from the profile. The passphrase must come from the profile too, with nobody at the
    /// terminal: a password-file, a password-command or keyring = true. On Linux the Secret
    /// Service keyring is only open while you are logged in with it unlocked; for backups at any
    /// time, use a password file. Files keepsake did not write are never replaced, and nothing
    /// starts unless --enable is given. With stale-after in the profile's `notify` section, a
    /// third job runs `last-backup` every hour.
    Schedule(schedule::ScheduleArgs),
    /// Show when the profile last made a good backup on this machine, and warn if it is too long
    /// ago.
    ///
    /// Every backup of the profile's paths that finishes (even skipping unreadable files) is
    /// recorded in the cache folder, without opening the repository. With `stale-after = "3d"` in
    /// the profile's `notify` section, this runs the notify command once a day while no good
    /// backup is newer than that, and exits with 1. `keepsake schedule` runs it every hour when
    /// stale-after is set.
    ///
    /// The notify section also makes backup, forget, prune and check with the profile run the
    /// command when they fail. The command runs without a shell and gets what happened in
    /// KEEPSAKE_EVENT (failure, partial or stale), KEEPSAKE_PROFILE, KEEPSAKE_COMMAND,
    /// KEEPSAKE_MESSAGE, KEEPSAKE_LAST_BACKUP (UTC, empty if none) and KEEPSAKE_HOST.
    LastBackup,
    /// Fix the repository after damage that `check` reports.
    Repair {
        #[command(subcommand)]
        what: RepairCommand,
    },
    /// Remove abandoned locks: not refreshed for 30 minutes, or left by a process of this
    /// machine that no longer runs. Abandoned locks are also removed by any command that locks.
    Unlock {
        /// Remove every lock, including live ones and unreadable ones. Only when nothing else is
        /// using the repository.
        #[arg(long)]
        all: bool,
    },
}

#[derive(Debug, Subcommand)]
enum RepairCommand {
    /// Rebuild the indexes from the packs in the repository. Healthy indexes are kept; every
    /// pack that none of them names is indexed again, from an old index that still opens or
    /// from the pack's header (its end only, the data is not downloaded). Unreadable indexes,
    /// and indexes naming packs that are gone, are removed only after the new ones are written.
    /// A pack whose header cannot be read is left in place and reported. Exits with 1 then.
    Index {
        /// Only show what would be written and removed.
        #[arg(long)]
        dry_run: bool,
        /// Read the header of every pack and replace every index, healthy ones too.
        #[arg(long)]
        read_all_packs: bool,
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
    /// On macOS, leave out files and folders that are only in the cloud (iCloud Drive with
    /// "Optimize Mac Storage", and other file providers) instead of downloading them or failing
    /// to read them. Does nothing on Linux.
    #[arg(long)]
    exclude_cloud_only: bool,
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
            .exclude_cloud_only(self.exclude_cloud_only)
            .build()
            .map_err(|error| error.to_string())
    }
}

/// Qué instantáneas guardar en `forget`.
#[derive(Debug, clap::Args)]
struct PolicyArgs {
    /// Keep the N newest snapshots.
    #[arg(long, value_name = "N")]
    keep_last: Option<u32>,
    /// Keep the newest snapshot of each of the last N hours that have one.
    #[arg(long, value_name = "N")]
    keep_hourly: Option<u32>,
    /// Keep the newest snapshot of each of the last N days that have one.
    #[arg(long, value_name = "N")]
    keep_daily: Option<u32>,
    /// Keep the newest snapshot of each of the last N weeks (ISO, Monday to Sunday) that have
    /// one.
    #[arg(long, value_name = "N")]
    keep_weekly: Option<u32>,
    /// Keep the newest snapshot of each of the last N months that have one.
    #[arg(long, value_name = "N")]
    keep_monthly: Option<u32>,
    /// Keep the newest snapshot of each of the last N years that have one.
    #[arg(long, value_name = "N")]
    keep_yearly: Option<u32>,
    /// Keep every snapshot with this tag (can be repeated).
    #[arg(long, value_name = "TAG")]
    keep_tag: Vec<String>,
}

impl PolicyArgs {
    /// Sin ninguna regla dada: entonces vale la del perfil.
    fn is_unset(&self) -> bool {
        [
            self.keep_last,
            self.keep_hourly,
            self.keep_daily,
            self.keep_weekly,
            self.keep_monthly,
            self.keep_yearly,
        ]
        .iter()
        .all(Option::is_none)
            && self.keep_tag.is_empty()
    }

    fn policy(&self) -> RetentionPolicy {
        RetentionPolicy {
            last: self.keep_last.unwrap_or(0),
            hourly: self.keep_hourly.unwrap_or(0),
            daily: self.keep_daily.unwrap_or(0),
            weekly: self.keep_weekly.unwrap_or(0),
            monthly: self.keep_monthly.unwrap_or(0),
            yearly: self.keep_yearly.unwrap_or(0),
            tags: self.keep_tag.clone(),
        }
    }
}

fn parse_group_by(text: &str) -> Result<GroupBy, String> {
    let mut group_by = GroupBy {
        host: false,
        paths: false,
        tags: false,
    };
    if text == "none" {
        return Ok(group_by);
    }
    for field in text.split(',').map(str::trim) {
        match field {
            "host" => group_by.host = true,
            "paths" => group_by.paths = true,
            "tags" => group_by.tags = true,
            other => {
                return Err(format!(
                    "unknown field {other:?}: use host, paths and tags separated by commas, or none"
                ));
            }
        }
    }
    Ok(group_by)
}

fn group_title(key: &GroupKey) -> String {
    let mut parts = Vec::new();
    if let Some(host) = &key.hostname {
        parts.push(format!("host {host}"));
    }
    if let Some(paths) = &key.paths {
        let paths: Vec<_> = paths
            .iter()
            .map(|path| String::from_utf8_lossy(path))
            .collect();
        parts.push(format!("paths {}", paths.join(" ")));
    }
    if let Some(tags) = &key.tags {
        parts.push(if tags.is_empty() {
            "no tags".to_owned()
        } else {
            format!("tags {}", tags.join(", "))
        });
    }
    if parts.is_empty() {
        "all snapshots".to_owned()
    } else {
        parts.join(", ")
    }
}

/// La fecha en la zona en la que se cuentan los periodos, para que se entienda por qué se queda.
fn local_time(time: Timestamp, zone: &jiff::tz::TimeZone) -> String {
    match jiff::Timestamp::new(time.sec, 0) {
        Ok(instant) => instant
            .to_zoned_datetime(zone.clone())
            .strftime("%Y-%m-%d %H:%M:%S %:z")
            .to_string(),
        Err(_) => format!("{}s since 1970", time.sec),
    }
}

fn forget_text(plan: &[GroupPlan], zone: &jiff::tz::TimeZone) -> Vec<String> {
    let mut lines = Vec::new();
    for group in plan {
        lines.push(format!("{}:", group_title(&group.key)));
        for verdict in &group.verdicts {
            let reasons: Vec<String> = verdict.reasons.iter().map(ToString::to_string).collect();
            let tags = if verdict.snapshot.tags.is_empty() {
                String::new()
            } else {
                format!("  [{}]", verdict.snapshot.tags.join(", "))
            };
            lines.push(
                format!(
                    "  {}  {}  {}{tags}  {}",
                    if verdict.keep() { "keep  " } else { "remove" },
                    &verdict.id.to_hex()[..8],
                    local_time(verdict.snapshot.time, zone),
                    reasons.join(", ")
                )
                .trim_end()
                .to_owned(),
            );
        }
    }
    lines
}

/// `24h`, `90m`, `1h 30m` o ISO 8601 (`PT24H`); nunca negativo. Sin días: `jiff` no los
/// admite en una duración fija, y `48h` se entiende igual.
fn parse_margin(text: &str) -> Result<std::time::Duration, String> {
    let parsed: jiff::SignedDuration = text
        .parse()
        .map_err(|error| format!("{text:?} is not a duration such as 24h or 90m: {error}"))?;
    std::time::Duration::try_from(parsed).map_err(|_| format!("{text:?} is negative"))
}

/// Un porcentaje mayor que 0 y como mucho 100 (`10`, `2.5` o `10%`), como fracción de 0 a 1.
fn parse_percent(text: &str) -> Result<f64, String> {
    let number = text.strip_suffix('%').unwrap_or(text).trim();
    let percent: f64 = number
        .parse()
        .map_err(|_| format!("{text:?} is not a percentage such as 10 or 2.5"))?;
    if !(percent > 0.0 && percent <= 100.0) {
        return Err(format!("{text:?} must be above 0 and at most 100"));
    }
    Ok(percent / 100.0)
}

/// `20` son ficheros; `5%`, un porcentaje de ellos.
fn parse_sample(text: &str) -> Result<DrillSample, String> {
    if text.trim_end().ends_with('%') {
        return parse_percent(text).map(DrillSample::Share);
    }
    match text.trim().parse::<u64>() {
        Ok(0) => Err("the sample needs at least one file".to_owned()),
        Ok(files) => Ok(DrillSample::Files(files)),
        Err(_) => Err(format!(
            "{text:?} is not a number of files (20) or a percentage (\"5%\")"
        )),
    }
}

fn drill_text(id: &ks_core::ObjectId, snapshot: &Snapshot, report: &DrillReport) -> Vec<String> {
    let mut lines = Vec::new();
    for file in &report.files {
        let path = String::from_utf8_lossy(&file.path);
        let line = match &file.outcome {
            DrillOutcome::Identical => continue,
            DrillOutcome::Changed => {
                format!("note: {path} changed on disk since the backup, restored but not compared")
            }
            DrillOutcome::Missing => {
                format!("note: {path} is no longer on disk, restored but not compared")
            }
            DrillOutcome::NotCompared { reason } => {
                format!("note: {path} restored but not compared: {reason}")
            }
            DrillOutcome::Differs { offset } => format!(
                "error: {path} differs from the backup from byte {offset}, with the same size and \
                 modification time on disk"
            ),
            DrillOutcome::Unrestorable { error } => {
                format!("error: {path} cannot be restored: {error}")
            }
        };
        lines.push(line);
    }
    let mut kinds = vec![format!(
        "{} identical",
        report.count(|outcome| *outcome == DrillOutcome::Identical)
    )];
    for (count, label) in [
        (
            report.count(|outcome| *outcome == DrillOutcome::Changed),
            "changed since the backup",
        ),
        (
            report.count(|outcome| *outcome == DrillOutcome::Missing),
            "gone from disk",
        ),
        (
            report.count(|outcome| matches!(outcome, DrillOutcome::NotCompared { .. })),
            "not compared",
        ),
        (report.failures(), "failed"),
    ] {
        if count > 0 {
            kinds.push(format!("{count} {label}"));
        }
    }
    lines.push(format!(
        "drilled snapshot {} of {} from {}: restored {} of {} in memory ({}): {}",
        &id.to_hex()[..8],
        snapshot.hostname,
        format::utc(snapshot.time.sec),
        report.files.len(),
        format::count(report.candidates, "file"),
        format::bytes(report.bytes_restored),
        kinds.join(", ")
    ));
    let failures = report.failures() as u64;
    lines.push(if failures == 0 {
        "no errors found".to_owned()
    } else {
        format!("{} failed the drill", format::count(failures, "file"))
    });
    lines
}

fn diff_text(
    old: (&ks_core::ObjectId, &Snapshot),
    new: (&ks_core::ObjectId, &Snapshot),
    report: &DiffReport,
) -> Vec<String> {
    let mut lines: Vec<String> = report
        .entries
        .iter()
        .map(|entry| {
            let mark = match entry.change {
                DiffChange::Added => '+',
                DiffChange::Removed => '-',
                DiffChange::Modified => 'M',
                DiffChange::Metadata => 'U',
                DiffChange::TypeChanged => 'T',
            };
            let slash = if entry.dir { "/" } else { "" };
            format!("{mark} {}{slash}", String::from_utf8_lossy(&entry.path))
        })
        .collect();
    let describe = |(id, snapshot): (&ks_core::ObjectId, &Snapshot)| {
        format!(
            "{} ({} from {})",
            &id.to_hex()[..8],
            snapshot.hostname,
            format::utc(snapshot.time.sec)
        )
    };
    lines.push(format!(
        "from snapshot {} to {}:",
        describe(old),
        describe(new)
    ));
    if report.is_empty() {
        lines.push("no differences".to_owned());
        return lines;
    }
    let mut kinds = Vec::new();
    for (change, label) in [
        (DiffChange::Added, "added"),
        (DiffChange::Removed, "removed"),
        (DiffChange::Modified, "modified"),
        (DiffChange::Metadata, "metadata only"),
        (DiffChange::TypeChanged, "type changed"),
    ] {
        let count = report.count(change);
        if count > 0 {
            kinds.push(format!("{count} {label}"));
        }
    }
    lines.push(format!(
        "{}; {} of files added or changed, {} removed or replaced",
        kinds.join(", "),
        format::bytes(report.added_bytes),
        format::bytes(report.removed_bytes)
    ));
    lines
}

/// `restore` ya con el repositorio abierto y bloqueado, para soltar el bloqueo pase lo que pase.
fn restore_command(
    repo: &Repository,
    query: &str,
    target: &std::path::Path,
    options: &RestoreOptions,
    dry_run: bool,
    monitor: Option<&ks_repo::LockMonitor>,
    out: &mut impl Write,
) -> Result<ExitCode, String> {
    let print_error = |error: std::io::Error| format!("cannot write the output: {error}");
    let (id, snapshot) = repo
        .find_snapshot(query)
        .map_err(|error| error.to_string())?;
    let short = &id.to_hex()[..8];
    if dry_run {
        let plan = ks_repo::plan_restore(repo, &snapshot, target, options)
            .map_err(|error| error.to_string())?;
        for line in restore_plan_text(short, &plan) {
            writeln!(out, "{line}").map_err(print_error)?;
        }
        return Ok(if plan.conflicts().is_empty() {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        });
    }
    let summary = ks_repo::restore_with(repo, &snapshot, target, monitor, options)
        .map_err(|error| error.to_string())?;
    let mut line = format!(
        "restored snapshot {short} into {}: {} files, {} folders, {} links, {}",
        target.display(),
        summary.files,
        summary.dirs,
        summary.symlinks,
        format::bytes(summary.bytes_written)
    );
    if summary.replaced > 0 {
        line.push_str(&format!(", {} replaced", summary.replaced));
    }
    if summary.unchanged > 0 {
        line.push_str(&format!(", {} already identical", summary.unchanged));
    }
    writeln!(out, "{line}").map_err(print_error)?;
    if summary.ownership_skipped > 0 {
        eprintln!(
            "note: owner not restored on {} entries (only root can change it)",
            summary.ownership_skipped
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn restore_plan_text(short: &str, plan: &RestorePlan) -> Vec<String> {
    let mut lines = Vec::new();
    let (mut new, mut replaced, mut unchanged, mut bytes) = (0u64, 0u64, 0u64, 0u64);
    for entry in plan.entries() {
        let sign = match entry.action {
            // Una carpeta que ya está no se escribe: no hace falta listarla.
            RestoreAction::Merge => continue,
            RestoreAction::Create => {
                new += 1;
                '+'
            }
            RestoreAction::Replace => {
                replaced += 1;
                '~'
            }
            RestoreAction::Unchanged => {
                unchanged += 1;
                '='
            }
        };
        let path = entry.path.display();
        lines.push(match entry.kind {
            EntryKind::Dir => format!("{sign} {path}/"),
            EntryKind::Symlink => format!("{sign} {path} (link)"),
            EntryKind::File { size } => {
                if matches!(entry.action, RestoreAction::Create | RestoreAction::Replace) {
                    bytes += size;
                }
                format!("{sign} {path}  {}", format::bytes(size))
            }
        });
    }
    for conflict in plan.conflicts() {
        lines.push(format!("! {conflict}"));
    }
    lines.push(format!(
        "dry run of snapshot {short} into {}: would write {new} new and replace {replaced} \
         entries ({}), {unchanged} already identical, {} in the way",
        plan.target().display(),
        format::bytes(bytes),
        plan.conflicts().len()
    ));
    if !plan.conflicts().is_empty() {
        lines.push(
            "nothing would be restored while something is in the way: restore into another \
             folder, or use --overwrite to replace files and links (folders are never replaced)"
                .to_owned(),
        );
    }
    lines
}

fn check_text(report: &CheckReport) -> Vec<String> {
    let mut lines: Vec<String> = report
        .findings
        .iter()
        .map(|finding| {
            let label = if finding.is_error() { "error" } else { "note" };
            format!("{label}: {finding}")
        })
        .collect();
    lines.push(format!(
        "checked {}, {}, {} and {} in {} ({})",
        format::count(report.snapshots, "snapshot"),
        format::count(report.trees, "tree"),
        format::count(report.data_blobs, "data blob"),
        match report.indexes {
            1 => "1 index".to_owned(),
            n => format!("{n} indexes"),
        },
        format::count(report.packs, "pack"),
        if report.packs_read > 0 {
            format!(
                "{} read, {}",
                format::count(report.packs_read, "pack"),
                format::bytes(report.bytes_read)
            )
        } else {
            "no data read".to_owned()
        }
    ));
    if report.pending_deletions > 0 {
        lines.push(format!(
            "{} marked by {} wait for a later prune",
            format::count(report.marked_packs, "pack"),
            format::count(report.pending_deletions, "pending deletion")
        ));
    }
    let errors = report.errors().count() as u64;
    lines.push(if errors == 0 {
        "no errors found".to_owned()
    } else {
        format!(
            "{} found: some snapshots may not restore completely",
            format::count(errors, "error")
        )
    });
    lines
}

fn repair_text(report: &RepairReport) -> Vec<String> {
    let (remove, write) = if report.dry_run {
        ("would remove", "would write")
    } else {
        ("removed", "wrote")
    };
    let mut lines = Vec::new();
    for removed in &report.removed_indexes {
        let why = match &removed.problem {
            IndexProblem::Unreadable(error) => format!("it cannot be read: {error}"),
            IndexProblem::MissingPacks(packs) => format!(
                "it names {} that the repository no longer has (the first, {})",
                format::count(packs.len() as u64, "pack"),
                packs.first().map(ToString::to_string).unwrap_or_default()
            ),
            IndexProblem::Replaced => "replaced, as asked".to_owned(),
        };
        lines.push(format!("{remove} index {}: {why}", removed.id));
    }
    for (pack, error) in &report.unreadable_packs {
        lines.push(format!(
            "warning: pack {pack} has no readable header: {error}"
        ));
    }
    lines.push(format!(
        "{} read, {} kept; {} in the repository",
        match report.indexes {
            1 => "1 index".to_owned(),
            n => format!("{n} indexes"),
        },
        report.kept_indexes,
        format::count(report.packs, "pack")
    ));
    if report.reindexed_packs > 0 {
        let indexes = if report.dry_run {
            report.planned_indexes
        } else {
            report.new_indexes.len() as u64
        };
        lines.push(format!(
            "{write} {} for {} and {} ({} read from pack headers)",
            match indexes {
                1 => "1 new index".to_owned(),
                n => format!("{n} new indexes"),
            },
            format::count(report.reindexed_packs, "pack"),
            format::count(report.reindexed_blobs, "blob"),
            report.headers_read
        ));
    }
    if report.is_clean() {
        lines.push("nothing to repair".to_owned());
    } else if !report.unreadable_packs.is_empty() {
        lines.push(format!(
            "{} left without an index: run `check --read-data` to see which snapshots lose data",
            format::count(report.unreadable_packs.len() as u64, "pack")
        ));
    }
    lines
}

fn prune_text(report: &PruneReport, zone: &jiff::tz::TimeZone) -> Vec<String> {
    let mut lines = Vec::new();
    let (deleted, marked, freed) = if report.dry_run {
        ("would delete", "would mark", "would be freed")
    } else {
        ("deleted", "marked", "freed")
    };
    let swept = &report.swept;
    if swept.deletions > 0 {
        lines.push(format!(
            "{deleted} {} and {} from {}: about {} {freed}",
            format::count(swept.packs_deleted, "pack"),
            match swept.indexes_deleted {
                1 => "1 index".to_owned(),
                n => format!("{n} indexes"),
            },
            format::count(swept.deletions, "earlier prune"),
            format::bytes(swept.bytes_freed)
        ));
    }
    if swept.packs_in_use_again > 0 {
        lines.push(format!(
            "kept {} marked earlier: snapshots made since then use them",
            format::count(swept.packs_in_use_again, "pack")
        ));
    }
    let mark = &report.marked;
    lines.push(format!(
        "checked {} using {} in {}",
        format::count(mark.snapshots, "snapshot"),
        format::count(mark.live_blobs, "blob"),
        format::count(mark.packs, "pack")
    ));
    let mut parts = Vec::new();
    if mark.unused_packs > 0 {
        parts.push(format!(
            "{} unused",
            format::count(mark.unused_packs, "pack")
        ));
    }
    if mark.orphan_packs > 0 {
        parts.push(format!(
            "{} left by interrupted backups",
            format::count(mark.orphan_packs, "pack")
        ));
    }
    if mark.repacked_packs > 0 {
        let copied = if report.dry_run {
            format!("{} to copy", format::bytes(mark.repacked_bytes))
        } else {
            format!(
                "{} copied into {}",
                format::bytes(mark.repacked_bytes),
                format::count(mark.new_packs, "new pack")
            )
        };
        parts.push(format!(
            "{} repacked ({} in use, {copied})",
            format::count(mark.repacked_packs, "pack"),
            format::count(mark.repacked_blobs, "blob")
        ));
    }
    if parts.is_empty() {
        lines.push("nothing new to mark".to_owned());
    } else {
        lines.push(format!(
            "{marked} {}: about {} to free",
            parts.join(", "),
            format::bytes(mark.bytes_to_free)
        ));
    }
    for waiting in &report.waiting {
        lines.push(format!(
            "pending deletion {} ({}) can be deleted by a prune from {}",
            &waiting.id.to_hex()[..8],
            format::count(waiting.packs, "pack"),
            local_time(waiting.due, zone)
        ));
    }
    if report.dry_run {
        lines.push("dry run: nothing deleted, marked or written".to_owned());
    }
    lines
}

const DEFAULT_RETRIES: u32 = 5;
const DEFAULT_MARGIN: std::time::Duration = std::time::Duration::from_secs(24 * 3600);
const DEFAULT_MAX_UNUSED: u8 = 25;

/// Salida cuando la copia terminó pero se saltó algo (mismo criterio que restic).
const EXIT_PARTIAL: u8 = 3;

fn main() -> ExitCode {
    let mut cli = Cli::parse();
    if let Err(message) = apply_profile(&mut cli) {
        eprintln!("keepsake: {message}");
        return ExitCode::FAILURE;
    }
    let watched = watched_command(&cli.command);
    let watch = cli.watch.clone();
    let root = state_root(&cli);
    // Vive hasta el final de `main`: el aviso de un fallo también sale con el equipo despierto.
    let _awake = cli.keep_awake.then(awake::Awake::start).flatten();
    let outcome = run(cli);
    if let Err(message) = &outcome {
        eprintln!("keepsake: {message}");
    }
    if let (Some(command), Some(watch)) = (watched, watch) {
        after_watched(command, &watch, root.as_deref(), &outcome);
    }
    outcome.unwrap_or(ExitCode::FAILURE)
}

/// Las órdenes que avisan al fallar: las que lanza un servicio programado.
fn watched_command(command: &Command) -> Option<&'static str> {
    match command {
        Command::Backup { .. } => Some("backup"),
        Command::Forget { .. } => Some("forget"),
        Command::Prune { .. } => Some("prune"),
        Command::Check { .. } => Some("check"),
        Command::Drill { .. } => Some("drill"),
        _ => None,
    }
}

/// Dónde se apunta la última copia buena de cada perfil: en la carpeta de la caché, también con
/// `--no-cache` (eso deja fuera la caché del repositorio, no este apunte).
fn state_root(cli: &Cli) -> Option<PathBuf> {
    cli.cache_dir.clone().or_else(default_cache_root)
}

/// Apunta la copia buena y lanza el aviso si la orden falló. Nada de esto cambia la salida: la
/// copia ya terminó como terminó, y un aviso que falla solo se cuenta.
fn after_watched(
    command: &str,
    watch: &notify::ProfileWatch,
    root: Option<&std::path::Path>,
    outcome: &Result<ExitCode, String>,
) {
    let (event, message) = match outcome {
        Ok(code) if *code == ExitCode::SUCCESS => (None, String::new()),
        Ok(code) if *code == ExitCode::from(EXIT_PARTIAL) => (
            Some(notify::Event::Partial),
            "the backup finished but skipped some files; see its warnings".to_owned(),
        ),
        Ok(_) => (
            Some(notify::Event::Failure),
            format!("keepsake {command} found problems; see its output"),
        ),
        Err(message) => (Some(notify::Event::Failure), message.clone()),
    };
    let path = root.map(|root| notify::state_path(root, &watch.profile));
    let finished = event.is_none() || event == Some(notify::Event::Partial);
    if command == "backup" && finished && watch.backup_of_profile_paths {
        let recorded = match (&path, now()) {
            (Some(path), Ok(now)) => notify::record_backup(path, now.sec),
            (None, _) => Err("no HOME or --cache-dir to keep it in".to_owned()),
            (_, Err(error)) => Err(error),
        };
        if let Err(error) = recorded {
            eprintln!("note: cannot record the time of this backup for last-backup: {error}");
        }
    }
    let (Some(event), Some(settings)) = (event, &watch.settings) else {
        return;
    };
    let last_backup = path
        .as_deref()
        .and_then(|path| notify::load(path).ok().flatten())
        .and_then(|state| state.last_backup);
    let notice = notify::Notice {
        event,
        profile: &watch.profile,
        command,
        message: &message,
        last_backup,
        host: &this_host(),
    };
    if let Err(error) = notify::send(&settings.command, &notice) {
        eprintln!("warning: {error}");
    }
}

/// `keepsake --profile NOMBRE last-backup`: true si va atrasado.
fn last_backup(cli: &Cli, out: &mut impl Write) -> Result<bool, String> {
    let print_error = |error: std::io::Error| format!("cannot write the output: {error}");
    let watch = cli.watch.as_ref().ok_or_else(|| {
        "last-backup needs --profile: backups are recorded per profile".to_owned()
    })?;
    let name = &watch.profile;
    let root = state_root(cli).ok_or_else(|| {
        "no HOME to find the cache folder in: give it with --cache-dir".to_owned()
    })?;
    let path = notify::state_path(&root, name);
    let now = now()?.sec;
    let mut state = notify::load(&path)?.unwrap_or_default();
    if state.reference().is_none() {
        // A partir de ahora se cuenta el plazo: sin copias apuntadas, avisar ya sería avisar de
        // algo que nunca se ha visto.
        state.watching_since = Some(now);
        notify::save(&path, &state)?;
    }
    let stale_after = watch
        .settings
        .as_ref()
        .and_then(|settings| settings.stale_after);
    let verdict = notify::judge(&state, stale_after, now);
    let zone = jiff::tz::TimeZone::system();
    let when = |seconds: i64| {
        local_time(
            Timestamp {
                sec: seconds,
                nsec: 0,
            },
            &zone,
        )
    };
    let age = notify::age(verdict.age.unwrap_or(0));
    match (state.last_backup, state.watching_since) {
        (Some(last), _) => writeln!(
            out,
            "last good backup of profile {name}: {} ({age} ago)",
            when(last)
        ),
        (None, Some(since)) => writeln!(
            out,
            "no good backup of profile {name} recorded on this machine since {} ({age} ago)",
            when(since)
        ),
        (None, None) => Ok(()),
    }
    .map_err(print_error)?;
    let Some(limit) = stale_after else {
        writeln!(
            out,
            "no stale-after in [profiles.{name}.notify], so nothing to compare it with"
        )
        .map_err(print_error)?;
        return Ok(false);
    };
    let limit_text = notify::age(i64::try_from(limit.as_secs()).unwrap_or(i64::MAX));
    if !verdict.overdue {
        writeln!(out, "within the limit of {limit_text}").map_err(print_error)?;
        return Ok(false);
    }
    writeln!(out, "overdue: the limit is {limit_text}").map_err(print_error)?;
    if verdict.notify {
        let message = match state.last_backup {
            Some(_) => format!("no good backup of profile {name} for {age} (limit {limit_text})"),
            None => {
                format!("no good backup of profile {name} recorded in {age} (limit {limit_text})")
            }
        };
        let settings = watch
            .settings
            .as_ref()
            .ok_or_else(|| "the notify section was not loaded".to_owned())?;
        let notice = notify::Notice {
            event: notify::Event::Stale,
            profile: name,
            command: "last-backup",
            message: &message,
            last_backup: state.last_backup,
            host: &this_host(),
        };
        // Solo se apunta el aviso si salió: si no, se vuelve a intentar en la siguiente pasada.
        notify::send(&settings.command, &notice)?;
        state.last_stale_notice = Some(now);
        notify::save(&path, &state)?;
        writeln!(out, "notified").map_err(print_error)?;
    }
    Ok(true)
}

fn home() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .filter(|home| !home.is_empty())
        .map(PathBuf::from)
}

/// Solo se lee el fichero si se pide un perfil: sin él, keepsake funciona igual que siempre y
/// un fichero roto no estorba a quien no lo usa.
fn apply_profile(cli: &mut Cli) -> Result<(), String> {
    let Some(name) = cli.profile.clone() else {
        return match &cli.config {
            Some(path) => Err(format!(
                "--config {} needs --profile to say which of its profiles to use",
                path.display()
            )),
            None => Ok(()),
        };
    };
    let home = home();
    let path = match &cli.config {
        Some(path) => path.clone(),
        None => config::default_path(home.as_deref()).ok_or_else(|| {
            "no HOME to find the configuration file in: give it with --config".to_owned()
        })?,
    };
    let mut config = config::Config::load(&path)?;
    // `schedule` escribe en el servicio el fichero que se usó de verdad.
    cli.config = Some(path);
    let profile = config.take_profile(&name)?;
    config.apply(&name, profile, cli, home.as_deref())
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

/// La frase dada a propósito, de un fichero o de una orden; `None` si no se dio ninguna.
fn given_passphrase(cli: &Cli) -> Result<Option<Passphrase>, String> {
    match (&cli.password_file, &cli.password_command) {
        (Some(_), Some(_)) => Err(
            "give the passphrase in one way only: --password-file or --password-command \
             (password-file or password-command in the profile)"
                .to_owned(),
        ),
        (Some(path), None) => passphrase::from_file(path).map(Some),
        (None, Some(command)) => passphrase::from_command(command).map(Some),
        (None, None) => Ok(None),
    }
}

/// Fichero u orden; si no, el llavero (con `--keyring`); si no, la terminal. Al crear un
/// repositorio (`confirm`) no se mira el llavero: la frase todavía no puede estar guardada.
fn passphrase(cli: &Cli, confirm: bool) -> Result<Passphrase, String> {
    if let Some(passphrase) = given_passphrase(cli)? {
        return Ok(passphrase);
    }
    if cli.keyring && !confirm {
        let repository = keyring_name(cli)?;
        let stored =
            secrets::Keyring::native()?.get(secrets::SecretKind::Passphrase, &repository)?;
        if let Some(stored) = stored {
            return passphrase::from_bytes(&stored).ok_or_else(|| {
                format!("the passphrase stored in the system keyring for {repository} is empty")
            });
        }
        if !std::io::stdin().is_terminal() {
            return Err(format!(
                "no passphrase stored in the system keyring for {repository}: store it with \
                 `keepsake keyring store`"
            ));
        }
        eprintln!("note: no passphrase stored in the system keyring for {repository}");
    }
    passphrase::prompt("Repository passphrase", confirm)
}

/// Con qué nombre se guarda este repositorio en el llavero: la URL tal como la escribe
/// keepsake, o la ruta absoluta de una carpeta local (una relativa cambiaría con la carpeta
/// desde la que se llama).
fn keyring_name(cli: &Cli) -> Result<String, String> {
    let repo = repository(cli)?;
    match repo.to_str() {
        Some(url) if url.starts_with(ks_repo::s3::URL_SCHEME) => S3Config::from_url(url)
            .map(|config| config.url())
            .map_err(|error| error.to_string()),
        Some(url) if url.starts_with(ks_repo::sftp::URL_SCHEME) => Ok(url.to_owned()),
        _ => std::path::absolute(repo)
            .map(|path| path.to_string_lossy().into_owned())
            .map_err(|error| format!("cannot make {} absolute: {error}", repo.display())),
    }
}

fn repository(cli: &Cli) -> Result<&std::path::Path, String> {
    cli.repo
        .as_deref()
        .map(std::path::Path::new)
        .ok_or_else(|| "no repository given: use --repo or KEEPSAKE_REPOSITORY".to_owned())
}

/// Las credenciales de S3 dadas a propósito: el fichero y después el llavero. `None` deja que
/// salgan del entorno de AWS.
fn s3_credentials(cli: &Cli, config: &S3Config) -> Result<Option<S3Credentials>, String> {
    if let Some(path) = &cli.s3_credentials_file {
        return secrets::s3_credentials_from_file(path).map(Some);
    }
    if cli.keyring {
        let name = config.url();
        let stored = secrets::Keyring::native()?.get(secrets::SecretKind::S3Credentials, &name)?;
        if let Some(stored) = stored {
            return secrets::parse_s3_credentials(
                &stored,
                &format!("the S3 credentials stored in the system keyring for {name}"),
            )
            .map(Some);
        }
    }
    Ok(None)
}

/// La configuración de S3 de la URL con lo que dicen las opciones, salvo las credenciales.
fn s3_config(cli: &Cli, url: &str) -> Result<S3Config, String> {
    let mut config = S3Config::from_url(url).map_err(|error| error.to_string())?;
    config.region = cli.s3_region.clone();
    config.virtual_host_style = cli.s3_virtual_host;
    Ok(config)
}

fn retry_policy(cli: &Cli) -> RetryPolicy {
    let progress_line = std::io::stderr().is_terminal();
    RetryPolicy {
        retries: cli.retries.unwrap_or(DEFAULT_RETRIES),
        notify: Some(Arc::new(move |event: &RetryEvent<'_>| {
            // Borra antes la línea de progreso, que se vuelve a pintar debajo.
            let clear = if progress_line { live::CLEAR_LINE } else { "" };
            eprintln!(
                "{clear}note: {}; retrying in {} (attempt {} of {})",
                event.error,
                format::duration(event.delay),
                event.attempt + 1,
                event.attempts
            );
        })),
        ..RetryPolicy::default()
    }
}

fn backend(cli: &Cli) -> Result<Box<dyn Backend>, String> {
    let repo = cli
        .repo
        .as_ref()
        .ok_or_else(|| "no repository given: use --repo or KEEPSAKE_REPOSITORY".to_owned())?;
    let policy = retry_policy(cli);
    // Una carpeta local que empiece por «s3:» o «sftp:» se puede dar como ./s3:...
    let (store, remote): (Box<dyn Backend>, bool) = match repo.to_str() {
        Some(url) if url.starts_with(ks_repo::sftp::URL_SCHEME) => {
            let mut config = SftpConfig::from_url(url).map_err(|error| error.to_string())?;
            config.key = cli.sftp_key.clone();
            config.known_hosts = cli.sftp_known_hosts.clone();
            // Una copia programada al arrancar el equipo puede llegar antes que la red.
            let connected = policy
                .run(|_| SftpBackend::connect(&config))
                .map_err(|error| error.to_string())?;
            (Box::new(connected), true)
        }
        Some(url) if url.starts_with(ks_repo::s3::URL_SCHEME) => {
            let mut config = s3_config(cli, url)?;
            config.credentials = s3_credentials(cli, &config)?;
            (
                Box::new(S3Backend::new(&config).map_err(|error| error.to_string())?),
                true,
            )
        }
        _ => (Box::new(LocalBackend::new(repo)), false),
    };
    let kib = |limit: Option<u64>| Rate::new(limit.unwrap_or(0).saturating_mul(1024));
    let (upload, download) = (kib(cli.limit_upload), kib(cli.limit_download));
    let store: Box<dyn Backend> = if upload.is_some() || download.is_some() {
        Box::new(ThrottledBackend::new(store, upload, download))
    } else {
        store
    };
    // Los fallos de un disco local no se arreglan esperando: solo se reintenta en remoto.
    Ok(if remote && policy.retries > 0 {
        Box::new(RetryingBackend::new(store, policy))
    } else {
        store
    })
}

fn default_cache_root() -> Option<PathBuf> {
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
    for note in repo.take_notes() {
        eprintln!("note: {note}");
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

/// El nombre de verdad de este equipo, no el de `--host`: con él se reconocen los bloqueos de
/// procesos de aquí que ya no existen.
fn this_host() -> String {
    gethostname::gethostname().to_string_lossy().into_owned()
}

fn lock(repo: &Repository, kind: LockKind) -> Result<RepoLock, String> {
    let mut lock = repo.lock(kind, &this_host()).map_err(|error| match error {
        RepoError::Locked { .. } => format!(
            "{error}\nif none of them is running any more, they count as abandoned 30 minutes \
             after their last refresh; to remove them now: keepsake unlock --all"
        ),
        error => error.to_string(),
    })?;
    for note in lock.take_notes() {
        eprintln!("note: {note}");
    }
    Ok(lock)
}

/// Soltar el bloqueo al acabar bien no debería convertir el éxito en fallo: uno que se quede
/// atrás estorba hasta que cuenta como abandonado, pero no rompe nada.
fn release(lock: RepoLock) {
    if let Err(error) = lock.release() {
        eprintln!(
            "note: could not remove the lock ({error}); it counts as abandoned after 30 minutes"
        );
    }
}

fn short_id(id: Option<ks_core::ObjectId>) -> String {
    id.map(|id| id.to_hex()[..8].to_owned()).unwrap_or_default()
}

fn backup_text(summary: &BackupSummary, elapsed: std::time::Duration) -> String {
    let parent = match summary.parent {
        Some(_) => format!(", compared with {}", short_id(summary.parent)),
        None => ", no previous backup to compare with".to_owned(),
    };
    let files = summary.file_changes;
    let dirs = summary.dir_changes;
    let read_files = summary.files - summary.cached_files;
    let written = &summary.written;
    [
        format!("snapshot {} saved{parent}", short_id(summary.snapshot)),
        format!(
            "files:    {} new, {} changed, {} unchanged",
            files.new, files.changed, files.unchanged
        ),
        format!(
            "folders:  {} new, {} changed, {} unchanged",
            dirs.new, dirs.changed, dirs.unchanged
        ),
        format!(
            "other:    {}, {} excluded",
            format::count(summary.symlinks, "link"),
            summary.excluded
        ),
        format!(
            "read:     {} from {}, {} not read (unchanged since the last backup)",
            format::bytes(summary.bytes_read),
            format::count(read_files, "file"),
            format::count(summary.cached_files, "file")
        ),
        format!(
            "added:    {} of new data, {} stored in {}",
            format::bytes(written.new_plain_bytes),
            format::bytes(written.stored_bytes),
            format::count(written.packs, "pack")
        ),
        format!("took:     {}", format::duration(elapsed)),
    ]
    .join("\n")
}

fn backup_json(summary: &BackupSummary, elapsed: std::time::Duration) -> String {
    let changes = |changes: ks_repo::Changes, total: u64| {
        serde_json::json!({
            "total": total,
            "new": changes.new,
            "changed": changes.changed,
            "unchanged": changes.unchanged,
        })
    };
    let mut files = changes(summary.file_changes, summary.files);
    files["not_read"] = summary.cached_files.into();
    serde_json::json!({
        "snapshot": summary.snapshot.map(|id| id.to_hex()),
        "parent": summary.parent.map(|id| id.to_hex()),
        "files": files,
        "dirs": changes(summary.dir_changes, summary.dirs),
        "symlinks": summary.symlinks,
        "excluded": summary.excluded,
        "bytes_read": summary.bytes_read,
        "bytes_not_read": summary.bytes_cached,
        "data_added": summary.written.new_plain_bytes,
        "data_stored": summary.written.stored_bytes,
        "packs": summary.written.packs,
        "seconds": elapsed.as_secs_f64(),
        "warnings": summary.warnings,
        "notes": summary.notes,
    })
    .to_string()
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
            if cli.keyring {
                let name = keyring_name(&cli)?;
                secrets::Keyring::native()?.set(
                    secrets::SecretKind::Passphrase,
                    &name,
                    passphrase.as_bytes(),
                )?;
                writeln!(out, "stored the passphrase in the system keyring")
                    .map_err(print_error)?;
            }
        }
        Command::Backup {
            paths,
            tags,
            host,
            threads,
            exclude,
            json,
        } => {
            // Las reglas se comprueban antes de pedir la frase: un patrón mal escrito no debería
            // costar teclearla para nada.
            if paths.is_empty() {
                return Err(
                    "nothing to back up: give the paths, or a --profile with backup paths"
                        .to_owned(),
                );
            }
            let exclusions = exclude.exclusions()?;
            let mut repo = open(&cli)?;
            let held = lock(&repo, LockKind::Shared)?;
            let hostname = host.clone().unwrap_or_else(this_host);
            // El progreso solo se pinta si alguien lo ve: ni en un fichero de registro ni para
            // un script que lee el JSON.
            let progress = Arc::new(BackupProgress::new());
            let live = (!json && std::io::stderr().is_terminal())
                .then(|| live::Live::start(progress.clone()));
            let options = BackupOptions {
                hostname,
                tags: tags.clone(),
                time: now()?,
                threads: *threads,
                exclusions,
                progress: Some(progress),
                lock: Some(held.monitor()),
            };
            let started = Instant::now();
            let result = ks_repo::backup(&mut repo, paths, options);
            if let Some(live) = live {
                live.finish();
            }
            let summary = result.map_err(|error| error.to_string())?;
            let elapsed = started.elapsed();
            release(held);
            print_cache_warnings(&mut repo);
            for note in &summary.notes {
                eprintln!("note: {note}");
            }
            for warning in &summary.warnings {
                eprintln!("warning: {warning}");
            }
            let report = if *json {
                backup_json(&summary, elapsed)
            } else {
                backup_text(&summary, elapsed)
            };
            writeln!(out, "{report}").map_err(print_error)?;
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
        Command::Restore {
            snapshot,
            target,
            include,
            exclude,
            overwrite,
            dry_run,
            no_lock,
        } => {
            let options = RestoreOptions {
                filter: RestoreFilter::new(include, exclude).map_err(|error| error.to_string())?,
                overwrite: *overwrite,
            };
            let repo = open(&cli)?;
            let held = if *no_lock {
                None
            } else {
                Some(lock(&repo, LockKind::Shared)?)
            };
            let result = restore_command(
                &repo,
                snapshot,
                target,
                &options,
                *dry_run,
                held.as_ref().map(RepoLock::monitor).as_ref(),
                &mut out,
            );
            if let Some(held) = held {
                release(held);
            }
            return result;
        }
        Command::Forget {
            policy,
            hosts,
            tags,
            group_by,
            apply,
        } => {
            let policy = policy.policy();
            if policy.is_empty() {
                return Err(ks_repo::RetentionError::EmptyPolicy.to_string());
            }
            let repo = open(&cli)?;
            // Solo se bloquea si se va a borrar: mirar no estorba a nadie.
            let held = if *apply {
                Some(lock(&repo, LockKind::Exclusive)?)
            } else {
                None
            };
            let chosen: Vec<_> = repo
                .snapshots()
                .map_err(|error| error.to_string())?
                .into_iter()
                .filter(|(_, snapshot)| hosts.is_empty() || hosts.contains(&snapshot.hostname))
                .filter(|(_, snapshot)| {
                    tags.is_empty() || snapshot.tags.iter().any(|tag| tags.contains(tag))
                })
                .collect();
            let zone = jiff::tz::TimeZone::system();
            let plan =
                ks_repo::retention::plan(chosen, &policy, group_by.unwrap_or_default(), &zone)
                    .map_err(|error| error.to_string())?;
            for line in forget_text(&plan, &zone) {
                writeln!(out, "{line}").map_err(print_error)?;
            }
            let doomed: Vec<_> = plan
                .iter()
                .flat_map(|group| &group.verdicts)
                .filter(|verdict| !verdict.keep())
                .map(|verdict| verdict.id)
                .collect();
            let total: usize = plan.iter().map(|group| group.verdicts.len()).sum();
            let kept = format::count((total - doomed.len()) as u64, "snapshot");
            match held {
                None => {
                    let hint = if doomed.is_empty() {
                        ""
                    } else {
                        ", add --apply to remove them"
                    };
                    writeln!(
                        out,
                        "{kept} to keep, {} to remove (dry run, nothing removed{hint})",
                        doomed.len()
                    )
                    .map_err(print_error)?;
                }
                Some(held) => {
                    let mut removed = 0u64;
                    let result = repo.forget(&doomed, &held, &mut |_| removed += 1);
                    release(held);
                    result.map_err(|error| {
                        format!("{error} (after removing {removed} of {})", doomed.len())
                    })?;
                    writeln!(
                        out,
                        "{kept} kept, {} removed; their data stays in the repository until a prune",
                        format::count(removed, "snapshot")
                    )
                    .map_err(print_error)?;
                }
            }
        }
        Command::Prune {
            dry_run,
            margin,
            max_unused,
        } => {
            let mut repo = open(&cli)?;
            let held = if *dry_run {
                None
            } else {
                Some(lock(&repo, LockKind::Exclusive)?)
            };
            let options = PruneOptions {
                now: now()?,
                margin: margin.unwrap_or(DEFAULT_MARGIN),
                max_unused: f64::from(max_unused.unwrap_or(DEFAULT_MAX_UNUSED)) / 100.0,
                hostname: this_host(),
            };
            let result = repo.prune(held.as_ref(), &options);
            if let Some(held) = held {
                release(held);
            }
            let report = result.map_err(|error| error.to_string())?;
            print_cache_warnings(&mut repo);
            for line in prune_text(&report, &jiff::tz::TimeZone::system()) {
                writeln!(out, "{line}").map_err(print_error)?;
            }
        }
        Command::Check { read_data, no_lock } => {
            // Sin caché: lo que se comprueba es lo que hay en el almacén, y un índice dañado
            // tiene que salir en el informe, no impedir abrir el repositorio.
            let backend = backend(&cli)?;
            let passphrase = passphrase(&cli, false)?;
            let repo = Repository::open_unindexed(backend, &passphrase)
                .map_err(|error| error.to_string())?;
            let held = if *no_lock {
                None
            } else {
                Some(lock(&repo, LockKind::Shared)?)
            };
            let options = CheckOptions {
                read_data: match read_data {
                    None => ReadData::Skip,
                    Some(fraction) if *fraction >= 1.0 => ReadData::All,
                    Some(fraction) => ReadData::Sample {
                        fraction: *fraction,
                    },
                },
            };
            let result = repo.check(held.as_ref().map(RepoLock::monitor).as_ref(), &options);
            if let Some(held) = held {
                release(held);
            }
            let report = result.map_err(|error| error.to_string())?;
            for line in check_text(&report) {
                writeln!(out, "{line}").map_err(print_error)?;
            }
            if report.is_damaged() {
                return Ok(ExitCode::FAILURE);
            }
        }
        Command::Drill {
            snapshot: query,
            sample,
            host,
            no_lock,
        } => {
            let repo = open(&cli)?;
            let held = if *no_lock {
                None
            } else {
                Some(lock(&repo, LockKind::Shared)?)
            };
            let host = host.clone().unwrap_or_else(this_host);
            let found = match query {
                Some(query) => repo.find_snapshot(query).map_err(|error| error.to_string()),
                // Sin instantánea: la última de este equipo, que es la que se puede comparar con
                // su disco (en un repositorio compartido, la última de todas puede ser de otro).
                None => repo
                    .snapshots()
                    .map_err(|error| error.to_string())?
                    .into_iter()
                    .rfind(|(_, snapshot)| snapshot.hostname == host)
                    .ok_or_else(|| {
                        format!("no snapshot of host {host:?}; give a snapshot id or --host")
                    }),
            };
            let (id, snapshot) = match found {
                Ok(found) => found,
                Err(error) => {
                    if let Some(held) = held {
                        release(held);
                    }
                    return Err(error);
                }
            };
            let compare = snapshot.hostname == host;
            if !compare {
                eprintln!(
                    "note: snapshot {} is of host {:?}, not {host:?}: its files are restored in \
                     memory but not compared with this disk",
                    &id.to_hex()[..8],
                    snapshot.hostname
                );
            }
            let options = DrillOptions {
                sample: sample.unwrap_or_default(),
                compare,
            };
            let result = ks_repo::drill(
                &repo,
                &snapshot,
                held.as_ref().map(RepoLock::monitor).as_ref(),
                &options,
            );
            if let Some(held) = held {
                release(held);
            }
            let report = result.map_err(|error| error.to_string())?;
            if report.candidates == 0 {
                writeln!(
                    out,
                    "snapshot {} has no file with contents to restore",
                    &id.to_hex()[..8]
                )
                .map_err(print_error)?;
                return Ok(ExitCode::SUCCESS);
            }
            for line in drill_text(&id, &snapshot, &report) {
                writeln!(out, "{line}").map_err(print_error)?;
            }
            if report.failures() > 0 {
                return Ok(ExitCode::FAILURE);
            }
        }
        Command::Diff { old, new, no_lock } => {
            let repo = open(&cli)?;
            let held = if *no_lock {
                None
            } else {
                Some(lock(&repo, LockKind::Shared)?)
            };
            let result = repo
                .find_snapshot(old)
                .and_then(|old| Ok((old, repo.find_snapshot(new)?)))
                .and_then(|(old, new)| {
                    let report = ks_repo::diff(
                        &repo,
                        &old.1.tree,
                        &new.1.tree,
                        held.as_ref().map(RepoLock::monitor).as_ref(),
                    )?;
                    Ok((old, new, report))
                });
            if let Some(held) = held {
                release(held);
            }
            let ((old_id, old), (new_id, new), report) =
                result.map_err(|error| error.to_string())?;
            for line in diff_text((&old_id, &old), (&new_id, &new), &report) {
                writeln!(out, "{line}").map_err(print_error)?;
            }
        }
        Command::Key { action } => key::run(&cli, action, &mut out)?,
        Command::Repair {
            what:
                RepairCommand::Index {
                    dry_run,
                    read_all_packs,
                },
        } => {
            // Sin cargar índices: un índice dañado es justo lo que se viene a arreglar.
            let backend = backend(&cli)?;
            let passphrase = passphrase(&cli, false)?;
            let mut repo = Repository::open_unindexed(backend, &passphrase)
                .map_err(|error| error.to_string())?;
            let held = if *dry_run {
                None
            } else {
                Some(lock(&repo, LockKind::Exclusive)?)
            };
            let options = RepairOptions {
                read_all_packs: *read_all_packs,
            };
            let result = repo.repair_index(held.as_ref(), &options);
            if let Some(held) = held {
                release(held);
            }
            let report = result.map_err(|error| error.to_string())?;
            for line in repair_text(&report) {
                writeln!(out, "{line}").map_err(print_error)?;
            }
            if !report.unreadable_packs.is_empty() {
                return Ok(ExitCode::FAILURE);
            }
        }
        Command::Keyring { action } => keyring::run(&cli, action, &mut out)?,
        Command::Schedule(args) => schedule::run(
            args,
            cli.profile.as_deref(),
            cli.config.as_deref(),
            home().as_deref(),
            &mut out,
        )?,
        Command::LastBackup => {
            if last_backup(&cli, &mut out)? {
                return Ok(ExitCode::FAILURE);
            }
        }
        Command::Unlock { all } => {
            let repo = open(&cli)?;
            let removed = repo
                .unlock(&this_host(), *all)
                .map_err(|error| error.to_string())?;
            for line in &removed {
                writeln!(out, "removed {line}").map_err(print_error)?;
            }
            writeln!(
                out,
                "{} removed",
                format::count(removed.len() as u64, "lock")
            )
            .map_err(print_error)?;
        }
    }
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_diff_lists_marks_folders_and_sums_up() {
        use ks_repo::DiffEntry;
        let id = ks_core::ObjectId::from_bytes([7; 32]);
        let snapshot = Snapshot::new(
            Timestamp { sec: 0, nsec: 0 },
            "laptop".to_owned(),
            vec![b"/home/alice".to_vec()],
            vec![],
            id,
        );
        let entry = |path: &[u8], change, dir| DiffEntry {
            path: path.to_vec(),
            change,
            dir,
        };
        let report = DiffReport {
            entries: vec![
                entry(b"/home/alice/docs", DiffChange::Added, true),
                entry(b"/home/alice/docs/a.txt", DiffChange::Added, false),
                entry(b"/home/alice/b.txt", DiffChange::Modified, false),
                entry(b"/home/alice/run.sh", DiffChange::Metadata, false),
                entry(b"/home/alice/old", DiffChange::Removed, false),
                entry(b"/home/alice/x", DiffChange::TypeChanged, true),
            ],
            added_bytes: 2048,
            removed_bytes: 0,
            trees_read: 4,
        };
        let lines = diff_text((&id, &snapshot), (&id, &snapshot), &report);
        assert_eq!(
            &lines[..6],
            [
                "+ /home/alice/docs/",
                "+ /home/alice/docs/a.txt",
                "M /home/alice/b.txt",
                "U /home/alice/run.sh",
                "- /home/alice/old",
                "T /home/alice/x/",
            ]
        );
        assert!(lines[6].starts_with("from snapshot 07070707 (laptop from "));
        assert!(
            lines[7]
                .starts_with("2 added, 1 removed, 1 modified, 1 metadata only, 1 type changed;"),
            "{}",
            lines[7]
        );
        let quiet = diff_text((&id, &snapshot), (&id, &snapshot), &DiffReport::default());
        assert_eq!(quiet.last().map(String::as_str), Some("no differences"));
    }

    #[test]
    fn the_drill_sample_is_a_number_of_files_or_a_percentage() {
        assert_eq!(parse_sample("20"), Ok(DrillSample::Files(20)));
        assert_eq!(parse_sample(" 3 "), Ok(DrillSample::Files(3)));
        assert_eq!(parse_sample("5%"), Ok(DrillSample::Share(0.05)));
        assert_eq!(parse_sample("100 %"), Ok(DrillSample::Share(1.0)));
        for bad in ["0", "-1", "lots", "0%", "150%", ""] {
            assert!(parse_sample(bad).is_err(), "{bad:?}");
        }
    }
}
