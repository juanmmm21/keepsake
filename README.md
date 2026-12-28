# keepsake

Encrypted, deduplicated backups for Linux and macOS, written in Rust. Files are split by content,
stored once, compressed and encrypted **on your machine** before anything is sent to a local
folder, an SFTP server or an S3-compatible bucket.

![Two backups of the same folders and the diff between them: the second backup reads only the three files that changed](docs/screenshots/backup.png)

## What it is

keepsake takes snapshots of folders. Each snapshot looks like a full copy, but only data the
repository has not seen before is uploaded: files are cut into variable-size chunks along their
content, so inserting a paragraph in a large document, renaming a folder or keeping two copies of
the same photo costs a few chunks, not the whole file again.

The storage holding the backups is treated as untrusted. It sees immutable, encrypted packs of
about 16 MiB and a few small encrypted files; it never sees file names, folder structure, sizes of
individual files, machine names or the passphrase. Everything read back from it is authenticated
and checked against its hash, so a damaged or tampered object is a clear error instead of a
silently wrong restore.

## What makes it interesting

- **Never breaks an existing backup.** Objects are immutable and named by their hash; nothing is
  overwritten, and every store refuses to replace an existing object. Writing a backup means
  creating new objects first and referencing them last, so a backup cut off halfway leaves the
  repository as it was. Deleting unused data (`prune`) is done in two passes with a 24-hour margin,
  so a backup running at the same time on another machine is never left pointing at deleted data.
- **The store learns as little as possible.** Chunk ids are keyed BLAKE3 and the chunker's gear
  table is derived from the key, so the store cannot test whether a known file is in the
  repository, nor recognise one from the pattern of its chunk boundaries. Locks are encrypted too,
  so the store does not learn which machines back up there.
- **Checks you can trust.** `check --read-data` decrypts and verifies every pack (or a rotating
  sample). `drill` goes further: it restores a random sample of files in memory and compares them
  byte by byte with the files on disk.
- **Fast where it matters.** Reading, chunking, compressing and encrypting run on every core with
  bounded memory; unchanged files are skipped through a local cache; `diff` compares two snapshots
  without opening branches that did not change.
- **Exact restores.** File names are stored as raw bytes, never normalised, and permissions,
  owners, times and symlinks come back as they were.
- **A documented format.** [`docs/format.md`](docs/format.md) specifies the repository format
  (byte layouts, CBOR schemas, encryption domains, write order, versioning rules and test vectors)
  in enough detail to write an independent reader.

## How it works

```text
 files ──► FastCDC chunks ──► keyed BLAKE3 id ──► already stored? ──yes──► reference only
 (256 KiB – 8 MiB, 1 MiB avg)                          │ no
                                                       ▼
                                   zstd ──► XChaCha20-Poly1305 ──► pack (~16 MiB) ──► store
                                                                        │
                            index/ (which blob is in which pack) ◄──────┘
                            snapshots/ ──► root tree ──► subtrees ──► file chunk lists
```

1. **Chunking.** Each file is split with FastCDC using a gear table seeded from the repository key.
   Each chunk gets an id: BLAKE3 keyed with a secret derived from the master key.
2. **Deduplication.** A chunk whose id is already in the index is only referenced. New chunks are
   compressed with zstd, encrypted with XChaCha20-Poly1305 (random 24-byte nonce, the chunk id
   bound as associated data) and appended to a pack.
3. **Packs and indexes.** A pack holds blobs of one kind (file data, or trees) followed by an
   encrypted header listing them. Index files map every blob to its pack, so a restore downloads
   only the byte ranges it needs.
4. **Trees and snapshots.** Every folder becomes a tree blob in canonical CBOR: names as bytes,
   type, mode, owner, times, size and the list of chunks. A snapshot names the root tree, the
   host, the paths and the time.
5. **Keys.** A random 64-byte master key encrypts everything. It is stored in `keys/`, wrapped
   with a key derived from your passphrase with Argon2id (64 MiB, 3 passes by default). Several
   passphrases can open the same repository, and the master key can be exported to paper.

Store objects are named by the unkeyed BLAKE3 hash of their encrypted bytes, so anyone can check
that nothing was truncated or swapped without knowing the key.

## Repository layout

```text
keepsake/
├── crates/
│   ├── ks-core/       format and cryptography: ids, keys, chunker, blobs, packs, indexes,
│   │                  trees, snapshots, locks; pure and synchronous, no I/O
│   ├── ks-repo/       the repository on top of a Backend (local folder, SFTP, S3, in-memory):
│   │                  backup pipeline, cache, restore, diff, forget, prune, check, drill, repair
│   └── keepsake/      the command-line tool: options, TOML profiles, passphrase sources,
│                      system keyring, systemd/launchd schedules and failure notifications
├── docs/
│   ├── format.md      repository format specification (version 1)
│   ├── decisions/     architecture decision records (in Spanish)
│   └── screenshots/
└── scripts/           benchmark against restic, S3 and SFTP integration tests in Docker,
                       and a privacy guard run by CI and a local pre-push hook
```

## Requirements and installation

- Linux (x86_64 or arm64) or macOS on Apple Silicon. Windows is not supported.
- Rust 1.95 or newer to build it.

```bash
git clone https://github.com/juanmmm21/keepsake.git
cd keepsake
cargo install --locked --path crates/keepsake
keepsake --version
```

On Linux the system keyring support talks to the Secret Service over D-Bus (GNOME Keyring,
KWallet); nothing else needs to be installed.

## Usage

### First backup

```bash
export KEEPSAKE_REPOSITORY=/mnt/backup       # or sftp://… or s3:https://… (see below)
keepsake init                                # asks for a new passphrase
keepsake backup ~/Documents ~/Pictures
keepsake snapshots
keepsake ls latest
```

The passphrase is never accepted as a command-line argument. It is asked on the terminal, or taken
from one of these sources, in this order:

1. `--password-file FILE` (`KEEPSAKE_PASSWORD_FILE`): a file readable only by its owner.
2. `--password-command "pass show keepsake"` (`KEEPSAKE_PASSWORD_COMMAND`): a program that prints
   it; it runs without a shell.
3. `--keyring` (`KEEPSAKE_KEYRING`): the system keyring (Secret Service on Linux, the Keychain on
   macOS), filled once with `keepsake keyring store`.

Without the passphrase nobody can read the backups, you included. Add a second passphrase with
`keepsake key add`, or keep an offline copy of the master key with `keepsake key export`.

### Where backups can go

```bash
keepsake -r /mnt/backup init                                        # local folder or disk
keepsake -r sftp://alice@backup.example.com/srv/keepsake init       # SFTP
keepsake -r s3:https://backup.example.com/example-bucket/alice init # S3-compatible
```

- **SFTP** uses the SSH agent or `~/.ssh/id_ed25519` (or `--sftp-key`) and refuses unknown or
  changed server keys. Uploads go to a temporary name and are renamed into place, so an
  interrupted upload never leaves a truncated object behind.
- **S3** works with AWS and S3-compatible services (path-style by default, `--s3-virtual-host`
  otherwise). Objects are written with `If-None-Match: *`, so the store itself refuses to
  overwrite them; packs go up in 5 MiB parts. Credentials come from `--s3-credentials-file`, then
  the keyring, then the usual AWS environment:

  ```bash
  # ~/.config/keepsake/s3.env, chmod 600
  AWS_ACCESS_KEY_ID=AKIAEXAMPLE
  AWS_SECRET_ACCESS_KEY=wJalrEXAMPLEKEY
  ```

- Remote operations are retried with backoff (`--retries`), and `--limit-upload` /
  `--limit-download` cap the bandwidth in KiB/s.

### Choosing what to back up

```bash
keepsake backup ~/ \
  --exclude '*.tmp' --exclude 'node_modules/' --exclude /home/alice/Downloads \
  --exclude-caches --exclude-if-present .nobackup --one-file-system
```

Patterns use `.gitignore` syntax against the absolute path. `--exclude-caches` honours
`CACHEDIR.TAG`; an excluded folder is kept empty with its marker inside, so a restore shows why it
is empty. On macOS, `--exclude-cloud-only` leaves out files that live only in iCloud Drive (with
"Optimize Mac Storage") or another file provider, instead of downloading them or reporting them as
unreadable. A path given on the command line is never excluded. `backup --json` prints a one-line
summary for scripts.

### Seeing what changed

`keepsake diff OLD NEW` (either can be `latest`) lists `+` added, `-` removed, `M` modified,
`U` metadata only and `T` type changed, then a summary. It reads only trees, never file data, as in
the screenshot at the top.

### Restoring

```bash
# everything, into a new folder (paths are kept under it: /tmp/r/home/alice/…)
keepsake restore latest --target /tmp/r

# only some files, previewed first
keepsake restore latest --target /tmp/r --include '/home/alice/Documents' --exclude '*.iso' --dry-run

# put files back where they were, replacing what changed
keepsake restore latest --target / --include '/home/alice/Documents/taxes' --overwrite
```

Nothing already in the target is touched unless `--overwrite` is given. Existing folders are
reused, and anything else in the way stops the restore before a single file is written. With
`--overwrite`, each file is written next to the old one and renamed over it. Files that are
already identical are not rewritten.

### Verifying

![check, drill and a filtered dry-run restore on the same repository](docs/screenshots/verify.png)

- `keepsake check` opens every index, snapshot and tree and checks that every pack they need is
  there with the right size. Everything is read from the store, never from the local cache, and
  each pack of trees is downloaded once, so a check costs a few requests per pack and not one per
  folder. `--read-data` also downloads and decrypts every pack;
  `--read-data=10%` checks a random tenth each time, so regular runs end up covering everything.
  This answers *is the repository healthy?*
- `keepsake drill` restores a random sample of the latest snapshot's files (`--sample 20` or
  `--sample 5%`) in memory and compares them byte by byte with the files on disk. This answers
  *would my files come back the same?* Files changed since the backup are restored and checked for
  integrity, but not counted as failures.
- `keepsake repair index` rebuilds lost or damaged indexes from the pack headers.

### Retention and freeing space

```bash
keepsake forget --keep-daily 7 --keep-weekly 4 --keep-monthly 12          # dry run
keepsake forget --keep-daily 7 --keep-weekly 4 --keep-monthly 12 --apply
keepsake prune
```

`forget` groups snapshots by host and paths and only shows what it would do until `--apply` is
given. `prune` deletes nothing on the spot: it marks the unused packs and deletes them on a later
run once the margin (`--margin`, 24 h by default) has passed, and it repacks packs that are mostly
unused (`--max-unused`, 25 % by default). The space comes back one margin later, so running
`forget` and `prune` daily or weekly is the intended rhythm.

### Profiles, schedules and notifications

Everything can live in `~/.config/keepsake/config.toml` and be used with `--profile NAME`
(command-line options still win):

```toml
[profiles.home]
repository = "sftp://alice@backup.example.com/srv/keepsake"
password-file = "~/.config/keepsake/home.passphrase"

[profiles.home.backup]
paths = ["~/Documents", "~/Pictures"]
exclude = ["*.tmp", "node_modules/"]
exclude-caches = true

[profiles.home.forget]
keep-daily = 7
keep-weekly = 4
keep-monthly = 12

[profiles.home.check]
read-data = "5%"

[profiles.home.drill]
sample = 20

[profiles.home.schedule]
backup = ["daily 02:30", "daily 14:30"]
maintenance = "weekly sun 04:00"

[profiles.home.notify]
command = ["notify-send", "keepsake"]
stale-after = "3d"
```

`keepsake --profile home schedule` writes systemd user timers on Linux or launchd agents on macOS
(`--print` shows them, `--enable` also starts them). For the profile above, on Linux:

```ini
# keepsake-home-backup.service
[Service]
Type=oneshot
ExecStart=/usr/local/bin/keepsake --config /home/alice/.config/keepsake/config.toml --profile home backup
Nice=10
IOSchedulingClass=idle

# keepsake-home-backup.timer
[Timer]
OnCalendar=*-*-* 02:30:00
OnCalendar=*-*-* 14:30:00
Persistent=true

# keepsake-home-maintenance.service runs forget --apply, prune, check and drill in turn,
# and keepsake-home-watch.timer runs `last-backup` every hour because of stale-after.
```

Schedules accept `hourly [:MM]`, `daily [HH:MM]`, `weekly [DAY] [HH:MM]` and
`monthly [1-28] [HH:MM]`, in local time. A run missed while the machine was asleep happens when it
wakes up (and, with systemd, also after it was switched off). On macOS, scheduled backups and
maintenance run with `--keep-awake`, so the Mac does not go back to sleep halfway through. macOS
only honours that fully on AC power: on battery with the lid closed it sleeps anyway, and a run that
stays asleep for more than 20 minutes stops with `lost the repository lock` instead of carrying on
without its lock. Schedule the maintenance for a time when the Mac is usually open or plugged in.

The `notify` command runs when a profiled `backup`, `forget`, `prune` or `check` fails, when a
backup completes with unreadable files, and (with `stale-after`) when no good backup has been made
for that long. It gets `KEEPSAKE_EVENT` (`failure`, `partial` or `stale`), `KEEPSAKE_PROFILE`,
`KEEPSAKE_COMMAND`, `KEEPSAKE_MESSAGE`, `KEEPSAKE_LAST_BACKUP` and `KEEPSAKE_HOST` in its
environment, never the passphrase. To get a push notification instead:

```toml
[profiles.home.notify]
command = ["sh", "-c", "curl -s -d \"$KEEPSAKE_MESSAGE\" https://ntfy.example.com/backups"]
```

### Exit codes

`0` success, `1` error (or damage found by `check` / `drill`), `3` backup saved but some files
could not be read.

## Performance

Measured with [`scripts/bench.sh`](scripts/bench.sh), which builds the same reproducible tree for
both tools (small and medium text files, large random files, an exact duplicate), backs it up,
changes part of it and backs it up again. 16-thread PC, NVMe SSD, warm page cache, local
repository, restic 0.20.0. Times include deriving the key from the passphrase.

| Tree | Tool | First backup | Incremental | Uploaded in the incremental |
| --- | --- | --- | --- | --- |
| 486 MiB, 5 369 files | keepsake | 0.64 s | 0.20 s | 12–15 MiB |
| | restic | 1.41 s | 0.98 s | 16–21 MiB |
| 1 857 MiB, 21 473 files | keepsake | 2.57 s | 0.43 s | ~56 MiB |
| | restic | 10.29 s | 1.61 s | ~77 MiB |

Both tools store the first backup in practically the same space (351 vs 351 MiB and 1 409 vs
1 405 MiB). The incremental upload varies between runs for both, because each repository has its
own chunking seed; hence the ranges.

## How it compares

keepsake follows the same model as [restic](https://restic.net) and
[Borg](https://www.borgbackup.org): content-defined chunks, client-side encryption, snapshots
that share data. Both are mature, widely used projects; keepsake is young. An honest summary:

| | keepsake | restic | Borg |
| --- | --- | --- | --- |
| Storage | local, SFTP, S3-compatible | local, SFTP, S3, many clouds, rclone, REST server | local, or SSH with Borg installed on the server (Borg 1.x) |
| Encryption | XChaCha20-Poly1305, Argon2id | AES-256-CTR + Poly1305-AES, scrypt | AES-256-CTR + HMAC, PBKDF2 (Borg 1.x); AES-OCB or ChaCha20-Poly1305, Argon2 (Borg 2) |
| Keyed chunk ids | yes (BLAKE3) | no (plain SHA-256) | yes (HMAC-SHA256 or keyed BLAKE2b) |
| Secret chunker parameters | yes (gear table from the key) | yes (per-repository polynomial) | yes (seed from the key) |
| Restore drill against the disk | `drill` | no | no |
| Snapshot diff | `diff` | `diff` | `diff` |
| FUSE mount | no | yes | yes |
| Windows | no | yes | not officially (WSL) |
| Extended attributes, ACLs, hard links | no | yes | yes |
| Pack padding against size fingerprinting | no | no | optional (obfuscation) |
| Track record | new, format version 1 | since 2015 | since 2015 (Attic before that) |

If you need a backup tool for important data today and do not want to read its code, restic or
Borg are the safer choice. keepsake is for people who want a small, readable codebase with a
documented format, the store kept as blind as possible, and restore drills built in.

Known limits:

- Two machines using the same host name in the same repository can mistake each other's live
  locks for abandoned ones; give each machine its own name (`--host`).
- Comparing with the previous snapshot reads its trees one at a time; on high-latency stores this
  adds a little time to each backup of a large folder tree.

## Development

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

scripts/s3-test.sh     # S3 tests against RustFS in Docker
scripts/sftp-test.sh   # SFTP tests against OpenSSH in Docker
scripts/bench.sh       # benchmark against restic (needs restic, jq, openssl and perl)
```

The code is `unsafe`-free (`forbid`), with no `unwrap` or `expect` outside tests. The test suite
covers round trips and single-byte tampering with property tests, a prune running while backups
are in progress, and end-to-end runs of every command. CI runs on Linux and macOS; the S3 and SFTP
tests run on Linux.

## Troubleshooting

- **`cannot take … lock, the repository is in use`**: another keepsake process is using it, or
  one was killed. Locks not
  refreshed for 30 minutes (or left by a dead process on this machine) are removed automatically;
  `keepsake unlock` removes them by hand, and `keepsake unlock --all` removes every lock, only when
  nothing else is running.
- **A scheduled backup cannot find the passphrase**: services have no terminal. Use
  `password-file`, `password-command` or `keyring = true` in the profile; with the keyring on
  Linux, the user session must be unlocked (consider `loginctl enable-linger` for timers).
- **`check` reports missing packs or indexes**: run `keepsake repair index`, then `check` again.
  Missing packs whose data is gone cannot be recreated; the next backup uploads that data again if
  the files still exist.
- **Every file is read again on each backup**: the cache lives in `~/.cache/keepsake`
  (`~/Library/Caches/keepsake` on macOS); with `--no-cache`, or if that folder is wiped, files
  are read again but nothing is uploaded twice.

## License

[MIT](LICENSE)
