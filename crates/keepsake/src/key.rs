//! `keepsake key`: las frases que abren el repositorio y la clave exportada.

use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use clap::Subcommand;
use ks_core::{ExportedKey, KdfParams, Passphrase};
use ks_repo::{KeyState, Repository};

use crate::secrets::{self, SecretKind};
use crate::{Cli, backend, format, keyring_name, now, open, passphrase};

#[derive(Debug, Subcommand)]
pub enum KeyCommand {
    /// List the key files: one per passphrase. The one the given passphrase opens is marked.
    List,
    /// Add another passphrase that opens the same repository (one per machine or per person).
    Add {
        #[command(flatten)]
        new: NewPassphrase,
    },
    /// Remove a key file, so its passphrase no longer opens the repository. The one the given
    /// passphrase opens is never removed: use `key passwd` to replace it.
    Remove {
        /// Id of the key file, or its first characters, as `key list` shows it.
        id: String,
    },
    /// Change the passphrase: adds a key file with the new one, then removes the old one. If it
    /// stops halfway, both passphrases work; never none.
    Passwd {
        #[command(flatten)]
        new: NewPassphrase,
    },
    /// Write the repository's master key, locked with a new passphrase, to keep it apart from
    /// the backups. With it, `key import` gives access back even if every key file is lost.
    Export {
        /// Write it to this new file (readable only by you) instead of the standard output.
        /// An existing file is never overwritten.
        #[arg(short, long, value_name = "FILE")]
        output: Option<PathBuf>,
        #[command(flatten)]
        new: NewPassphrase,
    },
    /// Put an exported key back into the repository as one more key file. It asks for the
    /// passphrase chosen at export (or reads --password-file), not the repository's.
    Import {
        /// File written by `key export`; text around the key block is ignored.
        file: PathBuf,
    },
}

#[derive(Debug, clap::Args)]
pub struct NewPassphrase {
    /// File holding the new passphrase, readable only by its owner. Without it, keepsake asks
    /// twice on the terminal.
    #[arg(long, env = "KEEPSAKE_NEW_PASSWORD_FILE", value_name = "FILE")]
    new_password_file: Option<PathBuf>,
}

impl NewPassphrase {
    fn read(&self) -> Result<Passphrase, String> {
        match &self.new_password_file {
            Some(path) => passphrase::from_file(path),
            None => passphrase::prompt("New passphrase", true),
        }
    }
}

fn now_unix() -> Result<u64, String> {
    Ok(u64::try_from(now()?.sec).unwrap_or(0))
}

fn short(id: &ks_core::ObjectId) -> String {
    id.to_hex()[..8].to_owned()
}

pub fn run(cli: &Cli, action: &KeyCommand, out: &mut impl Write) -> Result<(), String> {
    let print_error = |error: std::io::Error| format!("cannot write the output: {error}");
    match action {
        KeyCommand::List => {
            let repo = open(cli)?;
            for entry in repo.list_keys().map_err(|error| error.to_string())? {
                let marker = if entry.current { "*" } else { " " };
                let detail = match &entry.state {
                    KeyState::Readable { created_unix, kdf } => format!(
                        "{}  argon2id {} MiB, {} passes",
                        format::utc(i64::try_from(*created_unix).unwrap_or(i64::MAX)),
                        kdf.memory_kib / 1024,
                        kdf.iterations
                    ),
                    KeyState::Unreadable { reason } => format!("unreadable: {reason}"),
                };
                writeln!(out, "{marker} {}  {detail}", short(&entry.id)).map_err(print_error)?;
            }
            writeln!(out, "(* = the key file this passphrase opens)").map_err(print_error)?;
        }
        KeyCommand::Add { new } => {
            let repo = open(cli)?;
            let passphrase = new.read()?;
            let id = repo
                .add_key(&passphrase, KdfParams::default(), now_unix()?)
                .map_err(|error| error.to_string())?;
            writeln!(out, "added key {}", short(&id)).map_err(print_error)?;
        }
        KeyCommand::Remove { id } => {
            let repo = open(cli)?;
            let id = repo.find_key(id).map_err(|error| error.to_string())?;
            repo.remove_key(id).map_err(|error| error.to_string())?;
            writeln!(out, "removed key {}", short(&id)).map_err(print_error)?;
        }
        KeyCommand::Passwd { new } => {
            let mut repo = open(cli)?;
            let old = repo.key_id();
            let passphrase = new.read()?;
            let id = repo
                .change_passphrase(&passphrase, KdfParams::default(), now_unix()?)
                .map_err(|error| error.to_string())?;
            writeln!(
                out,
                "changed the passphrase: key {} replaces {}",
                short(&id),
                short(&old)
            )
            .map_err(print_error)?;
            // La frase guardada ya no abriría el repositorio: se cambia también, pero solo si
            // estaba (el llavero no se llena sin pedirlo).
            if cli.keyring {
                let name = keyring_name(cli)?;
                let keyring = secrets::Keyring::native()?;
                if keyring.get(SecretKind::Passphrase, &name)?.is_some() {
                    keyring.set(SecretKind::Passphrase, &name, passphrase.as_bytes())?;
                    writeln!(out, "updated the passphrase stored in the system keyring")
                        .map_err(print_error)?;
                }
            }
        }
        KeyCommand::Export { output, new } => {
            let repo = open(cli)?;
            let passphrase = new.read()?;
            let exported = repo
                .export_key(&passphrase, KdfParams::default(), now_unix()?)
                .map_err(|error| error.to_string())?;
            let text = format!(
                "keepsake master key of repository {}, locked with the passphrase chosen when it\n\
                 was exported. `keepsake key import` puts it back if every key file is lost.\n\
                 Keep it away from the backups; with its passphrase it opens all of them.\n\n{}",
                repo.config().id,
                exported.to_text().map_err(|error| error.to_string())?
            );
            match output {
                Some(path) => {
                    write_private(path, &text)?;
                    writeln!(out, "exported the key to {}", path.display()).map_err(print_error)?;
                }
                None => out.write_all(text.as_bytes()).map_err(print_error)?,
            }
        }
        KeyCommand::Import { file } => {
            let text = std::fs::read_to_string(file)
                .map_err(|error| format!("cannot read {}: {error}", file.display()))?;
            let exported = ExportedKey::from_text(&text)
                .map_err(|error| format!("{}: {error}", file.display()))?;
            let backend = backend(cli)?;
            let passphrase = match &cli.password_file {
                Some(path) => passphrase::from_file(path)?,
                None => passphrase::prompt("Passphrase of the exported key", false)?,
            };
            let (id, existed) = Repository::import_key(&backend, &exported, &passphrase)
                .map_err(|error| error.to_string())?;
            let what = if existed {
                "the key was already there"
            } else {
                "imported the key"
            };
            writeln!(
                out,
                "{what} as {}; it opens with the passphrase of the exported key",
                short(&id)
            )
            .map_err(print_error)?;
        }
    }
    Ok(())
}

/// Un fichero nuevo que solo puede leer su dueño: nunca pisa uno que ya exista.
fn write_private(path: &Path, text: &str) -> Result<(), String> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|error| format!("cannot create {}: {error}", path.display()))?;
    file.write_all(text.as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|error| format!("cannot write {}: {error}", path.display()))
}
