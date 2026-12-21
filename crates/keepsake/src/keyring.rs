//! `keepsake keyring`: guardar en el llavero del sistema la frase o las credenciales de S3 de un
//! repositorio, para que una copia programada las tome de ahí con `--keyring`.

use std::io::{BufRead, Write};

use clap::Subcommand;
use ks_repo::{Backend, ObjectKind, Repository, S3Backend, S3Credentials};
use zeroize::Zeroizing;

use crate::secrets::{self, Keyring, SecretKind};
use crate::{Cli, backend, given_passphrase, keyring_name, passphrase, repository, s3_config};

#[derive(Debug, Subcommand)]
pub enum KeyringCommand {
    /// Store the repository passphrase in the system keyring (Secret Service on Linux, the
    /// Keychain on macOS), once it has opened the repository. Asks on the terminal, or takes it
    /// from --password-file or --password-command. Replaces what was stored.
    Store {
        /// Store the S3 credentials instead: asked on the terminal, or read from
        /// --s3-credentials-file. They are tried on the bucket first.
        #[arg(long)]
        s3: bool,
    },
    /// Remove the passphrase (or, with --s3, the S3 credentials) stored for this repository.
    Remove {
        #[arg(long)]
        s3: bool,
    },
}

pub fn run(cli: &Cli, action: &KeyringCommand, out: &mut impl Write) -> Result<(), String> {
    let print_error = |error: std::io::Error| format!("cannot write the output: {error}");
    match action {
        KeyringCommand::Store { s3: false } => {
            let name = keyring_name(cli)?;
            let passphrase = match given_passphrase(cli)? {
                Some(passphrase) => passphrase,
                None => passphrase::prompt("Repository passphrase", false)?,
            };
            // Una frase mal tecleada guardada en el llavero solo se notaría en la siguiente
            // copia programada, sin nadie delante.
            Repository::open_unindexed(backend(cli)?, &passphrase)
                .map_err(|error| error.to_string())?;
            Keyring::native()?.set(SecretKind::Passphrase, &name, passphrase.as_bytes())?;
            writeln!(
                out,
                "stored the passphrase of {name} in the system keyring; --keyring (or \
                 keyring = true in a profile) takes it from there"
            )
            .map_err(print_error)?;
        }
        KeyringCommand::Store { s3: true } => {
            let mut config = s3_repository(cli)?;
            let name = config.url();
            let credentials = match &cli.s3_credentials_file {
                Some(path) => secrets::s3_credentials_from_file(path)?,
                None => ask_s3_credentials()?,
            };
            config.credentials = Some(credentials.clone());
            S3Backend::new(&config)
                .and_then(|store| store.list(ObjectKind::Key))
                .map_err(|error| format!("the S3 credentials do not work on {name}: {error}"))?;
            let text = secrets::format_s3_credentials(&credentials);
            Keyring::native()?.set(SecretKind::S3Credentials, &name, text.as_bytes())?;
            writeln!(
                out,
                "stored the S3 credentials of {name} in the system keyring; --keyring (or \
                 keyring = true in a profile) takes them from there"
            )
            .map_err(print_error)?;
        }
        KeyringCommand::Remove { s3 } => {
            let (kind, name) = if *s3 {
                (SecretKind::S3Credentials, s3_repository(cli)?.url())
            } else {
                (SecretKind::Passphrase, keyring_name(cli)?)
            };
            let what = kind.describe();
            let line = if Keyring::native()?.remove(kind, &name)? {
                format!("removed the {what} of {name} from the system keyring")
            } else {
                format!("the system keyring had no {what} stored for {name}")
            };
            writeln!(out, "{line}").map_err(print_error)?;
        }
    }
    Ok(())
}

fn s3_repository(cli: &Cli) -> Result<ks_repo::S3Config, String> {
    let repo = repository(cli)?;
    match repo.to_str() {
        Some(url) if url.starts_with(ks_repo::s3::URL_SCHEME) => s3_config(cli, url),
        _ => Err(format!(
            "{} is not an S3 repository: --s3 is only for those",
            repo.display()
        )),
    }
}

fn ask_s3_credentials() -> Result<S3Credentials, String> {
    let terminal = |error: std::io::Error| format!("cannot read from the terminal: {error}");
    eprint!("AWS access key id: ");
    std::io::stderr().flush().map_err(terminal)?;
    let mut access_key_id = String::new();
    std::io::stdin()
        .lock()
        .read_line(&mut access_key_id)
        .map_err(terminal)?;
    let access_key_id = access_key_id.trim().to_owned();
    if access_key_id.is_empty() {
        return Err("the access key id cannot be empty".to_owned());
    }
    let secret =
        Zeroizing::new(rpassword::prompt_password("AWS secret access key: ").map_err(terminal)?);
    if secret.is_empty() {
        return Err("the secret access key cannot be empty".to_owned());
    }
    Ok(S3Credentials {
        access_key_id,
        secret_access_key: Zeroizing::new(secret.trim().to_owned()),
        session_token: None,
    })
}
