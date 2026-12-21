//! Secretos guardados fuera del fichero de configuración: en el llavero del sistema (Secret
//! Service en Linux, el llavero de macOS) o en un fichero que solo pueda leer su dueño. Así un
//! perfil dice de dónde sale cada secreto sin llevarlo escrito.

use std::path::Path;
use std::sync::Arc;

use keyring_core::{CredentialStore, Entry, Error as KeyringError};
use ks_repo::S3Credentials;
use zeroize::Zeroizing;

use crate::passphrase;

/// Nombre del servicio con el que se guardan las entradas en el llavero.
const KEYRING_SERVICE: &str = "keepsake";

/// Qué se guarda en el llavero. Cada repositorio tiene su propia entrada de cada clase.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecretKind {
    Passphrase,
    S3Credentials,
}

impl SecretKind {
    fn account(self, repository: &str) -> String {
        match self {
            Self::Passphrase => format!("passphrase {repository}"),
            Self::S3Credentials => format!("s3-credentials {repository}"),
        }
    }

    pub fn describe(self) -> &'static str {
        match self {
            Self::Passphrase => "passphrase",
            Self::S3Credentials => "S3 credentials",
        }
    }
}

pub struct Keyring {
    store: Arc<CredentialStore>,
}

impl Keyring {
    /// El llavero del sistema. Solo se abre cuando se pide (`--keyring`): en un servidor sin
    /// sesión gráfica puede no haber ninguno, y eso no debe estorbar a quien no lo usa.
    pub fn native() -> Result<Self, String> {
        native_store()
            .map(|store| Self { store })
            .map_err(|error| format!("cannot open the system keyring: {error}"))
    }

    #[cfg(test)]
    pub fn with_store(store: Arc<CredentialStore>) -> Self {
        Self { store }
    }

    fn entry(&self, kind: SecretKind, repository: &str) -> Result<Entry, String> {
        Entry::new_in_store(&self.store, KEYRING_SERVICE, &kind.account(repository))
            .map_err(|error| keyring_error(kind, repository, &error))
    }

    /// `None` si no hay nada guardado para ese repositorio.
    pub fn get(
        &self,
        kind: SecretKind,
        repository: &str,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
        match self.entry(kind, repository)?.get_secret() {
            Ok(secret) => Ok(Some(Zeroizing::new(secret))),
            Err(KeyringError::NoEntry) => Ok(None),
            Err(error) => Err(keyring_error(kind, repository, &error)),
        }
    }

    pub fn set(&self, kind: SecretKind, repository: &str, secret: &[u8]) -> Result<(), String> {
        self.entry(kind, repository)?
            .set_secret(secret)
            .map_err(|error| keyring_error(kind, repository, &error))
    }

    /// `false` si no había nada que quitar.
    pub fn remove(&self, kind: SecretKind, repository: &str) -> Result<bool, String> {
        match self.entry(kind, repository)?.delete_credential() {
            Ok(()) => Ok(true),
            Err(KeyringError::NoEntry) => Ok(false),
            Err(error) => Err(keyring_error(kind, repository, &error)),
        }
    }
}

fn keyring_error(kind: SecretKind, repository: &str, error: &KeyringError) -> String {
    format!(
        "system keyring, {} of {repository}: {error}",
        kind.describe()
    )
}

#[cfg(target_os = "linux")]
fn native_store() -> Result<Arc<CredentialStore>, KeyringError> {
    let store: Arc<CredentialStore> = zbus_secret_service_keyring_store::Store::new()?;
    Ok(store)
}

#[cfg(target_os = "macos")]
fn native_store() -> Result<Arc<CredentialStore>, KeyringError> {
    let store: Arc<CredentialStore> = apple_native_keyring_store::keychain::Store::new()?;
    Ok(store)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn native_store() -> Result<Arc<CredentialStore>, KeyringError> {
    Err(KeyringError::NotSupportedByStore(
        "keepsake only knows the keyrings of Linux and macOS".to_owned(),
    ))
}

const ACCESS_KEY_ID: &str = "AWS_ACCESS_KEY_ID";
const SECRET_ACCESS_KEY: &str = "AWS_SECRET_ACCESS_KEY";
const SESSION_TOKEN: &str = "AWS_SESSION_TOKEN";

/// Credenciales de S3 en el formato de un fichero de entorno: líneas `AWS_ACCESS_KEY_ID=...`,
/// `AWS_SECRET_ACCESS_KEY=...` y, si hace falta, `AWS_SESSION_TOKEN=...`; admite `export`
/// delante, comillas alrededor del valor, líneas en blanco y comentarios con `#`. Es lo mismo
/// que se guarda en el llavero. `origin` nombra de dónde vienen en los errores, que nunca
/// enseñan un valor.
pub fn parse_s3_credentials(bytes: &[u8], origin: &str) -> Result<S3Credentials, String> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| format!("{origin}: the S3 credentials are not UTF-8 text"))?;
    let mut access_key_id = None;
    let mut secret_access_key = None;
    let mut session_token = None;
    for (number, line) in text.lines().enumerate() {
        let at = |message: &str| format!("{origin}, line {}: {message}", number + 1);
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").unwrap_or(line).trim_start();
        let (name, value) = line
            .split_once('=')
            .ok_or_else(|| at("expected NAME=value"))?;
        let value = unquote(value.trim()).ok_or_else(|| at("unbalanced quotes"))?;
        if value.is_empty() {
            return Err(at(&format!("{} is empty", name.trim())));
        }
        let slot = match name.trim() {
            ACCESS_KEY_ID => &mut access_key_id,
            SECRET_ACCESS_KEY => &mut secret_access_key,
            SESSION_TOKEN => &mut session_token,
            other => {
                return Err(at(&format!(
                    "unknown name {other:?}; expected {ACCESS_KEY_ID}, {SECRET_ACCESS_KEY} or \
                     {SESSION_TOKEN}"
                )));
            }
        };
        if slot.is_some() {
            return Err(at(&format!("{} is given twice", name.trim())));
        }
        *slot = Some(Zeroizing::new(value.to_owned()));
    }
    let missing = |name: &str| format!("{origin}: {name} is missing");
    Ok(S3Credentials {
        access_key_id: access_key_id
            .map(|id| id.to_string())
            .ok_or_else(|| missing(ACCESS_KEY_ID))?,
        secret_access_key: secret_access_key.ok_or_else(|| missing(SECRET_ACCESS_KEY))?,
        session_token,
    })
}

fn unquote(value: &str) -> Option<&str> {
    for quote in ['"', '\''] {
        if let Some(rest) = value.strip_prefix(quote) {
            return rest.strip_suffix(quote);
        }
    }
    (!value.ends_with(['"', '\''])).then_some(value)
}

/// Lo contrario de `parse_s3_credentials`, para guardarlas en el llavero.
pub fn format_s3_credentials(credentials: &S3Credentials) -> Zeroizing<String> {
    let mut text = Zeroizing::new(format!(
        "{ACCESS_KEY_ID}={}\n{SECRET_ACCESS_KEY}={}\n",
        credentials.access_key_id,
        credentials.secret_access_key.as_str()
    ));
    if let Some(token) = &credentials.session_token {
        text.push_str(&format!("{SESSION_TOKEN}={}\n", token.as_str()));
    }
    text
}

pub fn s3_credentials_from_file(path: &Path) -> Result<S3Credentials, String> {
    let bytes = passphrase::read_private(path)?;
    parse_s3_credentials(&bytes, &path.display().to_string())
}

#[cfg(test)]
mod tests {
    use keyring_core::mock;

    use super::*;

    fn keyring() -> Keyring {
        Keyring::with_store(mock::Store::new().unwrap())
    }

    #[test]
    fn the_keyring_keeps_each_secret_per_repository_and_kind() {
        let keyring = keyring();
        let repo = "s3:https://backup.example.com/example-bucket";
        let other = "/home/alice/backups";
        assert_eq!(keyring.get(SecretKind::Passphrase, repo).unwrap(), None);
        keyring
            .set(SecretKind::Passphrase, repo, b"correct horse")
            .unwrap();
        keyring
            .set(SecretKind::S3Credentials, repo, b"credentials")
            .unwrap();
        keyring
            .set(SecretKind::Passphrase, other, b"\xff not utf-8")
            .unwrap();
        let read = |kind, repo| {
            keyring
                .get(kind, repo)
                .unwrap()
                .map(|secret| secret.to_vec())
        };
        assert_eq!(
            read(SecretKind::Passphrase, repo),
            Some(b"correct horse".to_vec())
        );
        assert_eq!(
            read(SecretKind::S3Credentials, repo),
            Some(b"credentials".to_vec())
        );
        assert_eq!(
            read(SecretKind::Passphrase, other),
            Some(b"\xff not utf-8".to_vec())
        );

        assert!(keyring.remove(SecretKind::Passphrase, repo).unwrap());
        assert!(!keyring.remove(SecretKind::Passphrase, repo).unwrap());
        assert_eq!(read(SecretKind::Passphrase, repo), None);
        assert!(read(SecretKind::S3Credentials, repo).is_some());
    }

    #[test]
    fn a_keyring_failure_names_what_and_where() {
        let keyring = keyring();
        let repo = "/home/alice/backups";
        keyring
            .set(SecretKind::Passphrase, repo, b"secret")
            .unwrap();
        let entry = keyring.entry(SecretKind::Passphrase, repo).unwrap();
        let cred: &mock::Cred = entry.as_any().downcast_ref().unwrap();
        cred.set_error(KeyringError::NoStorageAccess(Box::new(
            std::io::Error::other("the keyring is locked"),
        )));
        let error = keyring.get(SecretKind::Passphrase, repo).unwrap_err();
        assert!(
            error.contains("passphrase of /home/alice/backups"),
            "{error}"
        );
    }

    #[test]
    fn reads_s3_credentials_like_an_environment_file() {
        let text = b"# example-bucket\n\
            export AWS_ACCESS_KEY_ID=AKIDEXAMPLE\n\
            AWS_SECRET_ACCESS_KEY = \"wJalr XUtn\"\n\
            \n\
            AWS_SESSION_TOKEN='token'\n";
        let credentials = parse_s3_credentials(text, "creds").unwrap();
        assert_eq!(credentials.access_key_id, "AKIDEXAMPLE");
        assert_eq!(credentials.secret_access_key.as_str(), "wJalr XUtn");
        assert_eq!(
            credentials
                .session_token
                .as_ref()
                .map(|token| token.as_str()),
            Some("token")
        );
        let again = parse_s3_credentials(format_s3_credentials(&credentials).as_bytes(), "kr");
        assert_eq!(again.unwrap(), credentials);
    }

    #[test]
    fn bad_s3_credentials_name_the_line_and_never_the_secret() {
        let cases: [(&[u8], &str); 6] = [
            (b"AWS_ACCESS_KEY_ID=a\n", "AWS_SECRET_ACCESS_KEY is missing"),
            (
                b"AWS_SECRET_ACCESS_KEY=hidden\n",
                "AWS_ACCESS_KEY_ID is missing",
            ),
            (
                b"AWS_ACCESS_KEY_ID=a\nAWS_SECRET=hidden\n",
                "line 2: unknown name",
            ),
            (
                b"AWS_ACCESS_KEY_ID=a\nAWS_ACCESS_KEY_ID=b\n",
                "line 2: AWS_ACCESS_KEY_ID is given twice",
            ),
            (
                b"AWS_SECRET_ACCESS_KEY=\"hidden\n",
                "line 1: unbalanced quotes",
            ),
            (b"hidden\n", "line 1: expected NAME=value"),
        ];
        for (text, expected) in cases {
            let error = parse_s3_credentials(text, "creds").unwrap_err();
            assert!(error.starts_with("creds"), "{error}");
            assert!(error.contains(expected), "{error}");
            assert!(!error.contains("hidden"), "{error}");
        }
    }
}
