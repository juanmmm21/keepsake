//! Almacén en un bucket S3 compatible (AWS, Garage, SeaweedFS, Ceph, R2...), con `opendal`.
//!
//! `opendal` es asíncrono; aquí se usa su operador bloqueante sobre el runtime compartido de los
//! almacenes remotos (`runtime`), para que el resto de keepsake siga siendo síncrono.

use std::ops::Range;
use std::time::Duration;

use opendal::layers::TimeoutLayer;
use opendal::{ErrorKind, Operator, blocking, options, services};
use zeroize::Zeroizing;

use crate::backend::{Backend, BackendError, BackendResult, check_range};
use crate::layout::{LISTED_DIRS, ObjectKind, ObjectRef};
use crate::runtime::runtime;

/// Prefijo de las URL de repositorio en S3: `s3:https://backup.example.com/example-bucket/prefix`.
pub const URL_SCHEME: &str = "s3:";

/// Región con la que se firma si no se da ninguna ni está en `AWS_REGION`/`AWS_DEFAULT_REGION`:
/// la que esperan casi todos los servicios compatibles.
const FALLBACK_REGION: &str = "us-east-1";

/// Lo que puede tardar una petición, o cada tramo de una subida o bajada, antes de darla por
/// perdida (pasajero: se reintenta). Sin esto, un servidor que deja de contestar sin cerrar la
/// conexión colgaría la copia para siempre. Holgado, como en SFTP: con partes de `PART_SIZE`, una
/// línea de ~45 KiB/s todavía sube cada parte a tiempo.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(120);

/// Tamaño de cada parte en las subidas en varias partes: el mínimo que admite S3 (salvo la
/// última). Lo que no pasa de aquí (índices, instantáneas, claves) va en un solo `PutObject`; un
/// paquete de ~16 MiB, en cuatro partes. Partes pequeñas: cada una es una petición corta, que el
/// tiempo máximo no corta en una línea lenta.
pub const PART_SIZE: usize = 5 * 1024 * 1024;

/// Partes de un mismo objeto que suben a la vez: con latencia alta, una sola petición en vuelo
/// deja la línea parada entre parte y parte. Los bytes ya están en memoria (`Buffer` reparte
/// trozos sin copiarlos), así que no cuesta memoria de más.
const PARTS_IN_FLIGHT: usize = 3;

/// Credenciales dadas a propósito (un fichero privado o el llavero del sistema). El secreto se
/// borra de la memoria al soltarlo y nunca sale en `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct S3Credentials {
    pub access_key_id: String,
    pub secret_access_key: Zeroizing<String>,
    pub session_token: Option<Zeroizing<String>>,
}

impl std::fmt::Debug for S3Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S3Credentials")
            .field("access_key_id", &self.access_key_id)
            .field("secret_access_key", &"<redacted>")
            .field(
                "session_token",
                &self.session_token.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

/// Dónde está el repositorio y, si se dan, con qué credenciales. Sin ellas salen del entorno
/// estándar de AWS (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`,
/// `AWS_PROFILE`...).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct S3Config {
    /// Con esquema: `https://backup.example.com` o `http://127.0.0.1:9000`.
    pub endpoint: String,
    pub bucket: String,
    /// Carpeta dentro del bucket, sin barras al principio ni al final; vacía es la raíz.
    pub prefix: String,
    /// `None`: la del entorno o, si no hay, `us-east-1`.
    pub region: Option<String>,
    /// `https://bucket.endpoint/...` en vez de `https://endpoint/bucket/...` (estilo de ruta, el
    /// que entienden todos los compatibles).
    pub virtual_host_style: bool,
    /// `None`: las del entorno de AWS. Con ellas, mandan sobre las del entorno.
    pub credentials: Option<S3Credentials>,
}

#[derive(Debug, thiserror::Error)]
pub enum S3UrlError {
    #[error("{url:?} is not an S3 repository URL: it must start with {URL_SCHEME:?}")]
    MissingScheme { url: String },

    #[error("{url:?} has no bucket: use s3:https://backup.example.com/example-bucket[/prefix]")]
    MissingBucket { url: String },

    #[error("{url:?} has an empty path segment")]
    EmptySegment { url: String },

    #[error("{url:?} must not carry credentials: use AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY")]
    Credentials { url: String },
}

impl S3Config {
    /// Interpreta `s3:[http[s]://]host[:port]/bucket[/prefix]`; sin esquema se entiende https.
    /// Región y estilo se dan aparte.
    pub fn from_url(url: &str) -> Result<Self, S3UrlError> {
        let owned = || url.to_owned();
        let rest = url
            .strip_prefix(URL_SCHEME)
            .ok_or_else(|| S3UrlError::MissingScheme { url: owned() })?;
        let (scheme, rest) = match rest.split_once("://") {
            Some((scheme @ ("http" | "https"), rest)) => (scheme, rest),
            Some(_) => return Err(S3UrlError::MissingScheme { url: owned() }),
            None => ("https", rest),
        };
        let mut segments = rest.trim_end_matches('/').split('/');
        let host = segments.next().unwrap_or_default();
        if host.contains('@') {
            return Err(S3UrlError::Credentials { url: owned() });
        }
        let bucket = segments
            .next()
            .filter(|bucket| !bucket.is_empty())
            .ok_or_else(|| S3UrlError::MissingBucket { url: owned() })?;
        if host.is_empty() {
            return Err(S3UrlError::EmptySegment { url: owned() });
        }
        let prefix: Vec<&str> = segments.collect();
        if prefix.iter().any(|segment| segment.is_empty()) {
            return Err(S3UrlError::EmptySegment { url: owned() });
        }
        Ok(Self {
            endpoint: format!("{scheme}://{host}"),
            bucket: bucket.to_owned(),
            prefix: prefix.join("/"),
            region: None,
            virtual_host_style: false,
            credentials: None,
        })
    }

    /// La URL tal como se escribe, para los mensajes.
    pub fn url(&self) -> String {
        let mut url = format!("{URL_SCHEME}{}/{}", self.endpoint, self.bucket);
        if !self.prefix.is_empty() {
            url.push('/');
            url.push_str(&self.prefix);
        }
        url
    }
}

pub struct S3Backend {
    operator: blocking::Operator,
    location: String,
}

impl std::fmt::Debug for S3Backend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S3Backend")
            .field("location", &self.location)
            .finish_non_exhaustive()
    }
}

impl S3Backend {
    /// Prepara el cliente sin tocar la red: un bucket que no existe o unas credenciales malas
    /// salen en la primera operación, con la URL en el mensaje.
    pub fn new(config: &S3Config) -> BackendResult<Self> {
        let location = config.url();
        let fail = |source: opendal::Error| BackendError::Io {
            location: location.clone(),
            source: std::io::Error::other(describe(&source)),
        };
        let mut builder = services::S3::default()
            .endpoint(&config.endpoint)
            .bucket(&config.bucket)
            .root(&format!("/{}", config.prefix))
            .default_region(FALLBACK_REGION)
            // Fuera de una máquina de EC2 (lo normal: un PC o un portátil), buscar credenciales
            // en sus metadatos tarda medio minuto en rendirse cuando no hay ninguna en el entorno.
            .disable_ec2_metadata();
        if let Some(region) = &config.region {
            builder = builder.region(region);
        }
        if config.virtual_host_style {
            builder = builder.enable_virtual_host_style();
        }
        // `opendal` prueba primero las credenciales fijas y solo sin ellas mira el entorno.
        if let Some(credentials) = &config.credentials {
            builder = builder
                .access_key_id(&credentials.access_key_id)
                .secret_access_key(&credentials.secret_access_key);
            if let Some(token) = &credentials.session_token {
                builder = builder.session_token(token);
            }
        }
        let runtime = runtime().map_err(|error| BackendError::Io {
            location: location.clone(),
            source: error,
        })?;
        let operator = Operator::new(builder).map_err(fail)?.layer(
            TimeoutLayer::new()
                .with_timeout(REQUEST_TIMEOUT)
                .with_io_timeout(REQUEST_TIMEOUT),
        );
        let operator = {
            let _guard = runtime.enter();
            blocking::Operator::new(operator).map_err(fail)?
        };
        Ok(Self { operator, location })
    }

    fn error(&self, object: Option<&ObjectRef>, error: opendal::Error) -> BackendError {
        if let (Some(object), ErrorKind::NotFound) = (object, error.kind()) {
            return BackendError::NotFound { object: *object };
        }
        let location = match object {
            Some(object) => format!("{}/{object}", self.location),
            None => self.location.clone(),
        };
        let source = std::io::Error::other(describe(&error));
        if is_transient(&error) {
            BackendError::Unavailable { location, source }
        } else {
            BackendError::Io { location, source }
        }
    }

    fn list_dir(&self, dir: &str, recursive: bool) -> BackendResult<Vec<String>> {
        let entries = self
            .operator
            .list_options(
                &format!("{dir}/"),
                options::ListOptions {
                    recursive,
                    ..Default::default()
                },
            )
            .map_err(|error| self.error(None, error))?;
        let mut paths: Vec<String> = entries
            .into_iter()
            .map(|entry| entry.path().to_owned())
            // Las «carpetas» que devuelve S3 (prefijos comunes o el propio `dir/`) no son objetos.
            .filter(|path| !path.ends_with('/'))
            .collect();
        paths.sort();
        Ok(paths)
    }
}

impl Backend for S3Backend {
    fn location(&self) -> String {
        self.location.clone()
    }

    fn list(&self, kind: ObjectKind) -> BackendResult<Vec<ObjectRef>> {
        let Some((dir, _)) = LISTED_DIRS.iter().find(|(_, listed)| *listed == kind) else {
            return Ok(if self.exists(&ObjectRef::Config)? {
                vec![ObjectRef::Config]
            } else {
                Vec::new()
            });
        };
        self.list_dir(dir, kind == ObjectKind::Pack)?
            .iter()
            .map(|path| ObjectRef::parse(path).map_err(BackendError::from))
            .collect()
    }

    fn size(&self, object: &ObjectRef) -> BackendResult<u64> {
        self.operator
            .stat(&object.path())
            .map(|metadata| metadata.content_length())
            .map_err(|error| self.error(Some(object), error))
    }

    fn get(&self, object: &ObjectRef, range: Option<Range<u64>>) -> BackendResult<Vec<u8>> {
        let path = object.path();
        let Some(range) = range else {
            return self
                .operator
                .read(&path)
                .map(|buffer| buffer.to_vec())
                .map_err(|error| self.error(Some(object), error));
        };
        // S3 no sabe pedir cero bytes y, si el rango se pasa del final, devuelve lo que hay (y
        // `opendal` lo da como error genérico): en esos casos se mira el tamaño, para que un
        // objeto truncado salga como tal y nunca pase por bueno.
        if range.is_empty() {
            check_range(object, self.size(object)?, &range)?;
            return Ok(Vec::new());
        }
        let wanted = range.end - range.start;
        let read = self.operator.read_options(
            &path,
            options::ReadOptions {
                range: range.clone().into(),
                ..Default::default()
            },
        );
        let error = match read {
            Ok(buffer) if buffer.len() as u64 == wanted => return Ok(buffer.to_vec()),
            Ok(buffer) => opendal::Error::new(
                ErrorKind::Unexpected,
                format!(
                    "the server returned {} bytes instead of {wanted}",
                    buffer.len()
                ),
            ),
            Err(error) if error.kind() == ErrorKind::NotFound => {
                return Err(BackendError::NotFound { object: *object });
            }
            Err(error) => error,
        };
        check_range(object, self.size(object)?, &range)?;
        // El objeto tiene los bytes pedidos y aun así llegaron menos: la respuesta se cortó por
        // el camino, y eso se arregla repitiendo.
        let error = match error.kind() {
            ErrorKind::Unexpected => error.set_temporary(),
            _ => error,
        };
        Err(self.error(Some(object), error))
    }

    fn put(&self, object: &ObjectRef, bytes: &[u8]) -> BackendResult<()> {
        // `If-None-Match: *`: el servidor rechaza la subida si la clave ya existe, sin la carrera
        // de mirar antes. Pasado `PART_SIZE`, `opendal` sube en varias partes y manda la condición
        // en `CompleteMultipartUpload`. En los dos casos el objeto aparece entero o no aparece: S3
        // no publica nada hasta completar, y si algo falla `opendal` aborta la subida para que
        // las partes no se queden guardadas (y facturando).
        let written = self.operator.write_options(
            &object.path(),
            bytes.to_vec(),
            options::WriteOptions {
                if_not_exists: true,
                chunk: Some(PART_SIZE),
                concurrent: PARTS_IN_FLIGHT,
                ..Default::default()
            },
        );
        match written {
            Ok(_) => Ok(()),
            Err(error) if error.kind() == ErrorKind::ConditionNotMatch => {
                Err(BackendError::AlreadyExists { object: *object })
            }
            // AWS contesta `409 ConditionalRequestConflict` si otra subida condicional de la misma
            // clave termina a la vez, y pide repetir; al repetir, la clave ya existe y el
            // reintento compara lo guardado con lo que se quería subir.
            Err(error) if error.kind() == ErrorKind::Conflict => {
                Err(self.error(Some(object), error.set_temporary()))
            }
            Err(error) => Err(self.error(Some(object), error)),
        }
    }

    fn delete(&self, object: &ObjectRef) -> BackendResult<()> {
        // Borrar en S3 no avisa si la clave no estaba; el contrato sí, para que un prune que
        // borra lo que ya no existe se note.
        self.size(object)?;
        self.operator
            .delete(&object.path())
            .map_err(|error| self.error(Some(object), error))
    }
}

/// Lo que vale la pena reintentar: `opendal` marca como temporales los fallos de red, los 5xx y
/// el 429. Se excluye la carga de credenciales, que también marca así: sin credenciales en el
/// entorno, insistir medio minuto solo retrasa el mensaje que dice cómo arreglarlo.
///
/// En una subida en partes, `opendal` marca como persistente cualquier fallo después de la
/// primera parte: quiere decir que ese escritor no se puede reanudar, y pisa lo de temporal. Aquí
/// el reintento repite la subida entera con un escritor nuevo (y `opendal` ya abortó la vieja),
/// así que esos fallos se vuelven a clasificar por lo que queda: sin respuesta del servidor (red,
/// tiempo agotado) o con un 5xx, 408, 429 o 499, pasajero; cualquier otra respuesta, no.
fn is_transient(error: &opendal::Error) -> bool {
    if error.to_string().contains("credential") {
        return false;
    }
    if error.is_temporary() || error.kind() == ErrorKind::RateLimited {
        return true;
    }
    error.is_persistent()
        && error.kind() == ErrorKind::Unexpected
        && http_status(error)
            .is_none_or(|status| status >= 500 || matches!(status, 408 | 429 | 499))
}

/// El código HTTP de la respuesta, si la hubo (`opendal` la guarda en el contexto del error).
fn http_status(error: &opendal::Error) -> Option<u16> {
    after(&error.to_string(), "status: ").and_then(|rest| {
        let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
        digits.parse::<u16>().ok()
    })
}

/// Una frase que se entienda en vez del volcado de `opendal` (cabeceras HTTP incluidas), con una
/// pista de qué mirar en los fallos de siempre: credenciales, bucket y red.
fn describe(error: &opendal::Error) -> String {
    let full = error.to_string();
    let status = http_status(error);
    let code = after(error.message(), "code: \"")
        .and_then(|rest| rest.split('"').next())
        .filter(|code| !code.is_empty());
    let http = status
        .map(|status| format!(" (HTTP {status})"))
        .unwrap_or_default();
    let mut sources = Vec::new();
    let mut source = std::error::Error::source(error);
    while let Some(cause) = source {
        sources.push(cause.to_string());
        source = cause.source();
    }
    let cause = sources.join(": ");

    if full.contains("signing credential") {
        return "no S3 credentials found: set AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY, or \
                AWS_PROFILE"
            .to_owned();
    }
    if code == Some("NoSuchBucket")
        || (status == Some(404) && error.kind() == ErrorKind::ConfigInvalid)
    {
        return format!("the bucket does not exist{http}");
    }
    let denied = matches!(
        code,
        Some("AccessDenied" | "InvalidAccessKeyId" | "SignatureDoesNotMatch")
    ) || matches!(status, Some(401 | 403))
        || error.kind() == ErrorKind::PermissionDenied;
    if denied {
        let code = code.map(|code| format!(", {code}")).unwrap_or_default();
        return format!("access denied{http}{code}: check the S3 credentials");
    }
    if status == Some(400) && code.is_none() {
        // Una petición HEAD fallida no trae cuerpo: con S3, casi siempre es la firma.
        return format!(
            "the server rejected the request{http}: check the S3 credentials and the region"
        );
    }
    if status.is_none() && !cause.is_empty() {
        return format!("cannot reach the S3 server: {cause}");
    }
    let what = code.map_or_else(|| error.kind().to_string(), str::to_owned);
    let mut text = format!("{what}{http}");
    let message = error.message().lines().next().unwrap_or_default();
    if code.is_none() && !message.is_empty() {
        text.push_str(": ");
        text.extend(message.chars().take(200));
    }
    if !cause.is_empty() {
        text.push_str(": ");
        text.push_str(&cause);
    }
    text
}

fn after<'a>(text: &'a str, marker: &str) -> Option<&'a str> {
    text.find(marker).map(|start| &text[start + marker.len()..])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credentials_never_show_their_secrets_in_debug_output() {
        let credentials = S3Credentials {
            access_key_id: "AKIDEXAMPLE".to_owned(),
            secret_access_key: Zeroizing::new("wJalrXUtnFEMI-secret".to_owned()),
            session_token: Some(Zeroizing::new("session-secret".to_owned())),
        };
        let mut config = S3Config::from_url("s3:backup.example.com/example-bucket").unwrap();
        config.credentials = Some(credentials);
        let shown = format!("{config:?}");
        assert!(shown.contains("AKIDEXAMPLE"));
        assert!(!shown.contains("wJalrXUtnFEMI-secret"));
        assert!(!shown.contains("session-secret"));
    }

    #[test]
    fn parses_repository_urls() {
        let config =
            S3Config::from_url("s3:https://backup.example.com/example-bucket/hosts/alice/")
                .unwrap();
        assert_eq!(config.endpoint, "https://backup.example.com");
        assert_eq!(config.bucket, "example-bucket");
        assert_eq!(config.prefix, "hosts/alice");
        assert_eq!(
            config.url(),
            "s3:https://backup.example.com/example-bucket/hosts/alice"
        );

        let local = S3Config::from_url("s3:http://127.0.0.1:9000/example-bucket").unwrap();
        assert_eq!(local.endpoint, "http://127.0.0.1:9000");
        assert_eq!(local.prefix, "");
        assert_eq!(local.url(), "s3:http://127.0.0.1:9000/example-bucket");

        let bare = S3Config::from_url("s3:backup.example.com/example-bucket").unwrap();
        assert_eq!(bare.endpoint, "https://backup.example.com");
    }

    #[test]
    fn storage_errors_read_as_a_sentence() {
        let response = |status: u16| format!("Parts {{ status: {status}, version: HTTP/1.1 }}");
        let cases = [
            (
                opendal::Error::new(ErrorKind::Unexpected, "signing http request")
                    .set_source(std::io::Error::other("failed to load signing credential")),
                "no S3 credentials",
            ),
            (
                opendal::Error::new(
                    ErrorKind::ConfigInvalid,
                    "S3Error { code: \"NoSuchBucket\", message: \"gone\" }",
                )
                .with_context("response", response(404)),
                "the bucket does not exist (HTTP 404)",
            ),
            (
                opendal::Error::new(
                    ErrorKind::PermissionDenied,
                    "S3Error { code: \"SignatureDoesNotMatch\", message: \"\" }",
                )
                .with_context("response", response(403)),
                "access denied (HTTP 403), SignatureDoesNotMatch: check the S3 credentials",
            ),
            (
                opendal::Error::new(ErrorKind::Unexpected, "")
                    .with_context("response", response(400)),
                "the server rejected the request (HTTP 400)",
            ),
            (
                opendal::Error::new(ErrorKind::Unexpected, "send http request")
                    .set_source(std::io::Error::other("connection refused")),
                "cannot reach the S3 server: connection refused",
            ),
        ];
        for (error, expected) in cases {
            let text = describe(&error);
            assert!(
                text.starts_with(expected),
                "{text:?} should start with {expected:?}"
            );
            assert!(!text.contains("headers"), "{text:?}");
        }
    }

    #[test]
    fn only_passing_failures_are_transient() {
        let response = |status: u16| format!("Parts {{ status: {status}, version: HTTP/1.1 }}");
        let unreachable = opendal::Error::new(ErrorKind::Unexpected, "send http request")
            .set_temporary()
            .set_source(std::io::Error::other("connection refused"));
        let busy = opendal::Error::new(ErrorKind::Unexpected, "SlowDown")
            .set_temporary()
            .with_context("response", response(503));
        let throttled =
            opendal::Error::new(ErrorKind::RateLimited, "").with_context("response", response(429));
        let no_credentials = opendal::Error::new(
            ErrorKind::Unexpected,
            "loading credential to sign http request",
        )
        .set_temporary();
        let denied = opendal::Error::new(ErrorKind::PermissionDenied, "AccessDenied")
            .with_context("response", response(403));
        assert!(is_transient(&unreachable));
        assert!(is_transient(&busy));
        assert!(is_transient(&throttled));
        assert!(!is_transient(&no_credentials));
        assert!(!is_transient(&denied));
    }

    #[test]
    fn a_multipart_upload_cut_halfway_is_transient() {
        let response = |status: u16| format!("Parts {{ status: {status}, version: HTTP/1.1 }}");
        let dropped = opendal::Error::new(ErrorKind::Unexpected, "send http request")
            .set_source(std::io::Error::other("connection refused"))
            .set_persistent();
        let part_timeout = opendal::Error::new(ErrorKind::Unexpected, "write part timeout")
            .set_temporary()
            .set_persistent();
        let busy = opendal::Error::new(ErrorKind::Unexpected, "SlowDown")
            .with_context("response", response(503))
            .set_persistent();
        let denied = opendal::Error::new(ErrorKind::PermissionDenied, "AccessDenied")
            .with_context("response", response(403))
            .set_persistent();
        let rejected = opendal::Error::new(ErrorKind::Unexpected, "EntityTooSmall")
            .with_context("response", response(400))
            .set_persistent();
        let corrupted =
            opendal::Error::new(ErrorKind::ChecksumMismatch, "BadDigest").set_persistent();
        assert!(is_transient(&dropped));
        assert!(is_transient(&part_timeout));
        assert!(is_transient(&busy));
        assert!(!is_transient(&denied));
        assert!(!is_transient(&rejected));
        assert!(!is_transient(&corrupted));
    }

    #[test]
    fn rejects_malformed_urls() {
        for (url, expected) in [
            ("https://backup.example.com/b", "scheme"),
            ("s3:ftp://backup.example.com/b", "scheme"),
            ("s3:https://backup.example.com", "bucket"),
            ("s3:https://backup.example.com/", "bucket"),
            ("s3:https:///example-bucket", "empty"),
            ("s3:https://backup.example.com/b//p", "empty"),
            ("s3:https://key:secret@backup.example.com/b", "credentials"),
        ] {
            let error = S3Config::from_url(url).unwrap_err();
            let matches = match expected {
                "scheme" => matches!(error, S3UrlError::MissingScheme { .. }),
                "bucket" => matches!(error, S3UrlError::MissingBucket { .. }),
                "empty" => matches!(error, S3UrlError::EmptySegment { .. }),
                _ => matches!(error, S3UrlError::Credentials { .. }),
            };
            assert!(matches, "{url}: {error}");
        }
    }

    /// Contra un servidor de verdad: `scripts/s3-test.sh` lo levanta en Docker, crea el bucket y
    /// lanza estas pruebas con `KEEPSAKE_TEST_S3_URL` y las credenciales en el entorno.
    fn test_backend() -> S3Backend {
        let base = std::env::var("KEEPSAKE_TEST_S3_URL")
            .expect("KEEPSAKE_TEST_S3_URL (run scripts/s3-test.sh)");
        let mut random = [0u8; 8];
        getrandom::fill(&mut random).unwrap();
        let prefix: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
        let config = S3Config::from_url(&format!("{base}/test-{prefix}")).unwrap();
        S3Backend::new(&config).unwrap()
    }

    #[test]
    #[ignore = "needs an S3 server: scripts/s3-test.sh"]
    fn satisfies_the_backend_contract() {
        crate::backend::contract::run(&test_backend());
    }

    #[test]
    #[ignore = "needs an S3 server: scripts/s3-test.sh"]
    fn satisfies_the_lock_contract() {
        crate::lock::tests::contract(std::sync::Arc::new(test_backend()));
    }

    #[test]
    #[ignore = "needs an S3 server: scripts/s3-test.sh"]
    fn concurrent_puts_of_the_same_object_leave_exactly_one() {
        let backend = test_backend();
        let object = ObjectRef::Lock(ks_core::ObjectId::of_stored(b"race"));
        let results: Vec<BackendResult<()>> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..8u8)
                .map(|n| {
                    let backend = &backend;
                    scope.spawn(move || backend.put(&object, &[n; 64]))
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        let won = results.iter().filter(|result| result.is_ok()).count();
        assert_eq!(won, 1, "{results:?}");
        assert!(
            results
                .iter()
                .all(|result| matches!(result, Ok(()) | Err(BackendError::AlreadyExists { .. })))
        );
        let stored = backend.get(&object, None).unwrap();
        assert_eq!(stored.len(), 64);
        assert!(stored.iter().all(|byte| *byte == stored[0]));
    }

    /// Datos distintos en cada parte y entre llamadas, para que una parte cambiada de sitio o
    /// mezclada entre dos subidas se note.
    fn multipart_payload(seed: u8) -> Vec<u8> {
        (0..(2 * PART_SIZE + PART_SIZE / 2) as u32)
            .map(|n| (n % 251) as u8 ^ seed ^ (n / PART_SIZE as u32) as u8)
            .collect()
    }

    #[test]
    #[ignore = "needs an S3 server: scripts/s3-test.sh"]
    fn objects_larger_than_a_part_round_trip() {
        let backend = test_backend();
        let object = ObjectRef::Pack(ks_core::ObjectId::of_stored(b"multipart"));
        let payload = multipart_payload(0);
        backend.put(&object, &payload).unwrap();
        assert_eq!(backend.size(&object).unwrap(), payload.len() as u64);
        assert_eq!(backend.get(&object, None).unwrap(), payload);
        // Un rango que cruza el límite entre la primera y la segunda parte.
        let seam = PART_SIZE as u64 - 100..PART_SIZE as u64 + 100;
        assert_eq!(
            backend.get(&object, Some(seam.clone())).unwrap(),
            payload[seam.start as usize..seam.end as usize]
        );
        assert!(matches!(
            backend.put(&object, &multipart_payload(1)),
            Err(BackendError::AlreadyExists { .. })
        ));
        assert_eq!(backend.get(&object, None).unwrap(), payload);
    }

    /// La condición `If-None-Match: *` va en `CompleteMultipartUpload`: de ocho subidas en partes
    /// del mismo objeto a la vez, se publica una entera y las demás se abortan (que no queden
    /// partes huérfanas lo comprueba `scripts/s3-test.sh` al acabar).
    #[test]
    #[ignore = "needs an S3 server: scripts/s3-test.sh"]
    fn concurrent_multipart_puts_of_the_same_object_leave_exactly_one() {
        let backend = test_backend();
        let object = ObjectRef::Pack(ks_core::ObjectId::of_stored(b"multipart race"));
        let payloads: Vec<Vec<u8>> = (0..8u8).map(multipart_payload).collect();
        let results: Vec<BackendResult<()>> = std::thread::scope(|scope| {
            let handles: Vec<_> = payloads
                .iter()
                .map(|payload| {
                    let backend = &backend;
                    scope.spawn(move || backend.put(&object, payload))
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        let winners: Vec<usize> = results
            .iter()
            .enumerate()
            .filter(|(_, result)| result.is_ok())
            .map(|(n, _)| n)
            .collect();
        assert_eq!(winners.len(), 1, "{results:?}");
        assert!(results.iter().all(|result| matches!(
            result,
            Ok(()) | Err(BackendError::AlreadyExists { .. } | BackendError::Unavailable { .. })
        )));
        assert_eq!(backend.get(&object, None).unwrap(), payloads[winners[0]]);
    }

    #[test]
    #[ignore = "needs an S3 server: scripts/s3-test.sh"]
    fn a_repository_round_trips_through_the_bucket() {
        use std::sync::Arc;

        use ks_core::{BlobType, ChunkerParams, KdfParams, Passphrase};

        use crate::Repository;

        let backend = Arc::new(test_backend());
        let passphrase = Passphrase::new("test passphrase");
        let fast = KdfParams {
            memory_kib: 64,
            iterations: 1,
            parallelism: 1,
        };
        let mut repo = Repository::init(
            Box::new(backend.clone()),
            &passphrase,
            fast,
            ChunkerParams::default(),
            1,
        )
        .unwrap();
        let data: Vec<u8> = (0..3_000_000u32).map(|n| (n % 251) as u8).collect();
        let id = repo.save_blob(BlobType::Data, &data).unwrap();
        repo.flush().unwrap();
        drop(repo);

        let reopened = Repository::open(Box::new(backend.clone()), &passphrase).unwrap();
        assert_eq!(reopened.read_blob(BlobType::Data, &id).unwrap(), data);
        assert!(matches!(
            Repository::init(
                Box::new(backend),
                &passphrase,
                fast,
                ChunkerParams::default(),
                1
            ),
            Err(crate::RepoError::AlreadyInitialized { .. })
        ));
    }
}
