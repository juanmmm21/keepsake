//! Almacén en un servidor SFTP (un NAS, una máquina propia con OpenSSH), con `russh`.
//!
//! No va con `opendal` como S3: su SFTP escribe directamente con el nombre final, así que una
//! subida cortada dejaría un objeto a medias con un nombre válido. Aquí se hace como en la
//! carpeta local: temporal en la misma carpeta, `fsync` y publicación con un enlace duro que falla
//! si el nombre ya existe (`hardlink@openssh.com`; si el servidor no lo tiene, `SSH_FXP_RENAME`,
//! que en SFTP v3 tampoco pisa un fichero existente).
//!
//! Si la conexión se cae (red cortada, servidor reiniciado), la operación en curso falla como
//! pasajera (`BackendError::Unavailable`) y la siguiente abre una conexión nueva, con las mismas
//! comprobaciones que la primera: los reintentos los pone `retry`, encima de este almacén.
//!
//! La clave del servidor se comprueba siempre contra `known_hosts`, sin aceptar nunca una nueva
//! por su cuenta. Se entra con una clave que no tenga frase o con el agente SSH: keepsake no pide
//! ni guarda contraseñas de SSH.

use std::borrow::Cow;
use std::collections::HashSet;
use std::io::SeekFrom;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use russh::client;
use russh::keys::agent::AgentIdentity;
use russh::keys::agent::client::AgentClient;
use russh::keys::{self, Algorithm, HashAlg, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh_sftp::client::SftpSession;
use russh_sftp::client::error::Error as SftpError;
use russh_sftp::protocol::{OpenFlags, StatusCode};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tokio::runtime::Runtime;

use crate::backend::{Backend, BackendError, BackendResult, check_range};
use crate::layout::{LISTED_DIRS, LayoutError, ObjectKind, ObjectRef};
use crate::local::TEMP_SUFFIX;
use crate::runtime::runtime;

/// Prefijo de las URL de repositorio por SFTP: `sftp://alice@backup.example.com/srv/keepsake` o,
/// como `scp`, `sftp:alice@backup.example.com:keepsake` (relativa a la carpeta de inicio).
pub const URL_SCHEME: &str = "sftp:";

const DEFAULT_PORT: u16 = 22;

/// Lo que puede tardar en abrirse la sesión entera (TCP, SSH, autenticación y SFTP).
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// Lo que puede tardar el servidor en contestar a una petición. Holgado: un `fsync` de un paquete
/// de 16 MiB en un disco lento o un NAS dormido tarda.
const REQUEST_TIMEOUT_SECS: u64 = 120;

/// Mantiene viva la conexión entre paquetes cuando el disco va lento, y detecta antes una caída.
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);

/// Dónde está el repositorio y cómo se entra. Las credenciales no van aquí: la clave se da como
/// fichero y la frase de una clave protegida la guarda el agente SSH.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SftpConfig {
    /// `None`: el usuario local (`USER`), como hace `ssh`.
    pub user: Option<String>,
    /// Nombre o dirección; una IPv6 va sin corchetes.
    pub host: String,
    pub port: u16,
    /// Carpeta del repositorio en el servidor: absoluta, o relativa a la carpeta de inicio del
    /// usuario. Sin barra al final (salvo que sea `/`).
    pub path: String,
    /// Clave privada sin frase con la que entrar. `None`: el agente SSH y después las claves de
    /// siempre de `~/.ssh` (`id_ed25519`, `id_ecdsa`, `id_rsa`) que no tengan frase.
    pub key: Option<PathBuf>,
    /// Fichero de claves de servidores conocidas. `None`: `~/.ssh/known_hosts` y
    /// `/etc/ssh/ssh_known_hosts`, como `ssh`.
    pub known_hosts: Option<PathBuf>,
}

#[derive(Debug, thiserror::Error)]
pub enum SftpUrlError {
    #[error("{url:?} is not an SFTP repository URL: it must start with {URL_SCHEME:?}")]
    MissingScheme { url: String },

    #[error(
        "{url:?} has no host: use sftp://user@backup.example.com/path or sftp:user@backup.example.com:path"
    )]
    MissingHost { url: String },

    #[error(
        "{url:?} has no path: use sftp://user@backup.example.com/path or sftp:user@backup.example.com:path"
    )]
    MissingPath { url: String },

    #[error("{url:?} has an invalid port")]
    InvalidPort { url: String },

    #[error(
        "{url:?} must not carry a password: keepsake signs in with an SSH key or the SSH agent"
    )]
    Credentials { url: String },
}

impl SftpConfig {
    /// Interpreta `sftp://[user@]host[:port]/path` (absoluta; `/~/path` es relativa a la carpeta
    /// de inicio) o `sftp:[user@]host:path` (como `scp`). Una IPv6 va entre corchetes.
    pub fn from_url(url: &str) -> Result<Self, SftpUrlError> {
        let owned = || url.to_owned();
        let rest = url
            .strip_prefix(URL_SCHEME)
            .ok_or_else(|| SftpUrlError::MissingScheme { url: owned() })?;
        let (user, host, port, path) = match rest.strip_prefix("//") {
            Some(rest) => {
                let (authority, path) = rest.find('/').map_or((rest, ""), |at| rest.split_at(at));
                let (user, host_port) = match authority.rsplit_once('@') {
                    Some((user, _)) if user.contains(':') => {
                        return Err(SftpUrlError::Credentials { url: owned() });
                    }
                    Some((user, host_port)) => (Some(user), host_port),
                    None => (None, authority),
                };
                let (host, port) = split_port(host_port)
                    .ok_or_else(|| SftpUrlError::InvalidPort { url: owned() })?;
                let path = match path.strip_prefix("/~") {
                    Some("") => "",
                    Some(relative) if relative.starts_with('/') => &relative[1..],
                    _ => path,
                };
                (user, host, port, path)
            }
            None => {
                // `user:secret@host:path` no se puede escribir sin ambigüedad en esta forma; si
                // lo parece, se rechaza antes de que la contraseña acabe en un mensaje de error.
                let (user, rest) = match rest.split_once('@') {
                    Some((before, after)) if before.contains(':') && after.contains(':') => {
                        return Err(SftpUrlError::Credentials { url: owned() });
                    }
                    Some((user, after)) if !user.contains(['/', ':', '[']) => (Some(user), after),
                    _ => (None, rest),
                };
                let (host, path) = match rest.strip_prefix('[') {
                    Some(bracketed) => {
                        let (host, after) = bracketed
                            .split_once(']')
                            .ok_or_else(|| SftpUrlError::MissingHost { url: owned() })?;
                        let path = after
                            .strip_prefix(':')
                            .ok_or_else(|| SftpUrlError::MissingPath { url: owned() })?;
                        (host, path)
                    }
                    None => rest
                        .split_once(':')
                        .ok_or_else(|| SftpUrlError::MissingPath { url: owned() })?,
                };
                (user, host, DEFAULT_PORT, path)
            }
        };
        if host.is_empty() || user.is_some_and(str::is_empty) {
            return Err(SftpUrlError::MissingHost { url: owned() });
        }
        let path = match path.trim_end_matches('/') {
            "" if path.starts_with('/') => "/",
            trimmed => trimmed,
        };
        if path.is_empty() {
            return Err(SftpUrlError::MissingPath { url: owned() });
        }
        Ok(Self {
            user: user.map(str::to_owned),
            host: host.to_owned(),
            port,
            path: path.to_owned(),
            key: None,
            known_hosts: None,
        })
    }

    /// La URL en su forma larga, para los mensajes.
    pub fn url(&self) -> String {
        let user = self
            .user
            .as_ref()
            .map(|user| format!("{user}@"))
            .unwrap_or_default();
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let port = if self.port == DEFAULT_PORT {
            String::new()
        } else {
            format!(":{}", self.port)
        };
        let path = if self.path.starts_with('/') {
            self.path.clone()
        } else {
            format!("/~/{}", self.path)
        };
        format!("{URL_SCHEME}//{user}{host}{port}{path}")
    }

    /// Como lo escribe `known_hosts`: `host` en el puerto 22 y `[host]:puerto` en los demás.
    fn known_hosts_name(&self) -> String {
        if self.port == DEFAULT_PORT {
            self.host.clone()
        } else {
            format!("[{}]:{}", self.host, self.port)
        }
    }
}

/// `host[:port]`, con la IPv6 entre corchetes. `None` si el puerto no es un número válido.
fn split_port(host_port: &str) -> Option<(&str, u16)> {
    let (host, port) = match host_port.strip_prefix('[') {
        Some(bracketed) => {
            let (host, after) = bracketed.split_once(']')?;
            match after {
                "" => (host, None),
                _ => (host, Some(after.strip_prefix(':')?)),
            }
        }
        None => match host_port.rsplit_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (host_port, None),
        },
    };
    match port {
        None => Some((host, DEFAULT_PORT)),
        Some(port) => port
            .parse::<u16>()
            .ok()
            .filter(|port| *port != 0)
            .map(|port| (host, port)),
    }
}

/// Una sesión abierta. Se comparte entre hilos y se cambia entera por otra si se cae.
struct Connection {
    sftp: SftpSession,
    /// La sesión SSH tiene que seguir abierta mientras se use su canal SFTP.
    ssh: client::Handle<HostKeyCheck>,
}

/// Por qué no se pudo abrir la sesión, y si tiene sentido volver a intentarlo.
struct ConnectFailure {
    message: String,
    /// Red, tiempo agotado o sesión rechazada por el camino; no lo es una clave de servidor
    /// desconocida ni una autenticación fallida.
    transient: bool,
}

impl ConnectFailure {
    fn transient(message: String) -> Self {
        Self {
            message,
            transient: true,
        }
    }

    fn permanent(message: String) -> Self {
        Self {
            message,
            transient: false,
        }
    }

    fn into_error(self, location: &str) -> BackendError {
        let location = location.to_owned();
        let source = std::io::Error::other(self.message);
        if self.transient {
            BackendError::Unavailable { location, source }
        } else {
            BackendError::Io { location, source }
        }
    }
}

pub struct SftpBackend {
    config: SftpConfig,
    user: String,
    /// `None` cuando la última se cayó: la siguiente operación abre otra.
    connection: Mutex<Option<Arc<Connection>>>,
    runtime: &'static Runtime,
    root: String,
    location: String,
    /// Carpetas que ya se sabe que existen, para no preguntar por ellas en cada subida.
    known_dirs: Mutex<HashSet<String>>,
}

impl std::fmt::Debug for SftpBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SftpBackend")
            .field("location", &self.location)
            .finish_non_exhaustive()
    }
}

impl SftpBackend {
    /// Abre la conexión: servidor inalcanzable, clave del servidor desconocida o cambiada y
    /// autenticación fallida salen aquí, con la URL en el mensaje.
    pub fn connect(config: &SftpConfig) -> BackendResult<Self> {
        let location = config.url();
        let fail = |message: String| BackendError::Io {
            location: location.clone(),
            source: std::io::Error::other(message),
        };
        let runtime = runtime().map_err(|error| BackendError::Io {
            location: location.clone(),
            source: error,
        })?;
        let user = match &config.user {
            Some(user) => user.clone(),
            None => std::env::var("USER")
                .ok()
                .filter(|user| !user.is_empty())
                .ok_or_else(|| {
                    fail("no SSH user: write it in the URL, as sftp://user@host/path".to_owned())
                })?,
        };
        let connection = open_connection(runtime, config, &user)
            .map_err(|failure| failure.into_error(&location))?;
        Ok(Self {
            config: config.clone(),
            user,
            connection: Mutex::new(Some(Arc::new(connection))),
            runtime,
            root: config.path.clone(),
            location,
            known_dirs: Mutex::new(HashSet::new()),
        })
    }

    /// La sesión en uso o, si se cayó, una nueva. El cerrojo se mantiene mientras se conecta: si
    /// varios hilos ven la caída a la vez, uno reconecta y los demás esperan y la aprovechan.
    fn session(&self) -> BackendResult<Arc<Connection>> {
        let mut current = self
            .connection
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(connection) = current.as_ref()
            && !connection.ssh.is_closed()
        {
            return Ok(connection.clone());
        }
        *current = None;
        let fresh = Arc::new(
            open_connection(self.runtime, &self.config, &self.user)
                .map_err(|failure| failure.into_error(&self.location))?,
        );
        *current = Some(fresh.clone());
        Ok(fresh)
    }

    /// Deja de usar una sesión que ha fallado, si nadie la ha cambiado ya por otra.
    fn forget(&self, broken: &Arc<Connection>) {
        let mut current = self
            .connection
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if current
            .as_ref()
            .is_some_and(|connection| Arc::ptr_eq(connection, broken))
        {
            *current = None;
        }
    }

    /// Hace una operación con la sesión en uso. Tras un fallo pasajero la sesión no se vuelve a
    /// usar: una petición sin respuesta puede dejar el canal desfasado, y abrir otra es barato al
    /// lado de lo que se tarda en notar la caída.
    fn run<T>(
        &self,
        operation: impl AsyncFnOnce(&Connection) -> BackendResult<T>,
    ) -> BackendResult<T> {
        let connection = self.session()?;
        let result = self.runtime.block_on(operation(&connection));
        if let Err(error) = &result
            && error.is_transient()
        {
            self.forget(&connection);
        }
        result
    }

    /// Ruta en el servidor de una ruta del repositorio (`""` es la raíz).
    fn remote(&self, relative: &str) -> String {
        match (relative, self.root.ends_with('/')) {
            ("", _) => self.root.clone(),
            (_, true) => format!("{}{relative}", self.root),
            (_, false) => format!("{}/{relative}", self.root),
        }
    }

    /// Un estado de SFTP es la respuesta del servidor (permiso, no existe, disco lleno) y no
    /// cambia por insistir; cualquier otro fallo (tiempo agotado, conexión cortada, respuesta
    /// que no cuadra) es de la conexión.
    fn error_at(&self, relative: &str, error: &SftpError) -> BackendError {
        let location = self.location_of(relative);
        match error {
            SftpError::Status(_) => {
                let kind = if status_is(error, StatusCode::PermissionDenied) {
                    std::io::ErrorKind::PermissionDenied
                } else {
                    std::io::ErrorKind::Other
                };
                BackendError::Io {
                    location,
                    source: std::io::Error::new(kind, describe(error)),
                }
            }
            _ => BackendError::Unavailable {
                location,
                source: std::io::Error::other(describe(error)),
            },
        }
    }

    fn error(&self, object: &ObjectRef, error: &SftpError) -> BackendError {
        if status_is(error, StatusCode::NoSuchFile) {
            BackendError::NotFound { object: *object }
        } else {
            self.error_at(&object.path(), error)
        }
    }

    /// Los fallos de leer o escribir un fichero abierto llegan como `io::Error`; dentro va el
    /// error de SFTP cuando lo hay. Sin él, salvo un fichero más corto de lo esperado, es la
    /// conexión la que ha fallado.
    fn io_error(&self, relative: &str, source: std::io::Error) -> BackendError {
        let location = self.location_of(relative);
        let transient = match source
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<SftpError>())
        {
            Some(SftpError::Status(_)) => false,
            Some(_) => true,
            None => source.kind() != std::io::ErrorKind::UnexpectedEof,
        };
        if transient {
            BackendError::Unavailable { location, source }
        } else {
            BackendError::Io { location, source }
        }
    }

    fn location_of(&self, relative: &str) -> String {
        if relative.is_empty() {
            self.location.clone()
        } else {
            format!("{}/{relative}", self.location)
        }
    }

    /// Entradas de una carpeta del repositorio, como rutas relativas. Una carpeta que no existe
    /// está vacía, como en la carpeta local.
    fn read_dir(&self, relative: &str) -> BackendResult<Vec<String>> {
        let entries = self.run(async |connection| {
            match connection.sftp.read_dir(self.remote(relative)).await {
                Ok(entries) => Ok(Some(entries)),
                Err(error) if status_is(&error, StatusCode::NoSuchFile) => Ok(None),
                Err(error) => Err(self.error_at(relative, &error)),
            }
        })?;
        let Some(entries) = entries else {
            return Ok(Vec::new());
        };
        let mut names = Vec::new();
        for entry in entries {
            let raw = entry.file_name();
            let Ok(name) = raw.to_str() else {
                return Err(BackendError::Layout(LayoutError {
                    path: format!("{relative}/{}", raw.to_string_lossy()),
                }));
            };
            // `.` y `..`, temporales de una subida cortada y ocultos que dejan otros programas.
            if name.starts_with('.') || name.ends_with(TEMP_SUFFIX) {
                continue;
            }
            names.push(format!("{relative}/{name}"));
        }
        names.sort();
        Ok(names)
    }

    async fn file_size(
        &self,
        object: &ObjectRef,
        file: &russh_sftp::client::fs::File,
    ) -> BackendResult<u64> {
        file.metadata()
            .await
            .map(|metadata| metadata.len())
            .map_err(|error| self.error(object, &error))
    }

    async fn exists_remote(
        &self,
        connection: &Connection,
        object: &ObjectRef,
    ) -> BackendResult<bool> {
        match connection.sftp.metadata(self.remote(&object.path())).await {
            Ok(_) => Ok(true),
            Err(error) if status_is(&error, StatusCode::NoSuchFile) => Ok(false),
            Err(error) => Err(self.error(object, &error)),
        }
    }

    /// Crea la carpeta del repositorio `relative` y las que le faltan por encima, raíz incluida.
    async fn ensure_dir(&self, connection: &Connection, relative: &str) -> BackendResult<()> {
        let full = self.remote(relative);
        if self.is_known_dir(&full) {
            return Ok(());
        }
        // Lo normal es que ya exista: una pregunta en vez de una por nivel.
        if let Ok(metadata) = connection.sftp.metadata(full.as_str()).await
            && metadata.is_dir()
        {
            self.remember_dir(full);
            return Ok(());
        }
        let mut path = if full.starts_with('/') {
            String::from("/")
        } else {
            String::new()
        };
        for part in full.split('/').filter(|part| !part.is_empty()) {
            if !path.is_empty() && !path.ends_with('/') {
                path.push('/');
            }
            path.push_str(part);
            if self.is_known_dir(&path) {
                continue;
            }
            if let Err(error) = connection.sftp.create_dir(path.as_str()).await {
                // Ya existía (o la acaba de crear otro hilo): vale si es una carpeta.
                let is_dir = connection
                    .sftp
                    .metadata(path.as_str())
                    .await
                    .is_ok_and(|metadata| metadata.is_dir());
                if !is_dir {
                    let location = format!("{}: {path}", self.location);
                    let source = std::io::Error::other(format!(
                        "cannot create the folder: {}",
                        describe(&error)
                    ));
                    return Err(match error {
                        SftpError::Status(_) => BackendError::Io { location, source },
                        _ => BackendError::Unavailable { location, source },
                    });
                }
            }
            self.remember_dir(path.clone());
        }
        Ok(())
    }

    fn is_known_dir(&self, path: &str) -> bool {
        self.known_dirs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(path)
    }

    fn remember_dir(&self, path: String) {
        self.known_dirs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(path);
    }

    async fn upload(
        &self,
        connection: &Connection,
        temp: &str,
        bytes: &[u8],
    ) -> std::io::Result<()> {
        // EXCLUDE: el temporal tiene un nombre aleatorio, pero si chocara no se pisa nada.
        let mut file = connection
            .sftp
            .open_with_flags(
                temp,
                OpenFlags::CREATE | OpenFlags::EXCLUDE | OpenFlags::WRITE,
            )
            .await
            .map_err(std::io::Error::from)?;
        file.write_all(bytes).await?;
        file.flush().await?;
        // Sin `fsync@openssh.com` en el servidor no hace nada: es lo más que se puede pedir.
        file.sync_all().await.map_err(std::io::Error::from)?;
        file.shutdown().await
    }

    async fn put_async(
        &self,
        connection: &Connection,
        object: &ObjectRef,
        bytes: &[u8],
    ) -> BackendResult<()> {
        let relative = object.path();
        let (dir, name) = relative.rsplit_once('/').unwrap_or(("", relative.as_str()));
        self.ensure_dir(connection, dir).await?;
        // Mirar antes ahorra subir 16 MiB para nada; lo que manda es el enlace de después.
        if self.exists_remote(connection, object).await? {
            return Err(BackendError::AlreadyExists { object: *object });
        }
        let temp = self.remote(&format!(
            "{}.{name}.{}{TEMP_SUFFIX}",
            if dir.is_empty() {
                String::new()
            } else {
                format!("{dir}/")
            },
            random_suffix().map_err(|source| BackendError::Io {
                location: self.location_of(&relative),
                source,
            })?
        ));
        let target = self.remote(&relative);
        if let Err(error) = self.upload(connection, &temp, bytes).await {
            discard(connection, &temp).await;
            return Err(self.io_error(&relative, error));
        }
        let sftp = &connection.sftp;
        let published = match sftp.hardlink(temp.as_str(), target.as_str()).await {
            Ok(true) => {
                discard(connection, &temp).await;
                Ok(())
            }
            Ok(false) => {
                let renamed = sftp.rename(temp.as_str(), target.as_str()).await;
                if renamed.is_err() {
                    discard(connection, &temp).await;
                }
                renamed
            }
            Err(error) => {
                discard(connection, &temp).await;
                Err(error)
            }
        };
        match published {
            Ok(()) => Ok(()),
            // SFTP v3 no tiene un código para «ya existe»: se mira si el nombre está ocupado.
            Err(SftpError::Status(_)) if self.exists_remote(connection, object).await? => {
                Err(BackendError::AlreadyExists { object: *object })
            }
            Err(error) => Err(self.error(object, &error)),
        }
    }
}

/// Borra un temporal que ya no sirve. Si no se puede (conexión caída), se queda: el listado no ve
/// los temporales y no estorban a ninguna copia, así que no merece tapar el error de verdad, que
/// es el que se devuelve.
async fn discard(connection: &Connection, temp: &str) {
    let _ = connection.sftp.remove_file(temp).await;
}

impl Backend for SftpBackend {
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
        let paths = if kind == ObjectKind::Pack {
            let mut paths = Vec::new();
            for shard in self.read_dir(dir)? {
                paths.extend(self.read_dir(&shard)?);
            }
            paths
        } else {
            self.read_dir(dir)?
        };
        paths
            .iter()
            .map(|path| ObjectRef::parse(path).map_err(BackendError::from))
            .collect()
    }

    fn size(&self, object: &ObjectRef) -> BackendResult<u64> {
        self.run(async |connection| {
            connection
                .sftp
                .metadata(self.remote(&object.path()))
                .await
                .map(|metadata| metadata.len())
                .map_err(|error| self.error(object, &error))
        })
    }

    fn get(&self, object: &ObjectRef, range: Option<Range<u64>>) -> BackendResult<Vec<u8>> {
        let relative = object.path();
        self.run(async |connection| {
            let mut file = connection
                .sftp
                .open(self.remote(&relative))
                .await
                .map_err(|error| self.error(object, &error))?;
            let Some(range) = range else {
                let mut bytes = Vec::new();
                file.read_to_end(&mut bytes)
                    .await
                    .map_err(|error| self.io_error(&relative, error))?;
                return Ok(bytes);
            };
            if range.is_empty() {
                check_range(object, self.file_size(object, &file).await?, &range)?;
                return Ok(Vec::new());
            }
            // Se lee sin preguntar antes el tamaño (una ida y vuelta menos por trozo leído); el
            // tamaño solo se mira si faltan bytes, para decir que el objeto está truncado.
            let mut bytes = vec![0u8; (range.end - range.start) as usize];
            file.seek(SeekFrom::Start(range.start))
                .await
                .map_err(|error| self.io_error(&relative, error))?;
            if let Err(error) = file.read_exact(&mut bytes).await {
                if error.kind() == std::io::ErrorKind::UnexpectedEof {
                    check_range(object, self.file_size(object, &file).await?, &range)?;
                }
                return Err(self.io_error(&relative, error));
            }
            Ok(bytes)
        })
    }

    fn put(&self, object: &ObjectRef, bytes: &[u8]) -> BackendResult<()> {
        self.run(async |connection| self.put_async(connection, object, bytes).await)
    }

    fn delete(&self, object: &ObjectRef) -> BackendResult<()> {
        self.run(async |connection| {
            connection
                .sftp
                .remove_file(self.remote(&object.path()))
                .await
                .map_err(|error| self.error(object, &error))
        })
    }
}

fn status_is(error: &SftpError, code: StatusCode) -> bool {
    matches!(error, SftpError::Status(status) if status.status_code == code)
}

/// Una frase que se entienda para los fallos de SFTP de siempre.
fn describe(error: &SftpError) -> String {
    match error {
        SftpError::Status(status) if status.error_message.is_empty() => {
            status.status_code.to_string()
        }
        SftpError::Status(status) => format!("{}: {}", status.status_code, status.error_message),
        SftpError::Timeout => format!("the SFTP server did not answer in {REQUEST_TIMEOUT_SECS} s"),
        SftpError::IO(message) => format!("the SSH connection failed: {message}"),
        other => other.to_string(),
    }
}

fn random_suffix() -> std::io::Result<String> {
    let mut random = [0u8; 8];
    getrandom::fill(&mut random).map_err(|error| std::io::Error::other(error.to_string()))?;
    Ok(random.iter().map(|byte| format!("{byte:02x}")).collect())
}

/// Abre una sesión con un tiempo máximo para todo el proceso.
fn open_connection(
    runtime: &Runtime,
    config: &SftpConfig,
    user: &str,
) -> Result<Connection, ConnectFailure> {
    runtime.block_on(async {
        tokio::time::timeout(CONNECT_TIMEOUT, open_session(config, user))
            .await
            .unwrap_or_else(|_| {
                Err(ConnectFailure::transient(format!(
                    "{}:{} did not complete the SSH connection in {} s",
                    config.host,
                    config.port,
                    CONNECT_TIMEOUT.as_secs()
                )))
            })
    })
}

/// Conecta, comprueba la clave del servidor, entra y abre el subsistema SFTP. Los errores son
/// frases para el usuario.
async fn open_session(config: &SftpConfig, user: &str) -> Result<Connection, ConnectFailure> {
    let files = known_hosts_files(config);
    let mut ssh_config = client::Config {
        keepalive_interval: Some(KEEPALIVE_INTERVAL),
        // Cada lectura de un trozo son peticiones pequeñas que esperan respuesta: con Nagle,
        // cada una se queda en el socket esperando un ACK retrasado.
        nodelay: true,
        ..Default::default()
    };
    ssh_config.preferred.key = Cow::Owned(prefer_recorded(
        &ssh_config.preferred.key,
        &recorded_algorithms(config, &files),
    ));
    let verdict = Arc::new(Mutex::new(None));
    let handler = HostKeyCheck {
        host: config.host.clone(),
        port: config.port,
        shown: config.known_hosts_name(),
        files,
        verdict: verdict.clone(),
    };
    let address = format!("{}:{}", config.host, config.port);
    let connected = client::connect(
        Arc::new(ssh_config),
        (config.host.as_str(), config.port),
        handler,
    )
    .await;
    let mut ssh = match connected {
        Ok(ssh) => ssh,
        Err(error) => {
            let rejected = verdict
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take();
            return Err(match rejected {
                Some(reason) => {
                    ConnectFailure::permanent(format!("host key verification failed: {reason}"))
                }
                None => ConnectFailure::transient(format!("cannot connect to {address}: {error}")),
            });
        }
    };
    authenticate(&mut ssh, user, config.key.as_deref())
        .await
        .map_err(ConnectFailure::permanent)?;
    let channel = ssh.channel_open_session().await.map_err(|error| {
        ConnectFailure::transient(format!("{address} refused an SSH session: {error}"))
    })?;
    channel
        .request_subsystem(true, "sftp")
        .await
        .map_err(|error| {
            ConnectFailure::transient(format!("{address} does not offer SFTP: {error}"))
        })?;
    let sftp_config = russh_sftp::client::Config {
        request_timeout_secs: REQUEST_TIMEOUT_SECS,
        ..Default::default()
    };
    let sftp = SftpSession::new_with_config(channel.into_stream(), sftp_config)
        .await
        .map_err(|error| {
            ConnectFailure::transient(format!(
                "{address} does not offer SFTP: {}",
                describe(&error)
            ))
        })?;
    Ok(Connection { sftp, ssh })
}

fn known_hosts_files(config: &SftpConfig) -> Vec<PathBuf> {
    if let Some(file) = &config.known_hosts {
        return vec![file.clone()];
    }
    let mut files = Vec::new();
    if let Some(home) = std::env::var_os("HOME").filter(|home| !home.is_empty()) {
        files.push(PathBuf::from(home).join(".ssh/known_hosts"));
    }
    files.push(PathBuf::from("/etc/ssh/ssh_known_hosts"));
    files
}

/// Tipos de clave que `known_hosts` tiene apuntados para el servidor. Un fichero ilegible no se
/// ignora: lo vuelve a leer la comprobación de la clave, que sí da el error.
fn recorded_algorithms(config: &SftpConfig, files: &[PathBuf]) -> Vec<Algorithm> {
    files
        .iter()
        .filter_map(|file| {
            keys::known_hosts::known_host_keys_path(&config.host, config.port, file).ok()
        })
        .flatten()
        .map(|(_, key)| key.algorithm())
        .collect()
}

/// Pide primero los tipos de clave apuntados, como `ssh`: un servidor con varias claves enseña
/// así la que se conoce, en vez de una que parecería nueva.
fn prefer_recorded(supported: &[Algorithm], recorded: &[Algorithm]) -> Vec<Algorithm> {
    let is_recorded = |algorithm: &&Algorithm| {
        recorded.iter().any(|known| {
            known == *algorithm
                // Una clave RSA firma con varios hash, y cada uno es un «algoritmo» distinto.
                || matches!((known, algorithm), (Algorithm::Rsa { .. }, Algorithm::Rsa { .. }))
        })
    };
    let (mut preferred, others): (Vec<&Algorithm>, Vec<&Algorithm>) =
        supported.iter().partition(is_recorded);
    preferred.extend(others);
    preferred.into_iter().cloned().collect()
}

/// Comprueba la clave del servidor durante el saludo SSH; si la rechaza, deja el motivo para
/// el mensaje de error (russh solo dice «clave desconocida»).
pub struct HostKeyCheck {
    host: String,
    port: u16,
    shown: String,
    files: Vec<PathBuf>,
    verdict: Arc<Mutex<Option<String>>>,
}

impl HostKeyCheck {
    fn check(&self, key: &keys::PublicKey) -> Result<(), String> {
        for file in &self.files {
            match keys::check_known_hosts_path(&self.host, self.port, key, file) {
                Ok(true) => return Ok(()),
                Ok(false) => {}
                Err(keys::Error::KeyChanged { line }) => {
                    return Err(format!(
                        "the key of {} does not match the one recorded in {}, line {line}: the \
                         server may have been reinstalled, or someone may be intercepting the \
                         connection. Check its fingerprint, {}, before replacing that line",
                        self.shown,
                        file.display(),
                        key.fingerprint(HashAlg::Sha256)
                    ));
                }
                Err(error) => return Err(format!("cannot read {}: {error}", file.display())),
            }
        }
        let files: Vec<String> = self
            .files
            .iter()
            .map(|file| file.display().to_string())
            .collect();
        Err(format!(
            "{} is not in {}. Check that its key fingerprint is {} and record it, for example by \
             connecting once with ssh",
            self.shown,
            files.join(" or "),
            key.fingerprint(HashAlg::Sha256)
        ))
    }
}

impl client::Handler for HostKeyCheck {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let outcome = match server_key {
            PublicKeyOrCertificate::PublicKey { key, .. } => self.check(key),
            // No se piden certificados de servidor; si llega uno, no hay con qué comprobarlo.
            PublicKeyOrCertificate::Certificate(_) => {
                Err("the server sent a host certificate, which keepsake does not check".to_owned())
            }
        };
        match outcome {
            Ok(()) => Ok(true),
            Err(reason) => {
                *self.verdict.lock().unwrap_or_else(PoisonError::into_inner) = Some(reason);
                Ok(false)
            }
        }
    }
}

/// Entra con la clave dada o, si no hay, con el agente y las claves de siempre. Nunca pide la
/// frase de una clave: para eso está el agente.
async fn authenticate(
    ssh: &mut client::Handle<HostKeyCheck>,
    user: &str,
    key: Option<&Path>,
) -> Result<(), String> {
    let mut rsa_hash = RsaHash::default();
    if let Some(path) = key {
        let key = keys::load_secret_key(path, None).map_err(|error| match error {
            keys::Error::KeyIsEncrypted => format!(
                "{} is protected by a passphrase, which keepsake never asks for: load it into \
                 the SSH agent (ssh-add) and leave the key option unset",
                path.display()
            ),
            error => format!("cannot load the SSH key {}: {error}", path.display()),
        })?;
        if try_key(ssh, user, key, &mut rsa_hash).await? {
            return Ok(());
        }
        return Err(format!(
            "SSH authentication failed: the server did not accept {} for user {user}",
            path.display()
        ));
    }

    let mut attempts = Vec::new();
    if try_agent(ssh, user, &mut rsa_hash, &mut attempts).await? {
        return Ok(());
    }
    for path in default_keys() {
        if !path.exists() {
            continue;
        }
        match keys::load_secret_key(&path, None) {
            Ok(key) => {
                if try_key(ssh, user, key, &mut rsa_hash).await? {
                    return Ok(());
                }
                attempts.push(format!("{} was rejected", path.display()));
            }
            Err(keys::Error::KeyIsEncrypted) => attempts.push(format!(
                "{} has a passphrase (load it into the agent with ssh-add)",
                path.display()
            )),
            Err(error) => attempts.push(format!("{} cannot be read: {error}", path.display())),
        }
    }
    if attempts.is_empty() {
        attempts
            .push("there is no SSH agent and no key in ~/.ssh; give one with --sftp-key".into());
    }
    Err(format!(
        "SSH authentication failed for user {user}: {}",
        attempts.join("; ")
    ))
}

fn default_keys() -> Vec<PathBuf> {
    let Some(home) = std::env::var_os("HOME").filter(|home| !home.is_empty()) else {
        return Vec::new();
    };
    ["id_ed25519", "id_ecdsa", "id_rsa"]
        .into_iter()
        .map(|name| PathBuf::from(&home).join(".ssh").join(name))
        .collect()
}

/// El hash con el que firma una clave RSA. Se le pregunta al servidor una sola vez y solo si hay
/// una clave RSA, porque puede tardar.
#[derive(Default)]
struct RsaHash(Option<Option<HashAlg>>);

impl RsaHash {
    async fn for_key(
        &mut self,
        ssh: &client::Handle<HostKeyCheck>,
        algorithm: &Algorithm,
    ) -> Result<Option<HashAlg>, String> {
        if !matches!(algorithm, Algorithm::Rsa { .. }) {
            return Ok(None);
        }
        if let Some(hash) = self.0 {
            return Ok(hash);
        }
        let hash = ssh
            .best_supported_rsa_hash()
            .await
            .map_err(|error| format!("SSH negotiation failed: {error}"))?
            .flatten();
        self.0 = Some(hash);
        Ok(hash)
    }
}

async fn try_key(
    ssh: &mut client::Handle<HostKeyCheck>,
    user: &str,
    key: keys::PrivateKey,
    rsa_hash: &mut RsaHash,
) -> Result<bool, String> {
    let hash = rsa_hash.for_key(ssh, &key.algorithm()).await?;
    ssh.authenticate_publickey(user, PrivateKeyWithHashAlg::new(Arc::new(key), hash))
        .await
        .map(|result| result.success())
        .map_err(|error| format!("SSH authentication failed: {error}"))
}

async fn try_agent(
    ssh: &mut client::Handle<HostKeyCheck>,
    user: &str,
    rsa_hash: &mut RsaHash,
    attempts: &mut Vec<String>,
) -> Result<bool, String> {
    if std::env::var_os("SSH_AUTH_SOCK").is_none() {
        return Ok(false);
    }
    let mut agent = match AgentClient::connect_env().await {
        Ok(agent) => agent,
        Err(error) => {
            attempts.push(format!("the SSH agent did not answer: {error}"));
            return Ok(false);
        }
    };
    let identities = match agent.request_identities().await {
        Ok(identities) => identities,
        Err(error) => {
            attempts.push(format!("the SSH agent did not list its keys: {error}"));
            return Ok(false);
        }
    };
    if identities.is_empty() {
        attempts.push("the SSH agent holds no keys".to_owned());
    }
    for identity in identities {
        let AgentIdentity::PublicKey { key, .. } = identity else {
            continue;
        };
        let fingerprint = key.fingerprint(HashAlg::Sha256);
        let hash = rsa_hash.for_key(ssh, &key.algorithm()).await?;
        match ssh
            .authenticate_publickey_with(user, key, hash, &mut agent)
            .await
        {
            Ok(result) if result.success() => return Ok(true),
            Ok(_) => attempts.push(format!("agent key {fingerprint} was rejected")),
            // El agente puede negarse a firmar con una clave y tener otras.
            Err(russh::AgentAuthError::Key(error)) => {
                attempts.push(format!(
                    "the agent did not sign with {fingerprint}: {error}"
                ));
            }
            Err(russh::AgentAuthError::Send(error)) => {
                return Err(format!(
                    "the SSH connection closed during authentication: {error}"
                ));
            }
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_long_urls() {
        let config = SftpConfig::from_url("sftp://alice@backup.example.com/srv/keepsake/").unwrap();
        assert_eq!(config.user.as_deref(), Some("alice"));
        assert_eq!(config.host, "backup.example.com");
        assert_eq!(config.port, 22);
        assert_eq!(config.path, "/srv/keepsake");
        assert_eq!(config.url(), "sftp://alice@backup.example.com/srv/keepsake");

        let ported = SftpConfig::from_url("sftp://backup.example.com:2222/~/keepsake").unwrap();
        assert_eq!(ported.user, None);
        assert_eq!(ported.port, 2222);
        assert_eq!(ported.path, "keepsake");
        assert_eq!(ported.url(), "sftp://backup.example.com:2222/~/keepsake");
        assert_eq!(ported.known_hosts_name(), "[backup.example.com]:2222");

        let ipv6 = SftpConfig::from_url("sftp://alice@[2001:db8::1]:2200/").unwrap();
        assert_eq!(ipv6.host, "2001:db8::1");
        assert_eq!(ipv6.port, 2200);
        assert_eq!(ipv6.path, "/");
        assert_eq!(ipv6.url(), "sftp://alice@[2001:db8::1]:2200/");
    }

    #[test]
    fn parses_scp_style_urls() {
        let relative = SftpConfig::from_url("sftp:alice@backup.example.com:keepsake").unwrap();
        assert_eq!(relative.user.as_deref(), Some("alice"));
        assert_eq!(relative.host, "backup.example.com");
        assert_eq!(relative.path, "keepsake");
        assert_eq!(relative.port, 22);

        let absolute = SftpConfig::from_url("sftp:backup.example.com:/srv/a@b").unwrap();
        assert_eq!(absolute.user, None);
        assert_eq!(absolute.path, "/srv/a@b");

        let ipv6 = SftpConfig::from_url("sftp:alice@[2001:db8::1]:/srv").unwrap();
        assert_eq!(ipv6.host, "2001:db8::1");
        assert_eq!(ipv6.path, "/srv");
    }

    #[test]
    fn rejects_malformed_urls() {
        for (url, expected) in [
            ("ssh://backup.example.com/srv", "scheme"),
            ("sftp://alice:secret@backup.example.com/srv", "credentials"),
            ("sftp:alice:secret@backup.example.com:srv", "credentials"),
            ("sftp://backup.example.com", "path"),
            ("sftp://backup.example.com/~/", "path"),
            ("sftp:backup.example.com", "path"),
            ("sftp:backup.example.com:", "path"),
            ("sftp:///srv", "host"),
            ("sftp:@backup.example.com:srv", "host"),
            ("sftp://backup.example.com:ssh/srv", "port"),
            ("sftp://backup.example.com:0/srv", "port"),
            ("sftp://backup.example.com:70000/srv", "port"),
        ] {
            let error = SftpConfig::from_url(url).unwrap_err();
            let matches = match expected {
                "scheme" => matches!(error, SftpUrlError::MissingScheme { .. }),
                "credentials" => matches!(error, SftpUrlError::Credentials { .. }),
                "path" => matches!(error, SftpUrlError::MissingPath { .. }),
                "host" => matches!(error, SftpUrlError::MissingHost { .. }),
                _ => matches!(error, SftpUrlError::InvalidPort { .. }),
            };
            assert!(matches, "{url}: {error}");
            assert!(!error.to_string().contains("secret") || expected == "credentials");
        }
    }

    #[test]
    fn recorded_host_key_types_go_first() {
        let supported = [
            Algorithm::Ed25519,
            Algorithm::Rsa {
                hash: Some(HashAlg::Sha512),
            },
            Algorithm::Rsa {
                hash: Some(HashAlg::Sha256),
            },
        ];
        let recorded = [Algorithm::Rsa { hash: None }];
        assert_eq!(
            prefer_recorded(&supported, &recorded),
            vec![
                supported[1].clone(),
                supported[2].clone(),
                supported[0].clone()
            ]
        );
        assert_eq!(prefer_recorded(&supported, &[]), supported.to_vec());
    }

    /// Contra un servidor de verdad: `scripts/sftp-test.sh` levanta OpenSSH en Docker y da la
    /// URL, una clave y un `known_hosts` con la clave del servidor.
    fn test_config() -> SftpConfig {
        let base = std::env::var("KEEPSAKE_TEST_SFTP_URL")
            .expect("KEEPSAKE_TEST_SFTP_URL (run scripts/sftp-test.sh)");
        let mut config =
            SftpConfig::from_url(&format!("{base}/test-{}", random_suffix().unwrap())).unwrap();
        config.key = Some(std::env::var("KEEPSAKE_TEST_SFTP_KEY").unwrap().into());
        config.known_hosts = Some(
            std::env::var("KEEPSAKE_TEST_SFTP_KNOWN_HOSTS")
                .unwrap()
                .into(),
        );
        config
    }

    fn connect_error(config: &SftpConfig) -> String {
        match SftpBackend::connect(config) {
            Ok(_) => panic!("{} should have been refused", config.url()),
            Err(error) => error.to_string(),
        }
    }

    #[test]
    #[ignore = "needs an SFTP server: scripts/sftp-test.sh"]
    fn sftp_satisfies_the_backend_contract() {
        crate::backend::contract::run(&SftpBackend::connect(&test_config()).unwrap());
    }

    #[test]
    #[ignore = "needs an SFTP server: scripts/sftp-test.sh"]
    fn sftp_satisfies_the_lock_contract() {
        crate::lock::tests::contract(std::sync::Arc::new(
            SftpBackend::connect(&test_config()).unwrap(),
        ));
    }

    #[test]
    #[ignore = "needs an SFTP server: scripts/sftp-test.sh"]
    fn sftp_concurrent_puts_of_the_same_object_leave_exactly_one() {
        let backend = SftpBackend::connect(&test_config()).unwrap();
        let object = ObjectRef::Lock(ks_core::ObjectId::of_stored(b"race"));
        let results: Vec<BackendResult<()>> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..8u8)
                .map(|n| {
                    let backend = &backend;
                    scope.spawn(move || backend.put(&object, &[n; 300_000]))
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
        assert_eq!(stored.len(), 300_000);
        assert!(stored.iter().all(|byte| *byte == stored[0]));
        // Ningún temporal se ha quedado en la carpeta.
        let connection = backend.session().unwrap();
        let leftovers = backend
            .runtime
            .block_on(connection.sftp.read_dir(backend.remote("locks")))
            .unwrap()
            .filter(|entry| entry.file_name().to_string_lossy().ends_with(TEMP_SUFFIX))
            .count();
        assert_eq!(leftovers, 0);
    }

    #[test]
    #[ignore = "needs an SFTP server: scripts/sftp-test.sh"]
    fn sftp_repository_round_trips_through_the_server() {
        use ks_core::{BlobType, ChunkerParams, KdfParams, Passphrase};

        use crate::Repository;

        let config = test_config();
        let passphrase = Passphrase::new("test passphrase");
        let fast = KdfParams {
            memory_kib: 64,
            iterations: 1,
            parallelism: 1,
        };
        let mut repo = Repository::init(
            Box::new(SftpBackend::connect(&config).unwrap()),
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

        let reopened = Repository::open(
            Box::new(SftpBackend::connect(&config).unwrap()),
            &passphrase,
        )
        .unwrap();
        assert_eq!(reopened.read_blob(BlobType::Data, &id).unwrap(), data);
    }

    /// Corta la sesión SSH desde este lado, como una red que se cae.
    fn cut(backend: &SftpBackend) {
        let connection = backend.session().unwrap();
        backend
            .runtime
            .block_on(
                connection
                    .ssh
                    .disconnect(russh::Disconnect::ByApplication, "test", "en"),
            )
            .unwrap();
    }

    #[test]
    #[ignore = "needs an SFTP server: scripts/sftp-test.sh"]
    fn sftp_reconnects_after_the_connection_drops() {
        use crate::retry::{RetryPolicy, RetryingBackend};

        let backend = SftpBackend::connect(&test_config()).unwrap();
        let object = ObjectRef::Pack(ks_core::ObjectId::of_stored(b"before"));
        backend.put(&object, &[7; 100_000]).unwrap();
        let first = backend.session().unwrap();

        // Sin reintentos, la operación que pilla la caída falla como pasajera o ya ve la
        // conexión cerrada y abre otra; la siguiente siempre funciona.
        cut(&backend);
        match backend.get(&object, None) {
            Ok(bytes) => assert_eq!(bytes, vec![7; 100_000]),
            Err(error) => assert!(error.is_transient(), "{error}"),
        }
        assert_eq!(backend.get(&object, None).unwrap(), vec![7; 100_000]);
        assert!(!Arc::ptr_eq(&first, &backend.session().unwrap()));

        // Con reintentos, la caída no se nota.
        let retrying = RetryingBackend::new(
            backend,
            RetryPolicy {
                initial_delay: Duration::from_millis(10),
                ..RetryPolicy::default()
            },
        );
        for n in 0..3u8 {
            let object = ObjectRef::Pack(ks_core::ObjectId::of_stored(&[n]));
            cut(retrying.inner());
            retrying.put(&object, &[n; 50_000]).unwrap();
            cut(retrying.inner());
            assert_eq!(retrying.get(&object, None).unwrap(), vec![n; 50_000]);
        }
        cut(retrying.inner());
        assert_eq!(retrying.list(ObjectKind::Pack).unwrap().len(), 4);
    }

    #[test]
    #[ignore = "needs an SFTP server: scripts/sftp-test.sh"]
    fn sftp_signs_in_with_the_ssh_agent() {
        // El script deja la clave de pruebas en un agente propio (SSH_AUTH_SOCK).
        let mut config = test_config();
        config.key = None;
        let backend = SftpBackend::connect(&config).unwrap();
        assert!(backend.list(ObjectKind::Snapshot).unwrap().is_empty());
    }

    #[test]
    #[ignore = "needs an SFTP server: scripts/sftp-test.sh"]
    fn sftp_refuses_an_unknown_server() {
        let dir = tempfile::tempdir().unwrap();
        let empty = dir.path().join("known_hosts");
        std::fs::write(&empty, "").unwrap();
        let mut config = test_config();
        config.known_hosts = Some(empty);
        let error = connect_error(&config);
        assert!(error.contains("is not in"), "{error}");
        assert!(error.contains("SHA256:"), "{error}");
    }

    #[test]
    #[ignore = "needs an SFTP server: scripts/sftp-test.sh"]
    fn sftp_refuses_a_changed_server_key() {
        let mut config = test_config();
        let recorded = std::fs::read_to_string(config.known_hosts.as_ref().unwrap()).unwrap();
        let host = recorded.split(' ').next().unwrap();
        // Una clave ed25519 cualquiera, que no es la del servidor.
        let other = "AAAAC3NzaC1lZDI1NTE5AAAAICdGH0iJGvNnU4tE6ZxLoFmNLcNnqKI/T5gn+87PpuQz";
        let dir = tempfile::tempdir().unwrap();
        let forged = dir.path().join("known_hosts");
        std::fs::write(&forged, format!("{host} ssh-ed25519 {other}\n")).unwrap();
        config.known_hosts = Some(forged);
        let error = connect_error(&config);
        assert!(error.contains("does not match"), "{error}");
    }

    #[test]
    #[ignore = "needs an SFTP server: scripts/sftp-test.sh"]
    fn sftp_refuses_a_key_the_server_does_not_know() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("id_ed25519");
        let status = std::process::Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(&path)
            .status()
            .unwrap();
        assert!(status.success());
        let mut config = test_config();
        config.key = Some(path);
        let error = connect_error(&config);
        assert!(error.contains("did not accept"), "{error}");
    }
}
