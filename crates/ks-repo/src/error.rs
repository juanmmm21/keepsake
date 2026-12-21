use std::path::PathBuf;

use ks_core::{BlobType, ObjectId};

use crate::backend::BackendError;

#[derive(Debug, thiserror::Error)]
pub enum RepoError {
    #[error(transparent)]
    Backend(#[from] BackendError),

    #[error(transparent)]
    Format(#[from] ks_core::Error),

    #[error("{location} already holds a keepsake repository")]
    AlreadyInitialized { location: String },

    #[error("{location} is not a keepsake repository: it has no config")]
    NotARepository { location: String },

    #[error(
        "no key file in {location} opens with this passphrase{}",
        if *unreadable == 0 { String::new() } else { format!(" ({unreadable} key files could not be read)") }
    )]
    WrongPassphrase { location: String, unreadable: usize },

    #[error("no key file in the repository matches {query:?}")]
    KeyNotFound { query: String },

    #[error("{query:?} matches several key files, give more characters of the id")]
    AmbiguousKey { query: String },

    /// La clave con la que se abrió no se quita: así nunca se queda el repositorio sin
    /// ninguna que se sepa que abre.
    #[error("key file {id} is the one this passphrase opens; to replace it use `key passwd`")]
    KeyInUse { id: ObjectId },

    /// Lo escrito no se pudo volver a leer y abrir: se quita y nada cambia.
    #[error("the new key file {id} could not be read back and opened: {reason}")]
    KeyNotVerified { id: ObjectId, reason: String },

    #[error("this key belongs to repository {expected}, not to the one at {location}")]
    ForeignKey {
        location: String,
        expected: ObjectId,
    },

    #[error("the exported key does not open {location}: wrong passphrase for the exported key")]
    ExportedKeyLocked { location: String },

    /// El cambio de frase hizo lo importante (la nueva ya abre) pero la vieja sigue.
    #[error(
        "the new passphrase works (key file {new}), but the old key file {old} could not be \
         removed: {source}; remove it with `key remove`"
    )]
    OldKeyKept {
        new: ObjectId,
        old: ObjectId,
        source: Box<RepoError>,
    },

    #[error("no snapshot matches {query:?}")]
    SnapshotNotFound { query: String },

    #[error("{query:?} matches several snapshots, give more characters of the id")]
    AmbiguousSnapshot { query: String },

    #[error("{} blob {id} is not in any index: the repository is missing data", blob_type.as_str())]
    MissingBlob { blob_type: BlobType, id: ObjectId },

    #[error("{} has {actual} bytes in the repository but its snapshot says {expected}", path.display())]
    SizeMismatch {
        path: PathBuf,
        expected: u64,
        actual: u64,
    },

    #[error("cannot back up {}: {reason}", path.display())]
    InvalidSource { path: PathBuf, reason: String },

    #[error("invalid exclusion {pattern:?}: {reason}")]
    InvalidExclude { pattern: String, reason: String },

    #[error("restore target {} must be a new or empty folder, so nothing is overwritten", path.display())]
    TargetNotEmpty { path: PathBuf },

    /// Un hilo de la copia se quedó sin el otro extremo: el error de verdad es el del hilo que
    /// se paró, que es el que se devuelve.
    #[error("the backup stopped: a worker thread ended before finishing its part")]
    PipelineStopped,

    #[error("cannot take {wanted} lock, the repository is in use: {}", holders.join("; "))]
    Locked {
        wanted: &'static str,
        holders: Vec<String>,
    },

    /// El bloqueo propio se perdió o lleva demasiado sin renovarse: se para antes de escribir
    /// nada más sin su protección.
    #[error("lost the repository lock ({reason}), stopping so that nothing is written without it")]
    LockLost { reason: String },

    /// Quitar instantáneas o datos solo se hace con el repositorio para uno solo.
    #[error("{action} needs an exclusive lock on the repository")]
    NeedsExclusiveLock { action: &'static str },

    /// Algo no cuadra antes de borrar: se para sin tocar nada (ante la duda, no se borra).
    #[error("prune stopped without removing anything: {reason}")]
    PruneRefused { reason: String },

    #[error("cannot run the restore drill: {reason}")]
    InvalidDrill { reason: String },

    #[error("no randomness to pick the sample: {reason}")]
    NoRandomness { reason: String },

    #[error("cannot check the repository: {reason}")]
    InvalidCheck { reason: String },

    #[error("could not start the thread that refreshes the repository lock: {0}")]
    LockThread(std::io::Error),

    #[error("could not {action} {}: {source}", path.display())]
    Fs {
        action: &'static str,
        path: PathBuf,
        source: std::io::Error,
    },
}

impl RepoError {
    pub(crate) fn fs(
        action: &'static str,
        path: impl Into<PathBuf>,
        source: std::io::Error,
    ) -> Self {
        Self::Fs {
            action,
            path: path.into(),
            source,
        }
    }
}

pub type RepoResult<T> = Result<T, RepoError>;
