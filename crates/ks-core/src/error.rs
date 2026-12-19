pub type Result<T> = std::result::Result<T, Error>;

/// Errores del formato. Cada variante lleva el objeto afectado para que el mensaje diga qué
/// falló y dónde, nunca un «error de descifrado» sin contexto.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid object id {text:?}: expected 64 hexadecimal characters")]
    InvalidId { text: String },

    #[error("the system random number generator failed: {reason}")]
    Random { reason: String },

    #[error(
        "{object} failed authentication: wrong key, or the data was tampered with or truncated"
    )]
    Authentication { object: String },

    #[error("{object} is malformed: {reason}")]
    Malformed { object: String, reason: String },

    #[error("could not encode {object}: {reason}")]
    Encode { object: String, reason: String },

    #[error("could not read {object}: {source}")]
    Read {
        object: String,
        source: std::io::Error,
    },

    #[error("the passphrase does not open {object}")]
    WrongPassphrase { object: String },

    #[error("invalid key derivation parameters in {object}: {reason}")]
    KeyDerivation { object: String, reason: String },
}

impl Error {
    pub(crate) fn malformed(object: impl Into<String>, reason: impl ToString) -> Self {
        Self::Malformed {
            object: object.into(),
            reason: reason.to_string(),
        }
    }

    pub(crate) fn encode(object: impl Into<String>, reason: impl ToString) -> Self {
        Self::Encode {
            object: object.into(),
            reason: reason.to_string(),
        }
    }
}
