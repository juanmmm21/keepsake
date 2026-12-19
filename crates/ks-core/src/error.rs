pub type Result<T> = std::result::Result<T, Error>;

/// Errores del formato. Cada variante lleva el objeto afectado para que el mensaje diga qué
/// falló y dónde, nunca un «error de descifrado» sin contexto.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid object id {text:?}: expected 64 hexadecimal characters")]
    InvalidId { text: String },
}
