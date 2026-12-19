//! Formato del repositorio de keepsake: identificadores, claves, troceado, cifrado, paquetes,
//! índices, árboles e instantáneas. Todo es síncrono y puro: la E/S con el almacén vive en
//! `ks-repo`.

pub mod error;
pub mod id;

pub use error::{Error, Result};
pub use id::ObjectId;
