//! Formato del repositorio de keepsake: identificadores, claves, troceado, cifrado, paquetes,
//! índices, árboles e instantáneas. Todo es síncrono y puro: la E/S con el almacén vive en
//! `ks-repo`.

pub mod crypto;
pub mod encoding;
pub mod error;
pub mod id;
pub mod keyfile;

pub use crypto::MasterKey;
pub use encoding::StoredObject;
pub use error::{Error, Result};
pub use id::ObjectId;
pub use keyfile::{KdfParams, KeyFile, Passphrase};
