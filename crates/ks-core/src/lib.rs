//! Formato del repositorio de keepsake: identificadores, claves, troceado, cifrado, paquetes,
//! índices, árboles e instantáneas. Todo es síncrono y puro: la E/S con el almacén vive en
//! `ks-repo`.

pub mod blob;
pub mod chunker;
pub mod config;
pub mod crypto;
pub mod deletion;
pub mod encoding;
pub mod error;
pub mod export;
pub mod files_cache;
pub mod id;
pub mod index;
pub mod keyfile;
pub mod lock;
pub mod pack;
pub mod snapshot;
pub mod tree;

pub use blob::{BlobType, EncodedBlob, decode_blob, encode_blob};
pub use chunker::{ChunkError, ChunkerParams};
pub use config::RepoConfig;
pub use crypto::MasterKey;
pub use deletion::PendingDeletion;
pub use encoding::StoredObject;
pub use error::{Error, Result};
pub use export::ExportedKey;
pub use files_cache::{FileStamp, FilesCache};
pub use id::ObjectId;
pub use index::{BlobLocation, Index, IndexFile, IndexedPack};
pub use keyfile::{KdfParams, KeyFile, Passphrase};
pub use lock::Lock;
pub use pack::{FinishedPack, PackEntry, PackWriter};
pub use snapshot::Snapshot;
pub use tree::{Node, NodeKind, Timestamp, Tree};
