//! Repositorio de keepsake sobre un almacén: dónde vive cada objeto y cómo se leen y escriben.

pub mod backend;
pub mod layout;
pub mod local;
pub mod memory;

pub use backend::{Backend, BackendError, BackendResult};
pub use layout::{LayoutError, ObjectKind, ObjectRef};
pub use local::LocalBackend;
pub use memory::MemoryBackend;
