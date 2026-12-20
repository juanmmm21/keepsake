//! Almacenes: lo único que keepsake necesita de una carpeta, un servidor SFTP o un bucket S3.
//!
//! El trait es síncrono a propósito: el formato es síncrono, la copia en paralelo va con hilos y
//! los almacenes asíncronos (`opendal`) se envuelven en su capa bloqueante. Así se puede usar
//! como `dyn Backend` y elegir el almacén al arrancar.

use std::ops::Range;

use crate::layout::{LayoutError, ObjectKind, ObjectRef};

#[derive(Debug, thiserror::Error)]
pub enum BackendError {
    #[error("{object} does not exist in the repository")]
    NotFound { object: ObjectRef },

    #[error("{object} already exists in the repository and objects are never overwritten")]
    AlreadyExists { object: ObjectRef },

    #[error(
        "{object} is {size} bytes long, so bytes {start}..{end} cannot be read: it was truncated"
    )]
    OutOfRange {
        object: ObjectRef,
        size: u64,
        start: u64,
        end: u64,
    },

    #[error("storage error on {location}: {source}")]
    Io {
        location: String,
        source: std::io::Error,
    },

    /// Un fallo que puede arreglarse solo: red caída, tiempo agotado, servidor saturado (5xx,
    /// 429) o conexión cortada. Es el único que se reintenta (`retry`); un permiso denegado o un
    /// bucket que no existe no mejoran por insistir.
    #[error("storage unavailable at {location}: {source}")]
    Unavailable {
        location: String,
        source: std::io::Error,
    },

    #[error(transparent)]
    Layout(#[from] LayoutError),
}

impl BackendError {
    /// Si merece la pena repetir la operación tras una espera.
    pub fn is_transient(&self) -> bool {
        matches!(self, Self::Unavailable { .. })
    }
}

pub type BackendResult<T> = Result<T, BackendError>;

pub trait Backend: Send + Sync {
    /// Una descripción para los mensajes (la ruta o la URL), sin credenciales.
    fn location(&self) -> String;

    /// Objetos de un tipo. Los temporales a medio escribir no salen; lo que no encaja en la
    /// disposición del repositorio es un error, no se ignora en silencio.
    fn list(&self, kind: ObjectKind) -> BackendResult<Vec<ObjectRef>>;

    fn size(&self, object: &ObjectRef) -> BackendResult<u64>;

    /// El objeto entero o un rango de bytes. Un rango que se sale del objeto es `OutOfRange`:
    /// nunca se devuelven menos bytes de los pedidos.
    fn get(&self, object: &ObjectRef, range: Option<Range<u64>>) -> BackendResult<Vec<u8>>;

    /// Crea el objeto de forma atómica (o está entero o no está) y sin sobrescribir nunca: si ya
    /// existe, `AlreadyExists`.
    fn put(&self, object: &ObjectRef, bytes: &[u8]) -> BackendResult<()>;

    fn delete(&self, object: &ObjectRef) -> BackendResult<()>;

    fn exists(&self, object: &ObjectRef) -> BackendResult<bool> {
        match self.size(object) {
            Ok(_) => Ok(true),
            Err(BackendError::NotFound { .. }) => Ok(false),
            Err(error) => Err(error),
        }
    }
}

/// Varias aperturas del repositorio pueden compartir el mismo almacén.
impl<B: Backend + ?Sized> Backend for std::sync::Arc<B> {
    fn location(&self) -> String {
        (**self).location()
    }

    fn list(&self, kind: ObjectKind) -> BackendResult<Vec<ObjectRef>> {
        (**self).list(kind)
    }

    fn size(&self, object: &ObjectRef) -> BackendResult<u64> {
        (**self).size(object)
    }

    fn get(&self, object: &ObjectRef, range: Option<Range<u64>>) -> BackendResult<Vec<u8>> {
        (**self).get(object, range)
    }

    fn put(&self, object: &ObjectRef, bytes: &[u8]) -> BackendResult<()> {
        (**self).put(object, bytes)
    }

    fn delete(&self, object: &ObjectRef) -> BackendResult<()> {
        (**self).delete(object)
    }

    fn exists(&self, object: &ObjectRef) -> BackendResult<bool> {
        (**self).exists(object)
    }
}

/// Para poder envolver el almacén elegido al arrancar (`Box<dyn Backend>`) con reintentos o
/// límites de ancho de banda.
impl<B: Backend + ?Sized> Backend for Box<B> {
    fn location(&self) -> String {
        (**self).location()
    }

    fn list(&self, kind: ObjectKind) -> BackendResult<Vec<ObjectRef>> {
        (**self).list(kind)
    }

    fn size(&self, object: &ObjectRef) -> BackendResult<u64> {
        (**self).size(object)
    }

    fn get(&self, object: &ObjectRef, range: Option<Range<u64>>) -> BackendResult<Vec<u8>> {
        (**self).get(object, range)
    }

    fn put(&self, object: &ObjectRef, bytes: &[u8]) -> BackendResult<()> {
        (**self).put(object, bytes)
    }

    fn delete(&self, object: &ObjectRef) -> BackendResult<()> {
        (**self).delete(object)
    }

    fn exists(&self, object: &ObjectRef) -> BackendResult<bool> {
        (**self).exists(object)
    }
}

pub(crate) fn check_range(object: &ObjectRef, size: u64, range: &Range<u64>) -> BackendResult<()> {
    if range.start <= range.end && range.end <= size {
        Ok(())
    } else {
        Err(BackendError::OutOfRange {
            object: *object,
            size,
            start: range.start,
            end: range.end,
        })
    }
}

/// Pruebas que cualquier almacén tiene que pasar; las usan la carpeta local, el de memoria y,
/// más adelante, SFTP y S3.
#[cfg(test)]
pub(crate) mod contract {
    use ks_core::ObjectId;

    use super::*;

    pub fn run(backend: &dyn Backend) {
        let first = ObjectRef::Pack(ObjectId::of_stored(b"first"));
        let second = ObjectRef::Snapshot(ObjectId::of_stored(b"second"));

        assert!(backend.list(ObjectKind::Pack).unwrap().is_empty());
        assert!(!backend.exists(&first).unwrap());
        assert!(matches!(
            backend.get(&first, None),
            Err(BackendError::NotFound { .. })
        ));

        backend.put(&first, b"0123456789").unwrap();
        backend.put(&second, b"").unwrap();
        backend.put(&ObjectRef::Config, b"config").unwrap();

        assert!(matches!(
            backend.put(&first, b"different"),
            Err(BackendError::AlreadyExists { .. })
        ));
        assert_eq!(backend.get(&first, None).unwrap(), b"0123456789");
        assert_eq!(backend.get(&first, Some(2..5)).unwrap(), b"234");
        assert_eq!(backend.get(&first, Some(10..10)).unwrap(), b"");
        assert!(matches!(
            backend.get(&first, Some(8..11)),
            Err(BackendError::OutOfRange { .. })
        ));
        assert_eq!(backend.size(&first).unwrap(), 10);
        assert_eq!(backend.get(&second, None).unwrap(), b"");
        assert_eq!(backend.get(&ObjectRef::Config, None).unwrap(), b"config");

        assert_eq!(backend.list(ObjectKind::Pack).unwrap(), vec![first]);
        assert_eq!(backend.list(ObjectKind::Snapshot).unwrap(), vec![second]);
        assert!(backend.list(ObjectKind::Index).unwrap().is_empty());

        backend.delete(&first).unwrap();
        assert!(!backend.exists(&first).unwrap());
        assert!(matches!(
            backend.delete(&first),
            Err(BackendError::NotFound { .. })
        ));
        assert!(backend.list(ObjectKind::Pack).unwrap().is_empty());
    }
}
