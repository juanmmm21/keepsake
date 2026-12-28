//! Lectura de muchos árboles del almacén bajando cada paquete una sola vez.
//!
//! Pedir los árboles de uno en uno son decenas de miles de peticiones en un repositorio mediano:
//! minutos de espera y, en un almacén que las cuenta, la cuota del mes. Los paquetes de árboles
//! solo tienen árboles, así que se baja cada uno entero la primera vez que hace falta y se deja
//! en un temporal sin nombre: el recorrido salta de un paquete a otro, y en memoria solo hay uno.
//! No es la caché: nace vacío, desaparece al soltarlo y todo lo que tiene acaba de salir del
//! almacén. Los paquetes siguen cifrados y cada árbol se autentica al leerlo.

use std::collections::HashMap;
use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;

use ks_core::{BlobType, Index, MasterKey, ObjectId, Tree, decode_blob, pack};

use crate::backend::{Backend, BackendError};
use crate::error::{RepoError, RepoResult};
use crate::layout::ObjectRef;

/// Dónde quedó un paquete en el temporal; `None` si el almacén no lo tiene.
type Spooled = Option<(u64, u64)>;

pub(crate) struct TreePacks<'a> {
    backend: &'a dyn Backend,
    key: &'a MasterKey,
    index: &'a Index,
    spool: Option<File>,
    spool_len: u64,
    packs: HashMap<ObjectId, Spooled>,
    damaged: Vec<(ObjectId, String)>,
}

impl<'a> TreePacks<'a> {
    pub(crate) fn new(backend: &'a dyn Backend, key: &'a MasterKey, index: &'a Index) -> Self {
        Self {
            backend,
            key,
            index,
            spool: None,
            spool_len: 0,
            packs: HashMap::new(),
            damaged: Vec::new(),
        }
    }

    /// El árbol, o el motivo por el que no se puede leer. El error de fuera es de los que cortan
    /// la revisión (el almacén no contesta, el disco lleno, lo que diga `before_download`): no
    /// dice nada del árbol y no puede pasar por daño.
    pub(crate) fn read(
        &mut self,
        id: &ObjectId,
        before_download: &dyn Fn() -> RepoResult<()>,
    ) -> RepoResult<Result<Tree, RepoError>> {
        let Some(location) = self.index.get(BlobType::Tree, id) else {
            return Ok(Err(RepoError::MissingBlob {
                blob_type: BlobType::Tree,
                id: *id,
            }));
        };
        let spooled = match self.packs.get(&location.pack) {
            Some(spooled) => *spooled,
            None => {
                before_download()?;
                let spooled = self.download(&location.pack)?;
                self.packs.insert(location.pack, spooled);
                spooled
            }
        };
        let object = ObjectRef::Pack(location.pack);
        let Some((start, size)) = spooled else {
            return Ok(Err(BackendError::NotFound { object }.into()));
        };
        let range = location.range();
        if let Err(error) = crate::backend::check_range(&object, size, &range) {
            return Ok(Err(error.into()));
        }
        let mut bytes = vec![0; (range.end - range.start) as usize];
        self.spool()?
            .read_exact_at(&mut bytes, start + range.start)
            .map_err(|error| spool_error("read a temporary file in", error))?;
        Ok(decode_blob(self.key, BlobType::Tree, id, &bytes)
            .and_then(|plain| Tree::from_bytes(id, &plain))
            .map_err(RepoError::from))
    }

    /// Los paquetes bajados cuyos bytes no dan su hash o con la cabecera dañada, y por qué.
    pub(crate) fn into_damaged(self) -> Vec<(ObjectId, String)> {
        self.damaged
    }

    fn download(&mut self, pack: &ObjectId) -> RepoResult<Spooled> {
        let bytes = match self.backend.get(&ObjectRef::Pack(*pack), None) {
            Ok(bytes) => bytes,
            Err(BackendError::NotFound { .. }) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        // Un paquete dañado se guarda igual: los árboles a los que no les toca el daño se leen, y
        // así se sabe cuáles se han perdido.
        if let Err(error) = pack::read_header(self.key, pack, &bytes) {
            self.damaged.push((*pack, error.to_string()));
        }
        let start = self.spool_len;
        self.spool()?
            .write_all_at(&bytes, start)
            .map_err(|error| spool_error("write a temporary file in", error))?;
        self.spool_len += bytes.len() as u64;
        Ok(Some((start, bytes.len() as u64)))
    }

    fn spool(&mut self) -> RepoResult<&File> {
        let file = match self.spool.take() {
            Some(file) => file,
            None => tempfile::tempfile()
                .map_err(|error| spool_error("create a temporary file in", error))?,
        };
        Ok(self.spool.insert(file))
    }
}

fn spool_error(action: &'static str, error: io::Error) -> RepoError {
    RepoError::fs(action, std::env::temp_dir(), error)
}
