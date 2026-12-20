//! Trozos cifrados a paquetes, y paquetes a índices, en el orden que nunca deja referencias
//! rotas: un índice solo nombra paquetes que ya están subidos.
//!
//! Son dos piezas para que en una copia puedan ir en hilos distintos: el [`Packer`] llena y
//! cierra paquetes (memoria y CPU) y el [`Uploader`] los sube y escribe los índices (esperar al
//! almacén). Ninguna decide qué se deduplica ni toca el índice en memoria: el
//! [`crate::Repository`] recoge lo subido después.

use ks_core::{
    BlobType, EncodedBlob, FinishedPack, IndexFile, IndexedPack, MasterKey, PackWriter,
    StoredObject,
};

use crate::backend::{Backend, BackendError};
use crate::error::RepoResult;
use crate::layout::ObjectRef;

/// Cada cuántos paquetes se escribe un índice parcial. Una copia cortada a mitad deja como mucho
/// estos paquetes sin índice (huérfanos para el prune; nunca referencias rotas), y la siguiente
/// copia reaprovecha todo lo que sí quedó indexado.
pub(crate) const PACKS_PER_INDEX: usize = 8;

/// Lo escrito en esta sesión, para el resumen de una copia.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WriteStats {
    pub new_blobs: u64,
    pub new_plain_bytes: u64,
    pub packs: u64,
    pub stored_bytes: u64,
}

impl WriteStats {
    /// Lo escrito desde `before`.
    pub fn since(&self, before: &WriteStats) -> WriteStats {
        WriteStats {
            new_blobs: self.new_blobs - before.new_blobs,
            new_plain_bytes: self.new_plain_bytes - before.new_plain_bytes,
            packs: self.packs - before.packs,
            stored_bytes: self.stored_bytes - before.stored_bytes,
        }
    }
}

#[derive(Debug)]
pub(crate) struct Packer {
    data: PackWriter,
    tree: PackWriter,
    new_blobs: u64,
    new_plain_bytes: u64,
}

impl Packer {
    pub(crate) fn new() -> Self {
        Self {
            data: PackWriter::new(BlobType::Data),
            tree: PackWriter::new(BlobType::Tree),
            new_blobs: 0,
            new_plain_bytes: 0,
        }
    }

    fn writer(&mut self, blob_type: BlobType) -> &mut PackWriter {
        match blob_type {
            BlobType::Data => &mut self.data,
            BlobType::Tree => &mut self.tree,
        }
    }

    /// Mete un trozo en el paquete de su tipo y, si se ha llenado, lo devuelve cerrado para
    /// subirlo. `plain_len` es el tamaño en claro, solo para las estadísticas.
    pub(crate) fn add(
        &mut self,
        key: &MasterKey,
        blob: EncodedBlob,
        plain_len: u64,
    ) -> RepoResult<Option<FinishedPack>> {
        let blob_type = blob.blob_type;
        let writer = self.writer(blob_type);
        writer.add(blob)?;
        let full = writer.is_full();
        self.new_blobs += 1;
        self.new_plain_bytes += plain_len;
        if full {
            return self.close(key, blob_type);
        }
        Ok(None)
    }

    fn close(&mut self, key: &MasterKey, blob_type: BlobType) -> RepoResult<Option<FinishedPack>> {
        let writer = self.writer(blob_type);
        if writer.is_empty() {
            return Ok(None);
        }
        let open = std::mem::replace(writer, PackWriter::new(blob_type));
        Ok(Some(open.finish(key)?))
    }

    /// Cierra los paquetes a medio llenar.
    pub(crate) fn close_open(&mut self, key: &MasterKey) -> RepoResult<Vec<FinishedPack>> {
        let data = self.close(key, BlobType::Data)?;
        let tree = self.close(key, BlobType::Tree)?;
        Ok(data.into_iter().chain(tree).collect())
    }
}

#[derive(Debug, Default)]
pub(crate) struct Uploader {
    /// Paquetes ya subidos que todavía no aparecen en ningún `index/`.
    unindexed: IndexFile,
    /// Paquetes subidos e índices escritos que el repositorio aún no ha recogido.
    uploaded: Vec<IndexedPack>,
    indexes: Vec<StoredObject>,
    packs: u64,
    stored_bytes: u64,
}

impl Uploader {
    pub(crate) fn upload(
        &mut self,
        backend: &dyn Backend,
        key: &MasterKey,
        pack: FinishedPack,
    ) -> RepoResult<()> {
        match backend.put(&ObjectRef::Pack(pack.id), &pack.bytes) {
            // El nombre es el hash de los bytes: si ya está, es el mismo paquete.
            Ok(()) | Err(BackendError::AlreadyExists { .. }) => {}
            Err(error) => return Err(error.into()),
        }
        self.packs += 1;
        self.stored_bytes += pack.bytes.len() as u64;
        let indexed = IndexedPack {
            id: pack.id,
            blobs: pack.entries,
        };
        self.uploaded.push(indexed.clone());
        self.unindexed.packs.push(indexed);
        if self.unindexed.packs.len() >= PACKS_PER_INDEX {
            self.write_index(backend, key)?;
        }
        Ok(())
    }

    /// Escribe el índice de los paquetes subidos que aún no tienen. Hasta que esto termina,
    /// nada apunta a sus trozos.
    pub(crate) fn write_index(&mut self, backend: &dyn Backend, key: &MasterKey) -> RepoResult<()> {
        if self.unindexed.packs.is_empty() {
            return Ok(());
        }
        let stored = self.unindexed.seal(key)?;
        backend.put(&ObjectRef::Index(stored.id), &stored.bytes)?;
        self.unindexed = IndexFile::default();
        self.stored_bytes += stored.bytes.len() as u64;
        self.indexes.push(stored);
        Ok(())
    }

    /// Paquetes subidos e índices escritos desde la última vez que se recogieron.
    pub(crate) fn take_written(&mut self) -> (Vec<IndexedPack>, Vec<StoredObject>) {
        (
            std::mem::take(&mut self.uploaded),
            std::mem::take(&mut self.indexes),
        )
    }
}

/// Estadísticas de las dos piezas juntas.
pub(crate) fn write_stats(packer: &Packer, uploader: &Uploader) -> WriteStats {
    WriteStats {
        new_blobs: packer.new_blobs,
        new_plain_bytes: packer.new_plain_bytes,
        packs: uploader.packs,
        stored_bytes: uploader.stored_bytes,
    }
}
