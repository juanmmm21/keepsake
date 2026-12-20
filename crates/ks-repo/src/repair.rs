//! `repair index` (ADR 0001, «Consecuencias»): rehace los índices a partir de lo que hay en el
//! almacén cuando faltan, no se leen o nombran paquetes que ya no están.
//!
//! Los índices sanos se quedan como están. Cada paquete que ningún índice sano nombra entra en
//! un índice nuevo: con lo que dice de él un índice que se lee pero nombra paquetes perdidos
//! (está autenticado, así que vale) o, si no, leyendo su cabecera (cola y rango, sin bajar los
//! datos). Solo cuando los índices nuevos están escritos se borran los viejos: un corte a mitad
//! deja índices de más, nunca de menos. Un paquete cuya cabecera no se lee se deja donde está y
//! se avisa: puede que aún tenga datos que salvar a mano.

use std::collections::{BTreeMap, HashSet};

use ks_core::{IndexFile, IndexedPack, ObjectId, PackEntry, pack};

use crate::backend::BackendError;
use crate::error::{RepoError, RepoResult};
use crate::layout::{ObjectKind, ObjectRef};
use crate::lock::{LockKind, RepoLock};
use crate::packer::PACKS_PER_INDEX;
use crate::repository::Repository;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RepairOptions {
    /// Lee la cabecera de todos los paquetes y sustituye todos los índices, también los sanos.
    pub read_all_packs: bool,
}

/// Por qué se quita un índice.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IndexProblem {
    /// No se puede abrir: manipulado, truncado o cifrado con otra clave.
    Unreadable(String),
    /// Se abre, pero nombra paquetes que no están en el almacén.
    MissingPacks(Vec<ObjectId>),
    /// Estaba bien; se sustituye porque se pidió leer todos los paquetes.
    Replaced,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemovedIndex {
    pub id: ObjectId,
    pub problem: IndexProblem,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RepairReport {
    /// Sin bloqueo: dice qué haría sin escribir ni borrar nada.
    pub dry_run: bool,
    pub indexes: u64,
    pub packs: u64,
    /// Índices sanos que se quedan.
    pub kept_indexes: u64,
    /// Paquetes que entran en los índices nuevos, y cuántos de ellos se han sacado de su
    /// cabecera (el resto, de un índice viejo que se lee).
    pub reindexed_packs: u64,
    pub headers_read: u64,
    pub reindexed_blobs: u64,
    /// Índices escritos (en seco, vacío; `planned_indexes` dice cuántos serían).
    pub new_indexes: Vec<ObjectId>,
    pub planned_indexes: u64,
    pub removed_indexes: Vec<RemovedIndex>,
    /// Paquetes cuya cabecera no se lee: se dejan en el almacén sin índice.
    pub unreadable_packs: Vec<(ObjectId, String)>,
}

impl RepairReport {
    /// Si no había nada que arreglar.
    pub fn is_clean(&self) -> bool {
        self.reindexed_packs == 0
            && self.removed_indexes.is_empty()
            && self.unreadable_packs.is_empty()
    }
}

impl Repository {
    /// Rehace los índices. Con `lock` (exclusivo) escribe y borra; sin él, en seco. Todo se lee
    /// del almacén, nunca de la caché, y un fallo del almacén (no de contenido) para sin borrar.
    pub fn repair_index(
        &mut self,
        lock: Option<&RepoLock>,
        options: &RepairOptions,
    ) -> RepoResult<RepairReport> {
        if let Some(lock) = lock
            && lock.kind() != LockKind::Exclusive
        {
            return Err(RepoError::NeedsExclusiveLock {
                action: "repair index",
            });
        }
        let check = || lock.map_or(Ok(()), RepoLock::check);
        let mut report = RepairReport {
            dry_run: lock.is_none(),
            ..RepairReport::default()
        };

        let listed = self.listed_packs()?;
        report.packs = listed.len() as u64;
        let mut covered = HashSet::new();
        // Entradas de paquetes que existen, sacadas de índices que se leen pero se van.
        let mut salvaged: BTreeMap<ObjectId, Vec<PackEntry>> = BTreeMap::new();
        let mut objects = self.backend().list(ObjectKind::Index)?;
        objects.sort_by_key(ObjectRef::id);
        for object in objects {
            let Some(id) = object.id() else { continue };
            let bytes = match self.backend().get(&object, None) {
                Ok(bytes) => bytes,
                // Lo acaba de quitar un prune que remataba antes de que este cogiera el bloqueo.
                Err(BackendError::NotFound { .. }) => continue,
                Err(error) => return Err(error.into()),
            };
            report.indexes += 1;
            let file = match IndexFile::open(self.key(), &id, &bytes) {
                Ok(file) => file,
                Err(error) => {
                    report.removed_indexes.push(RemovedIndex {
                        id,
                        problem: IndexProblem::Unreadable(error.to_string()),
                    });
                    continue;
                }
            };
            let mut missing: Vec<ObjectId> = file
                .packs
                .iter()
                .map(|indexed| indexed.id)
                .filter(|pack| !listed.contains(pack))
                .collect();
            missing.sort();
            missing.dedup();
            let problem = if !missing.is_empty() {
                IndexProblem::MissingPacks(missing)
            } else if options.read_all_packs {
                IndexProblem::Replaced
            } else {
                report.kept_indexes += 1;
                covered.extend(file.packs.iter().map(|indexed| indexed.id));
                continue;
            };
            for indexed in file.packs {
                if listed.contains(&indexed.id) {
                    salvaged.entry(indexed.id).or_insert(indexed.blobs);
                }
            }
            report.removed_indexes.push(RemovedIndex { id, problem });
        }

        let mut uncovered: Vec<ObjectId> = listed
            .iter()
            .filter(|pack| !covered.contains(pack))
            .copied()
            .collect();
        uncovered.sort();
        let mut rebuilt = Vec::new();
        for pack_id in uncovered {
            let from_index = salvaged.remove(&pack_id);
            let entries = match (from_index, options.read_all_packs) {
                (Some(entries), false) => Some(entries),
                (from_index, _) => {
                    check()?;
                    report.headers_read += 1;
                    match self.read_pack_header(&pack_id)? {
                        Some(Ok(entries)) => Some(entries),
                        Some(Err(reason)) => match from_index {
                            // La cabecera no se lee pero un índice autenticado dice qué hay:
                            // se queda con eso y se avisa igual.
                            Some(entries) => {
                                report.unreadable_packs.push((
                                    pack_id,
                                    format!("{reason}; indexed from an old index instead"),
                                ));
                                Some(entries)
                            }
                            None => {
                                report.unreadable_packs.push((pack_id, reason));
                                None
                            }
                        },
                        None => None,
                    }
                }
            };
            if let Some(entries) = entries {
                report.reindexed_blobs += entries.len() as u64;
                rebuilt.push(IndexedPack {
                    id: pack_id,
                    blobs: entries,
                });
            }
        }
        report.reindexed_packs = rebuilt.len() as u64;
        report.planned_indexes = rebuilt.len().div_ceil(PACKS_PER_INDEX) as u64;
        if lock.is_none() {
            return Ok(report);
        }

        for packs in rebuilt.chunks(PACKS_PER_INDEX) {
            check()?;
            let file = IndexFile {
                packs: packs.to_vec(),
            };
            report.new_indexes.push(self.put_index(&file)?);
        }
        for removed in &report.removed_indexes {
            // Un índice nuevo puede salir idéntico a uno viejo (mismos paquetes, mismo
            // contenido): ese no se borra, sería borrar el que se acaba de escribir.
            if report.new_indexes.contains(&removed.id) {
                continue;
            }
            check()?;
            match self.backend().delete(&ObjectRef::Index(removed.id)) {
                Ok(()) | Err(BackendError::NotFound { .. }) => {}
                Err(error) => return Err(error.into()),
            }
        }
        Ok(report)
    }

    /// Las entradas de un paquete según su cabecera, bajando solo la cola y la cabecera.
    /// `None` si ya no está; `Some(Err)` si está pero su cabecera no vale.
    fn read_pack_header(
        &self,
        pack_id: &ObjectId,
    ) -> RepoResult<Option<Result<Vec<PackEntry>, String>>> {
        let object = ObjectRef::Pack(*pack_id);
        let size = match self.backend().size(&object) {
            Ok(size) => size,
            Err(BackendError::NotFound { .. }) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let trailer_len = pack::TRAILER_LEN as u64;
        if size < trailer_len {
            return Ok(Some(Err(format!("{size} bytes, shorter than its trailer"))));
        }
        let trailer = match self.backend().get(&object, Some(size - trailer_len..size)) {
            Ok(trailer) => trailer,
            Err(BackendError::NotFound { .. }) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let header_len = match pack::header_length(pack_id, size, &trailer) {
            Ok(length) => u64::from(length),
            Err(error) => return Ok(Some(Err(error.to_string()))),
        };
        let header_start = size - trailer_len - header_len;
        let sealed = match self
            .backend()
            .get(&object, Some(header_start..size - trailer_len))
        {
            Ok(sealed) => sealed,
            Err(BackendError::NotFound { .. }) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        Ok(Some(
            pack::decode_header(self.key(), pack_id, size, &sealed).map_err(|e| e.to_string()),
        ))
    }
}
