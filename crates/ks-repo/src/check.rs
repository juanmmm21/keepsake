//! `check` (ADR 0001, «Verificación»): comprueba que todo lo que necesitan las instantáneas está
//! en el almacén y cuadra, sin cambiar nada.
//!
//! La estructura se comprueba sin bajar datos: se abren todos los índices, instantáneas, árboles
//! y borrados pendientes, se mira que cada paquete que nombra un índice existe y que su tamaño es
//! el que dicen el índice y su cola, y que cada trozo que usa una instantánea está en un índice.
//! Con [`ReadData`] se bajan además los paquetes (todos o una muestra al azar), se comprueba su
//! hash y su cabecera contra el índice y se descifra cada trozo.
//!
//! Lo que encuentra no corta la revisión: cada cosa sale como un [`Finding`] con el id afectado,
//! y solo los que son daño de verdad cuentan como error. Un paquete huérfano (de una copia
//! cortada o en marcha) es solo una nota: lo recoge el prune.

use std::collections::{BTreeMap, HashSet};
use std::fmt;

use ks_core::{
    BlobType, Index, IndexFile, NodeKind, ObjectId, PackEntry, Snapshot, Tree, decode_blob, pack,
};

use crate::backend::BackendError;
use crate::error::{RepoError, RepoResult};
use crate::layout::{ObjectKind, ObjectRef};
use crate::lock::LockMonitor;
use crate::repository::{Repository, read_blob};

/// Qué paquetes bajar y descifrar, además de la estructura.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub enum ReadData {
    #[default]
    Skip,
    All,
    /// Una muestra al azar de esta fracción (mayor que 0 y como mucho 1) de los paquetes, al
    /// menos uno: comprobar un poco cada vez acaba pasando por todos.
    Sample {
        fraction: f64,
    },
}

#[derive(Clone, Copy, Debug, Default)]
pub struct CheckOptions {
    pub read_data: ReadData,
}

/// Algo que no cuadra, con el objeto afectado.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Finding {
    UnreadableSnapshot {
        id: ObjectId,
        error: String,
    },
    UnreadableIndex {
        id: ObjectId,
        error: String,
    },
    /// Un prune no avanza con uno así (ADR 0001): hay que arreglarlo antes.
    UnreadableDeletion {
        id: ObjectId,
        error: String,
    },
    /// Dos índices dicen cosas distintas de un mismo paquete, que se nombra por su contenido.
    IndexesDisagree {
        pack: ObjectId,
    },
    /// Un índice nombra un paquete que no está en el almacén.
    MissingPack {
        pack: ObjectId,
        index: ObjectId,
    },
    /// El tamaño del paquete no es el de sus trozos según el índice más su cabecera.
    PackSizeMismatch {
        pack: ObjectId,
        expected: u64,
        actual: u64,
    },
    /// El paquete no da su hash, o su cola o su cabecera no se leen.
    DamagedPack {
        pack: ObjectId,
        error: String,
    },
    /// La cabecera del paquete no dice lo mismo que el índice.
    PackHeaderMismatch {
        pack: ObjectId,
    },
    DamagedBlob {
        pack: ObjectId,
        blob_type: BlobType,
        id: ObjectId,
        error: String,
    },
    /// Un trozo que usa una instantánea no está en ningún índice (`snapshot` es la primera que
    /// se encontró usándolo).
    MissingBlob {
        blob_type: BlobType,
        id: ObjectId,
        snapshot: ObjectId,
    },
    UnreadableTree {
        id: ObjectId,
        snapshot: ObjectId,
        error: String,
    },
    /// Paquete que ningún índice nombra ni está marcado para borrar: lo deja una copia cortada
    /// (o una en marcha que aún no escribió su índice). No es daño; el prune lo recoge.
    OrphanPack {
        pack: ObjectId,
        size: u64,
    },
}

impl Finding {
    /// Si es daño (las copias pueden no restaurarse enteras) o solo una nota.
    pub fn is_error(&self) -> bool {
        !matches!(self, Self::OrphanPack { .. })
    }
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnreadableSnapshot { id, error } => {
                write!(f, "snapshot {id} cannot be read: {error}")
            }
            Self::UnreadableIndex { id, error } => write!(f, "index {id} cannot be read: {error}"),
            Self::UnreadableDeletion { id, error } => write!(
                f,
                "pending deletion {id} cannot be read, prune will refuse to run: {error}"
            ),
            Self::IndexesDisagree { pack } => {
                write!(f, "indexes disagree on what pack {pack} holds")
            }
            Self::MissingPack { pack, index } => {
                write!(f, "pack {pack} is missing (named by index {index})")
            }
            Self::PackSizeMismatch {
                pack,
                expected,
                actual,
            } => write!(
                f,
                "pack {pack} has {actual} bytes but its index and header add up to {expected}"
            ),
            Self::DamagedPack { pack, error } => write!(f, "pack {pack} is damaged: {error}"),
            Self::PackHeaderMismatch { pack } => write!(
                f,
                "pack {pack} holds different blobs from what its index says"
            ),
            Self::DamagedBlob {
                pack,
                blob_type,
                id,
                error,
            } => write!(
                f,
                "{} blob {id} in pack {pack} cannot be read: {error}",
                blob_type.as_str()
            ),
            Self::MissingBlob {
                blob_type,
                id,
                snapshot,
            } => write!(
                f,
                "{} blob {id} used by snapshot {} is in no index",
                blob_type.as_str(),
                &snapshot.to_hex()[..8]
            ),
            Self::UnreadableTree {
                id,
                snapshot,
                error,
            } => write!(
                f,
                "tree {id} used by snapshot {} cannot be read: {error}",
                &snapshot.to_hex()[..8]
            ),
            Self::OrphanPack { pack, size } => write!(
                f,
                "pack {pack} ({size} bytes) is in no index, left by an interrupted or running \
                 backup; prune removes it"
            ),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CheckReport {
    pub snapshots: u64,
    pub indexes: u64,
    /// Paquetes en el almacén.
    pub packs: u64,
    pub trees: u64,
    pub data_blobs: u64,
    pub pending_deletions: u64,
    /// Paquetes que un prune ya marcó y todavía están.
    pub marked_packs: u64,
    pub packs_read: u64,
    pub bytes_read: u64,
    pub findings: Vec<Finding>,
}

impl CheckReport {
    pub fn errors(&self) -> impl Iterator<Item = &Finding> {
        self.findings.iter().filter(|finding| finding.is_error())
    }

    pub fn is_damaged(&self) -> bool {
        self.errors().next().is_some()
    }
}

/// Lo que dicen los índices de cada paquete: sus trozos y el primer índice que lo nombra.
type IndexedPacks = BTreeMap<ObjectId, (Vec<PackEntry>, ObjectId)>;

impl Repository {
    /// Revisa el repositorio sin escribir nada. Todo se lee del almacén, nunca de la caché.
    ///
    /// Conviene tener un bloqueo compartido (`lock`, que se mira antes de cada paquete): así
    /// ningún prune borra nada a mitad y lo que falte es daño de verdad.
    pub fn check(
        &self,
        lock: Option<&LockMonitor>,
        options: &CheckOptions,
    ) -> RepoResult<CheckReport> {
        let check_lock = || lock.map_or(Ok(()), LockMonitor::check);
        let mut report = CheckReport::default();

        // Orden de lectura: instantáneas antes que índices y estos antes que paquetes, el
        // contrario al de escritura. Así una copia que termine mientras tanto no parece dañada.
        let mut marked = HashSet::new();
        for (id, opened) in self.pending_deletions()? {
            report.pending_deletions += 1;
            match opened {
                Ok(deletion) => marked.extend(deletion.packs),
                Err(error) => report.findings.push(Finding::UnreadableDeletion {
                    id,
                    error: error.to_string(),
                }),
            }
        }
        let snapshots = self.readable_snapshots(&mut report)?;
        let (packs, index) = self.read_indexes(&mut report)?;
        let listed = self.listed_packs()?;
        report.packs = listed.len() as u64;
        report.marked_packs = listed.intersection(&marked).count() as u64;

        for (pack, (entries, index_id)) in &packs {
            check_lock()?;
            if listed.contains(pack) {
                self.check_pack_size(pack, entries, &mut report)?;
            } else {
                report.findings.push(Finding::MissingPack {
                    pack: *pack,
                    index: *index_id,
                });
            }
        }
        let mut orphans: Vec<&ObjectId> = listed
            .iter()
            .filter(|pack| !packs.contains_key(pack) && !marked.contains(pack))
            .collect();
        orphans.sort();
        for pack in orphans {
            match self.backend().size(&ObjectRef::Pack(*pack)) {
                Ok(size) => report
                    .findings
                    .push(Finding::OrphanPack { pack: *pack, size }),
                // Lo acaba de quitar un prune o la copia que lo dejó ya no está: no hay nada que
                // decir de él.
                Err(BackendError::NotFound { .. }) => {}
                Err(error) => return Err(error.into()),
            }
        }

        self.check_snapshot_trees(&snapshots, &index, &mut report);

        let present: Vec<ObjectId> = packs
            .keys()
            .filter(|pack| listed.contains(pack))
            .copied()
            .collect();
        for pack in choose_packs(present, options.read_data)? {
            check_lock()?;
            let (entries, _) = &packs[&pack];
            self.read_pack(&pack, entries, &mut report)?;
        }
        Ok(report)
    }

    fn readable_snapshots(
        &self,
        report: &mut CheckReport,
    ) -> RepoResult<Vec<(ObjectId, Snapshot)>> {
        let mut snapshots = Vec::new();
        for object in self.backend().list(ObjectKind::Snapshot)? {
            let Some(id) = object.id() else { continue };
            report.snapshots += 1;
            let opened = self
                .backend()
                .get(&object, None)
                .map_err(RepoError::from)
                .and_then(|bytes| Ok(Snapshot::open(self.key(), &id, &bytes)?));
            match opened {
                Ok(snapshot) => snapshots.push((id, snapshot)),
                Err(error) => report.findings.push(Finding::UnreadableSnapshot {
                    id,
                    error: error.to_string(),
                }),
            }
        }
        snapshots.sort_by(|(a_id, a), (b_id, b)| a.time.cmp(&b.time).then(a_id.cmp(b_id)));
        Ok(snapshots)
    }

    /// Los índices que se leen, por paquete, y un [`Index`] con ellos para leer los árboles.
    fn read_indexes(&self, report: &mut CheckReport) -> RepoResult<(IndexedPacks, Index)> {
        let mut packs = IndexedPacks::new();
        let mut index = Index::new();
        let mut disagreeing = HashSet::new();
        let mut objects = self.backend().list(ObjectKind::Index)?;
        objects.sort_by_key(ObjectRef::id);
        for object in objects {
            let Some(id) = object.id() else { continue };
            report.indexes += 1;
            let opened = self
                .backend()
                .get(&object, None)
                .map_err(RepoError::from)
                .and_then(|bytes| Ok(IndexFile::open(self.key(), &id, &bytes)?));
            let file = match opened {
                Ok(file) => file,
                Err(error) => {
                    report.findings.push(Finding::UnreadableIndex {
                        id,
                        error: error.to_string(),
                    });
                    continue;
                }
            };
            for indexed in &file.packs {
                let mut entries = indexed.blobs.clone();
                entries.sort_by_key(|entry| entry.offset);
                match packs.get(&indexed.id) {
                    Some((known, _)) => {
                        if *known != entries && disagreeing.insert(indexed.id) {
                            report
                                .findings
                                .push(Finding::IndexesDisagree { pack: indexed.id });
                        }
                    }
                    None => {
                        packs.insert(indexed.id, (entries, id));
                    }
                }
            }
            index.insert_file(&file);
        }
        Ok((packs, index))
    }

    /// Compara el tamaño del paquete con sus trozos más la cabecera, leyendo solo su cola.
    fn check_pack_size(
        &self,
        pack: &ObjectId,
        entries: &[PackEntry],
        report: &mut CheckReport,
    ) -> RepoResult<()> {
        let object = ObjectRef::Pack(*pack);
        let size = match self.backend().size(&object) {
            Ok(size) => size,
            Err(BackendError::NotFound { .. }) => {
                report.findings.push(Finding::DamagedPack {
                    pack: *pack,
                    error: "it disappeared while being checked".to_owned(),
                });
                return Ok(());
            }
            Err(error) => return Err(error.into()),
        };
        let trailer_len = pack::TRAILER_LEN as u64;
        if size < trailer_len {
            report.findings.push(Finding::DamagedPack {
                pack: *pack,
                error: format!("{size} bytes, shorter than its trailer"),
            });
            return Ok(());
        }
        let trailer = self
            .backend()
            .get(&object, Some(size - trailer_len..size))?;
        let header_len = match pack::header_length(pack, size, &trailer) {
            Ok(length) => u64::from(length),
            Err(error) => {
                report.findings.push(Finding::DamagedPack {
                    pack: *pack,
                    error: error.to_string(),
                });
                return Ok(());
            }
        };
        let data_len: u64 = entries.iter().map(|entry| u64::from(entry.length)).sum();
        let expected = data_len + header_len + trailer_len;
        if expected != size {
            report.findings.push(Finding::PackSizeMismatch {
                pack: *pack,
                expected,
                actual: size,
            });
        }
        Ok(())
    }

    /// Recorre los árboles de todas las instantáneas: cada árbol se lee y cada trozo tiene que
    /// estar en un índice. Lo compartido entre instantáneas se mira una sola vez.
    fn check_snapshot_trees(
        &self,
        snapshots: &[(ObjectId, Snapshot)],
        index: &Index,
        report: &mut CheckReport,
    ) {
        let mut seen_trees = HashSet::new();
        let mut seen_data = HashSet::new();
        for (snapshot_id, snapshot) in snapshots {
            let mut pending = vec![snapshot.tree];
            while let Some(tree_id) = pending.pop() {
                if !seen_trees.insert(tree_id) {
                    continue;
                }
                report.trees += 1;
                if !index.contains(BlobType::Tree, &tree_id) {
                    report.findings.push(Finding::MissingBlob {
                        blob_type: BlobType::Tree,
                        id: tree_id,
                        snapshot: *snapshot_id,
                    });
                    continue;
                }
                let tree = read_blob(self.backend(), self.key(), index, BlobType::Tree, &tree_id)
                    .and_then(|bytes| Ok(Tree::from_bytes(&tree_id, &bytes)?));
                let tree = match tree {
                    Ok(tree) => tree,
                    Err(error) => {
                        report.findings.push(Finding::UnreadableTree {
                            id: tree_id,
                            snapshot: *snapshot_id,
                            error: error.to_string(),
                        });
                        continue;
                    }
                };
                for node in tree.nodes() {
                    match &node.kind {
                        NodeKind::File { content, .. } => {
                            for id in content {
                                if !seen_data.insert(*id) {
                                    continue;
                                }
                                report.data_blobs += 1;
                                if !index.contains(BlobType::Data, id) {
                                    report.findings.push(Finding::MissingBlob {
                                        blob_type: BlobType::Data,
                                        id: *id,
                                        snapshot: *snapshot_id,
                                    });
                                }
                            }
                        }
                        NodeKind::Dir { subtree } => pending.push(*subtree),
                        NodeKind::Symlink { .. } => {}
                    }
                }
            }
        }
    }

    /// Baja un paquete entero: hash, cabecera contra el índice y cada trozo descifrado.
    fn read_pack(
        &self,
        pack: &ObjectId,
        entries: &[PackEntry],
        report: &mut CheckReport,
    ) -> RepoResult<()> {
        let bytes = match self.backend().get(&ObjectRef::Pack(*pack), None) {
            Ok(bytes) => bytes,
            Err(BackendError::NotFound { .. }) => {
                report.findings.push(Finding::DamagedPack {
                    pack: *pack,
                    error: "it disappeared while being checked".to_owned(),
                });
                return Ok(());
            }
            Err(error) => return Err(error.into()),
        };
        report.packs_read += 1;
        report.bytes_read += bytes.len() as u64;
        let mut header = match pack::read_header(self.key(), pack, &bytes) {
            Ok(header) => header,
            Err(error) => {
                report.findings.push(Finding::DamagedPack {
                    pack: *pack,
                    error: error.to_string(),
                });
                return Ok(());
            }
        };
        header.sort_by_key(|entry| entry.offset);
        if header != entries {
            report
                .findings
                .push(Finding::PackHeaderMismatch { pack: *pack });
        }
        // Se descifra lo que dice la cabecera, que es lo que de verdad hay en el paquete: la
        // cabecera ya comprobó que sus trozos llenan la zona de datos sin salirse.
        for entry in &header {
            let range = entry.range();
            let decoded = bytes
                .get(range.start as usize..range.end as usize)
                .ok_or_else(|| "outside the pack".to_owned())
                .and_then(|slice| {
                    decode_blob(self.key(), entry.blob_type, &entry.id, slice)
                        .map_err(|error| error.to_string())
                });
            if let Err(error) = decoded {
                report.findings.push(Finding::DamagedBlob {
                    pack: *pack,
                    blob_type: entry.blob_type,
                    id: entry.id,
                    error,
                });
            }
        }
        Ok(())
    }
}

/// Los paquetes a bajar, en orden de id: todos, ninguno o una muestra al azar.
fn choose_packs(mut packs: Vec<ObjectId>, read_data: ReadData) -> RepoResult<Vec<ObjectId>> {
    let fraction = match read_data {
        ReadData::Skip => return Ok(Vec::new()),
        ReadData::All => return Ok(packs),
        ReadData::Sample { fraction } => fraction,
    };
    if !(fraction > 0.0 && fraction <= 1.0) {
        return Err(RepoError::InvalidCheck {
            reason: format!(
                "the share of packs to read must be above 0 and at most 1, not {fraction}"
            ),
        });
    }
    if packs.is_empty() {
        return Ok(packs);
    }
    let total = packs.len();
    let wanted = ((total as f64 * fraction).ceil() as usize).clamp(1, total);
    // Fisher-Yates parcial: los `wanted` primeros quedan elegidos al azar. El módulo tiene un
    // sesgo de 1 entre 2^64 / total, que para elegir una muestra no importa.
    let mut random = vec![0u8; wanted * 8];
    getrandom::fill(&mut random).map_err(|error| RepoError::InvalidCheck {
        reason: format!("no randomness to pick the sample: {error}"),
    })?;
    for (i, word) in random.as_chunks::<8>().0.iter().enumerate() {
        let span = (total - i) as u64;
        let pick = i + (u64::from_le_bytes(*word) % span) as usize;
        packs.swap(i, pick);
    }
    packs.truncate(wanted);
    packs.sort();
    Ok(packs)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(count: u8) -> Vec<ObjectId> {
        (0..count).map(|n| ObjectId::from_bytes([n; 32])).collect()
    }

    #[test]
    fn the_sample_has_the_asked_share_without_repeats() {
        let all = ids(10);
        assert!(
            choose_packs(all.clone(), ReadData::Skip)
                .unwrap()
                .is_empty()
        );
        assert_eq!(choose_packs(all.clone(), ReadData::All).unwrap(), all);
        for (fraction, wanted) in [(0.01, 1), (0.25, 3), (0.5, 5), (1.0, 10)] {
            let chosen = choose_packs(all.clone(), ReadData::Sample { fraction }).unwrap();
            assert_eq!(chosen.len(), wanted, "{fraction}");
            assert!(chosen.windows(2).all(|pair| pair[0] < pair[1]));
            assert!(chosen.iter().all(|id| all.contains(id)));
        }
        assert!(
            choose_packs(Vec::new(), ReadData::Sample { fraction: 0.5 })
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn every_pack_can_end_up_in_the_sample() {
        let all = ids(8);
        let mut picked = HashSet::new();
        for _ in 0..400 {
            picked.extend(choose_packs(all.clone(), ReadData::Sample { fraction: 0.125 }).unwrap());
        }
        assert_eq!(picked.len(), all.len());
    }

    #[test]
    fn a_share_out_of_range_is_refused() {
        for fraction in [0.0, -0.5, 1.5, f64::NAN] {
            assert!(matches!(
                choose_packs(ids(3), ReadData::Sample { fraction }),
                Err(RepoError::InvalidCheck { .. })
            ));
        }
    }

    /// Un paquete bien formado (su hash y su cabecera cuadran) con un trozo que no se descifra,
    /// y un índice que lo nombra con las entradas que diga `index_entries`.
    fn fabricated(
        index_entries: impl FnOnce(&[PackEntry]) -> Vec<PackEntry>,
    ) -> (Repository, ObjectId, ObjectId) {
        use ks_core::{ChunkerParams, EncodedBlob, IndexedPack, KdfParams, PackWriter, Passphrase};

        let kdf = KdfParams {
            memory_kib: 64,
            iterations: 1,
            parallelism: 1,
        };
        let mut repo = Repository::init(
            Box::new(crate::memory::MemoryBackend::new()),
            &Passphrase::new("check"),
            kdf,
            ChunkerParams::default(),
            1,
        )
        .unwrap();
        let good = ks_core::encode_blob(repo.key(), BlobType::Data, b"fine").unwrap();
        let broken_id = ObjectId::from_bytes([9; 32]);
        let mut writer = PackWriter::new(BlobType::Data);
        writer.add(good).unwrap();
        writer
            .add(EncodedBlob {
                blob_type: BlobType::Data,
                id: broken_id,
                bytes: vec![0; 64],
            })
            .unwrap();
        let finished = writer.finish(repo.key()).unwrap();
        repo.backend()
            .put(&ObjectRef::Pack(finished.id), &finished.bytes)
            .unwrap();
        let index = IndexFile {
            packs: vec![IndexedPack {
                id: finished.id,
                blobs: index_entries(&finished.entries),
            }],
        };
        repo.put_index(&index).unwrap();
        (repo, finished.id, broken_id)
    }

    #[test]
    fn a_blob_that_does_not_decrypt_is_named_with_its_pack() {
        let (repo, pack, broken) = fabricated(<[PackEntry]>::to_vec);
        let options = CheckOptions {
            read_data: ReadData::All,
        };
        let report = repo.check(None, &options).unwrap();
        assert!(matches!(
            report.errors().collect::<Vec<_>>()[..],
            [Finding::DamagedBlob { pack: in_pack, id, blob_type: BlobType::Data, .. }]
                if *in_pack == pack && *id == broken
        ));
        assert_eq!(
            repo.check(None, &CheckOptions::default()).unwrap().findings,
            []
        );
    }

    #[test]
    fn a_header_that_disagrees_with_the_index_is_reported() {
        let (repo, pack, _) = fabricated(|entries| {
            let mut changed = entries.to_vec();
            changed[0].id = ObjectId::from_bytes([7; 32]);
            changed
        });
        let options = CheckOptions {
            read_data: ReadData::All,
        };
        let report = repo.check(None, &options).unwrap();
        let errors: Vec<&Finding> = report.errors().collect();
        assert!(errors.contains(&&Finding::PackHeaderMismatch { pack }));
        assert!(
            errors
                .iter()
                .any(|finding| matches!(finding, Finding::DamagedBlob { .. }))
        );
    }

    #[test]
    fn only_orphans_are_notes() {
        let pack = ObjectId::from_bytes([1; 32]);
        assert!(!Finding::OrphanPack { pack, size: 3 }.is_error());
        assert!(Finding::MissingPack { pack, index: pack }.is_error());
        assert!(Finding::PackHeaderMismatch { pack }.is_error());
    }
}
