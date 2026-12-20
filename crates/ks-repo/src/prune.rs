//! Prune en dos tiempos (ADR 0001): liberar el sitio de lo que ya no usa ninguna instantánea sin
//! romper nunca una copia.
//!
//! Cada pasada hace, por este orden:
//! 1. **Rematar** los borrados pendientes cuyo margen ya pasó. Antes de borrar se vuelve a mirar
//!    qué trozos usan las instantáneas de ahora: un paquete que vuelve a hacer falta (una copia
//!    que empezó antes de marcarlo se apoyó en él) se queda. Primero se borran los índices y
//!    después los paquetes, para que un corte a mitad deje paquetes huérfanos y nunca un índice
//!    que nombra un paquete que ya no está.
//! 2. **Marcar** lo que sobra ahora: paquetes sin trozos vivos, paquetes huérfanos (de copias
//!    cortadas) y paquetes con demasiado sitio sin usar, cuyos trozos vivos se copian antes a
//!    paquetes nuevos. Los índices que nombran algo de eso se reescriben sin ello. Nada se borra:
//!    se escribe un `deletions/<id>` con la hora, y lo borrará una pasada posterior.
//!
//! Las decisiones son funciones puras ([`plan_sweep`] y [`plan_mark`]) sobre lo que hay en el
//! almacén; [`Repository::prune`] reúne ese estado y ejecuta.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::time::Duration;

use ks_core::{
    BlobType, EncodedBlob, IndexFile, IndexedPack, NodeKind, ObjectId, PackEntry, PendingDeletion,
    Timestamp,
};

use crate::backend::BackendError;
use crate::error::{RepoError, RepoResult};
use crate::layout::{ObjectKind, ObjectRef};
use crate::lock::{LockKind, RepoLock};
use crate::repository::Repository;

/// Margen por defecto entre marcar y borrar (ADR 0001).
pub const DEFAULT_MARGIN: Duration = Duration::from_secs(24 * 3600);
/// Por defecto se reempaqueta un paquete con más de una cuarta parte sin usar: copiar menos de
/// tres cuartos de paquete para liberar al menos uno compensa.
pub const DEFAULT_MAX_UNUSED: f64 = 0.25;

type BlobKey = (BlobType, ObjectId);

#[derive(Clone, Debug)]
pub struct PruneOptions {
    /// La hora de esta pasada: marca los borrados nuevos y decide qué márgenes pasaron.
    pub now: Timestamp,
    pub margin: Duration,
    /// Fracción (de 0 a 1) de un paquete que puede estar sin usar antes de reempaquetarlo.
    pub max_unused: f64,
    /// Equipo que marca, apuntado en el borrado pendiente.
    pub hostname: String,
}

/// Lo que se remató (o se remataría, en seco) de los borrados pendientes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SweepReport {
    pub deletions: u64,
    pub packs_deleted: u64,
    pub indexes_deleted: u64,
    /// Aproximado: los trozos de los paquetes, sin sus cabeceras.
    pub bytes_freed: u64,
    /// Paquetes marcados que volvieron a hacer falta y se quedan.
    pub packs_in_use_again: u64,
}

/// Lo que se marcó (o se marcaría) en esta pasada.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MarkReport {
    pub snapshots: u64,
    pub live_blobs: u64,
    /// Paquetes con índice que se miraron (los ya pendientes de borrar no cuentan).
    pub packs: u64,
    pub unused_packs: u64,
    pub orphan_packs: u64,
    pub repacked_packs: u64,
    pub repacked_blobs: u64,
    /// Bytes cifrados copiados a paquetes nuevos.
    pub repacked_bytes: u64,
    pub new_packs: u64,
    pub rewritten_indexes: u64,
    /// Aproximado, como [`SweepReport::bytes_freed`].
    pub bytes_to_free: u64,
    /// El borrado pendiente escrito, si hubo algo que marcar (nunca en seco).
    pub deletion: Option<ObjectId>,
}

/// Un borrado pendiente que aún no puede rematarse.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WaitingDeletion {
    pub id: ObjectId,
    pub marked: Timestamp,
    /// Desde cuándo lo puede rematar un prune.
    pub due: Timestamp,
    pub packs: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PruneReport {
    pub dry_run: bool,
    pub swept: SweepReport,
    pub marked: MarkReport,
    /// Lo marcado ahora va aquí también.
    pub waiting: Vec<WaitingDeletion>,
    /// Cuándo puede rematarse lo marcado en esta pasada.
    pub due: Option<Timestamp>,
}

/// Qué índices y paquetes borrar al rematar.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SweepPlan {
    pub indexes: Vec<ObjectId>,
    pub packs: Vec<ObjectId>,
    pub packs_in_use_again: u64,
}

/// Qué marcar: paquetes que se van, cuáles se reempaquetan (con los trozos que se copian) y el
/// índice que sustituye a los que se van.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MarkPlan {
    pub unused: Vec<ObjectId>,
    pub orphans: Vec<ObjectId>,
    /// Paquete y sus entradas vivas, que se copian a paquetes nuevos.
    pub repack: Vec<(ObjectId, Vec<PackEntry>)>,
    /// Índices que nombran algo de lo anterior.
    pub indexes: Vec<ObjectId>,
    /// Lo que esos índices decían de los paquetes que se quedan.
    pub rewritten: IndexFile,
    pub packs: u64,
}

impl MarkPlan {
    pub fn is_empty(&self) -> bool {
        self.unused.is_empty() && self.orphans.is_empty() && self.repack.is_empty()
    }

    /// Todos los paquetes que se irán.
    pub fn doomed_packs(&self) -> Vec<ObjectId> {
        let mut packs: Vec<ObjectId> = self
            .unused
            .iter()
            .chain(&self.orphans)
            .copied()
            .chain(self.repack.iter().map(|(id, _)| *id))
            .collect();
        packs.sort();
        packs
    }
}

/// Lo que dice cada índice: qué paquetes nombra y con qué trozos.
struct IndexView<'a> {
    /// Entradas de cada paquete (la primera vez que aparece: todos los índices dicen lo mismo de
    /// un paquete, porque se nombra por el hash de sus bytes).
    entries: HashMap<ObjectId, &'a [PackEntry]>,
}

impl<'a> IndexView<'a> {
    fn new(files: &'a [(ObjectId, IndexFile)]) -> Self {
        let mut entries = HashMap::new();
        for (_, file) in files {
            for pack in &file.packs {
                entries.entry(pack.id).or_insert(pack.blobs.as_slice());
            }
        }
        Self { entries }
    }

    fn entries(&self, pack: &ObjectId) -> &'a [PackEntry] {
        self.entries.get(pack).copied().unwrap_or(&[])
    }
}

fn key_of(entry: &PackEntry) -> BlobKey {
    (entry.blob_type, entry.id)
}

fn entries_len(entries: &[PackEntry]) -> u64 {
    entries.iter().map(|entry| u64::from(entry.length)).sum()
}

/// Comprueba que todo trozo vivo está en algún paquete que existe. Si no, el repositorio ya
/// está dañado y no se toca nada: eso es cosa de `check` y `repair`.
pub fn ensure_live_blobs_stored(
    files: &[(ObjectId, IndexFile)],
    listed_packs: &HashSet<ObjectId>,
    live: &HashSet<BlobKey>,
) -> RepoResult<()> {
    let mut stored = HashSet::new();
    for (_, file) in files {
        for pack in file
            .packs
            .iter()
            .filter(|pack| listed_packs.contains(&pack.id))
        {
            stored.extend(pack.blobs.iter().map(key_of));
        }
    }
    let mut missing: Vec<&BlobKey> = live.iter().filter(|key| !stored.contains(key)).collect();
    missing.sort_by_key(|(_, id)| *id);
    match missing.first() {
        None => Ok(()),
        Some((blob_type, id)) => Err(RepoError::PruneRefused {
            reason: format!(
                "{} blob(s) used by snapshots are in no pack of the repository (the first, {} \
                 blob {id}); the repository needs a check before anything is removed",
                missing.len(),
                blob_type.as_str()
            ),
        }),
    }
}

/// Decide qué borrar de los borrados pendientes `due`, mirando otra vez lo que hay ahora.
///
/// Al acabar se cumple: todo trozo vivo sigue en un paquete que no se borra y que nombra algún
/// índice que no se borra, y todo paquete que se queda sigue nombrado por algún índice.
pub fn plan_sweep(
    due: &[PendingDeletion],
    files: &[(ObjectId, IndexFile)],
    listed_packs: &HashSet<ObjectId>,
    live: &HashSet<BlobKey>,
) -> SweepPlan {
    let view = IndexView::new(files);
    let existing: HashSet<ObjectId> = files.iter().map(|(id, _)| *id).collect();
    let doomed_indexes: BTreeSet<ObjectId> = due
        .iter()
        .flat_map(|deletion| &deletion.indexes)
        .filter(|id| existing.contains(id))
        .copied()
        .collect();
    let doomed_packs: BTreeSet<ObjectId> = due
        .iter()
        .flat_map(|deletion| &deletion.packs)
        .filter(|id| listed_packs.contains(id))
        .copied()
        .collect();
    let mut surviving: HashSet<ObjectId> = existing
        .iter()
        .filter(|id| !doomed_indexes.contains(id))
        .copied()
        .collect();
    let mut rescued: HashSet<ObjectId> = HashSet::new();

    // Cada vuelta solo puede salvar más índices y paquetes, así que acaba.
    loop {
        let gone = |pack: &ObjectId| doomed_packs.contains(pack) && !rescued.contains(pack);
        let mut named = HashSet::new();
        let mut available = HashSet::new();
        for (_, file) in files.iter().filter(|(id, _)| surviving.contains(id)) {
            for pack in &file.packs {
                named.insert(pack.id);
                if listed_packs.contains(&pack.id) && !gone(&pack.id) {
                    available.extend(pack.blobs.iter().map(key_of));
                }
            }
        }
        let mut changed = false;
        let mut newly_rescued = Vec::new();
        for pack in doomed_packs.iter().filter(|pack| !rescued.contains(pack)) {
            let needed = view.entries(pack).iter().any(|entry| {
                let key = key_of(entry);
                live.contains(&key) && !available.contains(&key)
            });
            if named.contains(pack) || needed {
                newly_rescued.push(*pack);
            }
        }
        let kept_indexes: Vec<ObjectId> = files
            .iter()
            .filter(|(id, file)| {
                !surviving.contains(id)
                    && file.packs.iter().any(|pack| {
                        listed_packs.contains(&pack.id)
                            && !gone(&pack.id)
                            && !named.contains(&pack.id)
                    })
            })
            .map(|(id, _)| *id)
            .collect();
        if !kept_indexes.is_empty() {
            surviving.extend(kept_indexes);
            changed = true;
        }
        if !newly_rescued.is_empty() {
            rescued.extend(newly_rescued);
            changed = true;
        }
        if !changed {
            break;
        }
    }

    SweepPlan {
        indexes: doomed_indexes
            .iter()
            .filter(|id| !surviving.contains(id))
            .copied()
            .collect(),
        packs: doomed_packs
            .iter()
            .filter(|id| !rescued.contains(id))
            .copied()
            .collect(),
        packs_in_use_again: rescued.len() as u64,
    }
}

/// Decide qué marcar. `scheduled_*` es lo que ya está en borrados pendientes: ni se vuelve a
/// marcar ni sirve de sitio para los trozos vivos (se va a ir).
pub fn plan_mark(
    files: &[(ObjectId, IndexFile)],
    listed_packs: &HashSet<ObjectId>,
    live: &HashSet<BlobKey>,
    scheduled_packs: &HashSet<ObjectId>,
    scheduled_indexes: &HashSet<ObjectId>,
    max_unused: f64,
) -> MarkPlan {
    let active: Vec<&(ObjectId, IndexFile)> = files
        .iter()
        .filter(|(id, _)| !scheduled_indexes.contains(id))
        .collect();
    let named_anywhere: HashSet<ObjectId> = files
        .iter()
        .flat_map(|(_, file)| file.packs.iter().map(|pack| pack.id))
        .collect();
    let mut candidates: BTreeMap<ObjectId, &[PackEntry]> = BTreeMap::new();
    for (_, file) in &active {
        for pack in &file.packs {
            if listed_packs.contains(&pack.id) && !scheduled_packs.contains(&pack.id) {
                candidates.entry(pack.id).or_insert(pack.blobs.as_slice());
            }
        }
    }

    // Cada trozo vivo se queda en un solo sitio: el primer paquete que lo tiene. Las demás
    // copias cuentan como sitio sin usar.
    let mut home: HashMap<BlobKey, ObjectId> = HashMap::new();
    for (pack, entries) in &candidates {
        for entry in entries.iter() {
            let key = key_of(entry);
            if live.contains(&key) {
                home.entry(key).or_insert(*pack);
            }
        }
    }

    let mut plan = MarkPlan {
        packs: candidates.len() as u64,
        ..MarkPlan::default()
    };
    for (pack, entries) in &candidates {
        let used: Vec<PackEntry> = entries
            .iter()
            .filter(|entry| home.get(&key_of(entry)) == Some(pack))
            .copied()
            .collect();
        let total = entries_len(entries);
        let unused = total - entries_len(&used);
        if used.is_empty() {
            plan.unused.push(*pack);
        } else if unused as f64 > max_unused * total as f64 {
            plan.repack.push((*pack, used));
        }
    }
    plan.orphans = listed_packs
        .iter()
        .filter(|pack| !named_anywhere.contains(pack) && !scheduled_packs.contains(pack))
        .copied()
        .collect();
    plan.orphans.sort();

    let leaving: HashSet<ObjectId> = plan
        .unused
        .iter()
        .copied()
        .chain(plan.repack.iter().map(|(id, _)| *id))
        .collect();
    let mut kept_packs = BTreeMap::new();
    for (id, file) in &active {
        if !file.packs.iter().any(|pack| leaving.contains(&pack.id)) {
            continue;
        }
        plan.indexes.push(*id);
        for pack in &file.packs {
            if !leaving.contains(&pack.id) && !scheduled_packs.contains(&pack.id) {
                kept_packs.entry(pack.id).or_insert_with(|| pack.clone());
            }
        }
    }
    plan.rewritten = IndexFile {
        packs: kept_packs.into_values().collect::<Vec<IndexedPack>>(),
    };
    plan
}

fn due_time(marked: Timestamp, margin: Duration) -> Timestamp {
    let margin = i64::try_from(margin.as_secs()).unwrap_or(i64::MAX);
    Timestamp {
        sec: marked.sec.saturating_add(margin),
        nsec: marked.nsec,
    }
}

impl Repository {
    /// Una pasada de prune. Con `lock` (exclusivo) remata y marca; sin él, en seco: dice qué haría
    /// sin escribir ni borrar nada.
    ///
    /// Cualquier cosa rara antes de empezar a borrar (una instantánea, un árbol o un borrado
    /// pendiente que no se lee, un trozo vivo que no está) para la pasada sin tocar nada.
    pub fn prune(
        &mut self,
        lock: Option<&RepoLock>,
        options: &PruneOptions,
    ) -> RepoResult<PruneReport> {
        if let Some(lock) = lock
            && lock.kind() != LockKind::Exclusive
        {
            return Err(RepoError::NeedsExclusiveLock { action: "prune" });
        }
        let check = || lock.map_or(Ok(()), RepoLock::check);
        let mut report = PruneReport {
            dry_run: lock.is_none(),
            ..PruneReport::default()
        };

        self.reload_index()?;
        let mut deletions = Vec::new();
        for (id, opened) in self.pending_deletions()? {
            let deletion = opened.map_err(|error| RepoError::PruneRefused {
                reason: format!("pending deletion {id} cannot be read: {error}"),
            })?;
            deletions.push((id, deletion));
        }
        let (live, snapshots) = self.live_blobs()?;
        let mut files = self.load_index_files()?;
        let mut listed = self.listed_packs()?;
        ensure_live_blobs_stored(&files, &listed, &live)?;

        let (due, mut waiting): (Vec<_>, Vec<_>) = deletions
            .into_iter()
            .partition(|(_, d)| due_time(d.marked, options.margin) <= options.now);

        // 1. Rematar.
        let due_deletions: Vec<PendingDeletion> = due.iter().map(|(_, d)| d.clone()).collect();
        let sweep = plan_sweep(&due_deletions, &files, &listed, &live);
        report.swept = SweepReport {
            deletions: due.len() as u64,
            packs_deleted: sweep.packs.len() as u64,
            indexes_deleted: sweep.indexes.len() as u64,
            bytes_freed: self.packs_size(&sweep.packs, &files)?,
            packs_in_use_again: sweep.packs_in_use_again,
        };
        if lock.is_some() {
            for id in &sweep.indexes {
                check()?;
                self.delete_if_present(&ObjectRef::Index(*id))?;
            }
            for id in &sweep.packs {
                check()?;
                self.delete_if_present(&ObjectRef::Pack(*id))?;
            }
            for (id, _) in &due {
                check()?;
                self.delete_if_present(&ObjectRef::Deletion(*id))?;
            }
            if !due.is_empty() {
                self.reload_index()?;
                files = self.load_index_files()?;
                listed = self.listed_packs()?;
            }
        } else {
            // En seco no se ha borrado nada: lo que se remataría cuenta como aún pendiente.
            waiting.extend(due);
        }

        // 2. Marcar.
        let scheduled_packs: HashSet<ObjectId> = waiting
            .iter()
            .flat_map(|(_, d)| d.packs.iter().copied())
            .collect();
        let scheduled_indexes: HashSet<ObjectId> = waiting
            .iter()
            .flat_map(|(_, d)| d.indexes.iter().copied())
            .collect();
        let mark = plan_mark(
            &files,
            &listed,
            &live,
            &scheduled_packs,
            &scheduled_indexes,
            options.max_unused,
        );
        let doomed = mark.doomed_packs();
        report.marked = MarkReport {
            snapshots,
            live_blobs: live.len() as u64,
            packs: mark.packs,
            unused_packs: mark.unused.len() as u64,
            orphan_packs: mark.orphans.len() as u64,
            repacked_packs: mark.repack.len() as u64,
            repacked_blobs: mark.repack.iter().map(|(_, used)| used.len() as u64).sum(),
            repacked_bytes: mark.repack.iter().map(|(_, used)| entries_len(used)).sum(),
            new_packs: 0,
            rewritten_indexes: mark.indexes.len() as u64,
            bytes_to_free: self.packs_size(&doomed, &files)?,
            deletion: None,
        };
        report.waiting = waiting
            .iter()
            .map(|(id, d)| WaitingDeletion {
                id: *id,
                marked: d.marked,
                due: due_time(d.marked, options.margin),
                packs: d.packs.len() as u64,
            })
            .collect();
        if mark.is_empty() || lock.is_none() {
            return Ok(report);
        }

        let before = self.stats();
        for (pack, used) in &mark.repack {
            check()?;
            self.repack(pack, used)?;
        }
        check()?;
        self.flush()?;
        report.marked.new_packs = self.stats().since(&before).packs;
        if !mark.rewritten.packs.is_empty() {
            check()?;
            self.put_index(&mark.rewritten)?;
        }
        check()?;
        let deletion = PendingDeletion::new(
            options.now,
            options.hostname.clone(),
            doomed,
            mark.indexes.clone(),
        );
        let stored = deletion.seal(self.key())?;
        self.backend()
            .put(&ObjectRef::Deletion(stored.id), &stored.bytes)?;
        report.marked.deletion = Some(stored.id);
        let due = due_time(options.now, options.margin);
        report.due = Some(due);
        report.waiting.push(WaitingDeletion {
            id: stored.id,
            marked: options.now,
            due,
            packs: deletion.packs.len() as u64,
        });
        // Lo marcado ya no sirve para deduplicar en lo que quede de esta sesión.
        self.reload_index()?;
        Ok(report)
    }

    /// Trozos que usa alguna instantánea (los árboles y los datos de sus ficheros) y cuántas
    /// instantáneas hay.
    fn live_blobs(&self) -> RepoResult<(HashSet<BlobKey>, u64)> {
        let snapshots = self.snapshots()?;
        let mut live = HashSet::new();
        let mut pending: Vec<ObjectId> = snapshots.iter().map(|(_, s)| s.tree).collect();
        while let Some(tree_id) = pending.pop() {
            if !live.insert((BlobType::Tree, tree_id)) {
                continue;
            }
            let tree = self.load_tree(&tree_id)?;
            for node in tree.nodes() {
                match &node.kind {
                    NodeKind::File { content, .. } => {
                        live.extend(content.iter().map(|id| (BlobType::Data, *id)));
                    }
                    NodeKind::Dir { subtree } => pending.push(*subtree),
                    NodeKind::Symlink { .. } => {}
                }
            }
        }
        Ok((live, snapshots.len() as u64))
    }

    pub(crate) fn listed_packs(&self) -> RepoResult<HashSet<ObjectId>> {
        Ok(self
            .backend()
            .list(ObjectKind::Pack)?
            .iter()
            .filter_map(ObjectRef::id)
            .collect())
    }

    /// Tamaño aproximado de unos paquetes: sus trozos según el índice o, si ningún índice los
    /// nombra (huérfanos), lo que dice el almacén.
    fn packs_size(&self, packs: &[ObjectId], files: &[(ObjectId, IndexFile)]) -> RepoResult<u64> {
        let view = IndexView::new(files);
        let mut total = 0;
        for pack in packs {
            total += match view.entries.get(pack) {
                Some(entries) => entries_len(entries),
                None => match self.backend().size(&ObjectRef::Pack(*pack)) {
                    Ok(size) => size,
                    Err(BackendError::NotFound { .. }) => 0,
                    Err(error) => return Err(error.into()),
                },
            };
        }
        Ok(total)
    }

    fn delete_if_present(&self, object: &ObjectRef) -> RepoResult<()> {
        match self.backend().delete(object) {
            Ok(()) | Err(BackendError::NotFound { .. }) => Ok(()),
            Err(error) => Err(error.into()),
        }
    }

    /// Copia a paquetes nuevos los trozos vivos de un paquete, bajándolo de una vez y
    /// comprobando antes su hash, su cabecera y cada trozo.
    fn repack(&mut self, pack: &ObjectId, used: &[PackEntry]) -> RepoResult<()> {
        let bytes = self.backend().get(&ObjectRef::Pack(*pack), None)?;
        let header = ks_core::pack::read_header(self.key(), pack, &bytes)?;
        for entry in used {
            if !header.contains(entry) {
                return Err(RepoError::PruneRefused {
                    reason: format!(
                        "pack {pack} does not hold {} blob {} where its index says",
                        entry.blob_type.as_str(),
                        entry.id
                    ),
                });
            }
            let range = entry.range();
            // La cabecera ya comprobó que los trozos caben en el paquete.
            let slice = bytes
                .get(range.start as usize..range.end as usize)
                .ok_or_else(|| RepoError::PruneRefused {
                    reason: format!("pack {pack} is shorter than its header says"),
                })?;
            let plain = ks_core::decode_blob(self.key(), entry.blob_type, &entry.id, slice)?;
            self.write_encoded_blob(
                EncodedBlob {
                    blob_type: entry.blob_type,
                    id: entry.id,
                    bytes: slice.to_vec(),
                },
                plain.len() as u64,
            )?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u8) -> ObjectId {
        ObjectId::of_stored(&[n])
    }

    fn entry(n: u8, offset: u32, length: u32) -> PackEntry {
        PackEntry {
            blob_type: BlobType::Data,
            id: id(n),
            offset,
            length,
        }
    }

    fn pack(n: u8, blobs: &[u8]) -> IndexedPack {
        IndexedPack {
            id: id(100 + n),
            blobs: blobs
                .iter()
                .enumerate()
                .map(|(i, b)| entry(*b, i as u32 * 10, 10))
                .collect(),
        }
    }

    fn live(blobs: &[u8]) -> HashSet<BlobKey> {
        blobs.iter().map(|b| (BlobType::Data, id(*b))).collect()
    }

    fn deletion(packs: &[ObjectId], indexes: &[ObjectId]) -> PendingDeletion {
        PendingDeletion::new(
            Timestamp { sec: 0, nsec: 0 },
            "host".into(),
            packs.to_vec(),
            indexes.to_vec(),
        )
    }

    #[test]
    fn mark_classifies_unused_orphan_mixed_and_full_packs() {
        let files = vec![(
            id(200),
            IndexFile {
                packs: vec![pack(1, &[1, 2]), pack(2, &[3, 4]), pack(3, &[5, 6, 7, 8])],
            },
        )];
        let orphan = id(150);
        let listed: HashSet<ObjectId> = [id(101), id(102), id(103), orphan].into();
        // Paquete 1 entero vivo; 2 sin nada vivo; 3 con la mitad sin usar.
        let plan = plan_mark(
            &files,
            &listed,
            &live(&[1, 2, 5, 6]),
            &HashSet::new(),
            &HashSet::new(),
            0.25,
        );
        assert_eq!(plan.unused, [id(102)]);
        assert_eq!(plan.orphans, [orphan]);
        assert_eq!(plan.repack.len(), 1);
        assert_eq!(plan.repack[0].0, id(103));
        assert_eq!(plan.repack[0].1.len(), 2);
        assert_eq!(plan.indexes, [id(200)]);
        assert_eq!(plan.rewritten.packs, [pack(1, &[1, 2])]);
        // Con más tolerancia, el paquete a medias se queda tal cual.
        let tolerant = plan_mark(
            &files,
            &listed,
            &live(&[1, 2, 5, 6]),
            &HashSet::new(),
            &HashSet::new(),
            0.5,
        );
        assert!(tolerant.repack.is_empty());
    }

    #[test]
    fn mark_keeps_a_single_home_for_duplicated_blobs() {
        // El trozo 1 está en dos paquetes: el segundo queda sin usar entero.
        let files = vec![
            (
                id(200),
                IndexFile {
                    packs: vec![pack(1, &[1])],
                },
            ),
            (
                id(201),
                IndexFile {
                    packs: vec![pack(2, &[1])],
                },
            ),
        ];
        let listed: HashSet<ObjectId> = [id(101), id(102)].into();
        let plan = plan_mark(
            &files,
            &listed,
            &live(&[1]),
            &HashSet::new(),
            &HashSet::new(),
            0.0,
        );
        assert_eq!(plan.unused.len(), 1);
        assert!(plan.repack.is_empty());
        assert_eq!(plan.indexes.len(), 1);
        assert!(plan.rewritten.packs.is_empty());
    }

    #[test]
    fn mark_leaves_already_scheduled_packs_alone() {
        let files = vec![(
            id(200),
            IndexFile {
                packs: vec![pack(1, &[1]), pack(2, &[2])],
            },
        )];
        let listed: HashSet<ObjectId> = [id(101), id(102)].into();
        let plan = plan_mark(
            &files,
            &listed,
            &live(&[2]),
            &[id(101)].into(),
            &[id(200)].into(),
            0.0,
        );
        assert!(plan.is_empty(), "{plan:?}");
    }

    #[test]
    fn sweep_deletes_what_is_still_unused() {
        let files = vec![
            (
                id(200),
                IndexFile {
                    packs: vec![pack(1, &[1]), pack(2, &[2])],
                },
            ),
            (
                id(201),
                IndexFile {
                    packs: vec![pack(1, &[1])],
                },
            ),
        ];
        let listed: HashSet<ObjectId> = [id(101), id(102)].into();
        let plan = plan_sweep(
            &[deletion(&[id(102)], &[id(200)])],
            &files,
            &listed,
            &live(&[1]),
        );
        assert_eq!(plan.indexes, [id(200)]);
        assert_eq!(plan.packs, [id(102)]);
        assert_eq!(plan.packs_in_use_again, 0);
    }

    #[test]
    fn sweep_keeps_a_pack_that_is_needed_again_and_the_index_that_names_it() {
        // Después de marcar, una copia se apoyó en el trozo 2.
        let files = vec![
            (
                id(200),
                IndexFile {
                    packs: vec![pack(1, &[1]), pack(2, &[2])],
                },
            ),
            (
                id(201),
                IndexFile {
                    packs: vec![pack(1, &[1])],
                },
            ),
        ];
        let listed: HashSet<ObjectId> = [id(101), id(102)].into();
        let plan = plan_sweep(
            &[deletion(&[id(102)], &[id(200)])],
            &files,
            &listed,
            &live(&[1, 2]),
        );
        assert!(plan.packs.is_empty());
        assert!(plan.indexes.is_empty());
        assert_eq!(plan.packs_in_use_again, 1);
    }

    #[test]
    fn sweep_keeps_an_index_that_is_the_only_one_naming_a_kept_pack() {
        // Se marcó el índice 200 pero el índice nuevo con el paquete 1 nunca llegó a escribirse.
        let files = vec![(
            id(200),
            IndexFile {
                packs: vec![pack(1, &[1]), pack(2, &[2])],
            },
        )];
        let listed: HashSet<ObjectId> = [id(101), id(102)].into();
        let plan = plan_sweep(
            &[deletion(&[id(102)], &[id(200)])],
            &files,
            &listed,
            &live(&[1]),
        );
        assert!(plan.indexes.is_empty());
        // El paquete 2 lo sigue nombrando un índice que se queda: tampoco se borra.
        assert!(plan.packs.is_empty());
    }

    #[test]
    fn sweep_deletes_orphans_that_are_still_orphans() {
        let orphan = id(150);
        let listed: HashSet<ObjectId> = [orphan].into();
        let plan = plan_sweep(&[deletion(&[orphan], &[])], &[], &listed, &HashSet::new());
        assert_eq!(plan.packs, [orphan]);
    }

    #[test]
    fn live_blobs_must_be_stored_somewhere() {
        let files = vec![(
            id(200),
            IndexFile {
                packs: vec![pack(1, &[1])],
            },
        )];
        let listed: HashSet<ObjectId> = [id(101)].into();
        assert!(ensure_live_blobs_stored(&files, &listed, &live(&[1])).is_ok());
        assert!(matches!(
            ensure_live_blobs_stored(&files, &listed, &live(&[1, 2])),
            Err(RepoError::PruneRefused { .. })
        ));
        // Nombrado en un índice pero el paquete no está.
        assert!(ensure_live_blobs_stored(&files, &HashSet::new(), &live(&[1])).is_err());
    }
}
