//! `repair index` sobre un almacén en memoria: cada daño en los índices se arregla de forma que
//! `check` deja de ver errores en lo que se puede salvar, y nunca se borra un índice antes de
//! escribir los que lo sustituyen.

// Fichero de pruebas: las funciones auxiliares fuera de `#[test]` también pueden abortar.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::sync::Arc;

use ks_core::{
    BlobType, ChunkerParams, KdfParams, Node, NodeKind, ObjectId, Passphrase, Snapshot, Timestamp,
    Tree,
};
use ks_repo::{
    Backend, CheckOptions, CheckReport, Finding, IndexProblem, LockKind, MemoryBackend, ObjectKind,
    ObjectRef, ReadData, RepairOptions, RepairReport, RepoError, Repository,
};

const FAST: KdfParams = KdfParams {
    memory_kib: 64,
    iterations: 1,
    parallelism: 1,
};

const SMALL: ChunkerParams = ChunkerParams {
    min_size: 1024,
    avg_size: 4096,
    max_size: 16384,
};

fn passphrase() -> Passphrase {
    Passphrase::new("repair test")
}

fn content(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u8
        })
        .collect()
}

fn file(name: &str, ids: Vec<ObjectId>, size: u64) -> Node {
    Node {
        name: name.as_bytes().to_vec(),
        kind: NodeKind::File { size, content: ids },
        mode: 0o644,
        uid: 0,
        gid: 0,
        mtime: Timestamp { sec: 0, nsec: 0 },
    }
}

/// Los trozos de datos de una instantánea, para saber después en qué paquete está cada uno.
struct Saved {
    data: Vec<ObjectId>,
}

/// Una instantánea con un fichero de un solo trozo por semilla. Cada una deja un paquete de
/// datos (si hay algo nuevo), uno de árboles y un índice.
fn save_snapshot(repo: &mut Repository, seeds: &[u64], sec: i64) -> Saved {
    let mut data = Vec::new();
    let nodes = seeds
        .iter()
        .map(|&seed| {
            let bytes = content(seed, 3000);
            let id = repo.save_blob(BlobType::Data, &bytes).unwrap();
            data.push(id);
            file(&format!("f{seed}"), vec![id], bytes.len() as u64)
        })
        .collect();
    let tree = Tree::new(nodes).unwrap();
    let tree_id = repo
        .save_blob(BlobType::Tree, &tree.to_bytes().unwrap())
        .unwrap();
    let snapshot = Snapshot::new(
        Timestamp { sec, nsec: 0 },
        "host".into(),
        vec![b"/data".to_vec()],
        vec![],
        tree_id,
    );
    repo.save_snapshot(&snapshot).unwrap();
    Saved { data }
}

/// Dos instantáneas que comparten un trozo: 4 paquetes y 2 índices, uno por instantánea (con
/// su paquete de datos y su paquete de árboles).
fn repository() -> (Arc<MemoryBackend>, Saved, Saved, [ObjectId; 2]) {
    let backend = Arc::new(MemoryBackend::new());
    let mut repo =
        Repository::init(Box::new(backend.clone()), &passphrase(), FAST, SMALL, 1).unwrap();
    let first = save_snapshot(&mut repo, &[1, 2], 10);
    let after_first = ids(&backend, ObjectKind::Index);
    let second = save_snapshot(&mut repo, &[2, 3], 20);
    let after_second = ids(&backend, ObjectKind::Index);
    let [first_index] = after_first.iter().copied().collect::<Vec<_>>()[..] else {
        panic!("expected one index after the first snapshot");
    };
    let [second_index] = after_second
        .difference(&after_first)
        .copied()
        .collect::<Vec<_>>()[..]
    else {
        panic!("expected one more index after the second snapshot");
    };
    (backend, first, second, [first_index, second_index])
}

fn check(backend: &Arc<MemoryBackend>) -> CheckReport {
    let repo = Repository::open_unindexed(Box::new(backend.clone()), &passphrase()).unwrap();
    repo.check(
        None,
        &CheckOptions {
            read_data: ReadData::All,
        },
    )
    .unwrap()
}

fn errors(report: &CheckReport) -> Vec<Finding> {
    report.errors().cloned().collect()
}

fn pack_of(backend: &Arc<MemoryBackend>, blob_type: BlobType, id: &ObjectId) -> ObjectId {
    let repo = Repository::open(Box::new(backend.clone()), &passphrase()).unwrap();
    repo.index().get(blob_type, id).unwrap().pack
}

fn ids(backend: &Arc<MemoryBackend>, kind: ObjectKind) -> BTreeSet<ObjectId> {
    backend
        .list(kind)
        .unwrap()
        .iter()
        .filter_map(ObjectRef::id)
        .collect()
}

fn repair(backend: &Arc<MemoryBackend>, options: RepairOptions, apply: bool) -> RepairReport {
    let mut repo = Repository::open_unindexed(Box::new(backend.clone()), &passphrase()).unwrap();
    if !apply {
        return repo.repair_index(None, &options).unwrap();
    }
    let lock = repo.lock(LockKind::Exclusive, "host").unwrap();
    let report = repo.repair_index(Some(&lock), &options).unwrap();
    lock.release().unwrap();
    report
}

#[test]
fn a_healthy_repository_is_left_alone() {
    let (backend, _, _, _) = repository();
    let before = ids(&backend, ObjectKind::Index);
    let report = repair(&backend, RepairOptions::default(), true);
    assert!(report.is_clean(), "{report:?}");
    assert_eq!(
        (report.indexes, report.kept_indexes, report.packs),
        (2, 2, 4)
    );
    assert_eq!(report.headers_read, 0);
    assert_eq!(ids(&backend, ObjectKind::Index), before);
}

#[test]
fn a_lost_index_is_rebuilt_from_pack_headers() {
    let (backend, _, _, [lost, _]) = repository();
    backend.delete(&ObjectRef::Index(lost)).unwrap();
    assert!(check(&backend).is_damaged());

    let report = repair(&backend, RepairOptions::default(), true);
    assert_eq!((report.reindexed_packs, report.headers_read), (2, 2));
    assert_eq!(report.new_indexes.len(), 1);
    assert_eq!(report.removed_indexes, []);
    let after = check(&backend);
    assert_eq!(after.findings, []);
    assert_eq!(after.packs_read, 4);
    // Ya no hay nada que hacer.
    assert!(repair(&backend, RepairOptions::default(), true).is_clean());
}

#[test]
fn an_unreadable_index_is_replaced_and_removed() {
    let (backend, _, _, [_, damaged]) = repository();
    backend
        .tamper(&ObjectRef::Index(damaged), |bytes| bytes[20] ^= 1)
        .unwrap();
    assert!(matches!(
        errors(&check(&backend))[..],
        [Finding::UnreadableIndex { id, .. }, ..] if id == damaged
    ));

    let report = repair(&backend, RepairOptions::default(), true);
    assert!(matches!(
        &report.removed_indexes[..],
        [removed] if removed.id == damaged
            && matches!(removed.problem, IndexProblem::Unreadable(_))
    ));
    assert_eq!(report.headers_read, 2);
    assert!(!ids(&backend, ObjectKind::Index).contains(&damaged));
    assert_eq!(check(&backend).findings, []);
}

#[test]
fn an_index_naming_a_lost_pack_keeps_what_it_says_of_the_others() {
    let (backend, first, _, [index, _]) = repository();
    let data = pack_of(&backend, BlobType::Data, &first.data[0]);
    backend.delete(&ObjectRef::Pack(data)).unwrap();

    let report = repair(&backend, RepairOptions::default(), true);
    assert!(matches!(
        &report.removed_indexes[..],
        [removed] if removed.id == index
            && removed.problem == IndexProblem::MissingPacks(vec![data])
    ));
    // El paquete de árboles sale del índice viejo, que está autenticado: no se baja nada.
    assert_eq!((report.reindexed_packs, report.headers_read), (1, 0));
    let after = check(&backend);
    // Lo perdido sigue perdido, pero ningún índice nombra ya un paquete que no está.
    assert!(
        errors(&after)
            .iter()
            .all(|finding| matches!(finding, Finding::MissingBlob { .. })),
        "{after:?}"
    );
    assert!(!errors(&after).is_empty());
}

#[test]
fn a_pack_with_an_unreadable_header_is_left_and_reported() {
    let (backend, first, _, [index, _]) = repository();
    let pack = pack_of(&backend, BlobType::Data, &first.data[0]);
    backend.delete(&ObjectRef::Index(index)).unwrap();
    // El penúltimo byte de la cabecera cifrada, justo antes de la cola de 4.
    backend
        .tamper(&ObjectRef::Pack(pack), |bytes| {
            let at = bytes.len() - 5;
            bytes[at] ^= 1;
        })
        .unwrap();

    let report = repair(&backend, RepairOptions::default(), true);
    assert!(matches!(&report.unreadable_packs[..], [(id, _)] if *id == pack));
    assert_eq!(report.reindexed_packs, 1);
    assert!(ids(&backend, ObjectKind::Pack).contains(&pack));
    let after = check(&backend);
    assert!(after.findings.iter().any(
        |finding| matches!(finding, Finding::OrphanPack { pack: orphan, .. } if *orphan == pack)
    ));
}

#[test]
fn a_dry_run_writes_and_removes_nothing() {
    let (backend, _, _, [index, _]) = repository();
    backend
        .tamper(&ObjectRef::Index(index), |bytes| bytes[20] ^= 1)
        .unwrap();
    let before = ids(&backend, ObjectKind::Index);

    let report = repair(&backend, RepairOptions::default(), false);
    assert!(report.dry_run);
    assert_eq!((report.reindexed_packs, report.planned_indexes), (2, 1));
    assert_eq!(report.removed_indexes.len(), 1);
    assert_eq!(report.new_indexes, []);
    assert_eq!(ids(&backend, ObjectKind::Index), before);
}

#[test]
fn reading_all_packs_replaces_every_index() {
    let (backend, _, _, _) = repository();
    let before = ids(&backend, ObjectKind::Index);
    let report = repair(
        &backend,
        RepairOptions {
            read_all_packs: true,
        },
        true,
    );
    assert_eq!((report.headers_read, report.reindexed_packs), (4, 4));
    assert_eq!(report.removed_indexes.len(), 2);
    assert!(
        report
            .removed_indexes
            .iter()
            .all(|removed| removed.problem == IndexProblem::Replaced)
    );
    let after = ids(&backend, ObjectKind::Index);
    assert!(after.is_disjoint(&before));
    assert_eq!(after.len(), 1);
    assert_eq!(check(&backend).findings, []);
}

#[test]
fn a_shared_lock_is_not_enough() {
    let (backend, _, _, _) = repository();
    let mut repo = Repository::open_unindexed(Box::new(backend.clone()), &passphrase()).unwrap();
    let lock = repo.lock(LockKind::Shared, "host").unwrap();
    assert!(matches!(
        repo.repair_index(Some(&lock), &RepairOptions::default()),
        Err(RepoError::NeedsExclusiveLock { .. })
    ));
    lock.release().unwrap();
}
