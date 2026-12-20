//! `check` sobre un almacén en memoria: un repositorio sano no da nada, y cada daño (objetos que
//! faltan, que no se leen o que no cuadran) sale con su id, sin cortar la revisión.

// Fichero de pruebas: las funciones auxiliares fuera de `#[test]` también pueden abortar.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::time::{Duration, Instant};

use ks_core::{
    BlobType, ChunkerParams, KdfParams, Node, NodeKind, ObjectId, Passphrase, Snapshot, Timestamp,
    Tree,
};
use ks_repo::{
    Backend, CheckOptions, CheckReport, Finding, LockKind, LockPolicy, MemoryBackend, ObjectKind,
    ObjectRef, PruneOptions, ReadData, RepoError, Repository,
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
    Passphrase::new("check test")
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

/// Lo que se guardó en una instantánea, para saber después en qué paquete está cada cosa.
struct Saved {
    snapshot: ObjectId,
    tree: ObjectId,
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
    Saved {
        snapshot: repo.save_snapshot(&snapshot).unwrap(),
        tree: tree_id,
        data,
    }
}

/// Dos instantáneas que comparten un trozo: 4 paquetes y 2 índices.
fn repository() -> (Arc<MemoryBackend>, Saved, Saved) {
    let backend = Arc::new(MemoryBackend::new());
    let mut repo =
        Repository::init(Box::new(backend.clone()), &passphrase(), FAST, SMALL, 1).unwrap();
    let first = save_snapshot(&mut repo, &[1, 2], 10);
    let second = save_snapshot(&mut repo, &[2, 3], 20);
    (backend, first, second)
}

fn check(backend: &Arc<MemoryBackend>, read_data: ReadData) -> CheckReport {
    let repo = Repository::open_unindexed(Box::new(backend.clone()), &passphrase()).unwrap();
    repo.check(None, &CheckOptions { read_data }).unwrap()
}

fn pack_of(backend: &Arc<MemoryBackend>, blob_type: BlobType, id: &ObjectId) -> ObjectId {
    let repo = Repository::open(Box::new(backend.clone()), &passphrase()).unwrap();
    repo.index().get(blob_type, id).unwrap().pack
}

fn errors(report: &CheckReport) -> Vec<Finding> {
    report.errors().cloned().collect()
}

#[test]
fn a_healthy_repository_has_no_findings() {
    let (backend, _, _) = repository();
    let report = check(&backend, ReadData::Skip);
    assert_eq!(report.findings, []);
    assert_eq!((report.snapshots, report.indexes, report.packs), (2, 2, 4));
    assert_eq!((report.trees, report.data_blobs), (2, 3));
    assert_eq!(report.packs_read, 0);

    let read = check(&backend, ReadData::All);
    assert_eq!(read.findings, []);
    assert_eq!(read.packs_read, 4);
    let stored: u64 = backend
        .list(ObjectKind::Pack)
        .unwrap()
        .iter()
        .map(|pack| backend.size(pack).unwrap())
        .sum();
    assert_eq!(read.bytes_read, stored);

    let sample = check(&backend, ReadData::Sample { fraction: 0.5 });
    assert_eq!(sample.findings, []);
    assert_eq!(sample.packs_read, 2);
}

#[test]
fn a_flipped_byte_is_only_seen_when_reading_data() {
    let (backend, first, _) = repository();
    let pack = pack_of(&backend, BlobType::Data, &first.data[0]);
    backend
        .tamper(&ObjectRef::Pack(pack), |bytes| bytes[10] ^= 1)
        .unwrap();
    // El tamaño y la cola siguen bien: sin bajar datos no se puede ver.
    assert_eq!(check(&backend, ReadData::Skip).findings, []);
    let report = check(&backend, ReadData::All);
    assert!(matches!(
        errors(&report)[..],
        [Finding::DamagedPack { pack: damaged, .. }] if damaged == pack
    ));
    assert!(report.is_damaged());
}

#[test]
fn a_missing_pack_names_the_pack_and_its_index() {
    let (backend, first, _) = repository();
    let pack = pack_of(&backend, BlobType::Data, &first.data[0]);
    backend.delete(&ObjectRef::Pack(pack)).unwrap();
    let report = check(&backend, ReadData::All);
    assert!(matches!(
        errors(&report)[..],
        [Finding::MissingPack { pack: missing, .. }] if missing == pack
    ));
    // Los demás paquetes se leyeron igual.
    assert_eq!(report.packs_read, 3);
}

#[test]
fn a_pack_of_the_wrong_size_is_seen_without_reading_data() {
    let (backend, _, second) = repository();
    let pack = pack_of(&backend, BlobType::Data, &second.data[1]);
    // Bytes de más al principio: la cola sigue diciendo lo mismo, pero no cuadra el total.
    backend
        .tamper(&ObjectRef::Pack(pack), |bytes| {
            bytes.splice(0..0, [0u8; 7]).for_each(drop)
        })
        .unwrap();
    let report = check(&backend, ReadData::Skip);
    assert!(matches!(
        errors(&report)[..],
        [Finding::PackSizeMismatch { pack: wrong, expected, actual }]
            if wrong == pack && actual == expected + 7
    ));
}

#[test]
fn a_truncated_pack_is_damaged() {
    let (backend, _, second) = repository();
    let pack = pack_of(&backend, BlobType::Data, &second.data[1]);
    backend
        .tamper(&ObjectRef::Pack(pack), |bytes| bytes.truncate(2))
        .unwrap();
    let report = check(&backend, ReadData::Skip);
    assert!(matches!(
        errors(&report)[..],
        [Finding::DamagedPack { pack: damaged, .. }] if damaged == pack
    ));
}

#[test]
fn an_unreadable_index_leaves_its_blobs_missing_with_the_snapshot_that_uses_them() {
    let (backend, _, second) = repository();
    // El segundo índice es el único que nombra los paquetes de la segunda copia.
    let tree_pack = pack_of(&backend, BlobType::Tree, &second.tree);
    let indexes = backend.list(ObjectKind::Index).unwrap();
    let mut damaged = None;
    for index in &indexes {
        backend.tamper(index, |bytes| bytes[5] ^= 1).unwrap();
        let report = check(&backend, ReadData::Skip);
        backend.tamper(index, |bytes| bytes[5] ^= 1).unwrap();
        let lost_tree = report.findings.iter().any(|finding| {
            matches!(finding, Finding::MissingBlob { blob_type: BlobType::Tree, id, .. } if *id == second.tree)
        });
        if lost_tree {
            damaged = Some((*index, report));
        }
    }
    let (index, report) = damaged.expect("one index holds the second tree");
    // Abrir el repositorio de la forma normal ni siquiera funcionaría con ese índice dañado.
    backend.tamper(&index, |bytes| bytes[5] ^= 1).unwrap();
    assert!(Repository::open(Box::new(backend.clone()), &passphrase()).is_err());
    let report_again = check(&backend, ReadData::Skip);
    assert_eq!(report_again.findings, report.findings);

    let found = errors(&report);
    assert!(found.iter().any(|finding| matches!(
        finding,
        Finding::UnreadableIndex { id, .. } if *id == index.id().unwrap()
    )));
    assert!(found.iter().any(|finding| matches!(
        finding,
        Finding::MissingBlob { blob_type: BlobType::Tree, id, snapshot }
            if *id == second.tree && *snapshot == second.snapshot
    )));
    // Los paquetes de ese índice se quedan sin nadie que los nombre: huérfanos, solo una nota.
    assert!(report.findings.iter().any(|finding| matches!(
        finding,
        Finding::OrphanPack { pack, .. } if *pack == tree_pack
    )));
}

#[test]
fn an_unreadable_snapshot_is_reported_and_the_rest_still_checked() {
    let (backend, first, second) = repository();
    backend
        .tamper(&ObjectRef::Snapshot(first.snapshot), |bytes| bytes[3] ^= 1)
        .unwrap();
    let report = check(&backend, ReadData::All);
    assert!(matches!(
        errors(&report)[..],
        [Finding::UnreadableSnapshot { id, .. }] if id == first.snapshot
    ));
    assert_eq!(report.trees, 1);
    assert_eq!(report.data_blobs, second.data.len() as u64);
    assert_eq!(report.packs_read, 4);
}

#[test]
fn a_damaged_tree_names_the_tree_and_its_snapshot() {
    let (backend, first, _) = repository();
    let pack = pack_of(&backend, BlobType::Tree, &first.tree);
    // El primer trozo del paquete de árboles empieza en el byte 0: se rompe su cifrado.
    backend
        .tamper(&ObjectRef::Pack(pack), |bytes| bytes[30] ^= 1)
        .unwrap();
    let report = check(&backend, ReadData::Skip);
    assert!(matches!(
        errors(&report)[..],
        [Finding::UnreadableTree { id, snapshot, .. }]
            if id == first.tree && snapshot == first.snapshot
    ));
}

#[test]
fn orphan_packs_are_notes_and_marked_packs_are_neither() {
    let (backend, first, _) = repository();
    let orphan = ObjectId::of_stored(b"left by a backup that was cut");
    backend
        .put(&ObjectRef::Pack(orphan), b"left by a backup that was cut")
        .unwrap();
    let report = check(&backend, ReadData::All);
    assert_eq!(
        report.findings,
        [Finding::OrphanPack {
            pack: orphan,
            size: 29
        }]
    );
    assert!(!report.is_damaged());

    // Quitar la primera copia y hacer prune: su trozo propio queda marcado, y su índice
    // reescrito ya no lo nombra. Mientras espera el margen no es ni huérfano ni daño.
    let mut repo = Repository::open(Box::new(backend.clone()), &passphrase()).unwrap();
    let lock = repo.lock(LockKind::Exclusive, "host").unwrap();
    repo.forget(&[first.snapshot], &lock, &mut |_| {}).unwrap();
    let options = PruneOptions {
        now: Timestamp {
            sec: 1_766_000_000,
            nsec: 0,
        },
        margin: Duration::from_secs(3600),
        max_unused: 0.25,
        hostname: "host".into(),
    };
    let pruned = repo.prune(Some(&lock), &options).unwrap();
    lock.release().unwrap();
    let deletion = pruned.marked.deletion.unwrap();

    let report = check(&backend, ReadData::All);
    assert_eq!(report.pending_deletions, 1);
    assert!(report.marked_packs > 0);
    assert!(report.findings.iter().all(|finding| !finding.is_error()));
    assert!(
        report
            .findings
            .iter()
            .all(|finding| matches!(finding, Finding::OrphanPack { .. }))
    );

    backend
        .tamper(&ObjectRef::Deletion(deletion), |bytes| bytes[4] ^= 1)
        .unwrap();
    let report = check(&backend, ReadData::Skip);
    assert!(report.errors().any(|finding| matches!(
        finding,
        Finding::UnreadableDeletion { id, .. } if *id == deletion
    )));
}

#[test]
fn a_shared_lock_is_enough_and_a_lost_one_stops_the_check() {
    let (backend, _, _) = repository();
    let repo = Repository::open_unindexed(Box::new(backend.clone()), &passphrase()).unwrap();
    let quick = LockPolicy {
        refresh_every: Duration::from_millis(50),
        give_up_after: Duration::from_millis(400),
        stale_after: Duration::from_millis(600),
    };
    let lock = repo.lock_with(LockKind::Shared, "host", quick).unwrap();
    let report = repo
        .check(Some(&lock.monitor()), &CheckOptions::default())
        .unwrap();
    assert_eq!(report.findings, []);

    // Otro proceso quita todos los bloqueos: la siguiente renovación lo da por perdido.
    repo.unlock("host", true).unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    while lock.check().is_ok() {
        assert!(Instant::now() < deadline, "the lock was never seen as lost");
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(matches!(
        repo.check(Some(&lock.monitor()), &CheckOptions::default()),
        Err(RepoError::LockLost { .. })
    ));
}
