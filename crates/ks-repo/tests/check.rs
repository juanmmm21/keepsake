//! `check` sobre un almacén en memoria: un repositorio sano no da nada, y cada daño (objetos que
//! faltan, que no se leen o que no cuadran) sale con su id, sin cortar la revisión.

// Fichero de pruebas: las funciones auxiliares fuera de `#[test]` también pueden abortar.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashMap;
use std::ops::Range;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ks_core::{
    BlobType, ChunkerParams, KdfParams, Node, NodeKind, ObjectId, Passphrase, Snapshot, Timestamp,
    Tree,
};
use ks_repo::{
    Backend, BackendError, BackendResult, CheckOptions, CheckReport, Finding, LockKind, LockPolicy,
    MemoryBackend, ObjectKind, ObjectRef, PruneOptions, ReadData, RepoError, Repository,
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
    // El paquete se baja entero, así que también se ve que sus bytes no dan su hash; con
    // `read_data` lo ven dos partes de la revisión y sale una vez.
    for read_data in [ReadData::Skip, ReadData::All] {
        assert!(matches!(
            errors(&check(&backend, read_data))[..],
            [
                Finding::UnreadableTree { id, snapshot, .. },
                Finding::DamagedPack { pack: damaged, .. },
            ] if id == first.tree && snapshot == first.snapshot && damaged == pack
        ));
    }
}

/// Apunta cada `get` y puede fallar con los paquetes, como un almacén que deja de contestar.
struct CountingBackend {
    inner: Arc<MemoryBackend>,
    gets: Mutex<Vec<(ObjectRef, Option<Range<u64>>)>>,
    packs_unavailable: AtomicBool,
}

impl CountingBackend {
    fn new(inner: &Arc<MemoryBackend>) -> Arc<Self> {
        Arc::new(Self {
            inner: inner.clone(),
            gets: Mutex::default(),
            packs_unavailable: AtomicBool::new(false),
        })
    }

    /// Cuántas veces se pidió cada paquete entero, y cuántas peticiones de paquetes hubo.
    fn pack_gets(&self) -> (HashMap<ObjectId, usize>, usize) {
        let mut whole = HashMap::new();
        let mut total = 0;
        for (object, range) in self.gets.lock().unwrap().iter() {
            let ObjectRef::Pack(pack) = object else {
                continue;
            };
            total += 1;
            if range.is_none() {
                *whole.entry(*pack).or_default() += 1;
            }
        }
        (whole, total)
    }
}

impl Backend for CountingBackend {
    fn location(&self) -> String {
        self.inner.location()
    }
    fn list(&self, kind: ObjectKind) -> BackendResult<Vec<ObjectRef>> {
        self.inner.list(kind)
    }
    fn size(&self, object: &ObjectRef) -> BackendResult<u64> {
        self.inner.size(object)
    }
    fn get(&self, object: &ObjectRef, range: Option<Range<u64>>) -> BackendResult<Vec<u8>> {
        self.gets.lock().unwrap().push((*object, range.clone()));
        if range.is_none()
            && object.kind() == ObjectKind::Pack
            && self.packs_unavailable.load(Ordering::Relaxed)
        {
            return Err(BackendError::Unavailable {
                location: self.location(),
                source: std::io::Error::other("network down"),
            });
        }
        self.inner.get(object, range)
    }
    fn put(&self, object: &ObjectRef, bytes: &[u8]) -> BackendResult<()> {
        self.inner.put(object, bytes)
    }
    fn delete(&self, object: &ObjectRef) -> BackendResult<()> {
        self.inner.delete(object)
    }
}

/// Dos copias de 60 carpetas; la segunda cambia la mitad, así que su árbol raíz apunta a
/// carpetas de los dos paquetes de árboles, salteadas.
struct ManyTrees {
    backend: Arc<MemoryBackend>,
    /// Por copia, su instantánea, las carpetas que guardó y su raíz.
    saved: Vec<(ObjectId, Vec<ObjectId>, ObjectId)>,
}

fn many_trees() -> ManyTrees {
    let backend = Arc::new(MemoryBackend::new());
    let mut repo =
        Repository::init(Box::new(backend.clone()), &passphrase(), FAST, SMALL, 1).unwrap();
    let mut saved = Vec::new();
    let mut folders: Vec<ObjectId> = Vec::new();
    for round in 0..2u64 {
        let mut written = Vec::new();
        for n in (0..60usize).filter(|n| round == 0 || n % 2 == 0) {
            let bytes = content(1 + n as u64 + 1000 * round, 1500);
            let data = repo.save_blob(BlobType::Data, &bytes).unwrap();
            let tree = Tree::new(vec![file("f", vec![data], bytes.len() as u64)]).unwrap();
            let id = repo
                .save_blob(BlobType::Tree, &tree.to_bytes().unwrap())
                .unwrap();
            written.push(id);
            if round == 0 {
                folders.push(id);
            } else {
                folders[n] = id;
            }
        }
        let nodes = folders
            .iter()
            .enumerate()
            .map(|(n, id)| Node {
                kind: NodeKind::Dir { subtree: *id },
                ..file(&format!("d{n:02}"), Vec::new(), 0)
            })
            .collect();
        let root = repo
            .save_blob(
                BlobType::Tree,
                &Tree::new(nodes).unwrap().to_bytes().unwrap(),
            )
            .unwrap();
        let snapshot = Snapshot::new(
            Timestamp {
                sec: round as i64,
                nsec: 0,
            },
            "host".into(),
            vec![b"/data".to_vec()],
            vec![],
            root,
        );
        saved.push((repo.save_snapshot(&snapshot).unwrap(), written, root));
    }
    ManyTrees { backend, saved }
}

#[test]
fn each_tree_pack_is_downloaded_whole_and_only_once() {
    let many = many_trees();
    let counting = CountingBackend::new(&many.backend);
    let repo = Repository::open_unindexed(Box::new(counting.clone()), &passphrase()).unwrap();
    let report = repo.check(None, &CheckOptions::default()).unwrap();
    assert_eq!(report.findings, []);
    assert_eq!((report.trees, report.data_blobs), (92, 90));

    let (whole, total) = counting.pack_gets();
    let expected: HashMap<ObjectId, usize> = many
        .saved
        .iter()
        .map(|(_, _, root)| (pack_of(&many.backend, BlobType::Tree, root), 1))
        .collect();
    assert_eq!(expected.len(), 2);
    assert_eq!(whole, expected);
    // Lo demás es la cola de cada paquete: las peticiones no crecen con el número de árboles.
    assert_eq!(total as u64, report.packs + 2);
}

#[test]
fn a_damaged_or_truncated_tree_pack_only_loses_the_trees_it_hits() {
    let many = many_trees();
    let (snapshot, folders, _) = &many.saved[0];
    let repo = Repository::open(Box::new(many.backend.clone()), &passphrase()).unwrap();
    let hit = repo.index().get(BlobType::Tree, &folders[7]).unwrap();
    let (pack, range) = (hit.pack, hit.range());
    let object = ObjectRef::Pack(pack);
    let whole = many.backend.get(&object, None).unwrap();

    many.backend
        .tamper(&object, |bytes| bytes[range.start as usize + 30] ^= 1)
        .unwrap();
    let report = check(&many.backend, ReadData::Skip);
    assert!(matches!(
        errors(&report)[..],
        [
            Finding::UnreadableTree { id, snapshot: used_by, .. },
            Finding::DamagedPack { pack: damaged, .. },
        ] if id == folders[7] && used_by == *snapshot && damaged == pack
    ));
    assert_eq!(report.trees, 92);

    // Cortado a mitad de ese árbol: él y los de detrás no se leen, los de delante sí.
    many.backend
        .tamper(&object, |bytes| {
            bytes.clone_from(&whole);
            bytes.truncate(range.end as usize - 1);
        })
        .unwrap();
    let report = check(&many.backend, ReadData::Skip);
    let lost: Vec<ObjectId> = report
        .errors()
        .filter_map(|finding| match finding {
            Finding::UnreadableTree { id, .. } => Some(*id),
            _ => None,
        })
        .collect();
    // La raíz de la primera copia va al final del paquete y también cae, así que solo se llega a
    // las carpetas impares, que son las que comparte la segunda.
    for (n, id) in folders.iter().enumerate().skip(1).step_by(2) {
        assert_eq!(lost.contains(id), n >= 7, "folder {n}");
    }
    let packs = report
        .errors()
        .filter(|finding| matches!(finding, Finding::DamagedPack { .. }));
    assert_eq!(packs.count(), 1);
}

#[test]
fn a_missing_tree_pack_is_asked_for_once_and_names_every_tree_it_held() {
    let many = many_trees();
    let (_, folders, root) = &many.saved[1];
    let pack = pack_of(&many.backend, BlobType::Tree, &folders[0]);
    // Una instantánea más que apunta directamente a una carpeta de ese paquete.
    let mut repo = Repository::open(Box::new(many.backend.clone()), &passphrase()).unwrap();
    let extra = Snapshot::new(
        Timestamp { sec: 9, nsec: 0 },
        "host".into(),
        vec![b"/data".to_vec()],
        vec![],
        folders[0],
    );
    repo.save_snapshot(&extra).unwrap();
    many.backend.delete(&ObjectRef::Pack(pack)).unwrap();

    let counting = CountingBackend::new(&many.backend);
    let repo = Repository::open_unindexed(Box::new(counting.clone()), &passphrase()).unwrap();
    let report = repo.check(None, &CheckOptions::default()).unwrap();
    let found = errors(&report);
    assert_eq!(found.len(), 3, "{found:?}");
    assert!(matches!(found[0], Finding::MissingPack { pack: missing, .. } if missing == pack));
    for (finding, wanted) in found[1..].iter().zip([root, &folders[0]]) {
        assert!(matches!(finding, Finding::UnreadableTree { id, .. } if id == wanted));
    }
    assert_eq!(counting.pack_gets().0[&pack], 1);
}

#[test]
fn a_store_that_stops_answering_stops_the_check_instead_of_looking_like_damage() {
    let many = many_trees();
    let counting = CountingBackend::new(&many.backend);
    let repo = Repository::open_unindexed(Box::new(counting.clone()), &passphrase()).unwrap();
    counting.packs_unavailable.store(true, Ordering::Relaxed);
    assert!(matches!(
        repo.check(None, &CheckOptions::default()),
        Err(RepoError::Backend(BackendError::Unavailable { .. }))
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
