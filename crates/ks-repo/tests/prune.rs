//! Prune de punta a punta sobre un almacén en memoria: libera lo que ya no usa ninguna
//! instantánea, reempaqueta lo que está a medias y nunca rompe una instantánea viva, tampoco con
//! una copia rezagada que abrió el repositorio antes de que el prune marcara nada.

// Fichero de pruebas: las funciones auxiliares fuera de `#[test]` también pueden abortar.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use ks_core::{
    BlobType, ChunkerParams, KdfParams, Node, NodeKind, ObjectId, Passphrase, Snapshot, Timestamp,
    Tree,
};
use ks_repo::{
    Backend, LockKind, MemoryBackend, ObjectKind, ObjectRef, PruneOptions, PruneReport, Repository,
};
use proptest::prelude::*;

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

const HOUR: i64 = 3600;
const START: i64 = 1_766_000_000;
const MARGIN: Duration = Duration::from_secs(24 * 3600);
const POOL: usize = 10;

fn passphrase() -> Passphrase {
    Passphrase::new("prune test")
}

/// Contenidos fijos y distintos, que no se comprimen: así cada trozo ocupa lo suyo.
fn pool() -> Vec<Vec<u8>> {
    (0..POOL)
        .map(|n| {
            let mut state = (n as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15);
            (0..2048 + n * 512)
                .map(|_| {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    state as u8
                })
                .collect()
        })
        .collect()
}

fn open(backend: &Arc<MemoryBackend>) -> Repository {
    Repository::open(Box::new(backend.clone()), &passphrase()).unwrap()
}

fn at(hours: i64) -> Timestamp {
    Timestamp {
        sec: START + hours * HOUR,
        nsec: 0,
    }
}

fn node(name: &str, kind: NodeKind) -> Node {
    Node {
        name: name.as_bytes().to_vec(),
        kind,
        mode: 0o644,
        uid: 0,
        gid: 0,
        mtime: Timestamp { sec: 0, nsec: 0 },
    }
}

/// Una instantánea con una carpeta `d` y dentro un fichero `f<n>` por cada trozo elegido.
fn save_snapshot(repo: &mut Repository, chosen: &[usize], time: Timestamp) -> ObjectId {
    let pool = pool();
    let files: Vec<Node> = chosen
        .iter()
        .map(|&n| {
            let id = repo.save_blob(BlobType::Data, &pool[n]).unwrap();
            node(
                &format!("f{n}"),
                NodeKind::File {
                    size: pool[n].len() as u64,
                    content: vec![id],
                },
            )
        })
        .collect();
    let dir = Tree::new(files).unwrap();
    let dir_id = repo
        .save_blob(BlobType::Tree, &dir.to_bytes().unwrap())
        .unwrap();
    let root = Tree::new(vec![node("d", NodeKind::Dir { subtree: dir_id })]).unwrap();
    let root_id = repo
        .save_blob(BlobType::Tree, &root.to_bytes().unwrap())
        .unwrap();
    let snapshot = Snapshot::new(time, "host".into(), vec![b"/d".to_vec()], vec![], root_id);
    repo.save_snapshot(&snapshot).unwrap()
}

/// Cada instantánea esperada está y devuelve exactamente sus contenidos; no hay ninguna más.
fn assert_all_restorable(backend: &Arc<MemoryBackend>, expected: &BTreeMap<ObjectId, Vec<usize>>) {
    let pool = pool();
    let repo = open(backend);
    let found: Vec<ObjectId> = repo
        .snapshots()
        .unwrap()
        .into_iter()
        .map(|(id, _)| id)
        .collect();
    assert_eq!(found.len(), expected.len());
    for (id, chosen) in expected {
        let (_, snapshot) = repo.find_snapshot(&id.to_hex()).unwrap();
        let root = repo.load_tree(&snapshot.tree).unwrap();
        let NodeKind::Dir { subtree } = &root.find(b"d").unwrap().kind else {
            panic!("d is not a folder");
        };
        let dir = repo.load_tree(subtree).unwrap();
        assert_eq!(dir.nodes().len(), chosen.len());
        for &n in chosen {
            let NodeKind::File { content, .. } =
                &dir.find(format!("f{n}").as_bytes()).unwrap().kind
            else {
                panic!("f{n} is not a file");
            };
            let bytes = repo.read_blob(BlobType::Data, &content[0]).unwrap();
            assert_eq!(bytes, pool[n], "snapshot {id}, f{n}");
        }
    }
}

fn prune(backend: &Arc<MemoryBackend>, now: Timestamp, max_unused: f64) -> PruneReport {
    let mut repo = open(backend);
    let lock = repo.lock(LockKind::Exclusive, "host").unwrap();
    let options = PruneOptions {
        now,
        margin: MARGIN,
        max_unused,
        hostname: "host".into(),
    };
    let report = repo.prune(Some(&lock), &options).unwrap();
    lock.release().unwrap();
    report
}

fn forget(backend: &Arc<MemoryBackend>, id: &ObjectId) {
    let repo = open(backend);
    let lock = repo.lock(LockKind::Exclusive, "host").unwrap();
    repo.forget(&[*id], &lock, &mut |_| {}).unwrap();
    lock.release().unwrap();
}

fn count(backend: &Arc<MemoryBackend>, kind: ObjectKind) -> usize {
    backend.list(kind).unwrap().len()
}

fn new_repository() -> Arc<MemoryBackend> {
    let backend = Arc::new(MemoryBackend::new());
    Repository::init(Box::new(backend.clone()), &passphrase(), FAST, SMALL, 1).unwrap();
    backend
}

#[test]
fn unused_data_is_marked_first_and_deleted_after_the_margin() {
    let backend = new_repository();
    let mut expected = BTreeMap::new();
    let old = save_snapshot(&mut open(&backend), &[0, 1], at(0));
    let kept = save_snapshot(&mut open(&backend), &[2], at(1));
    expected.insert(kept, vec![2]);
    forget(&backend, &old);
    let packs = count(&backend, ObjectKind::Pack);

    let marked = prune(&backend, at(2), 0.25);
    assert_eq!(marked.swept.packs_deleted, 0);
    // El paquete de datos y el de árboles de la instantánea quitada.
    assert_eq!(marked.marked.unused_packs, 2, "{marked:?}");
    assert!(marked.marked.deletion.is_some());
    assert_eq!(marked.due, Some(at(26)));
    assert_eq!(
        count(&backend, ObjectKind::Pack),
        packs,
        "nothing deleted yet"
    );
    assert_eq!(count(&backend, ObjectKind::Deletion), 1);
    assert_all_restorable(&backend, &expected);

    // Antes del margen no se remata nada, ni se marca otra vez.
    let early = prune(&backend, at(25), 0.25);
    assert_eq!(early.swept, Default::default());
    assert!(early.marked.deletion.is_none());
    assert_eq!(early.waiting.len(), 1);

    let swept = prune(&backend, at(26), 0.25);
    assert_eq!(swept.swept.packs_deleted, 2, "{swept:?}");
    assert_eq!(
        swept.swept.indexes_deleted, 1,
        "both packs share the index of their backup"
    );
    assert!(swept.swept.bytes_freed > 0);
    assert_eq!(count(&backend, ObjectKind::Pack), packs - 2);
    assert_eq!(count(&backend, ObjectKind::Deletion), 0);
    assert_all_restorable(&backend, &expected);

    // Con todo limpio, otra pasada no tiene nada que hacer.
    let idle = prune(&backend, at(60), 0.25);
    assert!(idle.marked.deletion.is_none(), "{idle:?}");
    assert_eq!(idle.swept, Default::default());
}

#[test]
fn half_used_packs_are_repacked() {
    let backend = new_repository();
    let old = save_snapshot(&mut open(&backend), &[0, 1, 2, 3], at(0));
    let kept = save_snapshot(&mut open(&backend), &[4, 0], at(1));
    forget(&backend, &old);

    let marked = prune(&backend, at(2), 0.25);
    // El paquete de datos de la primera copia tiene un trozo vivo de cuatro: se copia.
    assert_eq!(marked.marked.repacked_packs, 1, "{marked:?}");
    assert_eq!(marked.marked.repacked_blobs, 1);
    assert_eq!(marked.marked.new_packs, 1);
    prune(&backend, at(30), 0.25);
    assert_all_restorable(&backend, &BTreeMap::from([(kept, vec![4, 0])]));
    assert_eq!(count(&backend, ObjectKind::Deletion), 0);
}

#[test]
fn a_dry_run_changes_nothing() {
    let backend = new_repository();
    let old = save_snapshot(&mut open(&backend), &[0, 1], at(0));
    save_snapshot(&mut open(&backend), &[2, 0], at(1));
    forget(&backend, &old);
    prune(&backend, at(2), 0.25);
    let before: Vec<_> = [ObjectKind::Pack, ObjectKind::Index, ObjectKind::Deletion]
        .map(|kind| backend.list(kind).unwrap())
        .to_vec();

    let mut repo = open(&backend);
    let options = PruneOptions {
        now: at(40),
        margin: MARGIN,
        max_unused: 0.0,
        hostname: "host".into(),
    };
    let report = repo.prune(None, &options).unwrap();
    assert!(report.dry_run);
    assert!(report.swept.packs_deleted > 0, "{report:?}");
    let after: Vec<_> = [ObjectKind::Pack, ObjectKind::Index, ObjectKind::Deletion]
        .map(|kind| backend.list(kind).unwrap())
        .to_vec();
    assert_eq!(before, after);
}

#[test]
fn a_shared_lock_is_not_enough() {
    let backend = new_repository();
    let mut repo = open(&backend);
    let lock = repo.lock(LockKind::Shared, "host").unwrap();
    let options = PruneOptions {
        now: at(0),
        margin: MARGIN,
        max_unused: 0.25,
        hostname: "host".into(),
    };
    assert!(matches!(
        repo.prune(Some(&lock), &options),
        Err(ks_repo::RepoError::NeedsExclusiveLock { .. })
    ));
    lock.release().unwrap();
}

#[test]
fn an_unreadable_snapshot_stops_the_prune_before_removing_anything() {
    let backend = new_repository();
    let old = save_snapshot(&mut open(&backend), &[0], at(0));
    let kept = save_snapshot(&mut open(&backend), &[1], at(1));
    forget(&backend, &old);
    prune(&backend, at(2), 0.25);
    backend
        .tamper(&ObjectRef::Snapshot(kept), |bytes| bytes[10] ^= 1)
        .unwrap();
    let packs = backend.list(ObjectKind::Pack).unwrap();
    let mut repo = open(&backend);
    let lock = repo.lock(LockKind::Exclusive, "host").unwrap();
    let options = PruneOptions {
        now: at(40),
        margin: MARGIN,
        max_unused: 0.25,
        hostname: "host".into(),
    };
    assert!(repo.prune(Some(&lock), &options).is_err());
    lock.release().unwrap();
    assert_eq!(backend.list(ObjectKind::Pack).unwrap(), packs);
}

#[test]
fn a_backup_opened_after_marking_does_not_reuse_doomed_packs() {
    let backend = new_repository();
    let old = save_snapshot(&mut open(&backend), &[0, 1], at(0));
    forget(&backend, &old);
    prune(&backend, at(1), 0.25);
    // Una copia nueva con el mismo contenido sube su propia copia de los trozos.
    let mut repo = open(&backend);
    let again = save_snapshot(&mut repo, &[0, 1], at(2));
    assert_eq!(repo.stats().new_blobs, 4, "two data blobs and two trees");
    prune(&backend, at(30), 0.25);
    assert_all_restorable(&backend, &BTreeMap::from([(again, vec![0, 1])]));
}

#[test]
fn a_backup_that_started_before_marking_keeps_the_packs_it_relies_on() {
    let backend = new_repository();
    let old = save_snapshot(&mut open(&backend), &[0, 1], at(0));
    forget(&backend, &old);
    // Esta copia ve los trozos 0 y 1 como reutilizables: aún nadie los ha marcado.
    let mut late = open(&backend);
    let marked = prune(&backend, at(1), 0.25);
    assert_eq!(marked.marked.unused_packs, 2);
    let id = save_snapshot(&mut late, &[0, 1], at(2));
    assert_eq!(
        late.stats().new_blobs,
        0,
        "same content, same trees: nothing new"
    );
    drop(late);

    let swept = prune(&backend, at(30), 0.25);
    assert_eq!(swept.swept.packs_in_use_again, 2, "{swept:?}");
    assert_eq!(swept.swept.packs_deleted, 0);
    assert_eq!(count(&backend, ObjectKind::Deletion), 0);
    assert_all_restorable(&backend, &BTreeMap::from([(id, vec![0, 1])]));
}

#[derive(Clone, Debug)]
enum Op {
    Backup(Vec<usize>),
    Forget(usize),
    Prune {
        hours: i64,
        max_unused: f64,
    },
    /// Copia cortada después de subir los paquetes y antes del índice: deja huérfanos.
    Interrupted(Vec<usize>),
    /// Abre el repositorio para una copia que escribirá más tarde.
    OpenStale,
    /// La copia rezagada guarda su instantánea, apoyándose en lo que vio al abrir.
    StaleBackup(Vec<usize>),
}

fn op() -> impl Strategy<Value = Op> {
    let chosen = || proptest::sample::subsequence((0..POOL).collect::<Vec<_>>(), 0..=4);
    prop_oneof![
        3 => chosen().prop_map(Op::Backup),
        2 => any::<usize>().prop_map(Op::Forget),
        // Saltos que caen a ambos lados del margen de 24 h.
        3 => (prop_oneof![Just(0i64), Just(6), Just(22), Just(25)],
              prop_oneof![Just(0.0), Just(0.25), Just(1.0)])
            .prop_map(|(hours, max_unused)| Op::Prune { hours, max_unused }),
        1 => chosen().prop_map(Op::Interrupted),
        1 => Just(Op::OpenStale),
        2 => chosen().prop_map(Op::StaleBackup),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 96, ..ProptestConfig::default() })]

    /// Pase lo que pase entre copias, olvidos y prunes, toda instantánea viva se restaura
    /// entera, incluida la de una copia que abrió el repositorio antes de que se marcara algo,
    /// siempre que termine dentro del margen.
    #[test]
    fn prune_never_breaks_a_live_snapshot(ops in proptest::collection::vec(op(), 1..32)) {
        let backend = new_repository();
        let mut expected: BTreeMap<ObjectId, Vec<usize>> = BTreeMap::new();
        let mut hours = 0i64;
        let mut stale: Option<(Repository, i64)> = None;
        for op in ops {
            hours += 1;
            match op {
                Op::Backup(chosen) => {
                    let id = save_snapshot(&mut open(&backend), &chosen, at(hours));
                    expected.insert(id, chosen);
                }
                Op::Forget(pick) => {
                    if !expected.is_empty() {
                        let id = *expected.keys().nth(pick % expected.len()).unwrap();
                        forget(&backend, &id);
                        expected.remove(&id);
                    }
                }
                Op::Prune { hours: advance, max_unused } => {
                    hours += advance;
                    prune(&backend, at(hours), max_unused);
                }
                Op::Interrupted(chosen) => {
                    let indexes = backend.list(ObjectKind::Index).unwrap();
                    let mut repo = open(&backend);
                    let pool = pool();
                    for n in chosen {
                        repo.save_blob(BlobType::Data, &pool[n]).unwrap();
                    }
                    repo.flush().unwrap();
                    for index in backend.list(ObjectKind::Index).unwrap() {
                        if !indexes.contains(&index) {
                            backend.delete(&index).unwrap();
                        }
                    }
                }
                Op::OpenStale => stale = Some((open(&backend), hours)),
                Op::StaleBackup(chosen) => {
                    // Solo dentro del margen desde que abrió: más allá, el ADR 0001 no lo cubre
                    // (y en la vida real los bloqueos lo impiden).
                    if let Some((repo, opened)) = &mut stale
                        && (hours - *opened) * HOUR < MARGIN.as_secs() as i64
                    {
                        let id = save_snapshot(repo, &chosen, at(hours));
                        expected.insert(id, chosen);
                    }
                }
            }
            assert_all_restorable(&backend, &expected);
        }
        // Al final, sin nada rezagado, unas pocas pasadas separadas por el margen dejan el
        // repositorio sin nada que marcar ni pendiente.
        drop(stale);
        let mut settled = false;
        for _ in 0..4 {
            hours += 25;
            let report = prune(&backend, at(hours), 0.0);
            if report.marked.deletion.is_none() && report.waiting.is_empty() {
                settled = true;
                break;
            }
        }
        prop_assert!(settled);
        prop_assert_eq!(count(&backend, ObjectKind::Deletion), 0);
        assert_all_restorable(&backend, &expected);
    }
}
