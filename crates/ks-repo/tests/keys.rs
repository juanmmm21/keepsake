//! Gestión de claves sobre un almacén en memoria: varias frases abren el mismo repositorio, la
//! clave en uso no se quita, cambiar la frase nunca deja el repositorio sin ninguna y una clave
//! exportada lo vuelve a abrir aunque se hayan perdido todas las de `keys/`.

// Fichero de pruebas: las funciones auxiliares fuera de `#[test]` también pueden abortar.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use ks_core::{BlobType, ChunkerParams, ExportedKey, KdfParams, Passphrase};
use ks_repo::{Backend, KeyState, MemoryBackend, ObjectKind, ObjectRef, RepoError, Repository};

const FAST: KdfParams = KdfParams {
    memory_kib: 64,
    iterations: 1,
    parallelism: 1,
};

fn phrase(text: &str) -> Passphrase {
    Passphrase::new(text)
}

/// Un repositorio con un trozo guardado, para comprobar que cada frase lo lee.
fn repository() -> (Arc<MemoryBackend>, ks_core::ObjectId) {
    let backend = Arc::new(MemoryBackend::new());
    let mut repo = Repository::init(
        Box::new(backend.clone()),
        &phrase("first"),
        FAST,
        ChunkerParams::default(),
        100,
    )
    .unwrap();
    let blob = repo
        .save_blob(BlobType::Data, b"something to keep")
        .unwrap();
    repo.flush().unwrap();
    (backend, blob)
}

fn open(backend: &Arc<MemoryBackend>, text: &str) -> Result<Repository, RepoError> {
    Repository::open(Box::new(backend.clone()), &phrase(text))
}

fn reads(backend: &Arc<MemoryBackend>, text: &str, blob: &ks_core::ObjectId) -> bool {
    open(backend, text)
        .and_then(|repo| repo.read_blob(BlobType::Data, blob))
        .is_ok_and(|bytes| bytes == b"something to keep")
}

fn key_count(backend: &Arc<MemoryBackend>) -> usize {
    backend.list(ObjectKind::Key).unwrap().len()
}

#[test]
fn an_added_passphrase_opens_the_same_repository() {
    let (backend, blob) = repository();
    let repo = open(&backend, "first").unwrap();
    let added = repo.add_key(&phrase("second"), FAST, 200).unwrap();
    assert_eq!(key_count(&backend), 2);
    assert!(reads(&backend, "first", &blob));
    assert!(reads(&backend, "second", &blob));
    assert_eq!(open(&backend, "second").unwrap().key_id(), added);

    let keys = repo.list_keys().unwrap();
    assert_eq!(keys.len(), 2);
    assert!(keys[0].current && !keys[1].current);
    assert_eq!(keys[1].id, added);
    assert!(matches!(
        keys[1].state,
        KeyState::Readable {
            created_unix: 200,
            ..
        }
    ));
}

#[test]
fn the_key_in_use_is_never_removed_and_others_are() {
    let (backend, blob) = repository();
    let repo = open(&backend, "first").unwrap();
    let added = repo.add_key(&phrase("second"), FAST, 200).unwrap();
    assert!(matches!(
        repo.remove_key(repo.key_id()),
        Err(RepoError::KeyInUse { .. })
    ));
    assert_eq!(key_count(&backend), 2);

    repo.remove_key(added).unwrap();
    assert!(!reads(&backend, "second", &blob));
    assert!(reads(&backend, "first", &blob));
    assert!(matches!(
        repo.remove_key(added),
        Err(RepoError::KeyNotFound { .. })
    ));
}

#[test]
fn keys_are_found_by_a_prefix_of_their_id() {
    let (backend, _) = repository();
    let repo = open(&backend, "first").unwrap();
    let added = repo.add_key(&phrase("second"), FAST, 200).unwrap();
    assert_eq!(repo.find_key(&added.to_hex()[..10]).unwrap(), added);
    assert_eq!(
        repo.find_key(&added.to_hex()[..10].to_uppercase()).unwrap(),
        added
    );
    assert!(matches!(
        repo.find_key(""),
        Err(RepoError::KeyNotFound { .. })
    ));
    assert!(matches!(
        repo.find_key("zz"),
        Err(RepoError::KeyNotFound { .. })
    ));
}

#[test]
fn changing_the_passphrase_replaces_only_the_key_in_use() {
    let (backend, blob) = repository();
    let mut repo = open(&backend, "first").unwrap();
    repo.add_key(&phrase("laptop"), FAST, 200).unwrap();
    let old = repo.key_id();
    let new = repo
        .change_passphrase(&phrase("renewed"), FAST, 300)
        .unwrap();
    assert_ne!(old, new);
    assert_eq!(repo.key_id(), new);
    assert!(!backend.exists(&ObjectRef::Key(old)).unwrap());
    assert!(!reads(&backend, "first", &blob));
    assert!(reads(&backend, "renewed", &blob));
    assert!(reads(&backend, "laptop", &blob));
    // La nueva es ahora la que no se puede quitar.
    assert!(matches!(
        repo.remove_key(new),
        Err(RepoError::KeyInUse { .. })
    ));
}

#[test]
fn a_damaged_key_file_does_not_stop_the_others() {
    let (backend, blob) = repository();
    let repo = open(&backend, "first").unwrap();
    let added = repo.add_key(&phrase("second"), FAST, 200).unwrap();
    let first = repo.key_id();
    backend
        .tamper(&ObjectRef::Key(first), |bytes| bytes[0] ^= 0x01)
        .unwrap();

    let mut reopened = open(&backend, "second").unwrap();
    assert_eq!(reopened.key_id(), added);
    let notes = reopened.take_notes();
    assert_eq!(notes.len(), 1, "{notes:?}");
    assert!(notes[0].contains(&first.to_hex()), "{notes:?}");
    assert!(reads(&backend, "second", &blob));
    match open(&backend, "first") {
        Err(error @ RepoError::WrongPassphrase { unreadable: 1, .. }) => {
            assert!(error.to_string().contains("1 key files could not be read"));
        }
        other => panic!("expected a wrong passphrase, got {:?}", other.map(|_| ())),
    }

    let keys = reopened.list_keys().unwrap();
    assert!(matches!(
        keys.last().unwrap().state,
        KeyState::Unreadable { .. }
    ));
    assert_eq!(keys.last().unwrap().id, first);
}

#[test]
fn an_exported_key_brings_back_a_repository_with_no_keys_left() {
    let (backend, blob) = repository();
    let repo = open(&backend, "first").unwrap();
    let text = repo
        .export_key(&phrase("paper"), FAST, 400)
        .unwrap()
        .to_text()
        .unwrap();
    assert_eq!(key_count(&backend), 1, "export writes nothing");
    drop(repo);

    // Se pierden todas las claves del almacén.
    for object in backend.list(ObjectKind::Key).unwrap() {
        backend.delete(&object).unwrap();
    }
    assert!(!reads(&backend, "first", &blob));

    let exported = ExportedKey::from_text(&text).unwrap();
    assert!(matches!(
        Repository::import_key(&backend, &exported, &phrase("wrong")),
        Err(RepoError::ExportedKeyLocked { .. })
    ));
    assert_eq!(key_count(&backend), 0);

    let (id, existed) = Repository::import_key(&backend, &exported, &phrase("paper")).unwrap();
    assert!(!existed);
    assert!(reads(&backend, "paper", &blob));
    assert_eq!(open(&backend, "paper").unwrap().key_id(), id);
    // Importarla otra vez no cambia nada.
    assert_eq!(
        Repository::import_key(&backend, &exported, &phrase("paper")).unwrap(),
        (id, true)
    );
    assert_eq!(key_count(&backend), 1);
}

#[test]
fn a_key_from_another_repository_is_refused() {
    let (backend, _) = repository();
    let (other, _) = repository();
    let exported = open(&other, "first")
        .unwrap()
        .export_key(&phrase("paper"), FAST, 400)
        .unwrap();
    assert!(matches!(
        Repository::import_key(&backend, &exported, &phrase("paper")),
        Err(RepoError::ForeignKey { .. })
    ));
    assert_eq!(key_count(&backend), 1);

    let empty = MemoryBackend::new();
    assert!(matches!(
        Repository::import_key(&empty, &exported, &phrase("paper")),
        Err(RepoError::NotARepository { .. })
    ));
}
