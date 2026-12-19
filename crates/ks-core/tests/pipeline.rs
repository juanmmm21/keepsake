//! De punta a punta en memoria: trocear, cifrar, empaquetar, indexar y volver a leer por rangos
//! tiene que devolver exactamente los mismos bytes.

use ks_core::{
    BlobType, ChunkerParams, Index, IndexFile, IndexedPack, MasterKey, Node, NodeKind, PackWriter,
    Snapshot, Timestamp, Tree, decode_blob, encode_blob, pack,
};
use proptest::prelude::*;

const SMALL: ChunkerParams = ChunkerParams {
    min_size: 512,
    avg_size: 2048,
    max_size: 8192,
};

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    #[test]
    fn files_survive_the_whole_pipeline(files in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..30_000), 1..5)) {
        let key = MasterKey::generate().unwrap();
        let mut writer = PackWriter::new(BlobType::Data);
        let mut file_chunks = Vec::new();
        for file in &files {
            let mut ids = Vec::new();
            for chunk in SMALL.chunks(file.as_slice(), key.chunker_seed(), "generated file").unwrap() {
                let blob = encode_blob(&key, BlobType::Data, &chunk.unwrap()).unwrap();
                ids.push(blob.id);
                writer.add(blob).unwrap();
            }
            file_chunks.push(ids);
        }
        let finished = writer.finish(&key).unwrap();
        let index_file = IndexFile { packs: vec![IndexedPack { id: finished.id, blobs: finished.entries.clone() }] };
        let stored_index = index_file.seal(&key).unwrap();

        let mut index = Index::new();
        index.insert_file(&IndexFile::open(&key, &stored_index.id, &stored_index.bytes).unwrap());
        prop_assert!(pack::read_header(&key, &finished.id, &finished.bytes).is_ok());
        for (file, ids) in files.iter().zip(&file_chunks) {
            let mut restored = Vec::new();
            for id in ids {
                let location = index.get(BlobType::Data, id).unwrap();
                prop_assert_eq!(location.pack, finished.id);
                let range = location.range();
                let bytes = &finished.bytes[range.start as usize..range.end as usize];
                restored.extend(decode_blob(&key, BlobType::Data, id, bytes).unwrap());
            }
            prop_assert_eq!(&restored, file);
        }
    }
}

#[test]
fn snapshot_points_to_a_decodable_tree() {
    let key = MasterKey::generate().unwrap();
    let tree = Tree::new(vec![Node {
        name: b"notes.txt".to_vec(),
        kind: NodeKind::File {
            size: 0,
            content: vec![],
        },
        mode: 0o600,
        uid: 1000,
        gid: 1000,
        mtime: Timestamp { sec: 0, nsec: 0 },
    }])
    .unwrap();
    let tree_blob = encode_blob(&key, BlobType::Tree, &tree.to_bytes().unwrap()).unwrap();
    let snapshot = Snapshot::new(
        Timestamp { sec: 1, nsec: 0 },
        "laptop".to_owned(),
        vec![b"/home/alice".to_vec()],
        vec![],
        tree_blob.id,
    );
    let stored = snapshot.seal(&key).unwrap();
    let reopened = Snapshot::open(&key, &stored.id, &stored.bytes).unwrap();
    let plain = decode_blob(&key, BlobType::Tree, &reopened.tree, &tree_blob.bytes).unwrap();
    assert_eq!(Tree::from_bytes(&reopened.tree, &plain).unwrap(), tree);
}
