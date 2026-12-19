//! Árboles de directorios: cada directorio es un trozo de tipo árbol con sus entradas ordenadas
//! por nombre en bytes (ADR 0001). La codificación es determinista, así que dos directorios
//! iguales dan el mismo trozo y se deduplican.

use serde::{Deserialize, Serialize};

use crate::encoding;
use crate::error::{Error, Result};
use crate::id::ObjectId;

/// Instante con nanosegundos, tal como lo da el sistema de ficheros.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Timestamp {
    pub sec: i64,
    pub nsec: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum NodeKind {
    /// Contenido como lista de trozos de datos, en orden.
    #[serde(rename = "file")]
    File { size: u64, content: Vec<ObjectId> },
    #[serde(rename = "dir")]
    Dir { subtree: ObjectId },
    /// El destino se guarda en bytes, sin resolver ni normalizar.
    #[serde(rename = "symlink")]
    Symlink {
        #[serde(with = "serde_bytes")]
        target: Vec<u8>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Node {
    /// Nombre tal cual, en bytes: sin normalizar Unicode, para devolver exactamente lo que había.
    #[serde(with = "serde_bytes")]
    pub name: Vec<u8>,
    pub kind: NodeKind,
    /// Bits de permisos (incluidos setuid, setgid y sticky), sin el tipo de fichero.
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub mtime: Timestamp,
}

/// Un directorio: sus entradas, ordenadas por nombre y sin repetir.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tree {
    nodes: Vec<Node>,
}

fn validate_name(name: &[u8], object: &str) -> Result<()> {
    if name.is_empty() || name == b"." || name == b".." || name.contains(&b'/') || name.contains(&0)
    {
        return Err(Error::malformed(
            object,
            format!("invalid entry name {:?}", String::from_utf8_lossy(name)),
        ));
    }
    Ok(())
}

impl Tree {
    /// Construye un árbol a partir de entradas en cualquier orden. Rechaza nombres que no
    /// pueden existir en un directorio y nombres repetidos.
    pub fn new(mut nodes: Vec<Node>) -> Result<Self> {
        nodes.sort_by(|a, b| a.name.cmp(&b.name));
        let tree = Self { nodes };
        tree.validate("new tree")?;
        Ok(tree)
    }

    pub fn nodes(&self) -> &[Node] {
        &self.nodes
    }

    pub fn find(&self, name: &[u8]) -> Option<&Node> {
        self.nodes
            .binary_search_by(|node| node.name.as_slice().cmp(name))
            .ok()
            .and_then(|position| self.nodes.get(position))
    }

    fn validate(&self, object: &str) -> Result<()> {
        for node in &self.nodes {
            validate_name(&node.name, object)?;
        }
        if self
            .nodes
            .windows(2)
            .any(|pair| pair[0].name >= pair[1].name)
        {
            return Err(Error::malformed(
                object,
                "entries are not strictly sorted by name",
            ));
        }
        Ok(())
    }

    /// Bytes en claro del trozo de árbol (se cifran como cualquier trozo, con `encode_blob`).
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        encoding::to_cbor(self, "tree")
    }

    /// Lo contrario de [`Tree::to_bytes`], sobre el texto ya descifrado y comprobado del trozo
    /// `id`. Un árbol desordenado no sale de keepsake, así que se rechaza.
    pub fn from_bytes(id: &ObjectId, bytes: &[u8]) -> Result<Self> {
        let object = format!("tree {id}");
        let tree: Self = encoding::from_cbor(bytes, &object)?;
        tree.validate(&object)?;
        Ok(tree)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn node(name: &[u8], kind: NodeKind) -> Node {
        Node {
            name: name.to_vec(),
            kind,
            mode: 0o644,
            uid: 1000,
            gid: 1000,
            mtime: Timestamp {
                sec: 1_700_000_000,
                nsec: 123,
            },
        }
    }

    fn file(name: &[u8]) -> Node {
        node(
            name,
            NodeKind::File {
                size: 3,
                content: vec![ObjectId::of_stored(name)],
            },
        )
    }

    fn arb_name() -> impl Strategy<Value = Vec<u8>> {
        proptest::collection::vec(
            any::<u8>().prop_filter("no slash or nul", |b| *b != b'/' && *b != 0),
            1..40,
        )
        .prop_filter("not . or ..", |name| name != b"." && name != b"..")
    }

    fn arb_kind() -> impl Strategy<Value = NodeKind> {
        prop_oneof![
            (
                any::<u64>(),
                proptest::collection::vec(any::<[u8; 32]>(), 0..4)
            )
                .prop_map(|(size, ids)| NodeKind::File {
                    size,
                    content: ids.into_iter().map(ObjectId::from_bytes).collect(),
                }),
            any::<[u8; 32]>().prop_map(|id| NodeKind::Dir {
                subtree: ObjectId::from_bytes(id)
            }),
            proptest::collection::vec(any::<u8>(), 0..64)
                .prop_map(|target| NodeKind::Symlink { target }),
        ]
    }

    proptest! {
        #[test]
        fn round_trip_keeps_names_and_metadata_exactly(
            entries in proptest::collection::btree_map(arb_name(), (arb_kind(), any::<u32>(), any::<u32>(), any::<i64>(), 0u32..1_000_000_000), 0..20)
        ) {
            let nodes: Vec<Node> = entries
                .into_iter()
                .map(|(name, (kind, mode, uid, sec, nsec))| Node { name, kind, mode, uid, gid: uid, mtime: Timestamp { sec, nsec } })
                .collect();
            let tree = Tree::new(nodes.clone()).unwrap();
            let bytes = tree.to_bytes().unwrap();
            let id = ObjectId::of_stored(&bytes);
            let reread = Tree::from_bytes(&id, &bytes).unwrap();
            prop_assert_eq!(reread.nodes(), nodes.as_slice());
            let mut reversed = nodes;
            reversed.reverse();
            prop_assert_eq!(Tree::new(reversed).unwrap().to_bytes().unwrap(), bytes);
        }
    }

    #[test]
    fn keeps_non_utf8_and_unnormalized_names() {
        // «é» precompuesta y descompuesta son dos ficheros distintos y así se quedan.
        let names: [&[u8]; 3] = [b"caf\xc3\xa9", b"cafe\xcc\x81", b"\xff\xfe latin1"];
        let tree = Tree::new(names.iter().map(|name| file(name)).collect()).unwrap();
        let bytes = tree.to_bytes().unwrap();
        let reread = Tree::from_bytes(&ObjectId::of_stored(&bytes), &bytes).unwrap();
        for name in names {
            assert!(reread.find(name).is_some());
        }
    }

    #[test]
    fn rejects_invalid_and_duplicate_names() {
        for bad in [&b""[..], b".", b"..", b"a/b", b"nul\0"] {
            assert!(Tree::new(vec![file(bad)]).is_err(), "{bad:?}");
        }
        assert!(Tree::new(vec![file(b"same"), file(b"same")]).is_err());
    }

    #[test]
    fn rejects_unsorted_trees_when_reading() {
        let unsorted = Tree {
            nodes: vec![file(b"b"), file(b"a")],
        };
        let bytes = encoding::to_cbor(&unsorted, "test").unwrap();
        assert!(Tree::from_bytes(&ObjectId::of_stored(&bytes), &bytes).is_err());
    }

    #[test]
    fn find_and_kinds() {
        let tree = Tree::new(vec![
            file(b"z"),
            node(
                b"dir",
                NodeKind::Dir {
                    subtree: ObjectId::of_stored(b"t"),
                },
            ),
            node(
                b"link",
                NodeKind::Symlink {
                    target: b"../z".to_vec(),
                },
            ),
        ])
        .unwrap();
        assert!(matches!(
            tree.find(b"dir").unwrap().kind,
            NodeKind::Dir { .. }
        ));
        assert!(tree.find(b"missing").is_none());
        assert_eq!(tree.nodes()[0].name, b"dir");
    }
}
