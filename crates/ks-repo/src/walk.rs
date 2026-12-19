//! Recorrido de los árboles de una instantánea, para listar su contenido.

use ks_core::{Node, NodeKind, ObjectId};

use crate::error::RepoResult;
use crate::repository::Repository;

/// Llama a `visit` con la ruta completa (en bytes, empezando por `/`) de cada entrada, en
/// orden y con cada carpeta antes que su contenido.
pub fn walk(
    repo: &Repository,
    tree: &ObjectId,
    visit: &mut dyn FnMut(&[u8], &Node),
) -> RepoResult<()> {
    walk_from(repo, tree, b"", visit)
}

fn walk_from(
    repo: &Repository,
    tree: &ObjectId,
    prefix: &[u8],
    visit: &mut dyn FnMut(&[u8], &Node),
) -> RepoResult<()> {
    for node in repo.load_tree(tree)?.nodes() {
        let mut path = prefix.to_vec();
        path.push(b'/');
        path.extend_from_slice(&node.name);
        visit(&path, node);
        if let NodeKind::Dir { subtree } = &node.kind {
            walk_from(repo, subtree, &path, visit)?;
        }
    }
    Ok(())
}
