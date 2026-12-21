//! `diff`: qué cambia entre dos instantáneas, solo con sus árboles (sin bajar datos).
//!
//! Los dos árboles se recorren a la vez, que ya vienen ordenados por nombre en bytes. Un
//! subárbol con el mismo id en los dos lados es idéntico entero (los árboles se nombran por su
//! contenido), así que ni se abre: comparar dos copias seguidas de una carpeta grande solo lee
//! las ramas que cambiaron.

use ks_core::{Node, NodeKind, ObjectId, Tree};

use crate::error::RepoResult;
use crate::lock::LockMonitor;
use crate::repository::Repository;

/// Qué le pasa a una ruta de la primera instantánea a la segunda.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DiffChange {
    /// Solo está en la segunda.
    Added,
    /// Solo está en la primera.
    Removed,
    /// Mismo tipo, otro contenido: otros trozos en un fichero, otro destino en un enlace.
    Modified,
    /// Mismo contenido, otros permisos, dueño o fecha.
    Metadata,
    /// Era de un tipo (fichero, carpeta o enlace) y ahora es de otro.
    TypeChanged,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiffEntry {
    /// Ruta completa en bytes, empezando por `/`, como en la instantánea.
    pub path: Vec<u8>,
    pub change: DiffChange,
    /// Es una carpeta (en la segunda instantánea, o en la primera si ya no está).
    pub dir: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DiffReport {
    /// Los cambios en orden de ruta, cada carpeta antes que su contenido.
    pub entries: Vec<DiffEntry>,
    /// Tamaño de los ficheros nuevos y de la versión nueva de los que cambian de contenido.
    pub added_bytes: u64,
    /// Tamaño de los ficheros quitados y de la versión vieja de los que cambian de contenido.
    pub removed_bytes: u64,
    /// Árboles abiertos para comparar (los idénticos en los dos lados no se abren).
    pub trees_read: u64,
}

impl DiffReport {
    pub fn count(&self, change: DiffChange) -> usize {
        self.entries
            .iter()
            .filter(|entry| entry.change == change)
            .count()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Compara el árbol raíz `old` (la primera instantánea) con `new` (la segunda). Con `monitor`,
/// se mira el bloqueo antes de abrir cada árbol.
pub fn diff(
    repo: &Repository,
    old: &ObjectId,
    new: &ObjectId,
    monitor: Option<&LockMonitor>,
) -> RepoResult<DiffReport> {
    let mut differ = Differ {
        repo,
        monitor,
        report: DiffReport::default(),
    };
    differ.compare_trees(old, new, b"")?;
    Ok(differ.report)
}

struct Differ<'a> {
    repo: &'a Repository,
    monitor: Option<&'a LockMonitor>,
    report: DiffReport,
}

/// De qué lado sale una rama que solo está en uno.
#[derive(Clone, Copy)]
enum Side {
    Old,
    New,
}

impl Differ<'_> {
    fn load(&mut self, id: &ObjectId) -> RepoResult<Tree> {
        if let Some(monitor) = self.monitor {
            monitor.check()?;
        }
        self.report.trees_read += 1;
        self.repo.load_tree(id)
    }

    fn push(&mut self, path: &[u8], change: DiffChange, dir: bool) {
        self.report.entries.push(DiffEntry {
            path: path.to_vec(),
            change,
            dir,
        });
    }

    fn compare_trees(&mut self, old: &ObjectId, new: &ObjectId, prefix: &[u8]) -> RepoResult<()> {
        if old == new {
            return Ok(());
        }
        let old_tree = self.load(old)?;
        let new_tree = self.load(new)?;
        let (mut olds, mut news) = (old_tree.nodes().iter(), new_tree.nodes().iter());
        let (mut a, mut b) = (olds.next(), news.next());
        loop {
            match (a, b) {
                (None, None) => return Ok(()),
                (Some(old_node), Some(new_node)) if old_node.name == new_node.name => {
                    self.compare_nodes(old_node, new_node, &join(prefix, &old_node.name))?;
                    a = olds.next();
                    b = news.next();
                }
                (Some(old_node), new_node)
                    if new_node.is_none_or(|new_node| old_node.name < new_node.name) =>
                {
                    self.one_side(old_node, &join(prefix, &old_node.name), Side::Old)?;
                    a = olds.next();
                }
                (_, Some(new_node)) => {
                    self.one_side(new_node, &join(prefix, &new_node.name), Side::New)?;
                    b = news.next();
                }
                // Sin entradas en el lado nuevo, la guarda de arriba siempre se cumple.
                (Some(_), None) => return Ok(()),
            }
        }
    }

    fn compare_nodes(&mut self, old: &Node, new: &Node, path: &[u8]) -> RepoResult<()> {
        let same_metadata = old.mode == new.mode
            && old.uid == new.uid
            && old.gid == new.gid
            && old.mtime == new.mtime;
        match (&old.kind, &new.kind) {
            (
                NodeKind::File {
                    size: old_size,
                    content: old_content,
                },
                NodeKind::File {
                    size: new_size,
                    content: new_content,
                },
            ) => {
                if old_content != new_content || old_size != new_size {
                    self.push(path, DiffChange::Modified, false);
                    self.report.removed_bytes += old_size;
                    self.report.added_bytes += new_size;
                } else if !same_metadata {
                    self.push(path, DiffChange::Metadata, false);
                }
            }
            (
                NodeKind::Symlink { target: old_target },
                NodeKind::Symlink { target: new_target },
            ) => {
                if old_target != new_target {
                    self.push(path, DiffChange::Modified, false);
                } else if !same_metadata {
                    self.push(path, DiffChange::Metadata, false);
                }
            }
            (NodeKind::Dir { subtree: old_tree }, NodeKind::Dir { subtree: new_tree }) => {
                if !same_metadata {
                    self.push(path, DiffChange::Metadata, true);
                }
                self.compare_trees(old_tree, new_tree, path)?;
            }
            _ => {
                self.push(path, DiffChange::TypeChanged, is_dir(new));
                // Lo que había dentro de una carpeta que ya no lo es se va, y lo de una que
                // antes no lo era llega: se lista igual que en un alta o una baja.
                self.contents(old, path, Side::Old)?;
                self.contents(new, path, Side::New)?;
            }
        }
        Ok(())
    }

    /// Una entrada que solo está en un lado, con todo lo que tenga dentro.
    fn one_side(&mut self, node: &Node, path: &[u8], side: Side) -> RepoResult<()> {
        let change = match side {
            Side::Old => DiffChange::Removed,
            Side::New => DiffChange::Added,
        };
        self.push(path, change, is_dir(node));
        self.contents(node, path, side)
    }

    /// Los bytes de un fichero, o el contenido de una carpeta, que solo están en un lado.
    fn contents(&mut self, node: &Node, path: &[u8], side: Side) -> RepoResult<()> {
        match &node.kind {
            NodeKind::File { size, .. } => {
                match side {
                    Side::Old => self.report.removed_bytes += size,
                    Side::New => self.report.added_bytes += size,
                }
                Ok(())
            }
            NodeKind::Dir { subtree } => {
                let tree = self.load(subtree)?;
                for child in tree.nodes() {
                    self.one_side(child, &join(path, &child.name), side)?;
                }
                Ok(())
            }
            NodeKind::Symlink { .. } => Ok(()),
        }
    }
}

fn is_dir(node: &Node) -> bool {
    matches!(node.kind, NodeKind::Dir { .. })
}

fn join(prefix: &[u8], name: &[u8]) -> Vec<u8> {
    let mut path = Vec::with_capacity(prefix.len() + 1 + name.len());
    path.extend_from_slice(prefix);
    path.push(b'/');
    path.extend_from_slice(name);
    path
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_are_joined_with_a_single_slash_and_raw_bytes() {
        assert_eq!(join(b"", b"home"), b"/home".to_vec());
        assert_eq!(join(b"/srv", b"caf\xe9"), b"/srv/caf\xe9".to_vec());
    }

    #[test]
    fn the_report_counts_each_kind_of_change() {
        let entry = |change| DiffEntry {
            path: b"/a".to_vec(),
            change,
            dir: false,
        };
        let report = DiffReport {
            entries: vec![
                entry(DiffChange::Added),
                entry(DiffChange::Added),
                entry(DiffChange::Metadata),
            ],
            ..DiffReport::default()
        };
        assert_eq!(report.count(DiffChange::Added), 2);
        assert_eq!(report.count(DiffChange::Metadata), 1);
        assert_eq!(report.count(DiffChange::Removed), 0);
        assert!(!report.is_empty());
        assert!(DiffReport::default().is_empty());
    }
}
