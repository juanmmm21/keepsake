//! Copia de carpetas del disco a una instantánea.
//!
//! El árbol de la instantánea reproduce las rutas absolutas desde `/` (como restic): copiar
//! `/home/alice/docs` y `/etc` da un árbol raíz con `home/alice/docs` y `etc`, donde las carpetas
//! intermedias guardan sus metadatos pero solo las entradas elegidas.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs::{self, File, Metadata};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

use ks_core::{BlobType, Node, NodeKind, ObjectId, Snapshot, Timestamp, Tree};

use crate::error::{RepoError, RepoResult};
use crate::repository::{Repository, WriteStats};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackupOptions {
    pub hostname: String,
    pub tags: Vec<String>,
    pub time: Timestamp,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BackupSummary {
    pub snapshot: Option<ObjectId>,
    pub files: u64,
    pub dirs: u64,
    pub symlinks: u64,
    pub bytes_read: u64,
    pub written: WriteStats,
    /// Lo que no se pudo copiar (sin permiso, fichero especial): la copia sigue sin ello.
    pub warnings: Vec<String>,
}

#[derive(Default)]
struct Selection {
    selected: bool,
    children: BTreeMap<Vec<u8>, Selection>,
}

fn build_selection(paths: &[PathBuf]) -> RepoResult<(Selection, Vec<Vec<u8>>)> {
    let mut root = Selection::default();
    let mut absolute_paths = Vec::new();
    for path in paths {
        let invalid = |reason: &str| RepoError::InvalidSource {
            path: path.clone(),
            reason: reason.to_owned(),
        };
        // Las carpetas padre se resuelven (en macOS `/tmp` y `/var` son enlaces), pero la propia
        // entrada no: si es un enlace, se copia el enlace.
        let absolute = match (path.parent(), path.file_name()) {
            (Some(parent), Some(name)) => {
                let parent = if parent.as_os_str().is_empty() {
                    Path::new(".")
                } else {
                    parent
                };
                fs::canonicalize(parent)
                    .map_err(|error| RepoError::fs("resolve", parent, error))?
                    .join(name)
            }
            _ => fs::canonicalize(path).map_err(|error| RepoError::fs("resolve", path, error))?,
        };
        fs::symlink_metadata(&absolute).map_err(|error| RepoError::fs("read", &absolute, error))?;
        let mut node = &mut root;
        for component in absolute.components() {
            match component {
                Component::RootDir | Component::CurDir => {}
                Component::Normal(name) => {
                    node = node.children.entry(name.as_bytes().to_vec()).or_default();
                }
                Component::ParentDir | Component::Prefix(_) => {
                    return Err(invalid(
                        "the path could not be resolved to a plain absolute path",
                    ));
                }
            }
        }
        node.selected = true;
        absolute_paths.push(absolute.as_os_str().as_bytes().to_vec());
    }
    Ok((root, absolute_paths))
}

fn node_metadata(name: Vec<u8>, kind: NodeKind, metadata: &Metadata) -> Node {
    Node {
        name,
        kind,
        mode: metadata.mode() & 0o7777,
        uid: metadata.uid(),
        gid: metadata.gid(),
        mtime: Timestamp {
            sec: metadata.mtime(),
            nsec: u32::try_from(metadata.mtime_nsec()).unwrap_or(0),
        },
    }
}

struct Archiver<'a> {
    repo: &'a mut Repository,
    summary: BackupSummary,
}

pub fn backup(
    repo: &mut Repository,
    paths: &[PathBuf],
    options: BackupOptions,
) -> RepoResult<BackupSummary> {
    let (selection, absolute_paths) = build_selection(paths)?;
    let before = repo.stats();
    let mut archiver = Archiver {
        repo,
        summary: BackupSummary::default(),
    };
    let root = Path::new("/");
    let tree = if selection.selected {
        archiver.full_dir(root)?
    } else {
        archiver.partial_dir(root, &selection)?
    };
    let snapshot = Snapshot::new(
        options.time,
        options.hostname,
        absolute_paths,
        options.tags,
        tree,
    );
    let id = archiver.repo.save_snapshot(&snapshot)?;
    let after = archiver.repo.stats();
    let mut summary = archiver.summary;
    summary.snapshot = Some(id);
    summary.written = WriteStats {
        new_blobs: after.new_blobs - before.new_blobs,
        new_plain_bytes: after.new_plain_bytes - before.new_plain_bytes,
        packs: after.packs - before.packs,
        stored_bytes: after.stored_bytes - before.stored_bytes,
    };
    Ok(summary)
}

impl Archiver<'_> {
    fn warn(&mut self, path: &Path, what: impl std::fmt::Display) {
        self.summary
            .warnings
            .push(format!("{}: {what}", path.display()));
    }

    fn save_tree(&mut self, nodes: Vec<Node>) -> RepoResult<ObjectId> {
        let bytes = Tree::new(nodes)?.to_bytes()?;
        self.repo.save_blob(BlobType::Tree, &bytes)
    }

    /// Carpeta intermedia de una ruta elegida: solo sus entradas elegidas.
    fn partial_dir(&mut self, path: &Path, selection: &Selection) -> RepoResult<ObjectId> {
        let mut nodes = Vec::new();
        for (name, child) in &selection.children {
            let child_path = path.join(OsStr::from_bytes(name));
            let node = if child.selected {
                self.entry(&child_path, name.clone())?
            } else {
                let metadata = fs::symlink_metadata(&child_path)
                    .map_err(|error| RepoError::fs("read", &child_path, error))?;
                if !metadata.is_dir() {
                    return Err(RepoError::InvalidSource {
                        path: child_path,
                        reason: "a parent of a path to back up is not a folder".to_owned(),
                    });
                }
                let subtree = self.partial_dir(&child_path, child)?;
                Some(node_metadata(
                    name.clone(),
                    NodeKind::Dir { subtree },
                    &metadata,
                ))
            };
            nodes.extend(node);
        }
        self.save_tree(nodes)
    }

    fn full_dir(&mut self, path: &Path) -> RepoResult<ObjectId> {
        let mut nodes = Vec::new();
        match fs::read_dir(path) {
            Ok(entries) => {
                for entry in entries {
                    match entry {
                        Ok(entry) => {
                            let name = entry.file_name().as_bytes().to_vec();
                            nodes.extend(self.entry(&entry.path(), name)?);
                        }
                        Err(error) => {
                            self.warn(path, format!("could not list the folder: {error}"))
                        }
                    }
                }
            }
            Err(error) => self.warn(path, format!("could not list the folder: {error}")),
        }
        self.save_tree(nodes)
    }

    /// Una entrada completa. `None` si no se pudo leer o no es de un tipo que se copie; los
    /// errores del repositorio sí cortan la copia.
    fn entry(&mut self, path: &Path, name: Vec<u8>) -> RepoResult<Option<Node>> {
        let metadata = match fs::symlink_metadata(path) {
            Ok(metadata) => metadata,
            Err(error) => {
                self.warn(path, format!("could not read: {error}"));
                return Ok(None);
            }
        };
        let file_type = metadata.file_type();
        let kind = if file_type.is_dir() {
            self.summary.dirs += 1;
            NodeKind::Dir {
                subtree: self.full_dir(path)?,
            }
        } else if file_type.is_symlink() {
            match fs::read_link(path) {
                Ok(target) => {
                    self.summary.symlinks += 1;
                    NodeKind::Symlink {
                        target: target.as_os_str().as_bytes().to_vec(),
                    }
                }
                Err(error) => {
                    self.warn(path, format!("could not read the link: {error}"));
                    return Ok(None);
                }
            }
        } else if file_type.is_file() {
            match self.file(path)? {
                Some(kind) => kind,
                None => return Ok(None),
            }
        } else {
            self.warn(
                path,
                "skipped: sockets, pipes and devices are not backed up",
            );
            return Ok(None);
        };
        Ok(Some(node_metadata(name, kind, &metadata)))
    }

    fn file(&mut self, path: &Path) -> RepoResult<Option<NodeKind>> {
        let file = match File::open(path) {
            Ok(file) => file,
            Err(error) => {
                self.warn(path, format!("could not open: {error}"));
                return Ok(None);
            }
        };
        let chunks = self.repo.chunker().chunks(
            file,
            self.repo.chunker_seed(),
            path.display().to_string(),
        )?;
        let mut content = Vec::new();
        let mut size = 0u64;
        for chunk in chunks {
            match chunk {
                Ok(chunk) => {
                    size += chunk.len() as u64;
                    content.push(self.repo.save_blob(BlobType::Data, &chunk)?);
                }
                Err(error) => {
                    // Los trozos ya guardados quedan sin referencia; los recogerá el prune.
                    self.warn(path, format!("read failed, file skipped: {error}"));
                    return Ok(None);
                }
            }
        }
        self.summary.files += 1;
        self.summary.bytes_read += size;
        Ok(Some(NodeKind::File { size, content }))
    }
}
