//! Restauración de una instantánea a una carpeta nueva o vacía: nunca pisa nada.

use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{self, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ks_core::{BlobType, Node, NodeKind, ObjectId, Snapshot, Timestamp};

use crate::error::{RepoError, RepoResult};
use crate::repository::Repository;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RestoreSummary {
    pub files: u64,
    pub dirs: u64,
    pub symlinks: u64,
    pub bytes_written: u64,
    /// Entradas cuyo propietario no se pudo poner (hace falta ser root).
    pub ownership_skipped: u64,
}

fn system_time(time: Timestamp) -> SystemTime {
    let since_epoch = Duration::new(time.sec.unsigned_abs(), time.nsec);
    if time.sec >= 0 {
        UNIX_EPOCH + since_epoch
    } else {
        UNIX_EPOCH - Duration::from_secs(time.sec.unsigned_abs())
            + Duration::from_nanos(u64::from(time.nsec))
    }
}

pub fn restore(
    repo: &Repository,
    snapshot: &Snapshot,
    target: &Path,
) -> RepoResult<RestoreSummary> {
    match fs::read_dir(target) {
        Ok(mut entries) => {
            if entries.next().is_some() {
                return Err(RepoError::TargetNotEmpty {
                    path: target.to_path_buf(),
                });
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(target).map_err(|error| RepoError::fs("create", target, error))?;
        }
        Err(error) => return Err(RepoError::fs("open", target, error)),
    }
    let mut restorer = Restorer {
        repo,
        summary: RestoreSummary::default(),
    };
    restorer.tree(&snapshot.tree, target)?;
    Ok(restorer.summary)
}

struct Restorer<'a> {
    repo: &'a Repository,
    summary: RestoreSummary,
}

impl Restorer<'_> {
    fn tree(&mut self, id: &ObjectId, dir: &Path) -> RepoResult<()> {
        let tree = self.repo.load_tree(id)?;
        for node in tree.nodes() {
            let path = dir.join(OsStr::from_bytes(&node.name));
            self.node(node, &path)?;
        }
        Ok(())
    }

    fn node(&mut self, node: &Node, path: &Path) -> RepoResult<()> {
        match &node.kind {
            NodeKind::Dir { subtree } => {
                fs::create_dir(path).map_err(|error| RepoError::fs("create", path, error))?;
                self.tree(subtree, path)?;
                // Permisos y fecha al final: una carpeta de solo lectura no dejaría crear su
                // contenido, y crearlo cambia su fecha.
                self.ownership(node, path)?;
                set_permissions(node, path)?;
                let handle =
                    File::open(path).map_err(|error| RepoError::fs("open", path, error))?;
                set_mtime(&handle, node, path)?;
                self.summary.dirs += 1;
            }
            NodeKind::File { size, content } => {
                let mut file = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(path)
                    .map_err(|error| RepoError::fs("create", path, error))?;
                let mut written = 0u64;
                for id in content {
                    let chunk = self.repo.read_blob(BlobType::Data, id)?;
                    file.write_all(&chunk)
                        .map_err(|error| RepoError::fs("write", path, error))?;
                    written += chunk.len() as u64;
                }
                if written != *size {
                    return Err(RepoError::SizeMismatch {
                        path: path.to_path_buf(),
                        expected: *size,
                        actual: written,
                    });
                }
                file.sync_all()
                    .map_err(|error| RepoError::fs("write", path, error))?;
                self.ownership(node, path)?;
                set_permissions(node, path)?;
                set_mtime(&file, node, path)?;
                self.summary.files += 1;
                self.summary.bytes_written += written;
            }
            NodeKind::Symlink { target } => {
                std::os::unix::fs::symlink(OsStr::from_bytes(target), path)
                    .map_err(|error| RepoError::fs("create the link", path, error))?;
                // La fecha de un enlace no se puede poner sin lutimes, que la biblioteca
                // estándar no ofrece; se restaura su destino, que es lo que importa.
                self.ownership(node, path)?;
                self.summary.symlinks += 1;
            }
        }
        Ok(())
    }

    /// Solo se intenta si el propietario guardado no es ya el actual; sin permisos (no root) se
    /// cuenta y se sigue, como hace `cp -p`.
    fn ownership(&mut self, node: &Node, path: &Path) -> RepoResult<()> {
        let current =
            fs::symlink_metadata(path).map_err(|error| RepoError::fs("read", path, error))?;
        if current.uid() == node.uid && current.gid() == node.gid {
            return Ok(());
        }
        match std::os::unix::fs::lchown(path, Some(node.uid), Some(node.gid)) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                self.summary.ownership_skipped += 1;
                Ok(())
            }
            Err(error) => Err(RepoError::fs("change the owner of", path, error)),
        }
    }
}

fn set_permissions(node: &Node, path: &Path) -> RepoResult<()> {
    fs::set_permissions(path, Permissions::from_mode(node.mode))
        .map_err(|error| RepoError::fs("set permissions on", path, error))
}

fn set_mtime(handle: &File, node: &Node, path: &Path) -> RepoResult<()> {
    handle
        .set_modified(system_time(node.mtime))
        .map_err(|error| RepoError::fs("set the modification time of", PathBuf::from(path), error))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_timestamps_both_sides_of_the_epoch() {
        let after = system_time(Timestamp { sec: 10, nsec: 5 });
        assert_eq!(
            after.duration_since(UNIX_EPOCH).unwrap(),
            Duration::new(10, 5)
        );
        let before = system_time(Timestamp { sec: -10, nsec: 5 });
        assert_eq!(
            UNIX_EPOCH.duration_since(before).unwrap(),
            Duration::new(9, 999_999_995)
        );
    }
}
