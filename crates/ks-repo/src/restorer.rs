//! Restauración de una instantánea en una carpeta.
//!
//! Primero se hace un plan (qué entra según los filtros y qué hay ya en el destino) y solo si no
//! choca con nada se escribe. Sin `overwrite` nunca se toca nada que ya exista: las carpetas que
//! ya están se aprovechan tal cual y cualquier otra cosa en el camino es un conflicto que para la
//! restauración antes de escribir. Con `overwrite`, lo que ya es igual se deja (solo se le ponen
//! los metadatos) y lo demás se sustituye con un fichero temporal y un renombrado, para no dejar
//! nunca un fichero escrito a medias encima del bueno. Una carpeta en el camino no se borra nunca.

use std::ffi::OsStr;
use std::fmt;
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{self, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ignore::gitignore::{Gitignore, GitignoreBuilder};
use ks_core::{BlobType, ChunkError, Node, NodeKind, ObjectId, Snapshot, Timestamp};

use crate::error::{RepoError, RepoResult};
use crate::lock::LockMonitor;
use crate::repository::Repository;

/// Qué parte de la instantánea se restaura. Patrones con la sintaxis de `.gitignore`, como los
/// de `backup`, sobre la ruta completa dentro de la instantánea (`/home/alice/docs`).
#[derive(Clone, Debug)]
pub struct RestoreFilter {
    include: Option<Gitignore>,
    exclude: Option<Gitignore>,
}

impl Default for RestoreFilter {
    fn default() -> Self {
        Self::everything()
    }
}

impl RestoreFilter {
    pub fn everything() -> Self {
        Self {
            include: None,
            exclude: None,
        }
    }

    /// Sin `include`, entra todo lo que no se excluya. Con alguno, solo lo que case (una carpeta
    /// que casa trae todo su contenido) y las carpetas que llevan hasta ello.
    pub fn new(include: &[String], exclude: &[String]) -> RepoResult<Self> {
        Ok(Self {
            include: matcher(include)?,
            exclude: matcher(exclude)?,
        })
    }

    fn excludes(&self, path: &Path, is_dir: bool) -> bool {
        self.exclude
            .as_ref()
            .is_some_and(|patterns| patterns.matched(path, is_dir).is_ignore())
    }

    fn includes(&self, path: &Path, is_dir: bool) -> bool {
        self.include
            .as_ref()
            .is_none_or(|patterns| patterns.matched(path, is_dir).is_ignore())
    }
}

fn matcher(patterns: &[String]) -> RepoResult<Option<Gitignore>> {
    if patterns.is_empty() {
        return Ok(None);
    }
    // Con la raíz en `/`, un patrón anclado se lee como ruta absoluta, igual que en `backup`.
    let mut builder = GitignoreBuilder::new("/");
    for pattern in patterns {
        builder
            .add_line(None, pattern)
            .map_err(|error| RepoError::InvalidRestorePattern {
                pattern: pattern.clone(),
                reason: error.to_string(),
            })?;
    }
    let built = builder
        .build()
        .map_err(|error| RepoError::InvalidRestorePattern {
            pattern: patterns.join(" "),
            reason: error.to_string(),
        })?;
    Ok(Some(built))
}

#[derive(Clone, Debug, Default)]
pub struct RestoreOptions {
    pub filter: RestoreFilter,
    /// Sustituir lo que ya hay en el destino (nunca una carpeta por otra cosa).
    pub overwrite: bool,
}

/// Qué se hará con una entrada.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RestoreAction {
    /// No hay nada: se crea.
    Create,
    /// Ya hay una carpeta: se restaura dentro. Sus permisos y su fecha solo se tocan con
    /// `overwrite`.
    Merge,
    /// Con `overwrite`: ya es igual (mismo contenido o mismo destino del enlace); solo se le
    /// ponen permisos, propietario y fecha.
    Unchanged,
    /// Con `overwrite`: se sustituye lo que hay.
    Replace,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryKind {
    File { size: u64 },
    Dir,
    Symlink,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannedEntry {
    /// Dónde queda en el destino.
    pub path: PathBuf,
    pub kind: EntryKind,
    pub action: RestoreAction,
}

/// Algo del destino que la restauración tendría que pisar.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoreConflict {
    pub path: PathBuf,
    pub reason: ConflictReason,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConflictReason {
    /// Ya hay algo y no se pidió sustituirlo.
    Exists,
    /// Hay una carpeta donde va otra cosa: no se borra ni con `overwrite`.
    FolderInTheWay,
}

impl fmt::Display for RestoreConflict {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.reason {
            ConflictReason::Exists => write!(formatter, "{} already exists", self.path.display()),
            ConflictReason::FolderInTheWay => write!(
                formatter,
                "{} is a folder, and folders are never replaced",
                self.path.display()
            ),
        }
    }
}

struct Step {
    node: Node,
    path: PathBuf,
    action: RestoreAction,
    /// La entrada entra entera por los filtros. Una carpeta que solo lleva hasta algo incluido no
    /// recibe los permisos ni la fecha de la copia: no sería la carpeta que había.
    whole: bool,
    children: Vec<Step>,
}

/// Lo que haría una restauración, sin haber escrito nada.
pub struct RestorePlan {
    target: PathBuf,
    target_exists: bool,
    overwrite: bool,
    steps: Vec<Step>,
    conflicts: Vec<RestoreConflict>,
}

impl RestorePlan {
    pub fn target(&self) -> &Path {
        &self.target
    }

    pub fn conflicts(&self) -> &[RestoreConflict] {
        &self.conflicts
    }

    /// Las entradas en orden de ruta, cada carpeta antes que su contenido.
    pub fn entries(&self) -> Vec<PlannedEntry> {
        fn collect(steps: &[Step], out: &mut Vec<PlannedEntry>) {
            for step in steps {
                out.push(PlannedEntry {
                    path: step.path.clone(),
                    kind: match &step.node.kind {
                        NodeKind::File { size, .. } => EntryKind::File { size: *size },
                        NodeKind::Dir { .. } => EntryKind::Dir,
                        NodeKind::Symlink { .. } => EntryKind::Symlink,
                    },
                    action: step.action,
                });
                collect(&step.children, out);
            }
        }
        let mut entries = Vec::new();
        collect(&self.steps, &mut entries);
        entries
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RestoreSummary {
    /// Entradas escritas (creadas o sustituidas).
    pub files: u64,
    pub dirs: u64,
    pub symlinks: u64,
    pub bytes_written: u64,
    /// De las escritas, las que sustituyeron algo.
    pub replaced: u64,
    /// Ficheros y enlaces que ya eran iguales y no se escribieron.
    pub unchanged: u64,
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

/// Restaura la instantánea entera en una carpeta que no existe o en la que nada choca.
pub fn restore(
    repo: &Repository,
    snapshot: &Snapshot,
    target: &Path,
) -> RepoResult<RestoreSummary> {
    restore_with(repo, snapshot, target, None, &RestoreOptions::default())
}

/// Planea y, si nada choca, restaura. Con conflictos no se escribe nada.
pub fn restore_with(
    repo: &Repository,
    snapshot: &Snapshot,
    target: &Path,
    monitor: Option<&LockMonitor>,
    options: &RestoreOptions,
) -> RepoResult<RestoreSummary> {
    let plan = plan_restore(repo, snapshot, target, options)?;
    execute(repo, plan, monitor)
}

/// Mira qué haría la restauración sin escribir nada. Solo lee árboles del repositorio (y, con
/// `overwrite`, los ficheros del destino que podrían ser iguales).
pub fn plan_restore(
    repo: &Repository,
    snapshot: &Snapshot,
    target: &Path,
    options: &RestoreOptions,
) -> RepoResult<RestorePlan> {
    let target_exists = match fs::metadata(target) {
        Ok(metadata) if metadata.is_dir() => true,
        Ok(_) => {
            return Err(RepoError::InvalidRestoreTarget {
                path: target.to_path_buf(),
                reason: "it is not a folder".to_owned(),
            });
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => false,
        Err(error) => return Err(RepoError::fs("open", target, error)),
    };
    let mut planner = Planner {
        repo,
        options,
        conflicts: Vec::new(),
        buffer: Vec::new(),
    };
    let steps = planner.tree(&snapshot.tree, b"", target, false, !target_exists)?;
    Ok(RestorePlan {
        target: target.to_path_buf(),
        target_exists,
        overwrite: options.overwrite,
        steps,
        conflicts: planner.conflicts,
    })
}

struct Planner<'a> {
    repo: &'a Repository,
    options: &'a RestoreOptions,
    conflicts: Vec<RestoreConflict>,
    buffer: Vec<u8>,
}

impl Planner<'_> {
    /// `included`: una carpeta de más arriba entró entera. `fresh`: la carpeta `dir` se va a
    /// crear, así que dentro no hay nada que mirar.
    fn tree(
        &mut self,
        id: &ObjectId,
        prefix: &[u8],
        dir: &Path,
        included: bool,
        fresh: bool,
    ) -> RepoResult<Vec<Step>> {
        let tree = self.repo.load_tree(id)?;
        let mut steps = Vec::new();
        for node in tree.nodes() {
            let mut snapshot_path = prefix.to_vec();
            snapshot_path.push(b'/');
            snapshot_path.extend_from_slice(&node.name);
            let matched = Path::new(OsStr::from_bytes(&snapshot_path));
            let subtree = match &node.kind {
                NodeKind::Dir { subtree } => Some(subtree),
                _ => None,
            };
            if self.options.filter.excludes(matched, subtree.is_some()) {
                continue;
            }
            let whole = included || self.options.filter.includes(matched, subtree.is_some());
            if !whole && subtree.is_none() {
                continue;
            }
            let path = dir.join(OsStr::from_bytes(&node.name));
            let decided = if fresh {
                Ok(RestoreAction::Create)
            } else {
                self.action(node, &path)?
            };
            let children = match (subtree, &decided) {
                (Some(subtree), Ok(action)) => {
                    let fresh = matches!(action, RestoreAction::Create | RestoreAction::Replace);
                    self.tree(subtree, &snapshot_path, &path, whole, fresh)?
                }
                // Con la entrada en conflicto, su contenido no tiene dónde ir: solo importa
                // saber si algo de dentro entraba, para no avisar de una carpeta que no hacía
                // falta.
                (Some(subtree), Err(_)) if !whole => {
                    let mut ghost = Planner {
                        repo: self.repo,
                        options: self.options,
                        conflicts: Vec::new(),
                        buffer: Vec::new(),
                    };
                    ghost.tree(subtree, &snapshot_path, &path, false, true)?
                }
                _ => Vec::new(),
            };
            if !whole && children.is_empty() {
                continue;
            }
            match decided {
                Ok(action) => steps.push(Step {
                    node: node.clone(),
                    path,
                    action,
                    whole,
                    children,
                }),
                Err(reason) => self.conflicts.push(RestoreConflict { path, reason }),
            }
        }
        Ok(steps)
    }

    fn action(
        &mut self,
        node: &Node,
        path: &Path,
    ) -> RepoResult<Result<RestoreAction, ConflictReason>> {
        // Sin seguir enlaces: un enlace en el destino nunca lleva la restauración a otra parte.
        let existing = match fs::symlink_metadata(path) {
            Ok(existing) => existing,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Ok(Ok(RestoreAction::Create));
            }
            Err(error) => return Err(RepoError::fs("read", path, error)),
        };
        let overwrite = self.options.overwrite;
        let file_type = existing.file_type();
        Ok(match &node.kind {
            NodeKind::Dir { .. } if file_type.is_dir() => Ok(RestoreAction::Merge),
            _ if file_type.is_dir() => Err(ConflictReason::FolderInTheWay),
            _ if !overwrite => Err(ConflictReason::Exists),
            NodeKind::Dir { .. } => Ok(RestoreAction::Replace),
            NodeKind::File { size, content } => {
                if file_type.is_file()
                    && existing.len() == *size
                    && self.same_content(path, content)
                {
                    Ok(RestoreAction::Unchanged)
                } else {
                    Ok(RestoreAction::Replace)
                }
            }
            NodeKind::Symlink { target } => {
                let same = file_type.is_symlink()
                    && fs::read_link(path)
                        .is_ok_and(|current| current.as_os_str().as_bytes() == target.as_slice());
                if same {
                    Ok(RestoreAction::Unchanged)
                } else {
                    Ok(RestoreAction::Replace)
                }
            }
        })
    }

    /// Trocea el fichero del disco con los cortes y la clave del repositorio y compara los ids:
    /// así se sabe si es igual sin bajar nada. Si no se puede leer, se da por distinto y se
    /// sustituye.
    fn same_content(&mut self, path: &Path, content: &[ObjectId]) -> bool {
        let Ok(file) = File::open(path) else {
            return false;
        };
        let key = self.repo.key();
        let mut expected = content.iter();
        let chunked = self.repo.chunker().for_each_chunk(
            file,
            self.repo.chunker_seed(),
            &path.display().to_string(),
            &mut self.buffer,
            |chunk| match expected.next() {
                Some(id) if *id == key.blob_id(chunk) => Ok(()),
                _ => Err(()),
            },
        );
        match chunked {
            Ok(_) => expected.next().is_none(),
            Err(ChunkError::Sink(()) | ChunkError::Read(_) | ChunkError::Params(_)) => false,
        }
    }
}

fn execute(
    repo: &Repository,
    plan: RestorePlan,
    monitor: Option<&LockMonitor>,
) -> RepoResult<RestoreSummary> {
    if !plan.conflicts.is_empty() {
        return Err(RepoError::RestoreConflicts {
            target: plan.target,
            conflicts: plan.conflicts,
        });
    }
    if !plan.target_exists {
        fs::create_dir_all(&plan.target)
            .map_err(|error| RepoError::fs("create", &plan.target, error))?;
    }
    let mut restorer = Restorer {
        repo,
        monitor,
        overwrite: plan.overwrite,
        summary: RestoreSummary::default(),
    };
    for step in &plan.steps {
        restorer.step(step)?;
    }
    Ok(restorer.summary)
}

struct Restorer<'a> {
    repo: &'a Repository,
    monitor: Option<&'a LockMonitor>,
    overwrite: bool,
    summary: RestoreSummary,
}

impl Restorer<'_> {
    fn step(&mut self, step: &Step) -> RepoResult<()> {
        if let Some(monitor) = self.monitor {
            monitor.check()?;
        }
        let path = step.path.as_path();
        let node = &step.node;
        match (&node.kind, step.action) {
            (NodeKind::Dir { .. }, action) => {
                match action {
                    RestoreAction::Create => create_dir(path)?,
                    // Solo llega aquí un fichero o un enlace (una carpeta sería `Merge`): se
                    // quita la entrada, nunca lo que apunta un enlace.
                    RestoreAction::Replace => {
                        fs::remove_file(path)
                            .map_err(|error| RepoError::fs("remove", path, error))?;
                        create_dir(path)?;
                        self.summary.replaced += 1;
                    }
                    RestoreAction::Merge | RestoreAction::Unchanged => {}
                }
                for child in &step.children {
                    self.step(child)?;
                }
                let created = matches!(action, RestoreAction::Create | RestoreAction::Replace);
                // Permisos y fecha al final: una carpeta de solo lectura no dejaría crear su
                // contenido, y crearlo cambia su fecha.
                if step.whole && (created || self.overwrite) {
                    self.ownership(node, path)?;
                    set_permissions(node, path)?;
                    let handle =
                        File::open(path).map_err(|error| RepoError::fs("open", path, error))?;
                    set_mtime(&handle, node, path)?;
                }
                if created {
                    self.summary.dirs += 1;
                }
            }
            (NodeKind::File { .. }, RestoreAction::Unchanged) => {
                // Se abre antes de poner los permisos: los de la copia podrían no dejar leerlo.
                let handle =
                    File::open(path).map_err(|error| RepoError::fs("open", path, error))?;
                self.ownership(node, path)?;
                set_permissions(node, path)?;
                set_mtime(&handle, node, path)?;
                self.summary.unchanged += 1;
            }
            (NodeKind::File { size, content }, RestoreAction::Replace) => {
                let dir = parent(path)?;
                let temp = tempfile::Builder::new()
                    .prefix(".keepsake-restore-")
                    .tempfile_in(dir)
                    .map_err(|error| RepoError::fs("create a temporary file in", dir, error))?;
                self.write_file(temp.as_file(), temp.path(), node, *size, content)?;
                // El renombrado sustituye de golpe: o queda el fichero de antes o el restaurado,
                // nunca uno a medias. Si algo falla antes, el temporal se borra solo.
                temp.persist(path)
                    .map_err(|error| RepoError::fs("replace", path, error.error))?;
                self.summary.replaced += 1;
            }
            (NodeKind::File { size, content }, _) => {
                let file = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(path)
                    .map_err(|error| RepoError::fs("create", path, error))?;
                self.write_file(&file, path, node, *size, content)?;
            }
            (NodeKind::Symlink { .. }, RestoreAction::Unchanged) => {
                self.ownership(node, path)?;
                self.summary.unchanged += 1;
            }
            (NodeKind::Symlink { target }, RestoreAction::Replace) => {
                let dir = parent(path)?;
                let link = OsStr::from_bytes(target);
                let temp = tempfile::Builder::new()
                    .prefix(".keepsake-restore-")
                    .make_in(dir, |temp| std::os::unix::fs::symlink(link, temp))
                    .map_err(|error| RepoError::fs("create a temporary link in", dir, error))?;
                self.ownership(node, temp.path())?;
                temp.persist(path)
                    .map_err(|error| RepoError::fs("replace", path, error.error))?;
                self.summary.symlinks += 1;
                self.summary.replaced += 1;
            }
            (NodeKind::Symlink { target }, _) => {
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

    /// Escribe el contenido en `file` (recién creado en `path`) y le pone los metadatos.
    fn write_file(
        &mut self,
        file: &File,
        path: &Path,
        node: &Node,
        size: u64,
        content: &[ObjectId],
    ) -> RepoResult<()> {
        let mut writer = file;
        let mut written = 0u64;
        for id in content {
            let chunk = self.repo.read_blob(BlobType::Data, id)?;
            writer
                .write_all(&chunk)
                .map_err(|error| RepoError::fs("write", path, error))?;
            written += chunk.len() as u64;
        }
        if written != size {
            return Err(RepoError::SizeMismatch {
                path: path.to_path_buf(),
                expected: size,
                actual: written,
            });
        }
        file.sync_all()
            .map_err(|error| RepoError::fs("write", path, error))?;
        self.ownership(node, path)?;
        set_permissions(node, path)?;
        set_mtime(file, node, path)?;
        self.summary.files += 1;
        self.summary.bytes_written += written;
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

fn parent(path: &Path) -> RepoResult<&Path> {
    path.parent()
        .ok_or_else(|| RepoError::InvalidRestoreTarget {
            path: path.to_path_buf(),
            reason: "it has no parent folder".to_owned(),
        })
}

fn create_dir(path: &Path) -> RepoResult<()> {
    fs::create_dir(path).map_err(|error| RepoError::fs("create", path, error))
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

    #[test]
    fn filters_follow_gitignore_rules_on_snapshot_paths() {
        let filter = RestoreFilter::new(
            &["/home/alice/docs".to_owned(), "*.txt".to_owned()],
            &["*.tmp".to_owned(), "/home/alice/docs/private/".to_owned()],
        )
        .unwrap();
        assert!(filter.includes(Path::new("/home/alice/docs"), true));
        assert!(filter.includes(Path::new("/srv/notes.txt"), false));
        assert!(!filter.includes(Path::new("/home/alice/music"), true));
        assert!(filter.excludes(Path::new("/home/alice/a.tmp"), false));
        assert!(filter.excludes(Path::new("/home/alice/docs/private"), true));
        assert!(!filter.excludes(Path::new("/home/alice/docs/private"), false));

        let everything = RestoreFilter::everything();
        assert!(everything.includes(Path::new("/anything"), false));
        assert!(!everything.excludes(Path::new("/anything"), true));
    }

    #[test]
    fn a_bad_pattern_is_reported_with_its_text() {
        let error = RestoreFilter::new(&["{a,b".to_owned()], &[]).unwrap_err();
        assert!(
            matches!(&error, RepoError::InvalidRestorePattern { pattern, .. } if pattern == "{a,b"),
            "{error}"
        );
    }
}
