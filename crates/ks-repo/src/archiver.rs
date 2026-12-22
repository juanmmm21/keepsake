//! Copia de carpetas del disco a una instantánea.
//!
//! El árbol de la instantánea reproduce las rutas absolutas desde `/` (como restic): copiar
//! `/home/alice/docs` y `/etc` da un árbol raíz con `home/alice/docs` y `etc`, donde las carpetas
//! intermedias guardan sus metadatos pero solo las entradas elegidas.
//!
//! La copia va en cuatro papeles: un recorrido (este hilo) que lista carpetas y monta los
//! árboles, varios hilos que leen, trocean, comprimen y cifran ficheros, uno que llena los
//! paquetes y otro que los sube, para que esperar al almacén no pare a los demás. Los canales son acotados, así que la memoria no crece con el tamaño de
//! los ficheros. El resultado no depende del número de hilos: cada fichero lo trocea un solo
//! hilo, en orden, y cada carpeta se cierra con sus entradas en el orden de siempre.

use std::collections::{BTreeMap, HashSet};
use std::ffi::OsStr;
use std::fs::{self, File, Metadata};
use std::num::NonZeroUsize;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;

use ks_core::{
    BlobType, ChunkError, ChunkerParams, EncodedBlob, FileStamp, FilesCache, FinishedPack, Index,
    MasterKey, Node, NodeKind, ObjectId, Snapshot, Timestamp, Tree, encode_blob,
};

use crate::backend::Backend;
use crate::cache::{Cache, source_id};
use crate::error::{RepoError, RepoResult};
use crate::exclude::Exclusions;
use crate::lock::LockMonitor;
use crate::packer::WriteStats;
use crate::progress::BackupProgress;
use crate::repository::{Repository, WriteParts, load_tree};

#[derive(Clone, Debug)]
pub struct BackupOptions {
    pub hostname: String,
    pub tags: Vec<String>,
    pub time: Timestamp,
    /// Hilos que leen, trocean, comprimen y cifran ficheros; `None` pone uno por núcleo.
    pub threads: Option<NonZeroUsize>,
    pub exclusions: Exclusions,
    /// Contadores para enseñar el progreso mientras dura la copia; `None` si nadie mira.
    pub progress: Option<Arc<BackupProgress>>,
    /// El bloqueo que protege la copia: se mira antes de cada subida y antes de guardar la
    /// instantánea, y si se perdió la copia para.
    pub lock: Option<LockMonitor>,
}

/// Cuántas entradas son nuevas, cuántas cambiaron y cuántas siguen igual que en la copia
/// padre (mismo contenido y mismos metadatos). Sin copia padre, todo es nuevo.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Changes {
    pub new: u64,
    pub changed: u64,
    pub unchanged: u64,
}

impl Changes {
    fn count(&mut self, previous: Option<&Node>, node: &Node) {
        let same_kind = previous.is_some_and(|previous| {
            std::mem::discriminant(&previous.kind) == std::mem::discriminant(&node.kind)
        });
        if !same_kind {
            self.new += 1;
        } else if previous == Some(node) {
            self.unchanged += 1;
        } else {
            self.changed += 1;
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BackupSummary {
    pub snapshot: Option<ObjectId>,
    /// La copia anterior del mismo equipo y rutas con la que se comparó esta.
    pub parent: Option<ObjectId>,
    pub files: u64,
    pub file_changes: Changes,
    /// Ficheros que no se leyeron porque la caché dice que no han cambiado.
    pub cached_files: u64,
    pub dirs: u64,
    pub dir_changes: Changes,
    pub symlinks: u64,
    /// Entradas que dejaron fuera las exclusiones. Una carpeta marcada o de otro sistema de
    /// ficheros cuenta una vez, sin lo que tenga dentro.
    pub excluded: u64,
    pub bytes_read: u64,
    /// Bytes de los ficheros que salieron de la caché, sin leerlos.
    pub bytes_cached: u64,
    pub written: WriteStats,
    /// Lo que no se pudo copiar (sin permiso, fichero especial): la copia sigue sin ello.
    pub warnings: Vec<String>,
    /// Problemas que no tocan a lo copiado (una instantánea o un árbol de la copia padre que
    /// no se pudo leer): la copia es completa, pero la comparación puede quedarse corta.
    pub notes: Vec<String>,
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

fn timestamp(sec: i64, nsec: i64) -> Timestamp {
    Timestamp {
        sec,
        nsec: u32::try_from(nsec).unwrap_or(0),
    }
}

fn file_stamp(metadata: &Metadata) -> FileStamp {
    FileStamp {
        size: metadata.len(),
        mtime: timestamp(metadata.mtime(), metadata.mtime_nsec()),
        ctime: timestamp(metadata.ctime(), metadata.ctime_nsec()),
        inode: metadata.ino(),
        device: metadata.dev(),
    }
}

/// Lo que comparten el recorrido y los hilos de ficheros mientras dura la copia.
struct Shared<'a> {
    key: &'a MasterKey,
    /// El índice tal como estaba al empezar: durante la copia nadie lo cambia, y lo nuevo de
    /// esta copia lo lleva `claimed`.
    index: &'a Index,
    chunker: ChunkerParams,
    seed: u64,
    /// Trozos que esta copia ya ha mandado guardar. El primer hilo que llega con uno lo cifra;
    /// los demás solo apuntan su id, sin gastar en comprimir y cifrar lo que no se va a subir.
    claimed: Mutex<HashSet<(BlobType, ObjectId)>>,
    progress: &'a BackupProgress,
}

impl Shared<'_> {
    /// El id del trozo y, si es nuevo para el repositorio, el trozo cifrado para guardarlo.
    fn claim(
        &self,
        blob_type: BlobType,
        plaintext: &[u8],
    ) -> RepoResult<(ObjectId, Option<EncodedBlob>)> {
        let id = self.key.blob_id(plaintext);
        if self.index.contains(blob_type, &id) {
            return Ok((id, None));
        }
        // Un pánico en otro hilo no deja el conjunto a medias (insertar es una sola operación),
        // así que el cerrojo envenenado se puede seguir usando.
        let fresh = self
            .claimed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert((blob_type, id));
        if !fresh {
            return Ok((id, None));
        }
        Ok((id, Some(encode_blob(self.key, blob_type, plaintext)?)))
    }

    /// Manda guardar un trozo si hace falta y devuelve su id.
    fn store(
        &self,
        uploads: &SyncSender<Upload>,
        blob_type: BlobType,
        plaintext: &[u8],
    ) -> RepoResult<ObjectId> {
        let (id, blob) = self.claim(blob_type, plaintext)?;
        if let Some(blob) = blob {
            uploads
                .send(Upload {
                    blob,
                    plain_len: plaintext.len() as u64,
                })
                .map_err(|_| RepoError::PipelineStopped)?;
        }
        Ok(id)
    }
}

/// Un trozo cifrado camino del dueño de los paquetes.
struct Upload {
    blob: EncodedBlob,
    plain_len: u64,
}

struct FileJob {
    path: PathBuf,
    reply: SyncSender<RepoResult<FileRead>>,
}

enum FileRead {
    Done {
        content: Vec<ObjectId>,
        size: u64,
    },
    /// No se pudo leer: la copia sigue sin él y lo avisa.
    Skipped {
        reason: String,
    },
}

/// Lee y trocea un fichero. `buffer` es del hilo y se reutiliza de un fichero a otro.
fn read_file(
    shared: &Shared<'_>,
    uploads: &SyncSender<Upload>,
    path: &Path,
    buffer: &mut Vec<u8>,
) -> RepoResult<FileRead> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(error) => {
            return Ok(FileRead::Skipped {
                reason: format!("could not open: {error}"),
            });
        }
    };
    let mut content = Vec::new();
    let chunked = shared.chunker.for_each_chunk(
        file,
        shared.seed,
        &path.display().to_string(),
        buffer,
        |chunk| {
            shared.progress.read(chunk.len() as u64);
            content.push(shared.store(uploads, BlobType::Data, chunk)?);
            Ok(())
        },
    );
    match chunked {
        Ok(size) => Ok(FileRead::Done { content, size }),
        // Los trozos ya guardados quedan sin referencia; los recogerá el prune.
        Err(ChunkError::Read(error)) => Ok(FileRead::Skipped {
            reason: format!("read failed, file skipped: {error}"),
        }),
        Err(ChunkError::Params(error)) => Err(error.into()),
        Err(ChunkError::Sink(error)) => Err(error),
    }
}

fn file_worker(shared: &Shared<'_>, uploads: SyncSender<Upload>, jobs: &Mutex<Receiver<FileJob>>) {
    let mut buffer = Vec::new();
    loop {
        // El cerrojo se suelta al acabar la sentencia: mientras uno espera trabajo, los demás
        // esperan al cerrojo, y nadie lo tiene mientras lee un fichero.
        let job = jobs.lock().unwrap_or_else(PoisonError::into_inner).recv();
        let Ok(job) = job else { return };
        shared.progress.reading(&job.path);
        let read = read_file(shared, &uploads, &job.path, &mut buffer);
        // Si el recorrido ya se paró por un error, nadie espera esta respuesta.
        let _ = job.reply.send(read);
    }
}

/// Una entrada de una carpeta abierta: ya hecha, o un fichero que está leyendo otro hilo.
enum PendingNode {
    Ready(Node),
    File(Box<PendingFile>),
}

struct PendingFile {
    name: Vec<u8>,
    metadata: Metadata,
    stamp: FileStamp,
    path: Vec<u8>,
    previous: Option<Node>,
    reply: Receiver<RepoResult<FileRead>>,
}

struct Archiver<'s, 'k> {
    shared: &'s Shared<'k>,
    /// Para leer los árboles de la copia padre.
    backend: &'k dyn Backend,
    cache: Option<&'k Cache>,
    jobs: SyncSender<FileJob>,
    uploads: SyncSender<Upload>,
    summary: BackupSummary,
    parent: Option<FilesCache>,
    files: FilesCache,
    /// Segundo en que empezó la copia: un fichero tocado desde entonces podría cambiar otra vez
    /// en ese mismo segundo sin que se note en su sello, así que no se apunta en la caché.
    started: i64,
    exclusions: &'s Exclusions,
}

/// Lo que necesita el recorrido: qué copiar, qué dejar fuera y la copia anterior.
struct Walk<'a> {
    selection: &'a Selection,
    parent: Option<FilesCache>,
    /// Árbol raíz de la copia padre, con el que se compara lo nuevo.
    parent_tree: Option<ObjectId>,
    started: i64,
    exclusions: &'a Exclusions,
}

struct Archived {
    tree: ObjectId,
    summary: BackupSummary,
    files: FilesCache,
}

pub fn backup(
    repo: &mut Repository,
    paths: &[PathBuf],
    options: BackupOptions,
) -> RepoResult<BackupSummary> {
    let (selection, absolute_paths) = build_selection(paths)?;
    let source = source_id(&options.hostname, &absolute_paths);
    let parent = repo.load_files_cache(&source)?;
    let mut notes = Vec::new();
    let parent_snapshot = repo
        .find_parent(&options.hostname, &absolute_paths, &mut notes)?
        .map(|(id, snapshot)| (id, snapshot.tree));
    let progress = options.progress.clone().unwrap_or_default();
    let before = repo.stats();
    let threads = options
        .threads
        .or_else(|| thread::available_parallelism().ok())
        .map_or(1, NonZeroUsize::get);
    let chunker = repo.chunker();
    let seed = repo.chunker_seed();
    let archived = archive(
        repo.write_parts(),
        chunker,
        seed,
        threads,
        &progress,
        options.lock.as_ref(),
        Walk {
            selection: &selection,
            parent,
            parent_tree: parent_snapshot.map(|(_, tree)| tree),
            started: options.time.sec,
            exclusions: &options.exclusions,
        },
    );
    // Lo subido entra en el índice en memoria también si la copia falló: esos paquetes existen.
    repo.absorb_written();
    let Archived {
        tree,
        mut summary,
        files,
    } = archived?;
    if let Some(lock) = &options.lock {
        lock.check()?;
    }
    let snapshot = Snapshot::new(
        options.time,
        options.hostname,
        absolute_paths,
        options.tags,
        tree,
    );
    let id = repo.save_snapshot(&snapshot)?;
    repo.save_files_cache(&source, &id, &files);
    summary.snapshot = Some(id);
    summary.parent = parent_snapshot.map(|(id, _)| id);
    notes.append(&mut summary.notes);
    summary.notes = notes;
    summary.written = repo.stats().since(&before);
    Ok(summary)
}

fn archive(
    parts: WriteParts<'_>,
    chunker: ChunkerParams,
    seed: u64,
    threads: usize,
    progress: &BackupProgress,
    lock: Option<&LockMonitor>,
    walk: Walk<'_>,
) -> RepoResult<Archived> {
    let Walk {
        selection,
        parent,
        parent_tree,
        started,
        exclusions,
    } = walk;
    let WriteParts {
        backend,
        key,
        index,
        cache,
        packer,
        uploader,
    } = parts;
    let shared = Shared {
        key,
        index,
        chunker,
        seed,
        claimed: Mutex::new(HashSet::new()),
        progress,
    };
    // Un trozo en cola por hilo, dos ficheros por hilo y un paquete esperando a subirse: lo
    // justo para que nadie espere sin que la memoria pase de unos pocos trozos por hilo y un
    // par de paquetes.
    let (upload_tx, upload_rx) = sync_channel::<Upload>(threads);
    let (job_tx, job_rx) = sync_channel::<FileJob>(threads * 2);
    let (pack_tx, pack_rx) = sync_channel::<FinishedPack>(1);
    let job_rx = Mutex::new(job_rx);
    thread::scope(|scope| {
        let shared = &shared;
        let job_rx = &job_rx;
        let uploading = scope.spawn(move || -> RepoResult<()> {
            for pack in pack_rx {
                if let Some(lock) = lock {
                    lock.check()?;
                }
                let size = pack.bytes.len() as u64;
                uploader.upload(backend, key, pack)?;
                progress.uploaded(size);
            }
            if let Some(lock) = lock {
                lock.check()?;
            }
            uploader.write_index(backend, key)
        });
        let packing = scope.spawn(move || -> RepoResult<()> {
            let send = |pack| pack_tx.send(pack).map_err(|_| RepoError::PipelineStopped);
            for upload in upload_rx {
                if let Some(pack) = packer.add(key, upload.blob, upload.plain_len)? {
                    send(pack)?;
                }
            }
            packer.close_open(key)?.into_iter().try_for_each(send)
        });
        for _ in 0..threads {
            let uploads = upload_tx.clone();
            scope.spawn(move || file_worker(shared, uploads, job_rx));
        }
        let mut archiver = Archiver {
            shared,
            backend,
            cache,
            jobs: job_tx,
            uploads: upload_tx,
            summary: BackupSummary::default(),
            parent,
            files: FilesCache::new(),
            started,
            exclusions,
        };
        let root = Path::new("/");
        let parent_root = parent_tree.and_then(|id| archiver.parent_tree(&id));
        let tree = if selection.selected {
            fs::symlink_metadata(root)
                .map_err(|error| RepoError::fs("read", root, error))
                .and_then(|metadata| archiver.full_dir(root, metadata.dev(), parent_root.as_ref()))
        } else {
            archiver.partial_dir(root, selection, parent_root.as_ref())
        };
        let Archiver {
            jobs,
            uploads,
            summary,
            files,
            ..
        } = archiver;
        // Cerrar los canales es lo que deja terminar, en cadena, a los hilos de ficheros, al
        // que llena paquetes y al que los sube, que escribe el último índice.
        drop(jobs);
        drop(uploads);
        let packed = packing
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic));
        let uploaded = uploading
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic));
        // El primer eslabón que falló tiene el error de verdad; los que van detrás solo ven que
        // se les cerró un canal.
        uploaded?;
        packed?;
        Ok(Archived {
            tree: tree?,
            summary,
            files,
        })
    })
}

impl Archiver<'_, '_> {
    fn warn(&mut self, path: &Path, what: impl std::fmt::Display) {
        self.summary
            .warnings
            .push(format!("{}: {what}", path.display()));
    }

    /// Cierra una carpeta: espera a sus ficheros, en orden, y guarda su árbol.
    fn finish_dir(&mut self, entries: Vec<PendingNode>) -> RepoResult<ObjectId> {
        let mut nodes = Vec::with_capacity(entries.len());
        for entry in entries {
            match entry {
                PendingNode::Ready(node) => nodes.push(node),
                PendingNode::File(file) => nodes.extend(self.resolve(*file)?),
            }
        }
        let bytes = Tree::new(nodes)?.to_bytes()?;
        self.shared.store(&self.uploads, BlobType::Tree, &bytes)
    }

    fn resolve(&mut self, file: PendingFile) -> RepoResult<Option<Node>> {
        let read = file
            .reply
            .recv()
            .map_err(|_| RepoError::PipelineStopped)??;
        match read {
            FileRead::Done { content, size } => {
                self.summary.bytes_read += size;
                // Si el tamaño leído no es el del sello, el fichero cambió mientras se leía.
                if size == file.stamp.size {
                    self.remember(&file.path, file.stamp, &content);
                }
                let node =
                    node_metadata(file.name, NodeKind::File { size, content }, &file.metadata);
                self.file_done(file.previous.as_ref(), &node);
                Ok(Some(node))
            }
            FileRead::Skipped { reason } => {
                self.warn(Path::new(OsStr::from_bytes(&file.path)), reason);
                Ok(None)
            }
        }
    }

    fn file_done(&mut self, previous: Option<&Node>, node: &Node) {
        self.summary.files += 1;
        self.summary.file_changes.count(previous, node);
        self.shared.progress.file_done();
    }

    /// Un árbol de la copia padre. Si no se puede leer, se compara sin él (todo lo de dentro
    /// sale como nuevo) y se avisa: la copia de ahora no depende de la anterior.
    fn parent_tree(&mut self, id: &ObjectId) -> Option<Tree> {
        let shared = self.shared;
        match load_tree(self.backend, shared.key, shared.index, self.cache, id) {
            Ok(tree) => Some(tree),
            Err(error) => {
                self.summary.notes.push(format!(
                    "parent snapshot: {error}; what is below it counts as new"
                ));
                None
            }
        }
    }

    /// El árbol de la copia padre para una carpeta que antes era `previous`.
    fn parent_subtree(&mut self, previous: Option<&Node>) -> Option<Tree> {
        match &previous?.kind {
            NodeKind::Dir { subtree } => self.parent_tree(subtree),
            NodeKind::File { .. } | NodeKind::Symlink { .. } => None,
        }
    }

    /// Carpeta intermedia de una ruta elegida: solo sus entradas elegidas.
    fn partial_dir(
        &mut self,
        path: &Path,
        selection: &Selection,
        parent: Option<&Tree>,
    ) -> RepoResult<ObjectId> {
        let mut entries = Vec::new();
        for (name, child) in &selection.children {
            let child_path = path.join(OsStr::from_bytes(name));
            let previous = parent.and_then(|tree| tree.find(name));
            let entry = if child.selected {
                self.entry(&child_path, name.clone(), None, previous)?
            } else {
                let metadata = fs::symlink_metadata(&child_path)
                    .map_err(|error| RepoError::fs("read", &child_path, error))?;
                if !metadata.is_dir() {
                    return Err(RepoError::InvalidSource {
                        path: child_path,
                        reason: "a parent of a path to back up is not a folder".to_owned(),
                    });
                }
                let parent_subtree = self.parent_subtree(previous);
                let subtree = self.partial_dir(&child_path, child, parent_subtree.as_ref())?;
                Some(PendingNode::Ready(node_metadata(
                    name.clone(),
                    NodeKind::Dir { subtree },
                    &metadata,
                )))
            };
            entries.extend(entry);
        }
        self.finish_dir(entries)
    }

    /// Carpeta entera. `device` es el sistema de ficheros de la ruta elegida de la que cuelga.
    fn full_dir(
        &mut self,
        path: &Path,
        device: u64,
        parent: Option<&Tree>,
    ) -> RepoResult<ObjectId> {
        let mut entries = Vec::new();
        match fs::read_dir(path) {
            Ok(listing) => {
                for entry in listing {
                    match entry {
                        Ok(entry) => {
                            let name = entry.file_name().as_bytes().to_vec();
                            let previous = parent.and_then(|tree| tree.find(&name));
                            entries.extend(self.entry(
                                &entry.path(),
                                name,
                                Some(device),
                                previous,
                            )?);
                        }
                        Err(error) => {
                            self.warn(path, format!("could not list the folder: {error}"))
                        }
                    }
                }
            }
            Err(error) => self.warn(path, format!("could not list the folder: {error}")),
        }
        self.finish_dir(entries)
    }

    /// Una entrada completa. `None` si no se pudo leer, la dejan fuera las exclusiones o no es
    /// de un tipo que se copie; los errores del repositorio sí cortan la copia.
    ///
    /// `device` es el de la ruta elegida de la que cuelga; `None` si es una ruta elegida, que
    /// nunca se excluye y marca su propio sistema de ficheros. `previous` es la entrada con el
    /// mismo nombre en la copia padre.
    fn entry(
        &mut self,
        path: &Path,
        name: Vec<u8>,
        device: Option<u64>,
        previous: Option<&Node>,
    ) -> RepoResult<Option<PendingNode>> {
        let metadata = match fs::symlink_metadata(path) {
            Ok(metadata) => metadata,
            Err(error) => {
                self.warn(path, format!("could not read: {error}"));
                return Ok(None);
            }
        };
        let file_type = metadata.file_type();
        if device.is_some()
            && (self.exclusions.excludes_path(path, file_type.is_dir())
                || self.exclusions.leaves_out_cloud_only(&metadata))
        {
            self.summary.excluded += 1;
            return Ok(None);
        }
        let kind = if file_type.is_dir() {
            let parent = self.parent_subtree(previous);
            let subtree = self.dir_contents(path, &metadata, device, parent.as_ref())?;
            let node = node_metadata(name, NodeKind::Dir { subtree }, &metadata);
            self.summary.dirs += 1;
            self.summary.dir_changes.count(previous, &node);
            return Ok(Some(PendingNode::Ready(node)));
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
            return self.file(path, name, metadata, previous).map(Some);
        } else {
            self.warn(
                path,
                "skipped: sockets, pipes and devices are not backed up",
            );
            return Ok(None);
        };
        Ok(Some(PendingNode::Ready(node_metadata(
            name, kind, &metadata,
        ))))
    }

    /// El árbol de una carpeta: entera, vacía si es de otro sistema de ficheros y no se cruzan
    /// (como restic, queda el punto de montaje), o con solo su marca si está marcada.
    fn dir_contents(
        &mut self,
        path: &Path,
        metadata: &Metadata,
        device: Option<u64>,
        parent: Option<&Tree>,
    ) -> RepoResult<ObjectId> {
        let own_device = metadata.dev();
        let Some(device) = device else {
            return self.full_dir(path, own_device, parent);
        };
        if self.exclusions.leaves_out_mount(own_device, device) {
            self.summary.excluded += 1;
            return self.finish_dir(Vec::new());
        }
        if let Some(marker) = self.exclusions.marker_in(path) {
            self.summary.excluded += 1;
            let name = marker
                .file_name()
                .map(|name| name.as_bytes().to_vec())
                .unwrap_or_default();
            let previous = parent.and_then(|tree| tree.find(&name));
            let entries = self.entry(&marker, name, Some(device), previous)?;
            return self.finish_dir(entries.into_iter().collect());
        }
        self.full_dir(path, device, parent)
    }

    /// Un fichero sin cambios sale de la caché al momento; los demás se mandan a leer.
    fn file(
        &mut self,
        path: &Path,
        name: Vec<u8>,
        metadata: Metadata,
        previous: Option<&Node>,
    ) -> RepoResult<PendingNode> {
        let stamp = file_stamp(&metadata);
        let path_bytes = path.as_os_str().as_bytes();
        if let Some(content) = self.unchanged(path_bytes, &stamp) {
            self.summary.cached_files += 1;
            self.summary.bytes_cached += stamp.size;
            self.remember(path_bytes, stamp, &content);
            let node = node_metadata(
                name,
                NodeKind::File {
                    size: stamp.size,
                    content,
                },
                &metadata,
            );
            self.file_done(previous, &node);
            return Ok(PendingNode::Ready(node));
        }
        let (reply, receiver) = sync_channel(1);
        self.jobs
            .send(FileJob {
                path: path.to_path_buf(),
                reply,
            })
            .map_err(|_| RepoError::PipelineStopped)?;
        Ok(PendingNode::File(Box::new(PendingFile {
            name,
            metadata,
            stamp,
            path: path_bytes.to_vec(),
            previous: previous.cloned(),
            reply: receiver,
        })))
    }

    /// Trozos de la copia anterior si el fichero no ha cambiado y todos siguen en el índice.
    fn unchanged(&self, path: &[u8], stamp: &FileStamp) -> Option<Vec<ObjectId>> {
        let content = self.parent.as_ref()?.lookup(path, stamp)?;
        let index = self.shared.index;
        content
            .iter()
            .all(|id| index.contains(BlobType::Data, id))
            .then(|| content.to_vec())
    }

    fn remember(&mut self, path: &[u8], stamp: FileStamp, content: &[ObjectId]) {
        if stamp.mtime.sec < self.started && stamp.ctime.sec < self.started {
            self.files.insert(path.to_vec(), stamp, content.to_vec());
        }
    }
}
