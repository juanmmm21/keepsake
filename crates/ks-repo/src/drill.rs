//! `drill`: simulacro de restauración. Se eligen ficheros al azar de una instantánea, se
//! restauran en memoria, trozo a trozo (descifrados y comprobados como en `restore`), y se
//! comparan byte a byte con los que siguen en el disco.
//!
//! No escribe nada, ni en el disco ni en el repositorio. Un fichero que ha cambiado desde la
//! copia (otro tamaño u otra fecha) no es un fallo: solo se comprueba que se restaura entero.
//! Fallo es lo que una restauración de verdad no devolvería bien: un trozo que falta o no se
//! descifra, un tamaño que no cuadra, o un fichero igual en tamaño y fecha cuyo contenido no es
//! el de la copia.

use std::ffi::OsStr;
use std::fs::{self, File, Metadata};
use std::io::{self, Read};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use ks_core::{BlobType, NodeKind, ObjectId, Snapshot, Timestamp};

use crate::error::{RepoError, RepoResult};
use crate::lock::LockMonitor;
use crate::repository::Repository;
use crate::walk::walk;

/// Cuántos ficheros entran en el simulacro.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum DrillSample {
    /// Este número de ficheros (todos si hay menos).
    Files(u64),
    /// Esta fracción (mayor que 0 y como mucho 1) de los ficheros, al menos uno.
    Share(f64),
}

impl Default for DrillSample {
    fn default() -> Self {
        Self::Files(DrillSample::DEFAULT_FILES)
    }
}

impl DrillSample {
    pub const DEFAULT_FILES: u64 = 20;

    fn count(self, total: usize) -> RepoResult<usize> {
        let wanted = match self {
            Self::Files(0) => {
                return Err(RepoError::InvalidDrill {
                    reason: "the sample must have at least one file".to_owned(),
                });
            }
            Self::Files(files) => usize::try_from(files).unwrap_or(usize::MAX),
            Self::Share(fraction) if !(fraction > 0.0 && fraction <= 1.0) => {
                return Err(RepoError::InvalidDrill {
                    reason: format!(
                        "the share of files must be above 0 and at most 1, not {fraction}"
                    ),
                });
            }
            Self::Share(fraction) => (total as f64 * fraction).ceil() as usize,
        };
        Ok(wanted.clamp(1, total.max(1)).min(total))
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct DrillOptions {
    pub sample: DrillSample,
    /// Comparar con el disco. Sin esto (una instantánea de otro equipo) solo se restaura en
    /// memoria.
    pub compare: bool,
}

/// Qué pasó con un fichero del simulacro.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DrillOutcome {
    /// Se restaura y es idéntico al del disco.
    Identical,
    /// Se restaura; en el disco tiene otro tamaño, otra fecha o ya no es un fichero, así que no
    /// hay con qué compararlo.
    Changed,
    /// Se restaura; ya no está en el disco.
    Missing,
    /// Se restaura; no se comparó (otro equipo, o el del disco no se pudo leer).
    NotCompared { reason: String },
    /// Fallo: mismo tamaño y fecha que en la copia, pero otro contenido desde este byte.
    Differs { offset: u64 },
    /// Fallo: no se puede restaurar.
    Unrestorable { error: String },
}

impl DrillOutcome {
    pub fn is_failure(&self) -> bool {
        matches!(self, Self::Differs { .. } | Self::Unrestorable { .. })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DrillFile {
    /// Ruta completa en bytes, como en la instantánea.
    pub path: Vec<u8>,
    pub size: u64,
    pub outcome: DrillOutcome,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DrillReport {
    /// Ficheros con contenido en la instantánea, de entre los que se sacó la muestra.
    pub candidates: u64,
    /// Los elegidos, en orden de ruta.
    pub files: Vec<DrillFile>,
    /// Bytes restaurados en memoria.
    pub bytes_restored: u64,
}

impl DrillReport {
    pub fn failures(&self) -> usize {
        self.files
            .iter()
            .filter(|file| file.outcome.is_failure())
            .count()
    }

    pub fn count(&self, wanted: fn(&DrillOutcome) -> bool) -> usize {
        self.files
            .iter()
            .filter(|file| wanted(&file.outcome))
            .count()
    }
}

struct Candidate {
    path: Vec<u8>,
    size: u64,
    mtime: Timestamp,
    content: Vec<ObjectId>,
}

/// Simulacro sobre `snapshot`. Solo devuelve error si no se puede ni empezar (un árbol que no se
/// abre, el bloqueo perdido): lo que falla en cada fichero va en el informe.
pub fn drill(
    repo: &Repository,
    snapshot: &Snapshot,
    monitor: Option<&LockMonitor>,
    options: &DrillOptions,
) -> RepoResult<DrillReport> {
    // Los ficheros vacíos no tienen nada que restaurar: gastarían muestra sin probar nada.
    let mut candidates = Vec::new();
    walk(repo, &snapshot.tree, &mut |path, node| {
        if let NodeKind::File { size, content } = &node.kind
            && *size > 0
        {
            candidates.push(Candidate {
                path: path.to_vec(),
                size: *size,
                mtime: node.mtime,
                content: content.clone(),
            });
        }
    })?;
    let total = candidates.len();
    let wanted = options.sample.count(total)?;
    crate::sample::keep_random(&mut candidates, wanted)?;
    candidates.sort_by(|a, b| a.path.cmp(&b.path));

    let mut report = DrillReport {
        candidates: total as u64,
        ..DrillReport::default()
    };
    for candidate in candidates {
        if let Some(monitor) = monitor {
            monitor.check()?;
        }
        let (outcome, restored) = drill_file(repo, &candidate, options.compare);
        report.bytes_restored += restored;
        report.files.push(DrillFile {
            path: candidate.path,
            size: candidate.size,
            outcome,
        });
    }
    Ok(report)
}

/// Lo que hay en el disco para comparar.
enum Disk {
    Open {
        file: File,
        path: PathBuf,
        before: Metadata,
    },
    Unusable(DrillOutcome),
}

fn open_on_disk(candidate: &Candidate) -> Disk {
    let path = PathBuf::from(OsStr::from_bytes(&candidate.path));
    let metadata = match fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Disk::Unusable(DrillOutcome::Missing);
        }
        Err(error) => return Disk::Unusable(not_compared(&error)),
    };
    if !metadata.is_file() || !same_stamp(&metadata, candidate) {
        return Disk::Unusable(DrillOutcome::Changed);
    }
    match File::open(&path) {
        Ok(file) => Disk::Open {
            file,
            path,
            before: metadata,
        },
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            Disk::Unusable(DrillOutcome::Missing)
        }
        Err(error) => Disk::Unusable(not_compared(&error)),
    }
}

fn not_compared(error: &io::Error) -> DrillOutcome {
    DrillOutcome::NotCompared {
        reason: format!("cannot read it on disk: {error}"),
    }
}

fn same_stamp(metadata: &Metadata, candidate: &Candidate) -> bool {
    metadata.len() == candidate.size
        && metadata.mtime() == candidate.mtime.sec
        && u32::try_from(metadata.mtime_nsec()).ok() == Some(candidate.mtime.nsec)
}

/// Restaura un fichero en memoria y lo compara mientras con el del disco. Devuelve también los
/// bytes restaurados.
fn drill_file(repo: &Repository, candidate: &Candidate, compare: bool) -> (DrillOutcome, u64) {
    let mut disk = if compare {
        open_on_disk(candidate)
    } else {
        Disk::Unusable(DrillOutcome::NotCompared {
            reason: "the snapshot is from another machine".to_owned(),
        })
    };
    let mut restored = 0u64;
    let mut differs_at = None;
    let mut buffer = Vec::new();
    for id in &candidate.content {
        let chunk = match repo.read_blob(BlobType::Data, id) {
            Ok(chunk) => chunk,
            Err(error) => {
                return (
                    DrillOutcome::Unrestorable {
                        error: error.to_string(),
                    },
                    restored,
                );
            }
        };
        // Tras la primera diferencia se sigue restaurando: un trozo dañado más adelante es peor
        // noticia y tiene que salir.
        if differs_at.is_none()
            && let Disk::Open { file, .. } = &mut disk
        {
            buffer.resize(chunk.len(), 0);
            match file.read_exact(&mut buffer) {
                Ok(()) => {
                    if let Some(position) = buffer.iter().zip(&chunk).position(|(a, b)| a != b) {
                        differs_at = Some(restored + position as u64);
                    }
                }
                // Más corto que la copia con el mismo tamaño: ha cambiado mientras se leía.
                Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
                    disk = Disk::Unusable(DrillOutcome::Changed);
                }
                Err(error) => disk = Disk::Unusable(not_compared(&error)),
            }
        }
        restored += chunk.len() as u64;
    }
    if restored != candidate.size {
        let error = RepoError::SizeMismatch {
            path: PathBuf::from(OsStr::from_bytes(&candidate.path)),
            expected: candidate.size,
            actual: restored,
        };
        return (
            DrillOutcome::Unrestorable {
                error: error.to_string(),
            },
            restored,
        );
    }
    let outcome = match disk {
        Disk::Unusable(outcome) => outcome,
        Disk::Open {
            file, path, before, ..
        } => match differs_at {
            None => DrillOutcome::Identical,
            // Una diferencia con el fichero cambiando a la vez no dice nada de la copia.
            Some(offset) if unchanged_since(&file, &path, &before) => {
                DrillOutcome::Differs { offset }
            }
            Some(_) => DrillOutcome::Changed,
        },
    };
    (outcome, restored)
}

/// El fichero sigue siendo el mismo, con el mismo tamaño y la misma fecha, que al empezar.
fn unchanged_since(file: &File, path: &Path, before: &Metadata) -> bool {
    let (Ok(open), Ok(now)) = (file.metadata(), fs::symlink_metadata(path)) else {
        return false;
    };
    let same = |metadata: &Metadata| {
        metadata.ino() == before.ino()
            && metadata.dev() == before.dev()
            && metadata.len() == before.len()
            && metadata.mtime() == before.mtime()
            && metadata.mtime_nsec() == before.mtime_nsec()
    };
    same(&open) && same(&now)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_sample_size_follows_the_count_or_the_share() {
        assert_eq!(DrillSample::Files(5).count(100).unwrap(), 5);
        assert_eq!(DrillSample::Files(500).count(100).unwrap(), 100);
        assert_eq!(DrillSample::Share(0.1).count(100).unwrap(), 10);
        assert_eq!(DrillSample::Share(0.001).count(100).unwrap(), 1);
        assert_eq!(DrillSample::Share(1.0).count(7).unwrap(), 7);
        assert_eq!(DrillSample::Files(3).count(0).unwrap(), 0);
        assert!(DrillSample::Files(0).count(10).is_err());
        assert!(DrillSample::Share(0.0).count(10).is_err());
        assert!(DrillSample::Share(1.5).count(10).is_err());
        assert!(DrillSample::Share(f64::NAN).count(10).is_err());
    }

    #[test]
    fn only_differences_and_unrestorable_files_are_failures() {
        assert!(DrillOutcome::Differs { offset: 0 }.is_failure());
        assert!(
            DrillOutcome::Unrestorable {
                error: String::new()
            }
            .is_failure()
        );
        for fine in [
            DrillOutcome::Identical,
            DrillOutcome::Changed,
            DrillOutcome::Missing,
            DrillOutcome::NotCompared {
                reason: String::new(),
            },
        ] {
            assert!(!fine.is_failure(), "{fine:?}");
        }
    }
}
