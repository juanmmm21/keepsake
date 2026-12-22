//! Qué se deja fuera de una copia.
//!
//! Patrones con la sintaxis de `.gitignore` sobre la ruta absoluta (`*.tmp` vale en cualquier
//! carpeta, `/home/alice/tmp` solo ahí, `build/` solo carpetas, `!` vuelve a incluir), carpetas
//! marcadas con un fichero (`CACHEDIR.TAG` válido o cualquier nombre que se pida) y, aparte, no
//! cruzar a otro sistema de ficheros, y lo que en macOS solo está en la nube (iCloud Drive con
//! «optimizar almacenamiento»). Una ruta elegida a mano nunca se excluye: las reglas solo
//! miran lo que hay dentro.

use std::ffi::{OsStr, OsString};
use std::fs::{self, File, Metadata};
use std::io::Read;
use std::path::{Path, PathBuf};

use ignore::gitignore::{Gitignore, GitignoreBuilder};

use crate::error::{RepoError, RepoResult};

/// Nombre y comienzo obligatorio de las etiquetas de caché (<https://bford.info/cachedir/>).
pub const CACHEDIR_TAG: &str = "CACHEDIR.TAG";
const CACHEDIR_SIGNATURE: &[u8] = b"Signature: 8a477f597d28d172789f06886806bc55";

/// Reglas ya preparadas para la copia.
#[derive(Clone, Debug)]
pub struct Exclusions {
    patterns: Gitignore,
    caches: bool,
    markers: Vec<OsString>,
    one_file_system: bool,
    cloud_only: bool,
}

impl Default for Exclusions {
    fn default() -> Self {
        Self {
            patterns: Gitignore::empty(),
            caches: false,
            markers: Vec::new(),
            one_file_system: false,
            cloud_only: false,
        }
    }
}

impl Exclusions {
    pub fn builder() -> ExclusionsBuilder {
        ExclusionsBuilder::default()
    }

    /// Si un patrón deja fuera esta ruta absoluta.
    pub fn excludes_path(&self, path: &Path, is_dir: bool) -> bool {
        self.patterns.matched(path, is_dir).is_ignore()
    }

    /// Si una carpeta del sistema de ficheros `device` se queda vacía por colgar de una ruta
    /// elegida que está en `reference`.
    pub fn leaves_out_mount(&self, device: u64, reference: u64) -> bool {
        self.one_file_system && device != reference
    }

    /// Si esta entrada se deja fuera por estar solo en la nube. Leerla haría que macOS la
    /// descargase, y desde un proceso sin sesión (launchd) falla con `EDEADLK`: sin esta opción
    /// acaba como un fichero que no se pudo leer.
    pub fn leaves_out_cloud_only(&self, metadata: &Metadata) -> bool {
        self.cloud_only && is_dataless(metadata)
    }

    /// El fichero que marca esta carpeta para no copiar su contenido, si lo hay. La carpeta se
    /// guarda igualmente, con solo ese fichero, para que al restaurar se vea por qué está vacía.
    pub fn marker_in(&self, dir: &Path) -> Option<PathBuf> {
        if self.caches {
            let tag = dir.join(CACHEDIR_TAG);
            if is_cache_tag(&tag) {
                return Some(tag);
            }
        }
        self.markers
            .iter()
            .map(|name| dir.join(name))
            .find(|marker| fs::symlink_metadata(marker).is_ok())
    }
}

/// `SF_DATALESS` de `<sys/stat.h>`: el contenido no está en el disco, solo en el proveedor de
/// ficheros (iCloud Drive, OneDrive...).
#[cfg(target_os = "macos")]
const SF_DATALESS: u32 = 0x4000_0000;

#[cfg(target_os = "macos")]
fn is_dataless(metadata: &Metadata) -> bool {
    use std::os::macos::fs::MetadataExt;
    metadata.st_flags() & SF_DATALESS != 0
}

/// Fuera de macOS no hay ficheros que estén solo en la nube.
#[cfg(not(target_os = "macos"))]
fn is_dataless(_metadata: &Metadata) -> bool {
    false
}

/// Una etiqueta de caché solo vale si empieza por la firma: así un fichero con ese nombre por
/// casualidad no deja una carpeta sin copiar.
fn is_cache_tag(path: &Path) -> bool {
    // Solo ficheros normales y sin seguir enlaces: abrir una FIFO se queda esperando a que
    // alguien escriba en ella, y la copia entera se colgaría ahí.
    let regular = fs::symlink_metadata(path).is_ok_and(|metadata| metadata.is_file());
    if !regular {
        return false;
    }
    let Ok(file) = File::open(path) else {
        return false;
    };
    let mut start = Vec::with_capacity(CACHEDIR_SIGNATURE.len());
    match file
        .take(CACHEDIR_SIGNATURE.len() as u64)
        .read_to_end(&mut start)
    {
        Ok(_) => start == CACHEDIR_SIGNATURE,
        Err(_) => false,
    }
}

pub struct ExclusionsBuilder {
    patterns: GitignoreBuilder,
    caches: bool,
    markers: Vec<OsString>,
    one_file_system: bool,
    cloud_only: bool,
}

impl Default for ExclusionsBuilder {
    fn default() -> Self {
        // Con la raíz en `/`, un patrón anclado se lee como ruta absoluta.
        Self {
            patterns: GitignoreBuilder::new("/"),
            caches: false,
            markers: Vec::new(),
            one_file_system: false,
            cloud_only: false,
        }
    }
}

impl ExclusionsBuilder {
    pub fn pattern(&mut self, pattern: &str) -> RepoResult<&mut Self> {
        self.patterns
            .add_line(None, pattern)
            .map_err(|error| RepoError::InvalidExclude {
                pattern: pattern.to_owned(),
                reason: error.to_string(),
            })?;
        Ok(self)
    }

    /// Un fichero de patrones, uno por línea; las vacías y las que empiezan por `#` no cuentan.
    pub fn pattern_file(&mut self, path: &Path) -> RepoResult<&mut Self> {
        let text = fs::read_to_string(path).map_err(|error| RepoError::fs("read", path, error))?;
        for (number, line) in text.lines().enumerate() {
            let shown = || format!("{line} ({}, line {})", path.display(), number + 1);
            self.patterns
                .add_line(Some(path.to_path_buf()), line)
                .map_err(|error| RepoError::InvalidExclude {
                    pattern: shown(),
                    reason: error.to_string(),
                })?;
        }
        Ok(self)
    }

    pub fn exclude_caches(&mut self, yes: bool) -> &mut Self {
        self.caches = yes;
        self
    }

    /// Deja fuera el contenido de las carpetas que tengan un fichero con este nombre.
    pub fn marker(&mut self, name: &OsStr) -> RepoResult<&mut Self> {
        let plain = Path::new(name)
            .file_name()
            .is_some_and(|file_name| file_name == name);
        if !plain {
            return Err(RepoError::InvalidExclude {
                pattern: name.to_string_lossy().into_owned(),
                reason: "a marker is a file name, not a path".to_owned(),
            });
        }
        self.markers.push(name.to_owned());
        Ok(self)
    }

    pub fn one_file_system(&mut self, yes: bool) -> &mut Self {
        self.one_file_system = yes;
        self
    }

    /// Deja fuera lo que en macOS solo está en la nube; en otros sistemas no cambia nada.
    pub fn exclude_cloud_only(&mut self, yes: bool) -> &mut Self {
        self.cloud_only = yes;
        self
    }

    pub fn build(&self) -> RepoResult<Exclusions> {
        let patterns = self
            .patterns
            .build()
            .map_err(|error| RepoError::InvalidExclude {
                pattern: String::new(),
                reason: error.to_string(),
            })?;
        Ok(Exclusions {
            patterns,
            caches: self.caches,
            markers: self.markers.clone(),
            one_file_system: self.one_file_system,
            cloud_only: self.cloud_only,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn files_on_disk_are_never_cloud_only() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("a.txt");
        fs::write(&file, b"hola").unwrap();
        let rules = Exclusions::builder()
            .exclude_cloud_only(true)
            .build()
            .unwrap();
        for path in [file.as_path(), dir.path()] {
            let metadata = fs::symlink_metadata(path).unwrap();
            assert!(
                !rules.leaves_out_cloud_only(&metadata),
                "{}",
                path.display()
            );
        }
    }

    fn rules(patterns: &[&str]) -> Exclusions {
        let mut builder = Exclusions::builder();
        for pattern in patterns {
            builder.pattern(pattern).unwrap();
        }
        builder.build().unwrap()
    }

    #[test]
    fn unanchored_patterns_match_in_any_folder() {
        let rules = rules(&["*.tmp", "node_modules/"]);
        assert!(rules.excludes_path(Path::new("/home/alice/a.tmp"), false));
        assert!(rules.excludes_path(Path::new("/srv/x/y/b.tmp"), false));
        assert!(rules.excludes_path(Path::new("/w/node_modules"), true));
        // `/` al final: solo carpetas.
        assert!(!rules.excludes_path(Path::new("/w/node_modules"), false));
        assert!(!rules.excludes_path(Path::new("/home/alice/a.txt"), false));
    }

    #[test]
    fn anchored_patterns_are_absolute_paths() {
        let rules = rules(&["/home/alice/tmp", "/home/*/.cache"]);
        assert!(rules.excludes_path(Path::new("/home/alice/tmp"), true));
        assert!(!rules.excludes_path(Path::new("/srv/home/alice/tmp"), true));
        assert!(rules.excludes_path(Path::new("/home/bob/.cache"), true));
    }

    #[test]
    fn a_negation_brings_a_file_back() {
        let rules = rules(&["*.log", "!keep.log"]);
        assert!(rules.excludes_path(Path::new("/var/a.log"), false));
        assert!(!rules.excludes_path(Path::new("/var/keep.log"), false));
    }

    #[test]
    fn non_utf8_names_are_matched_as_bytes() {
        use std::os::unix::ffi::OsStrExt;
        let rules = rules(&["*.tmp"]);
        let name = OsStr::from_bytes(b"/data/caf\xe9.tmp");
        assert!(rules.excludes_path(Path::new(name), false));
    }

    #[test]
    fn pattern_files_skip_comments_and_blank_lines() {
        let dir = tempfile::tempdir().unwrap();
        let list = dir.path().join("excludes");
        fs::write(&list, "# temporales\n\n*.tmp\n/home/alice/big\n").unwrap();
        let rules = Exclusions::builder()
            .pattern_file(&list)
            .unwrap()
            .build()
            .unwrap();
        assert!(rules.excludes_path(Path::new("/x/a.tmp"), false));
        assert!(rules.excludes_path(Path::new("/home/alice/big"), true));
        assert!(!rules.excludes_path(Path::new("/x/# temporales"), false));
    }

    #[test]
    fn a_missing_pattern_file_is_an_error_naming_it() {
        let error = Exclusions::builder()
            .pattern_file(Path::new("/nonexistent/excludes"))
            .err()
            .unwrap();
        assert!(error.to_string().contains("/nonexistent/excludes"));
    }

    #[test]
    fn a_bad_glob_is_an_error_naming_the_pattern() {
        let error = Exclusions::builder().pattern("[z-a]").err().unwrap();
        assert!(error.to_string().contains("[z-a]"), "{error}");
    }

    #[test]
    fn a_bad_line_in_a_pattern_file_names_the_file_and_line() {
        let dir = tempfile::tempdir().unwrap();
        let list = dir.path().join("excludes");
        fs::write(&list, "*.tmp\n{a,b\n").unwrap();
        let error = Exclusions::builder().pattern_file(&list).err().unwrap();
        assert!(error.to_string().contains("line 2"), "{error}");
    }

    #[test]
    fn markers_are_plain_file_names() {
        assert!(Exclusions::builder().marker(OsStr::new("a/b")).is_err());
        assert!(Exclusions::builder().marker(OsStr::new("..")).is_err());
        assert!(
            Exclusions::builder()
                .marker(OsStr::new(".nobackup"))
                .is_ok()
        );
    }

    #[test]
    fn only_a_signed_cache_tag_marks_a_cache() {
        let dir = tempfile::tempdir().unwrap();
        let signed = dir.path().join("signed");
        let unsigned = dir.path().join("unsigned");
        fs::create_dir(&signed).unwrap();
        fs::create_dir(&unsigned).unwrap();
        fs::write(
            signed.join(CACHEDIR_TAG),
            "Signature: 8a477f597d28d172789f06886806bc55\n# a cache\n",
        )
        .unwrap();
        fs::write(unsigned.join(CACHEDIR_TAG), "just a file\n").unwrap();
        let rules = Exclusions::builder().exclude_caches(true).build().unwrap();
        assert_eq!(rules.marker_in(&signed), Some(signed.join(CACHEDIR_TAG)));
        assert_eq!(rules.marker_in(&unsigned), None);
        assert_eq!(Exclusions::default().marker_in(&signed), None);
    }

    #[test]
    fn a_cache_tag_that_is_not_a_regular_file_marks_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("fifo");
        fs::create_dir(&fifo).unwrap();
        let made = std::process::Command::new("mkfifo")
            .arg(fifo.join(CACHEDIR_TAG))
            .status()
            .unwrap();
        assert!(made.success());
        let linked = dir.path().join("linked");
        fs::create_dir(&linked).unwrap();
        let real = dir.path().join("real-tag");
        fs::write(&real, CACHEDIR_SIGNATURE).unwrap();
        std::os::unix::fs::symlink(&real, linked.join(CACHEDIR_TAG)).unwrap();
        let rules = Exclusions::builder().exclude_caches(true).build().unwrap();
        // Con la FIFO, antes esto no volvía nunca.
        assert_eq!(rules.marker_in(&fifo), None);
        assert_eq!(rules.marker_in(&linked), None);
    }

    #[test]
    fn only_another_device_is_left_out_and_only_when_asked() {
        let staying = Exclusions::builder().one_file_system(true).build().unwrap();
        assert!(staying.leaves_out_mount(2, 1));
        assert!(!staying.leaves_out_mount(1, 1));
        assert!(!Exclusions::default().leaves_out_mount(2, 1));
    }

    #[test]
    fn a_marker_file_marks_its_folder() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(".nobackup"), "").unwrap();
        let rules = Exclusions::builder()
            .marker(OsStr::new(".nobackup"))
            .unwrap()
            .build()
            .unwrap();
        assert_eq!(
            rules.marker_in(dir.path()),
            Some(dir.path().join(".nobackup"))
        );
    }
}
