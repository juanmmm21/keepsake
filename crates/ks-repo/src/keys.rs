//! Gestión de los ficheros `keys/<id>` (ADR 0001): añadir otra frase, quitar una, cambiar la
//! frase con la que se abre y exportar o importar la clave maestra envuelta con una frase.
//!
//! Nada de esto toca datos ni instantáneas, así que no coge el bloqueo del repositorio (como
//! restic). Lo que sí se cuida es el orden: una clave nueva se escribe y se comprueba antes de
//! quitar ninguna, y la que abrió el repositorio no se quita nunca. Un corte a mitad deja como
//! mucho una frase de más, nunca ninguna.

use ks_core::{ExportedKey, KdfParams, KeyFile, MasterKey, ObjectId, Passphrase, RepoConfig};

use crate::backend::{Backend, BackendError};
use crate::error::{RepoError, RepoResult};
use crate::layout::{ObjectKind, ObjectRef};
use crate::repository::Repository;

/// Un `keys/<id>` tal como se ve sin su frase.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyEntry {
    pub id: ObjectId,
    /// Es la que abrió el repositorio con la frase dada.
    pub current: bool,
    pub state: KeyState,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeyState {
    Readable {
        created_unix: u64,
        kdf: KdfParams,
    },
    /// Dañado o de una versión que esta keepsake no entiende: se enseña, no se usa.
    Unreadable {
        reason: String,
    },
}

impl Repository {
    /// Todas las claves, la más antigua primero (las ilegibles, al final).
    pub fn list_keys(&self) -> RepoResult<Vec<KeyEntry>> {
        let backend = self.backend();
        let mut entries = Vec::new();
        for object in backend.list(ObjectKind::Key)? {
            let Some(id) = object.id() else { continue };
            let state = match backend
                .get(&object, None)
                .map_err(RepoError::from)
                .and_then(|bytes| KeyFile::from_stored(&id, &bytes).map_err(RepoError::from))
            {
                Ok(file) => KeyState::Readable {
                    created_unix: file.created_unix,
                    kdf: file.kdf,
                },
                Err(error) => KeyState::Unreadable {
                    reason: error.to_string(),
                },
            };
            entries.push(KeyEntry {
                id,
                current: id == self.key_id(),
                state,
            });
        }
        entries.sort_by_key(|entry| match entry.state {
            KeyState::Readable { created_unix, .. } => (0, created_unix, entry.id),
            KeyState::Unreadable { .. } => (1, 0, entry.id),
        });
        Ok(entries)
    }

    /// Busca una clave por su id entero o por el principio, como las instantáneas.
    pub fn find_key(&self, query: &str) -> RepoResult<ObjectId> {
        let query_lower = query.to_ascii_lowercase();
        let mut found = None;
        for object in self.backend().list(ObjectKind::Key)? {
            let Some(id) = object.id() else { continue };
            if id.to_hex().starts_with(&query_lower) && !query.is_empty() {
                if found.is_some() {
                    return Err(RepoError::AmbiguousKey {
                        query: query.to_owned(),
                    });
                }
                found = Some(id);
            }
        }
        found.ok_or_else(|| RepoError::KeyNotFound {
            query: query.to_owned(),
        })
    }

    /// Añade una frase más: otro `keys/<id>` con la misma clave maestra. Se escribe, se vuelve a
    /// leer del almacén y se abre con la frase antes de darlo por bueno.
    pub fn add_key(
        &self,
        passphrase: &Passphrase,
        kdf: KdfParams,
        now_unix: u64,
    ) -> RepoResult<ObjectId> {
        let file = KeyFile::create(self.key(), passphrase, kdf, now_unix)?;
        let bytes = file.to_bytes()?;
        let id = ObjectId::of_stored(&bytes);
        let object = ObjectRef::Key(id);
        self.backend().put(&object, &bytes)?;
        if let Err(reason) = verify_stored_key(self.backend(), id, passphrase, self.key()) {
            // Es nueva y nadie la usa todavía: quitarla deja el repositorio como estaba.
            if let Err(error) = self.backend().delete(&object) {
                return Err(RepoError::KeyNotVerified {
                    id,
                    reason: format!("{reason}; removing it also failed: {error}"),
                });
            }
            return Err(RepoError::KeyNotVerified { id, reason });
        }
        Ok(id)
    }

    /// Quita una clave que no sea la que abrió el repositorio.
    pub fn remove_key(&self, id: ObjectId) -> RepoResult<()> {
        if id == self.key_id() {
            return Err(RepoError::KeyInUse { id });
        }
        match self.backend().delete(&ObjectRef::Key(id)) {
            Ok(()) => Ok(()),
            Err(BackendError::NotFound { .. }) => {
                Err(RepoError::KeyNotFound { query: id.to_hex() })
            }
            Err(error) => Err(error.into()),
        }
    }

    /// Cambia la frase de la clave con la que se abrió: primero añade la nueva y solo después
    /// quita la vieja. Devuelve el id de la nueva, que pasa a ser la actual.
    pub fn change_passphrase(
        &mut self,
        passphrase: &Passphrase,
        kdf: KdfParams,
        now_unix: u64,
    ) -> RepoResult<ObjectId> {
        let old = self.key_id();
        let new = self.add_key(passphrase, kdf, now_unix)?;
        self.set_key_id(new);
        match self.backend().delete(&ObjectRef::Key(old)) {
            // Otro proceso la quitó antes: el resultado es el mismo.
            Ok(()) | Err(BackendError::NotFound { .. }) => Ok(new),
            Err(error) => Err(RepoError::OldKeyKept {
                new,
                old,
                source: Box::new(error.into()),
            }),
        }
    }

    /// La clave maestra envuelta con una frase nueva, para guardarla fuera del almacén. No
    /// escribe nada en el repositorio.
    pub fn export_key(
        &self,
        passphrase: &Passphrase,
        kdf: KdfParams,
        now_unix: u64,
    ) -> RepoResult<ExportedKey> {
        Ok(ExportedKey {
            repository: self.config().id,
            key_file: KeyFile::create(self.key(), passphrase, kdf, now_unix)?,
        })
    }

    /// Devuelve una clave exportada al repositorio como un `keys/<id>` más, con la frase con la
    /// que se exportó. No hace falta ninguna otra frase: sirve justo cuando ya no queda ninguna
    /// que abra. Antes de escribir comprueba que abre el `config` de este repositorio.
    /// Devuelve el id y si ya estaba.
    pub fn import_key(
        backend: &dyn Backend,
        exported: &ExportedKey,
        passphrase: &Passphrase,
    ) -> RepoResult<(ObjectId, bool)> {
        let location = backend.location();
        let config_bytes = match backend.get(&ObjectRef::Config, None) {
            Ok(bytes) => bytes,
            Err(BackendError::NotFound { .. }) => {
                return Err(RepoError::NotARepository { location });
            }
            Err(error) => return Err(error.into()),
        };
        let master = match exported.key_file.unlock(passphrase, "exported key") {
            Ok(master) => master,
            Err(ks_core::Error::WrongPassphrase { .. }) => {
                return Err(RepoError::ExportedKeyLocked { location });
            }
            Err(error) => return Err(error.into()),
        };
        let config = match RepoConfig::open(&master, &config_bytes) {
            Ok(config) => config,
            // Otra clave maestra: es de otro repositorio aunque diga lo contrario.
            Err(ks_core::Error::Authentication { .. }) => {
                return Err(RepoError::ForeignKey {
                    location,
                    expected: exported.repository,
                });
            }
            Err(error) => return Err(error.into()),
        };
        if config.id != exported.repository {
            return Err(RepoError::ForeignKey {
                location,
                expected: exported.repository,
            });
        }
        let bytes = exported.key_file.to_bytes()?;
        let id = ObjectId::of_stored(&bytes);
        let existed = match backend.put(&ObjectRef::Key(id), &bytes) {
            Ok(()) => false,
            Err(BackendError::AlreadyExists { .. }) => true,
            Err(error) => return Err(error.into()),
        };
        if let Err(reason) = verify_stored_key(backend, id, passphrase, &master) {
            return Err(RepoError::KeyNotVerified { id, reason });
        }
        Ok((id, existed))
    }
}

/// Lee `keys/<id>` del almacén y comprueba que la frase lo abre y da la clave maestra esperada.
fn verify_stored_key(
    backend: &dyn Backend,
    id: ObjectId,
    passphrase: &Passphrase,
    expected: &MasterKey,
) -> Result<(), String> {
    let bytes = backend
        .get(&ObjectRef::Key(id), None)
        .map_err(|error| error.to_string())?;
    let opened = KeyFile::from_stored(&id, &bytes)
        .and_then(|file| file.unlock(passphrase, &format!("key file {id}")))
        .map_err(|error| error.to_string())?;
    if opened.to_bytes() == expected.to_bytes() {
        Ok(())
    } else {
        Err("it opens a different master key".to_owned())
    }
}
