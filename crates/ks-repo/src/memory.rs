//! Almacén en memoria para tests: se comporta como uno real, sin disco.

use std::collections::BTreeMap;
use std::ops::Range;
use std::sync::{Mutex, MutexGuard};

use crate::backend::{Backend, BackendError, BackendResult, check_range};
use crate::layout::{ObjectKind, ObjectRef};

#[derive(Debug, Default)]
pub struct MemoryBackend {
    objects: Mutex<BTreeMap<String, Vec<u8>>>,
}

impl MemoryBackend {
    pub fn new() -> Self {
        Self::default()
    }

    fn objects(&self) -> BackendResult<MutexGuard<'_, BTreeMap<String, Vec<u8>>>> {
        self.objects.lock().map_err(|_| BackendError::Io {
            location: self.location(),
            source: std::io::Error::other("a thread panicked while holding the in-memory store"),
        })
    }

    /// Cambia los bytes de un objeto sin pasar por `put`, para simular un almacén que miente.
    pub fn tamper(
        &self,
        object: &ObjectRef,
        change: impl FnOnce(&mut Vec<u8>),
    ) -> BackendResult<()> {
        let mut objects = self.objects()?;
        let bytes = objects
            .get_mut(&object.path())
            .ok_or(BackendError::NotFound { object: *object })?;
        change(bytes);
        Ok(())
    }
}

impl Backend for MemoryBackend {
    fn location(&self) -> String {
        "memory".to_owned()
    }

    fn list(&self, kind: ObjectKind) -> BackendResult<Vec<ObjectRef>> {
        let objects = self.objects()?;
        let mut found = Vec::new();
        for path in objects.keys() {
            let object = ObjectRef::parse(path)?;
            if object.kind() == kind {
                found.push(object);
            }
        }
        Ok(found)
    }

    fn size(&self, object: &ObjectRef) -> BackendResult<u64> {
        self.objects()?
            .get(&object.path())
            .map(|bytes| bytes.len() as u64)
            .ok_or(BackendError::NotFound { object: *object })
    }

    fn get(&self, object: &ObjectRef, range: Option<Range<u64>>) -> BackendResult<Vec<u8>> {
        let objects = self.objects()?;
        let bytes = objects
            .get(&object.path())
            .ok_or(BackendError::NotFound { object: *object })?;
        match range {
            None => Ok(bytes.clone()),
            Some(range) => {
                check_range(object, bytes.len() as u64, &range)?;
                Ok(bytes[range.start as usize..range.end as usize].to_vec())
            }
        }
    }

    fn put(&self, object: &ObjectRef, bytes: &[u8]) -> BackendResult<()> {
        let mut objects = self.objects()?;
        let path = object.path();
        if objects.contains_key(&path) {
            return Err(BackendError::AlreadyExists { object: *object });
        }
        objects.insert(path, bytes.to_vec());
        Ok(())
    }

    fn delete(&self, object: &ObjectRef) -> BackendResult<()> {
        self.objects()?
            .remove(&object.path())
            .map(|_| ())
            .ok_or(BackendError::NotFound { object: *object })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn satisfies_the_backend_contract() {
        crate::backend::contract::run(&MemoryBackend::new());
    }
}
