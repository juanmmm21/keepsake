use std::fmt;

use ks_core::ObjectId;

/// Un objeto del almacén y su ruta (ADR 0001). Las rutas usan siempre `/`, sea cual sea el
/// almacén: cada `Backend` las traduce a lo suyo.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ObjectRef {
    Config,
    Key(ObjectId),
    Pack(ObjectId),
    Index(ObjectId),
    Snapshot(ObjectId),
    Lock(ObjectId),
    Deletion(ObjectId),
}

#[derive(Debug, thiserror::Error)]
#[error("unexpected object path {path:?} in the repository")]
pub struct LayoutError {
    pub path: String,
}

/// Carpetas que se listan para encontrar objetos, con el tipo que guardan.
pub const LISTED_DIRS: [(&str, ObjectKind); 6] = [
    ("keys", ObjectKind::Key),
    ("data", ObjectKind::Pack),
    ("index", ObjectKind::Index),
    ("snapshots", ObjectKind::Snapshot),
    ("locks", ObjectKind::Lock),
    ("deletions", ObjectKind::Deletion),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ObjectKind {
    Config,
    Key,
    Pack,
    Index,
    Snapshot,
    Lock,
    Deletion,
}

impl ObjectRef {
    pub fn kind(&self) -> ObjectKind {
        match self {
            Self::Config => ObjectKind::Config,
            Self::Key(_) => ObjectKind::Key,
            Self::Pack(_) => ObjectKind::Pack,
            Self::Index(_) => ObjectKind::Index,
            Self::Snapshot(_) => ObjectKind::Snapshot,
            Self::Lock(_) => ObjectKind::Lock,
            Self::Deletion(_) => ObjectKind::Deletion,
        }
    }

    pub fn id(&self) -> Option<ObjectId> {
        match self {
            Self::Config => None,
            Self::Key(id)
            | Self::Pack(id)
            | Self::Index(id)
            | Self::Snapshot(id)
            | Self::Lock(id)
            | Self::Deletion(id) => Some(*id),
        }
    }

    pub fn path(&self) -> String {
        match self {
            Self::Config => "config".to_owned(),
            Self::Key(id) => format!("keys/{id}"),
            Self::Pack(id) => format!("data/{}/{id}", id.shard()),
            Self::Index(id) => format!("index/{id}"),
            Self::Snapshot(id) => format!("snapshots/{id}"),
            Self::Lock(id) => format!("locks/{id}"),
            Self::Deletion(id) => format!("deletions/{id}"),
        }
    }

    /// Interpreta una ruta del almacén. Lo que no encaja (ficheros a medio subir, basura de
    /// otro programa) se rechaza en vez de adivinar, para que quien liste decida si lo ignora.
    pub fn parse(path: &str) -> Result<Self, LayoutError> {
        let error = || LayoutError {
            path: path.to_owned(),
        };
        let parts: Vec<&str> = path.split('/').collect();
        let parse_id = |text: &str| text.parse::<ObjectId>().map_err(|_| error());
        match parts.as_slice() {
            ["config"] => Ok(Self::Config),
            ["keys", id] => Ok(Self::Key(parse_id(id)?)),
            ["index", id] => Ok(Self::Index(parse_id(id)?)),
            ["snapshots", id] => Ok(Self::Snapshot(parse_id(id)?)),
            ["locks", id] => Ok(Self::Lock(parse_id(id)?)),
            ["deletions", id] => Ok(Self::Deletion(parse_id(id)?)),
            ["data", shard, id] => {
                let id = parse_id(id)?;
                if id.shard() == *shard {
                    Ok(Self::Pack(id))
                } else {
                    Err(error())
                }
            }
            _ => Err(error()),
        }
    }
}

impl fmt::Display for ObjectRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.path())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_id() -> ObjectId {
        ObjectId::of_stored(b"sample")
    }

    #[test]
    fn paths_round_trip() {
        let id = sample_id();
        for object in [
            ObjectRef::Config,
            ObjectRef::Key(id),
            ObjectRef::Pack(id),
            ObjectRef::Index(id),
            ObjectRef::Snapshot(id),
            ObjectRef::Lock(id),
            ObjectRef::Deletion(id),
        ] {
            assert_eq!(ObjectRef::parse(&object.path()).unwrap(), object);
        }
    }

    #[test]
    fn packs_are_sharded_by_first_byte() {
        let id = sample_id();
        let path = ObjectRef::Pack(id).path();
        assert_eq!(path, format!("data/{}/{id}", &id.to_hex()[..2]));
    }

    #[test]
    fn rejects_unknown_or_inconsistent_paths() {
        let id = sample_id();
        let wrong_shard = if id.shard() == "00" { "01" } else { "00" };
        for bad in [
            String::new(),
            "config/extra".to_owned(),
            format!("data/{id}"),
            format!("data/{wrong_shard}/{id}"),
            format!("keys/{id}.tmp"),
            format!("other/{id}"),
        ] {
            assert!(
                ObjectRef::parse(&bad).is_err(),
                "{bad:?} should be rejected"
            );
        }
    }
}
