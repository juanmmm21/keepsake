//! Serialización CBOR de los objetos del formato y comprobación de que lo leído del almacén es
//! exactamente lo que nombra su id.

use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::crypto::MasterKey;
use crate::error::{Error, Result};
use crate::id::ObjectId;

pub(crate) fn to_cbor<T: Serialize>(value: &T, object: &str) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    ciborium::into_writer(value, &mut bytes).map_err(|error| Error::encode(object, error))?;
    Ok(bytes)
}

pub(crate) fn from_cbor<T: DeserializeOwned>(bytes: &[u8], object: &str) -> Result<T> {
    let mut reader = bytes;
    let value =
        ciborium::from_reader(&mut reader).map_err(|error| Error::malformed(object, error))?;
    if !reader.is_empty() {
        return Err(Error::malformed(
            object,
            "trailing bytes after the encoded value",
        ));
    }
    Ok(value)
}

pub(crate) fn verify_stored(id: &ObjectId, bytes: &[u8], object: &str) -> Result<()> {
    let actual = ObjectId::of_stored(bytes);
    if actual == *id {
        Ok(())
    } else {
        Err(Error::malformed(
            object,
            format!("content hashes to {actual}"),
        ))
    }
}

/// Un objeto cifrado con la clave maestra listo para subir: sus bytes y el id que los nombra.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredObject {
    pub id: ObjectId,
    pub bytes: Vec<u8>,
}

/// Serializa y cifra un objeto (índice, instantánea, configuración) para el almacén.
pub fn seal_object<T: Serialize>(
    key: &MasterKey,
    domain: &[u8],
    value: &T,
    object: &str,
) -> Result<StoredObject> {
    let plain = zeroize::Zeroizing::new(to_cbor(value, object)?);
    let bytes = key.seal(domain, &plain)?;
    Ok(StoredObject {
        id: ObjectId::of_stored(&bytes),
        bytes,
    })
}

/// Lo contrario de [`seal_object`]: comprueba el hash, descifra con autenticación y decodifica.
pub fn open_object<T: DeserializeOwned>(
    key: &MasterKey,
    domain: &[u8],
    id: &ObjectId,
    bytes: &[u8],
    object: &str,
) -> Result<T> {
    verify_stored(id, bytes, object)?;
    let plain = zeroize::Zeroizing::new(key.open(domain, bytes, &|| object.to_owned())?);
    from_cbor(&plain, object)
}
