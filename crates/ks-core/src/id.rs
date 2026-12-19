use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};

pub const ID_LEN: usize = 32;

/// Identificador de 32 bytes de un objeto o de un trozo. Para los objetos del almacén es el
/// BLAKE3 de sus bytes guardados (cifrados); para los trozos, el BLAKE3 con clave del texto en
/// claro (ADR 0001).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ObjectId(#[serde(with = "serde_bytes")] [u8; ID_LEN]);

impl ObjectId {
    pub const fn from_bytes(bytes: [u8; ID_LEN]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; ID_LEN] {
        &self.0
    }

    /// Id de un objeto guardado: hash sin clave de sus bytes tal cual están en el almacén, para
    /// que cualquiera pueda comprobar que no se han truncado ni cambiado sin tener la clave.
    pub fn of_stored(bytes: &[u8]) -> Self {
        Self(*blake3::hash(bytes).as_bytes())
    }

    pub fn to_hex(&self) -> String {
        self.to_string()
    }

    /// Los dos primeros caracteres en hexadecimal, que reparten `data/` en 256 carpetas.
    pub fn shard(&self) -> String {
        format!("{:02x}", self.0[0])
    }
}

impl fmt::Display for ObjectId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for ObjectId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ObjectId({self})")
    }
}

impl FromStr for ObjectId {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self> {
        let invalid = || Error::InvalidId {
            text: text.to_owned(),
        };
        let Some(pairs) = text.as_bytes().as_chunks::<2>().0.get(..ID_LEN) else {
            return Err(invalid());
        };
        if text.len() != ID_LEN * 2 {
            return Err(invalid());
        }
        let mut bytes = [0u8; ID_LEN];
        for (slot, [high, low]) in bytes.iter_mut().zip(pairs) {
            *slot = (hex_digit(*high).ok_or_else(invalid)? << 4)
                | hex_digit(*low).ok_or_else(invalid)?;
        }
        Ok(Self(bytes))
    }
}

/// Solo minúsculas: un id tiene una única forma escrita, y así dos rutas distintas nunca
/// apuntan al mismo objeto.
fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_round_trip() {
        let id = ObjectId::of_stored(b"hello");
        let parsed: ObjectId = id.to_hex().parse().unwrap();
        assert_eq!(parsed, id);
        assert_eq!(id.to_hex().len(), 64);
        assert_eq!(id.shard(), id.to_hex()[..2]);
    }

    #[test]
    fn rejects_malformed_ids() {
        for bad in ["", "abc", &"g".repeat(64), &"A".repeat(64), &"0".repeat(63)] {
            assert!(
                bad.parse::<ObjectId>().is_err(),
                "{bad:?} should be rejected"
            );
        }
    }

    #[test]
    fn stored_id_matches_blake3() {
        assert_eq!(
            ObjectId::of_stored(b"").to_hex(),
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
        );
    }
}
