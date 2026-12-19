//! Trozos (blobs): id BLAKE3 con clave, zstd y XChaCha20-Poly1305 (ADR 0001).

use std::io::Read;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::crypto::MasterKey;
use crate::error::{Error, Result};
use crate::id::ObjectId;

const ZSTD_LEVEL: i32 = 3;
const RAW: u8 = 0;
const ZSTD: u8 = 1;

/// Datos de ficheros o árboles de directorios. Van en paquetes distintos para poder recorrer
/// una instantánea sin bajar datos.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum BlobType {
    #[serde(rename = "data")]
    Data,
    #[serde(rename = "tree")]
    Tree,
}

impl BlobType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Data => "data",
            Self::Tree => "tree",
        }
    }

    fn domain(&self, id: &ObjectId) -> Vec<u8> {
        let mut domain = format!("keepsake/blob/{}/", self.as_str()).into_bytes();
        domain.extend_from_slice(id.as_bytes());
        domain
    }
}

/// Un trozo cifrado listo para meter en un paquete.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncodedBlob {
    pub blob_type: BlobType,
    pub id: ObjectId,
    pub bytes: Vec<u8>,
}

/// Comprime (si gana algo) y cifra un trozo. El id va en los datos asociados, así que un trozo
/// cifrado no se puede hacer pasar por otro.
pub fn encode_blob(key: &MasterKey, blob_type: BlobType, plaintext: &[u8]) -> Result<EncodedBlob> {
    let id = key.blob_id(plaintext);
    let object = || format!("{} blob {id}", blob_type.as_str());
    let compressed = Zeroizing::new(
        zstd::bulk::compress(plaintext, ZSTD_LEVEL)
            .map_err(|error| Error::encode(object(), error))?,
    );
    let mut payload = Zeroizing::new(Vec::with_capacity(
        plaintext.len().min(compressed.len()) + 1,
    ));
    if compressed.len() < plaintext.len() {
        payload.push(ZSTD);
        payload.extend_from_slice(&compressed);
    } else {
        payload.push(RAW);
        payload.extend_from_slice(plaintext);
    }
    Ok(EncodedBlob {
        blob_type,
        id,
        bytes: key.seal(&blob_type.domain(&id), &payload)?,
    })
}

/// Descifra, descomprime y comprueba que el contenido da el id esperado.
pub fn decode_blob(
    key: &MasterKey,
    blob_type: BlobType,
    id: &ObjectId,
    bytes: &[u8],
) -> Result<Vec<u8>> {
    let object = || format!("{} blob {id}", blob_type.as_str());
    let payload = Zeroizing::new(key.open(&blob_type.domain(id), bytes, &object)?);
    let plaintext = match payload.split_first() {
        Some((&RAW, body)) => body.to_vec(),
        Some((&ZSTD, body)) => {
            // Lo descomprimido ya está autenticado: no puede ser una bomba hecha por el almacén.
            let mut plaintext = Vec::new();
            zstd::stream::read::Decoder::new(body)
                .and_then(|mut decoder| decoder.read_to_end(&mut plaintext))
                .map_err(|error| Error::malformed(object(), error))?;
            plaintext
        }
        Some((flag, _)) => {
            return Err(Error::malformed(
                object(),
                format!("unknown compression flag {flag}"),
            ));
        }
        None => return Err(Error::malformed(object(), "empty payload")),
    };
    let actual = key.blob_id(&plaintext);
    if actual != *id {
        return Err(Error::malformed(
            object(),
            format!("content hashes to {actual}"),
        ));
    }
    Ok(plaintext)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn key() -> MasterKey {
        MasterKey::from_bytes(&[7; crate::crypto::MASTER_KEY_LEN])
    }

    proptest! {
        #[test]
        fn round_trip(data in proptest::collection::vec(any::<u8>(), 0..20_000), tree in any::<bool>()) {
            let blob_type = if tree { BlobType::Tree } else { BlobType::Data };
            let key = key();
            let blob = encode_blob(&key, blob_type, &data).unwrap();
            prop_assert_eq!(decode_blob(&key, blob_type, &blob.id, &blob.bytes).unwrap(), data);
        }

        #[test]
        fn any_changed_byte_is_detected(data in proptest::collection::vec(any::<u8>(), 1..2_000), position in any::<prop::sample::Index>(), flip in 1u8..) {
            let key = key();
            let blob = encode_blob(&key, BlobType::Data, &data).unwrap();
            let mut tampered = blob.bytes.clone();
            let at = position.index(tampered.len());
            tampered[at] ^= flip;
            prop_assert!(decode_blob(&key, BlobType::Data, &blob.id, &tampered).is_err());
        }
    }

    #[test]
    fn compressible_data_shrinks_and_random_data_is_stored_raw() {
        let key = key();
        let text = vec![b'a'; 100_000];
        assert!(
            encode_blob(&key, BlobType::Data, &text)
                .unwrap()
                .bytes
                .len()
                < 1_000
        );
        let noise: Vec<u8> = (0..4096u32)
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
            .collect();
        let blob = encode_blob(&key, BlobType::Data, &noise).unwrap();
        assert!(blob.bytes.len() <= noise.len() + 1 + crate::crypto::SEAL_OVERHEAD);
    }

    #[test]
    fn a_blob_cannot_pass_for_another_id_or_type() {
        let key = key();
        let first = encode_blob(&key, BlobType::Data, b"first").unwrap();
        let second = encode_blob(&key, BlobType::Data, b"second").unwrap();
        assert!(decode_blob(&key, BlobType::Data, &second.id, &first.bytes).is_err());
        assert!(decode_blob(&key, BlobType::Tree, &first.id, &first.bytes).is_err());
        let other_key = MasterKey::from_bytes(&[8; crate::crypto::MASTER_KEY_LEN]);
        assert!(decode_blob(&other_key, BlobType::Data, &first.id, &first.bytes).is_err());
    }

    #[test]
    fn same_content_same_id() {
        let key = key();
        let first = encode_blob(&key, BlobType::Data, b"dedup me").unwrap();
        let second = encode_blob(&key, BlobType::Data, b"dedup me").unwrap();
        assert_eq!(first.id, second.id);
        assert_ne!(first.bytes, second.bytes);
    }
}
