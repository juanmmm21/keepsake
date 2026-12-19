//! Paquetes: trozos cifrados uno tras otro, la cabecera cifrada al final y, en los últimos
//! 4 bytes, la longitud de esa cabecera (ADR 0001). Con eso basta leer la cola del paquete para
//! saber qué tiene, y un rango para sacar un solo trozo.

use std::ops::Range;

use serde::{Deserialize, Serialize};

use crate::blob::{BlobType, EncodedBlob};
use crate::crypto::{MasterKey, SEAL_OVERHEAD};
use crate::encoding;
use crate::error::{Error, Result};
use crate::id::ObjectId;

/// Tamaño al que se cierra un paquete: pocas peticiones a S3 sin bajar 100 MB para un trozo.
pub const PACK_TARGET_SIZE: usize = 16 * 1024 * 1024;
/// Bytes finales con la longitud de la cabecera, en little endian.
pub const TRAILER_LEN: usize = 4;
const HEADER_DOMAIN: &[u8] = b"keepsake/pack-header";

/// Dónde está un trozo dentro de su paquete.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackEntry {
    pub blob_type: BlobType,
    pub id: ObjectId,
    pub offset: u32,
    pub length: u32,
}

impl PackEntry {
    pub fn range(&self) -> Range<u64> {
        u64::from(self.offset)..u64::from(self.offset) + u64::from(self.length)
    }
}

/// Acumula trozos de un mismo tipo hasta cerrar un paquete.
#[derive(Debug)]
pub struct PackWriter {
    blob_type: BlobType,
    data: Vec<u8>,
    entries: Vec<PackEntry>,
}

/// Un paquete cerrado: sus bytes, el id que los nombra y lo que hay dentro, para el índice.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FinishedPack {
    pub id: ObjectId,
    pub bytes: Vec<u8>,
    pub entries: Vec<PackEntry>,
}

impl PackWriter {
    pub fn new(blob_type: BlobType) -> Self {
        Self {
            blob_type,
            data: Vec::new(),
            entries: Vec::new(),
        }
    }

    pub fn blob_type(&self) -> BlobType {
        self.blob_type
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn blob_count(&self) -> usize {
        self.entries.len()
    }

    pub fn size(&self) -> usize {
        self.data.len()
    }

    pub fn is_full(&self) -> bool {
        self.data.len() >= PACK_TARGET_SIZE
    }

    pub fn add(&mut self, blob: EncodedBlob) -> Result<()> {
        let object = || {
            format!(
                "pack being written ({} blob {})",
                blob.blob_type.as_str(),
                blob.id
            )
        };
        if blob.blob_type != self.blob_type {
            return Err(Error::encode(
                object(),
                format!(
                    "a {} pack only takes {} blobs",
                    self.blob_type.as_str(),
                    self.blob_type.as_str()
                ),
            ));
        }
        let too_big = || Error::encode(object(), "pack exceeds 4 GiB");
        let offset = u32::try_from(self.data.len()).map_err(|_| too_big())?;
        let length = u32::try_from(blob.bytes.len()).map_err(|_| too_big())?;
        offset.checked_add(length).ok_or_else(too_big)?;
        self.entries.push(PackEntry {
            blob_type: blob.blob_type,
            id: blob.id,
            offset,
            length,
        });
        self.data.extend_from_slice(&blob.bytes);
        Ok(())
    }

    pub fn finish(self, key: &MasterKey) -> Result<FinishedPack> {
        let plain = encoding::to_cbor(&self.entries, "pack header")?;
        let header = key.seal(HEADER_DOMAIN, &plain)?;
        let header_len = u32::try_from(header.len())
            .map_err(|_| Error::encode("pack header", "header exceeds 4 GiB"))?;
        let mut bytes = self.data;
        bytes.extend_from_slice(&header);
        bytes.extend_from_slice(&header_len.to_le_bytes());
        Ok(FinishedPack {
            id: ObjectId::of_stored(&bytes),
            bytes,
            entries: self.entries,
        })
    }
}

fn pack_object(pack_id: &ObjectId) -> String {
    format!("pack {pack_id}")
}

/// Longitud de la cabecera leída de los últimos [`TRAILER_LEN`] bytes de un paquete de
/// `pack_len` bytes. Con ella se pide el rango de la cabecera sin bajar el paquete entero.
pub fn header_length(pack_id: &ObjectId, pack_len: u64, trailer: &[u8]) -> Result<u32> {
    let trailer: [u8; TRAILER_LEN] = trailer
        .try_into()
        .map_err(|_| Error::malformed(pack_object(pack_id), "trailer is not 4 bytes"))?;
    let header_len = u32::from_le_bytes(trailer);
    let fits = u64::from(header_len) + TRAILER_LEN as u64 <= pack_len;
    if !fits || (header_len as usize) < SEAL_OVERHEAD {
        return Err(Error::malformed(
            pack_object(pack_id),
            format!("header length {header_len} does not fit in {pack_len} bytes"),
        ));
    }
    Ok(header_len)
}

/// Descifra la cabecera y comprueba que los trozos que anuncia ocupan, sin huecos ni solapes,
/// exactamente la zona de datos del paquete.
pub fn decode_header(
    key: &MasterKey,
    pack_id: &ObjectId,
    pack_len: u64,
    sealed_header: &[u8],
) -> Result<Vec<PackEntry>> {
    let object = pack_object(pack_id);
    let plain = key.open(HEADER_DOMAIN, sealed_header, &|| {
        format!("header of {object}")
    })?;
    let entries: Vec<PackEntry> = encoding::from_cbor(&plain, &object)?;
    let data_len = pack_len
        .checked_sub(sealed_header.len() as u64 + TRAILER_LEN as u64)
        .ok_or_else(|| Error::malformed(&object, "header longer than the pack"))?;
    let mut expected_offset = 0u64;
    for entry in &entries {
        if u64::from(entry.offset) != expected_offset {
            return Err(Error::malformed(
                &object,
                format!("blob {} is not where the header says", entry.id),
            ));
        }
        expected_offset = entry.range().end;
    }
    if expected_offset != data_len {
        return Err(Error::malformed(
            &object,
            "blobs do not fill the data section",
        ));
    }
    Ok(entries)
}

/// Lee la cabecera de un paquete entero, comprobando antes que sus bytes dan su id.
pub fn read_header(key: &MasterKey, pack_id: &ObjectId, bytes: &[u8]) -> Result<Vec<PackEntry>> {
    let object = pack_object(pack_id);
    encoding::verify_stored(pack_id, bytes, &object)?;
    let pack_len = bytes.len() as u64;
    let trailer_start = bytes
        .len()
        .checked_sub(TRAILER_LEN)
        .ok_or_else(|| Error::malformed(&object, "shorter than its trailer"))?;
    let header_len = header_length(pack_id, pack_len, &bytes[trailer_start..])? as usize;
    let header_start = trailer_start - header_len;
    decode_header(key, pack_id, pack_len, &bytes[header_start..trailer_start])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blob::{decode_blob, encode_blob};

    fn key() -> MasterKey {
        MasterKey::from_bytes(&[3; crate::crypto::MASTER_KEY_LEN])
    }

    fn build(contents: &[&[u8]]) -> FinishedPack {
        let key = key();
        let mut writer = PackWriter::new(BlobType::Data);
        for content in contents {
            writer
                .add(encode_blob(&key, BlobType::Data, content).unwrap())
                .unwrap();
        }
        writer.finish(&key).unwrap()
    }

    #[test]
    fn header_and_range_reads_round_trip() {
        let key = key();
        let contents: [&[u8]; 3] = [b"first blob", b"", &[9u8; 5000]];
        let pack = build(&contents);
        let entries = read_header(&key, &pack.id, &pack.bytes).unwrap();
        assert_eq!(entries, pack.entries);
        for (entry, content) in entries.iter().zip(contents) {
            let range = entry.range();
            let slice = &pack.bytes[range.start as usize..range.end as usize];
            assert_eq!(
                decode_blob(&key, entry.blob_type, &entry.id, slice).unwrap(),
                content
            );
        }
    }

    #[test]
    fn header_can_be_read_from_the_tail_only() {
        let key = key();
        let pack = build(&[b"a", b"b"]);
        let len = pack.bytes.len();
        let header_len =
            header_length(&pack.id, len as u64, &pack.bytes[len - TRAILER_LEN..]).unwrap() as usize;
        let header = &pack.bytes[len - TRAILER_LEN - header_len..len - TRAILER_LEN];
        assert_eq!(
            decode_header(&key, &pack.id, len as u64, header).unwrap(),
            pack.entries
        );
    }

    #[test]
    fn any_changed_or_missing_byte_is_detected() {
        let key = key();
        let pack = build(&[b"one", b"two"]);
        for position in 0..pack.bytes.len() {
            let mut tampered = pack.bytes.clone();
            tampered[position] ^= 0x01;
            assert!(read_header(&key, &pack.id, &tampered).is_err());
        }
        assert!(read_header(&key, &pack.id, &pack.bytes[..pack.bytes.len() - 1]).is_err());
        assert!(read_header(&key, &pack.id, &[]).is_err());
    }

    #[test]
    fn rejects_absurd_trailers() {
        let id = ObjectId::of_stored(b"x");
        assert!(header_length(&id, 10, &u32::MAX.to_le_bytes()).is_err());
        assert!(header_length(&id, 100, &1u32.to_le_bytes()).is_err());
        assert!(header_length(&id, 100, &[0, 0]).is_err());
    }

    #[test]
    fn a_pack_holds_a_single_blob_type() {
        let key = key();
        let mut writer = PackWriter::new(BlobType::Tree);
        assert!(
            writer
                .add(encode_blob(&key, BlobType::Data, b"x").unwrap())
                .is_err()
        );
        assert!(writer.is_empty());
        writer
            .add(encode_blob(&key, BlobType::Tree, b"x").unwrap())
            .unwrap();
        assert_eq!(writer.blob_count(), 1);
        assert!(!writer.is_full());
    }

    #[test]
    fn empty_pack_is_still_valid() {
        let key = key();
        let pack = PackWriter::new(BlobType::Data).finish(&key).unwrap();
        assert!(read_header(&key, &pack.id, &pack.bytes).unwrap().is_empty());
    }
}
