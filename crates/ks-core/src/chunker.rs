//! Troceado por contenido con FastCDC (versión 2020) y tabla gear sembrada con la clave.

use std::io::Read;

use fastcdc::v2020::{self, Normalization, StreamCDC};
use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};

/// Tamaños de los trozos, guardados en `config` del repositorio: cambiarlos cambia todos los
/// cortes y rompe la deduplicación con lo ya guardado.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkerParams {
    pub min_size: u32,
    pub avg_size: u32,
    pub max_size: u32,
}

impl Default for ChunkerParams {
    fn default() -> Self {
        Self {
            min_size: 256 * 1024,
            avg_size: 1024 * 1024,
            max_size: 8 * 1024 * 1024,
        }
    }
}

impl ChunkerParams {
    /// fastcdc solo comprueba sus límites con `debug_assert`, así que se validan aquí: unos
    /// parámetros fuera de rango en un `config` no pueden dar cortes distintos según cómo se
    /// compiló el programa.
    pub fn validate(&self) -> Result<()> {
        let (min, avg, max) = (
            self.min_size as usize,
            self.avg_size as usize,
            self.max_size as usize,
        );
        let in_range = (v2020::MINIMUM_MIN..=v2020::MINIMUM_MAX).contains(&min)
            && (v2020::AVERAGE_MIN..=v2020::AVERAGE_MAX).contains(&avg)
            && (v2020::MAXIMUM_MIN..=v2020::MAXIMUM_MAX).contains(&max)
            && min <= avg
            && avg <= max
            && [min, avg, max].iter().all(|size| size % 2 == 0);
        if in_range {
            Ok(())
        } else {
            Err(Error::malformed(
                "chunker parameters",
                format!("{self:?} are out of range"),
            ))
        }
    }

    /// Trocea un flujo de bytes. `object` nombra lo que se lee (normalmente la ruta) para los
    /// errores de E/S.
    pub fn chunks<R: Read>(
        &self,
        reader: R,
        seed: u64,
        object: impl Into<String>,
    ) -> Result<Chunks<R>> {
        self.validate()?;
        Ok(Chunks {
            inner: StreamCDC::with_level_and_seed(
                reader,
                self.min_size as usize,
                self.avg_size as usize,
                self.max_size as usize,
                Normalization::Level1,
                seed,
            ),
            object: object.into(),
        })
    }
}

/// Iterador de trozos en claro de un flujo.
pub struct Chunks<R: Read> {
    inner: StreamCDC<R>,
    object: String,
}

impl<R: Read> Iterator for Chunks<R> {
    type Item = Result<Vec<u8>>;

    fn next(&mut self) -> Option<Self::Item> {
        let chunk = self.inner.next()?;
        Some(chunk.map(|chunk| chunk.data).map_err(|error| Error::Read {
            object: self.object.clone(),
            source: match error {
                v2020::Error::IoError(source) => source,
                other => std::io::Error::other(other.to_string()),
            },
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Tamaños pequeños para que los tests corten mucho con poco dato.
    const SMALL: ChunkerParams = ChunkerParams {
        min_size: 1024,
        avg_size: 4096,
        max_size: 16384,
    };

    fn generated(len: usize, seed: u64) -> Vec<u8> {
        let mut state = seed | 1;
        (0..len)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state as u8
            })
            .collect()
    }

    fn cut(params: &ChunkerParams, data: &[u8], seed: u64) -> Vec<Vec<u8>> {
        params
            .chunks(data, seed, "test data")
            .unwrap()
            .collect::<Result<_>>()
            .unwrap()
    }

    #[test]
    fn chunks_concatenate_back_to_the_input() {
        let data = generated(200_000, 7);
        let chunks = cut(&SMALL, &data, 42);
        assert!(chunks.len() > 10);
        assert!(
            chunks
                .iter()
                .all(|chunk| chunk.len() <= SMALL.max_size as usize)
        );
        assert_eq!(chunks.concat(), data);
    }

    #[test]
    fn an_insertion_only_changes_nearby_chunks() {
        let data = generated(400_000, 9);
        let mut edited = data[..200_000].to_vec();
        edited.extend_from_slice(b"a few inserted bytes");
        edited.extend_from_slice(&data[200_000..]);
        let before = cut(&SMALL, &data, 1);
        let after = cut(&SMALL, &edited, 1);
        let shared = after.iter().filter(|chunk| before.contains(chunk)).count();
        assert!(
            shared + 3 >= before.len(),
            "only {shared} of {} chunks survived",
            before.len()
        );
    }

    #[test]
    fn the_seed_changes_the_cut_points() {
        let data = generated(200_000, 3);
        assert_ne!(cut(&SMALL, &data, 1), cut(&SMALL, &data, 2));
    }

    #[test]
    fn empty_input_gives_no_chunks() {
        assert!(cut(&SMALL, &[], 1).is_empty());
    }

    #[test]
    fn rejects_out_of_range_parameters() {
        assert!(ChunkerParams::default().validate().is_ok());
        for bad in [
            ChunkerParams {
                min_size: 8,
                ..SMALL
            },
            ChunkerParams {
                avg_size: 513,
                ..SMALL
            },
            ChunkerParams {
                min_size: 8192,
                avg_size: 4096,
                ..SMALL
            },
            ChunkerParams {
                max_size: 64 * 1024 * 1024,
                ..SMALL
            },
        ] {
            assert!(bad.validate().is_err(), "{bad:?}");
        }
    }
}
