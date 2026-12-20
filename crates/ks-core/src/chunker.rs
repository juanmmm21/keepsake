//! Troceado por contenido con FastCDC (versión 2020) y tabla gear sembrada con la clave.

use std::io::Read;

use fastcdc::v2020::{self, FastCDC, Normalization, StreamCDC};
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
    ///
    /// Es el troceador de flujo de fastcdc tal cual: la copia usa
    /// [`ChunkerParams::for_each_chunk`], y este queda como referencia de los cortes del
    /// formato, contra la que se prueba que aquel corta igual.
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

    /// Trocea un flujo con los mismos cortes que [`ChunkerParams::chunks`], pero leyendo por
    /// ventanas en `buffer` y pasando cada trozo a `each` como préstamo, sin copiarlo.
    ///
    /// `buffer` se reutiliza de un flujo a otro: solo crece hasta lo que hace falta (un fichero
    /// pequeño no reserva el máximo) y como mucho a dos trozos máximos. Con `chunks`, cada flujo
    /// reserva un búfer del tamaño máximo y mueve lo que queda en él tras cada trozo; con miles
    /// de ficheros pequeños y varios hilos, eso pesa más que cifrar.
    ///
    /// Los cortes son los mismos porque FastCDC nunca mira más allá de `max_size` bytes desde el
    /// principio del trozo: basta con tener siempre al menos eso delante, o el final del flujo.
    pub fn for_each_chunk<R: Read, E>(
        &self,
        mut reader: R,
        seed: u64,
        object: &str,
        buffer: &mut Vec<u8>,
        mut each: impl FnMut(&[u8]) -> std::result::Result<(), E>,
    ) -> std::result::Result<u64, ChunkError<E>> {
        self.validate().map_err(ChunkError::Params)?;
        let (min, avg, max) = (
            self.min_size as usize,
            self.avg_size as usize,
            self.max_size as usize,
        );
        let window = 2 * max;
        buffer.clear();
        let mut start = 0;
        let mut eof = false;
        let mut total = 0u64;
        loop {
            if !eof && buffer.len() - start < max {
                buffer.drain(..start);
                start = 0;
                let want = (window - buffer.len()) as u64;
                let read = (&mut reader)
                    .take(want)
                    .read_to_end(buffer)
                    .map_err(|source| {
                        ChunkError::Read(Error::Read {
                            object: object.to_owned(),
                            source,
                        })
                    })?;
                eof = (read as u64) < want;
            }
            let available = &buffer[start..];
            if available.is_empty() {
                return Ok(total);
            }
            let chunker =
                FastCDC::with_level_and_seed(available, min, avg, max, Normalization::Level1, seed);
            let mut position = 0;
            while position < available.len() {
                let remaining = available.len() - position;
                if !eof && remaining < max {
                    break;
                }
                let (_, end) = chunker.cut(position, remaining);
                each(&available[position..end]).map_err(ChunkError::Sink)?;
                total += (end - position) as u64;
                position = end;
            }
            start += position;
        }
    }
}

/// Por qué paró [`ChunkerParams::for_each_chunk`].
#[derive(Debug)]
pub enum ChunkError<E> {
    /// Parámetros fuera de rango.
    Params(Error),
    /// Falló la lectura del flujo: lo ya pasado a `each` vale, el resto no se leyó.
    Read(Error),
    /// `each` devolvió un error.
    Sink(E),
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

    /// Un lector que devuelve los bytes de pocos en pocos, para probar las ventanas.
    struct Trickle<'a> {
        data: &'a [u8],
        step: usize,
    }

    impl Read for Trickle<'_> {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            let n = self.step.min(out.len()).min(self.data.len());
            out[..n].copy_from_slice(&self.data[..n]);
            self.data = &self.data[n..];
            Ok(n)
        }
    }

    fn cut_windowed(data: &[u8], seed: u64, step: usize, buffer: &mut Vec<u8>) -> Vec<Vec<u8>> {
        let mut chunks = Vec::new();
        let total = SMALL
            .for_each_chunk(Trickle { data, step }, seed, "test data", buffer, |chunk| {
                chunks.push(chunk.to_vec());
                Ok::<(), ()>(())
            })
            .unwrap();
        assert_eq!(total, data.len() as u64);
        chunks
    }

    proptest::proptest! {
        #[test]
        fn windowed_chunking_cuts_exactly_like_the_stream_chunker(
            len in 0usize..120_000,
            seed in proptest::prelude::any::<u64>(),
            data_seed in proptest::prelude::any::<u64>(),
            step in 1usize..40_000,
        ) {
            let data = generated(len, data_seed);
            // El búfer viene sucio de otro flujo, como entre ficheros de un mismo hilo.
            let mut buffer = generated(5_000, 1);
            proptest::prop_assert_eq!(
                cut_windowed(&data, seed, step, &mut buffer),
                cut(&SMALL, &data, seed)
            );
            proptest::prop_assert!(buffer.capacity() <= 4 * SMALL.max_size as usize);
        }
    }

    #[test]
    fn windowed_chunking_reports_read_errors_and_sink_errors_apart() {
        struct Broken;
        impl Read for Broken {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("bad sector"))
            }
        }
        let mut buffer = Vec::new();
        let read = SMALL.for_each_chunk(Broken, 1, "broken", &mut buffer, |_| Ok::<(), ()>(()));
        assert!(matches!(read, Err(ChunkError::Read(Error::Read { .. }))));
        let data = generated(50_000, 2);
        let sink = SMALL.for_each_chunk(&data[..], 1, "data", &mut buffer, |_| Err("full"));
        assert!(matches!(sink, Err(ChunkError::Sink("full"))));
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
