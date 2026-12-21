//! Muestras al azar, para `check --read-data=N%` y `drill`.

use crate::error::{RepoError, RepoResult};

/// Deja en `items` solo `wanted` de ellos, elegidos al azar (en un orden cualquiera).
///
/// Fisher-Yates parcial: los `wanted` primeros quedan elegidos al azar. El módulo tiene un sesgo
/// de 1 entre 2^64 / total, que para elegir una muestra no importa.
pub(crate) fn keep_random<T>(items: &mut Vec<T>, wanted: usize) -> RepoResult<()> {
    let total = items.len();
    let wanted = wanted.min(total);
    let mut random = vec![0u8; wanted * 8];
    getrandom::fill(&mut random).map_err(|error| RepoError::NoRandomness {
        reason: error.to_string(),
    })?;
    for (i, word) in random.as_chunks::<8>().0.iter().enumerate() {
        let span = (total - i) as u64;
        let pick = i + (u64::from_le_bytes(*word) % span) as usize;
        items.swap(i, pick);
    }
    items.truncate(wanted);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_the_asked_count_without_repeats() {
        let mut items: Vec<u32> = (0..100).collect();
        keep_random(&mut items, 10).unwrap();
        assert_eq!(items.len(), 10);
        let mut sorted = items.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), 10);
        assert!(items.iter().all(|item| *item < 100));
    }

    #[test]
    fn asking_for_more_than_there_is_keeps_everything() {
        let mut items = vec![1, 2, 3];
        keep_random(&mut items, 10).unwrap();
        items.sort_unstable();
        assert_eq!(items, [1, 2, 3]);
        let mut empty: Vec<u8> = Vec::new();
        keep_random(&mut empty, 4).unwrap();
        assert!(empty.is_empty());
    }
}
