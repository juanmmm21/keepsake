//! Límite de ancho de banda, común a todos los almacenes.
//!
//! Se mide por objeto: tras mover N bytes, la operación no vuelve hasta que, al ritmo pedido,
//! habría dado tiempo a moverlos. Con paquetes de ~16 MiB el ritmo va a ráfagas, pero la media
//! cumple el límite y no hace falta meterse en cómo sube los bytes cada almacén. El reloj es
//! común a todos los hilos: varias subidas a la vez se reparten el mismo límite.

use std::ops::Range;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use crate::backend::{Backend, BackendResult};
use crate::layout::{ObjectKind, ObjectRef};

/// Un ritmo en bytes por segundo, con su propio reloj.
#[derive(Debug)]
pub struct Rate {
    bytes_per_second: u64,
    /// Hasta cuándo está «pagado» lo ya movido.
    busy_until: Mutex<Option<Instant>>,
}

impl Rate {
    /// `None` si `bytes_per_second` es 0 (sin límite).
    pub fn new(bytes_per_second: u64) -> Option<Self> {
        (bytes_per_second > 0).then(|| Self {
            bytes_per_second,
            busy_until: Mutex::new(None),
        })
    }

    pub fn bytes_per_second(&self) -> u64 {
        self.bytes_per_second
    }

    /// Apunta `bytes` movidos desde `started` y dice cuánto hay que esperar para no pasarse.
    fn charge(&self, bytes: u64, started: Instant, now: Instant) -> Duration {
        let cost = Duration::from_secs_f64(bytes as f64 / self.bytes_per_second as f64);
        let mut busy_until = self
            .busy_until
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        // Un rato sin mover nada no se acumula como crédito para después.
        let from = busy_until.map_or(started, |busy| busy.max(started));
        let until = from + cost;
        *busy_until = Some(until);
        until.saturating_duration_since(now)
    }

    fn pace(&self, bytes: u64, started: Instant) {
        let wait = self.charge(bytes, started, Instant::now());
        if !wait.is_zero() {
            std::thread::sleep(wait);
        }
    }
}

/// Un almacén con subidas y bajadas limitadas. Lo que no mueve datos (listar, tamaños, borrar)
/// no cuenta.
#[derive(Debug)]
pub struct ThrottledBackend<B> {
    inner: B,
    upload: Option<Rate>,
    download: Option<Rate>,
}

impl<B: Backend> ThrottledBackend<B> {
    pub fn new(inner: B, upload: Option<Rate>, download: Option<Rate>) -> Self {
        Self {
            inner,
            upload,
            download,
        }
    }
}

impl<B: Backend> Backend for ThrottledBackend<B> {
    fn location(&self) -> String {
        self.inner.location()
    }

    fn list(&self, kind: ObjectKind) -> BackendResult<Vec<ObjectRef>> {
        self.inner.list(kind)
    }

    fn size(&self, object: &ObjectRef) -> BackendResult<u64> {
        self.inner.size(object)
    }

    fn get(&self, object: &ObjectRef, range: Option<Range<u64>>) -> BackendResult<Vec<u8>> {
        let started = Instant::now();
        let bytes = self.inner.get(object, range)?;
        if let Some(rate) = &self.download {
            rate.pace(bytes.len() as u64, started);
        }
        Ok(bytes)
    }

    fn put(&self, object: &ObjectRef, bytes: &[u8]) -> BackendResult<()> {
        let started = Instant::now();
        let result = self.inner.put(object, bytes);
        // Una subida fallida también ha gastado línea (y la va a gastar otra vez al reintentar);
        // un `AlreadyExists` puede no haber mandado nada, pero es raro y pecar de lento no daña.
        if let Some(rate) = &self.upload {
            rate.pace(bytes.len() as u64, started);
        }
        result
    }

    fn delete(&self, object: &ObjectRef) -> BackendResult<()> {
        self.inner.delete(object)
    }

    fn exists(&self, object: &ObjectRef) -> BackendResult<bool> {
        self.inner.exists(object)
    }
}

#[cfg(test)]
mod tests {
    use ks_core::ObjectId;

    use super::*;
    use crate::memory::MemoryBackend;

    #[test]
    fn zero_means_no_limit() {
        assert!(Rate::new(0).is_none());
    }

    #[test]
    fn the_wait_covers_what_the_bytes_cost_at_the_rate() {
        let rate = Rate::new(1000).unwrap();
        let start = Instant::now();
        // 500 bytes a 1000 B/s cuestan 0,5 s; si la operación tardó 0,2 s, faltan 0,3 s.
        let wait = rate.charge(500, start, start + Duration::from_millis(200));
        assert_eq!(wait, Duration::from_millis(300));
        // Lo siguiente empieza a contar cuando acaba lo anterior, aunque empezara antes.
        let wait = rate.charge(1000, start, start + Duration::from_millis(500));
        assert_eq!(wait, Duration::from_millis(1000));
        // Tras un rato parado no hay crédito acumulado.
        let later = start + Duration::from_secs(10);
        assert_eq!(rate.charge(100, later, later), Duration::from_millis(100));
    }

    #[test]
    fn uploads_and_downloads_keep_to_their_rate() {
        let backend =
            ThrottledBackend::new(MemoryBackend::new(), Rate::new(100_000), Rate::new(200_000));
        let started = Instant::now();
        for n in 0..4u8 {
            let object = ObjectRef::Pack(ObjectId::of_stored(&[n]));
            backend.put(&object, &[n; 10_000]).unwrap();
            backend.get(&object, None).unwrap();
        }
        // 40 kB a 100 kB/s (0,4 s) más 40 kB a 200 kB/s (0,2 s).
        let elapsed = started.elapsed();
        assert!(
            elapsed >= Duration::from_millis(590),
            "{elapsed:?} is faster than the limit"
        );
        assert!(elapsed < Duration::from_secs(3), "{elapsed:?}");
    }

    #[test]
    fn satisfies_the_backend_contract() {
        crate::backend::contract::run(&ThrottledBackend::new(
            MemoryBackend::new(),
            Rate::new(1 << 30),
            Rate::new(1 << 30),
        ));
    }
}
