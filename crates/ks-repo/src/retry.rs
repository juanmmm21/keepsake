//! Reintentos con espera para los almacenes remotos.
//!
//! Solo se repite lo que el almacén marca como pasajero (`BackendError::Unavailable`). Lo demás
//! (`NotFound`, `AlreadyExists`, `OutOfRange`, permisos, bucket inexistente) sale al momento.
//!
//! El caso delicado es `put`: si la respuesta se pierde después de que el servidor guardara el
//! objeto, el reintento choca con él y da `AlreadyExists`. Solo se da por hecho si lo que hay es
//! idéntico, byte a byte, a lo que se quería subir; si no, el choque es de verdad y se devuelve.

use std::ops::Range;
use std::sync::Arc;
use std::time::Duration;

use crate::backend::{Backend, BackendError, BackendResult};
use crate::layout::{ObjectKind, ObjectRef};

/// Lo que se le cuenta a quien quiera enterarse antes de cada espera.
#[derive(Debug)]
pub struct RetryEvent<'a> {
    pub error: &'a BackendError,
    /// Intento que acaba de fallar, empezando por 1.
    pub attempt: u32,
    /// Intentos en total, contando el primero.
    pub attempts: u32,
    pub delay: Duration,
}

pub type RetryNotifier = Arc<dyn Fn(&RetryEvent<'_>) + Send + Sync>;

#[derive(Clone)]
pub struct RetryPolicy {
    /// Reintentos después del primer intento; 0 desactiva los reintentos.
    pub retries: u32,
    /// Espera antes del primer reintento; se dobla en cada uno.
    pub initial_delay: Duration,
    pub max_delay: Duration,
    pub notify: Option<RetryNotifier>,
}

impl std::fmt::Debug for RetryPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RetryPolicy")
            .field("retries", &self.retries)
            .field("initial_delay", &self.initial_delay)
            .field("max_delay", &self.max_delay)
            .finish_non_exhaustive()
    }
}

impl Default for RetryPolicy {
    /// Unos 30 s en total (1, 2, 4, 8 y 16 s): basta para un corte de wifi o un servidor que se
    /// reinicia, y una copia programada no se queda colgada horas por un servidor que no vuelve.
    fn default() -> Self {
        Self {
            retries: 5,
            initial_delay: Duration::from_secs(1),
            max_delay: Duration::from_secs(30),
            notify: None,
        }
    }
}

impl RetryPolicy {
    /// Espera antes del reintento que sigue al intento `attempt` (desde 1): exponencial con tope y
    /// un azar de ±25 % para que varios hilos (o equipos) no vuelvan a la vez.
    pub fn delay(&self, attempt: u32) -> Duration {
        let doubled = self.initial_delay.saturating_mul(
            1u32.checked_shl(attempt.saturating_sub(1))
                .unwrap_or(u32::MAX),
        );
        let capped = doubled.min(self.max_delay);
        capped.mul_f64(0.75 + 0.5 * random_unit())
    }

    /// Ejecuta `operation` hasta que salga bien, falle por algo que no sea pasajero o se acaben
    /// los reintentos; en ese caso devuelve el último error. `operation` recibe el número de
    /// intento, desde 1.
    pub fn run<T>(&self, mut operation: impl FnMut(u32) -> BackendResult<T>) -> BackendResult<T> {
        let attempts = self.retries.saturating_add(1);
        let mut attempt = 1;
        loop {
            match operation(attempt) {
                Err(error) if error.is_transient() && attempt < attempts => {
                    let delay = self.delay(attempt);
                    if let Some(notify) = &self.notify {
                        notify(&RetryEvent {
                            error: &error,
                            attempt,
                            attempts,
                            delay,
                        });
                    }
                    std::thread::sleep(delay);
                    attempt += 1;
                }
                result => return result,
            }
        }
    }
}

/// Un número en [0, 1). Si el sistema no da azar se usa el punto medio: la espera sigue siendo
/// válida, solo pierde el reparto.
fn random_unit() -> f64 {
    let mut bytes = [0u8; 4];
    match getrandom::fill(&mut bytes) {
        Ok(()) => f64::from(u32::from_le_bytes(bytes)) / (f64::from(u32::MAX) + 1.0),
        Err(_) => 0.5,
    }
}

/// Un almacén que repite las operaciones que fallan por algo pasajero.
#[derive(Debug)]
pub struct RetryingBackend<B> {
    inner: B,
    policy: RetryPolicy,
}

impl<B: Backend> RetryingBackend<B> {
    pub fn new(inner: B, policy: RetryPolicy) -> Self {
        Self { inner, policy }
    }

    pub fn inner(&self) -> &B {
        &self.inner
    }

    /// Tras un `put` que falló sin saber si llegó a entrar, un `AlreadyExists` solo vale como
    /// éxito si el objeto guardado es exactamente el que se subía.
    fn already_stored(&self, object: &ObjectRef, bytes: &[u8]) -> BackendResult<bool> {
        if self.policy.run(|_| self.inner.size(object))? != bytes.len() as u64 {
            return Ok(false);
        }
        Ok(self.policy.run(|_| self.inner.get(object, None))? == bytes)
    }
}

impl<B: Backend> Backend for RetryingBackend<B> {
    fn location(&self) -> String {
        self.inner.location()
    }

    fn list(&self, kind: ObjectKind) -> BackendResult<Vec<ObjectRef>> {
        self.policy.run(|_| self.inner.list(kind))
    }

    fn size(&self, object: &ObjectRef) -> BackendResult<u64> {
        self.policy.run(|_| self.inner.size(object))
    }

    fn get(&self, object: &ObjectRef, range: Option<Range<u64>>) -> BackendResult<Vec<u8>> {
        self.policy.run(|_| self.inner.get(object, range.clone()))
    }

    fn put(&self, object: &ObjectRef, bytes: &[u8]) -> BackendResult<()> {
        match self
            .policy
            .run(|attempt| match self.inner.put(object, bytes) {
                Err(BackendError::AlreadyExists { .. }) if attempt > 1 => Ok(false),
                other => other.map(|()| true),
            })? {
            true => Ok(()),
            false if self.already_stored(object, bytes)? => Ok(()),
            false => Err(BackendError::AlreadyExists { object: *object }),
        }
    }

    fn delete(&self, object: &ObjectRef) -> BackendResult<()> {
        // Igual que en `put`: si el primer borrado entró pero se perdió la respuesta, el
        // reintento ya no lo encuentra, y eso es justo lo que se pedía.
        self.policy.run(|attempt| match self.inner.delete(object) {
            Err(BackendError::NotFound { .. }) if attempt > 1 => Ok(()),
            other => other,
        })
    }

    fn exists(&self, object: &ObjectRef) -> BackendResult<bool> {
        self.policy.run(|_| self.inner.exists(object))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicU32, Ordering};

    use ks_core::ObjectId;

    use super::*;
    use crate::memory::MemoryBackend;

    fn unavailable() -> BackendError {
        BackendError::Unavailable {
            location: "flaky".to_owned(),
            source: std::io::Error::other("connection reset"),
        }
    }

    /// Falla las `failures` primeras llamadas. Con `lose_reply`, el fallo llega después de hacer
    /// la operación de verdad, como una respuesta que se pierde por el camino.
    struct Flaky {
        inner: MemoryBackend,
        failures: AtomicU32,
        lose_reply: bool,
        calls: AtomicU32,
        gate: Mutex<()>,
    }

    impl Flaky {
        fn new(failures: u32, lose_reply: bool) -> Self {
            Self {
                inner: MemoryBackend::new(),
                failures: AtomicU32::new(failures),
                lose_reply,
                calls: AtomicU32::new(0),
                gate: Mutex::new(()),
            }
        }

        fn call<T>(&self, operation: impl FnOnce() -> BackendResult<T>) -> BackendResult<T> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            // `fetch_update` está obsoleto en las versiones nuevas y su sustituto no existe en la
            // mínima que se admite: con un cerrojo vale para todas.
            let fail = {
                let _one_at_a_time = self.gate.lock().unwrap();
                let left = self.failures.load(Ordering::SeqCst);
                self.failures
                    .store(left.saturating_sub(1), Ordering::SeqCst);
                left > 0
            };
            if !fail {
                return operation();
            }
            if self.lose_reply {
                let _ = operation();
            }
            Err(unavailable())
        }
    }

    impl Backend for Flaky {
        fn location(&self) -> String {
            "flaky".to_owned()
        }
        fn list(&self, kind: ObjectKind) -> BackendResult<Vec<ObjectRef>> {
            self.call(|| self.inner.list(kind))
        }
        fn size(&self, object: &ObjectRef) -> BackendResult<u64> {
            self.call(|| self.inner.size(object))
        }
        fn get(&self, object: &ObjectRef, range: Option<Range<u64>>) -> BackendResult<Vec<u8>> {
            self.call(|| self.inner.get(object, range))
        }
        fn put(&self, object: &ObjectRef, bytes: &[u8]) -> BackendResult<()> {
            self.call(|| self.inner.put(object, bytes))
        }
        fn delete(&self, object: &ObjectRef) -> BackendResult<()> {
            self.call(|| self.inner.delete(object))
        }
    }

    fn instant(retries: u32) -> RetryPolicy {
        RetryPolicy {
            retries,
            initial_delay: Duration::ZERO,
            max_delay: Duration::ZERO,
            notify: None,
        }
    }

    fn object() -> ObjectRef {
        ObjectRef::Pack(ObjectId::of_stored(b"pack"))
    }

    #[test]
    fn satisfies_the_backend_contract_with_a_flaky_store() {
        crate::backend::contract::run(&RetryingBackend::new(Flaky::new(3, true), instant(3)));
    }

    #[test]
    fn transient_failures_are_retried_until_they_pass() {
        let backend = RetryingBackend::new(Flaky::new(2, false), instant(2));
        backend.put(&object(), b"bytes").unwrap();
        assert_eq!(backend.get(&object(), None).unwrap(), b"bytes");
        assert_eq!(backend.inner.calls.load(Ordering::SeqCst), 4);
    }

    #[test]
    fn gives_up_with_the_last_error_when_retries_run_out() {
        let backend = RetryingBackend::new(Flaky::new(3, false), instant(2));
        assert!(matches!(
            backend.size(&object()),
            Err(BackendError::Unavailable { .. })
        ));
        assert_eq!(backend.inner.calls.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn permanent_errors_are_not_retried() {
        let backend = RetryingBackend::new(Flaky::new(0, false), instant(5));
        assert!(matches!(
            backend.get(&object(), None),
            Err(BackendError::NotFound { .. })
        ));
        backend.put(&object(), b"first").unwrap();
        assert!(matches!(
            backend.put(&object(), b"first"),
            Err(BackendError::AlreadyExists { .. })
        ));
        assert_eq!(backend.inner.calls.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn a_put_whose_reply_was_lost_counts_as_done_only_if_the_bytes_match() {
        let backend = RetryingBackend::new(Flaky::new(1, true), instant(3));
        backend.put(&object(), b"payload").unwrap();
        assert_eq!(backend.get(&object(), None).unwrap(), b"payload");

        // Otro proceso subió algo distinto con ese nombre justo antes: no se da por bueno.
        let raced = RetryingBackend::new(Flaky::new(1, false), instant(3));
        raced.inner.inner.put(&object(), b"someone else").unwrap();
        assert!(matches!(
            raced.put(&object(), b"payload"),
            Err(BackendError::AlreadyExists { .. })
        ));
        let same_size = RetryingBackend::new(Flaky::new(1, false), instant(3));
        same_size.inner.inner.put(&object(), b"PAYLOAD").unwrap();
        assert!(matches!(
            same_size.put(&object(), b"payload"),
            Err(BackendError::AlreadyExists { .. })
        ));
    }

    #[test]
    fn a_delete_whose_reply_was_lost_counts_as_done() {
        let backend = RetryingBackend::new(Flaky::new(0, true), instant(3));
        backend.put(&object(), b"x").unwrap();
        backend.inner.failures.store(1, Ordering::SeqCst);
        backend.delete(&object()).unwrap();
        assert!(!backend.inner.inner.exists(&object()).unwrap());
    }

    #[test]
    fn the_delay_doubles_up_to_the_cap_with_some_jitter() {
        let policy = RetryPolicy {
            retries: 10,
            initial_delay: Duration::from_secs(1),
            max_delay: Duration::from_secs(30),
            notify: None,
        };
        for (attempt, base) in [
            (1, 1.0),
            (2, 2.0),
            (3, 4.0),
            (5, 16.0),
            (6, 30.0),
            (40, 30.0),
        ] {
            let delay = policy.delay(attempt).as_secs_f64();
            assert!(
                (base * 0.75..base * 1.25).contains(&delay),
                "attempt {attempt}: {delay}"
            );
        }
    }

    #[test]
    fn every_wait_is_announced() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = seen.clone();
        let policy = RetryPolicy {
            notify: Some(Arc::new(move |event: &RetryEvent<'_>| {
                log.lock().unwrap().push((event.attempt, event.attempts));
            })),
            ..instant(4)
        };
        let backend = RetryingBackend::new(Flaky::new(2, false), policy);
        backend.list(ObjectKind::Pack).unwrap();
        assert_eq!(*seen.lock().unwrap(), vec![(1, 5), (2, 5)]);
    }
}
