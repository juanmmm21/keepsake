//! El runtime de `tokio` de los almacenes remotos (S3 y SFTP).
//!
//! Sus clientes son asíncronos y keepsake es síncrono (ver `backend`): cada llamada bloquea el
//! hilo de la copia que la hace mientras el runtime mueve la red.

use std::sync::OnceLock;

use tokio::runtime::Runtime;

/// Las llamadas llegan desde los hilos de la copia, que esperan; el runtime solo mueve la red.
const RUNTIME_THREADS: usize = 4;

/// Un solo runtime para todo el proceso: `opendal` comparte el cliente HTTP (y sus conexiones)
/// entre operadores, una conexión abierta en un runtime que ya se soltó deja de servir, y la
/// sesión SSH vive en una tarea que tiene que sobrevivir a cada llamada.
static RUNTIME: OnceLock<std::io::Result<Runtime>> = OnceLock::new();

pub(crate) fn runtime() -> std::io::Result<&'static Runtime> {
    RUNTIME
        .get_or_init(|| {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(RUNTIME_THREADS)
                .thread_name("keepsake-net")
                .enable_all()
                .build()
        })
        .as_ref()
        .map_err(|error| std::io::Error::new(error.kind(), error.to_string()))
}
