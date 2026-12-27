//! Bloqueos del repositorio (ADR 0001): objetos `locks/<id>` que dicen quién lo está usando.
//!
//! Compartidos (backup, restore, check) conviven entre sí; uno exclusivo (prune, repair) no
//! convive con ningún otro. Mientras se tiene, un hilo lo renueva cada `refresh_every`
//! escribiendo uno nuevo y borrando el viejo (los objetos nunca se sobrescriben). Uno sin
//! renovar en `stale_after`, o de un proceso de este mismo equipo que ya no existe, se da por
//! abandonado y se quita al coger otro.
//!
//! El dueño deja de fiarse de su bloqueo antes de que los demás puedan darlo por abandonado
//! (`give_up_after` < `stale_after`, con margen para relojes desajustados): a partir de ahí la
//! copia se para con [`RepoError::LockLost`] en vez de seguir escribiendo sin protección.
//!
//! En S3 no hay operaciones atómicas de verdad: esto protege de los errores normales (dos prune
//! a la vez, un prune durante la copia diaria), no de un adversario. Tampoco hace falta para no
//! perder datos: el prune en dos tiempos ya deja margen a una copia en marcha.

use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ks_core::{Lock, MasterKey, ObjectId, Timestamp};

use crate::backend::{Backend, BackendError};
use crate::error::{RepoError, RepoResult};
use crate::layout::{ObjectKind, ObjectRef};
use crate::repository::Repository;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockKind {
    Shared,
    Exclusive,
}

impl LockKind {
    fn conflicts_with(self, other: &Lock) -> bool {
        self == Self::Exclusive || other.exclusive
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Shared => "a shared",
            Self::Exclusive => "an exclusive",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LockPolicy {
    /// Cada cuánto se renueva el bloqueo propio.
    pub refresh_every: Duration,
    /// Sin poder renovarlo en este tiempo, el dueño lo da por perdido y para.
    pub give_up_after: Duration,
    /// Sin renovar en este tiempo, los demás lo dan por abandonado.
    pub stale_after: Duration,
}

impl Default for LockPolicy {
    /// 5 y 30 minutos, del ADR 0001. Rendirse a los 20 deja 10 de margen para relojes
    /// desajustados entre equipos y para una renovación que llegue tarde por reintentos.
    fn default() -> Self {
        Self {
            refresh_every: Duration::from_secs(5 * 60),
            give_up_after: Duration::from_secs(20 * 60),
            stale_after: Duration::from_secs(30 * 60),
        }
    }
}

/// Pasadas de `unlock --all` antes de rendirse. Un dueño renueva cada varios minutos: con dos o
/// tres sobra, y si hacen falta más es que alguien está cogiendo bloqueos nuevos.
const UNLOCK_PASSES: usize = 10;

/// Un bloqueo leído del almacén, tal como lo ve este proceso.
enum Assessed {
    Live(Lock),
    Stale { lock: Lock, reason: String },
}

fn now() -> Timestamp {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(elapsed) => Timestamp {
            sec: i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX),
            nsec: elapsed.subsec_nanos(),
        },
        // Un reloj antes de 1970: todo bloqueo ajeno parecerá del futuro, o sea, vivo.
        Err(error) => Timestamp {
            sec: -i64::try_from(error.duration().as_secs()).unwrap_or(i64::MAX),
            nsec: 0,
        },
    }
}

/// Lo que pasó de `from` a `to`; nada si `to` es anterior (el reloj de otro equipo adelantado).
fn elapsed(from: Timestamp, to: Timestamp) -> Duration {
    let nanos = |time: Timestamp| i128::from(time.sec) * 1_000_000_000 + i128::from(time.nsec);
    let difference = nanos(to) - nanos(from);
    u64::try_from(difference).map_or(Duration::ZERO, Duration::from_nanos)
}

fn human(duration: Duration) -> String {
    let seconds = duration.as_secs();
    match seconds {
        0..120 => format!("{seconds} s"),
        120..7200 => format!("{} min", seconds / 60),
        _ => format!("{} h", seconds / 3600),
    }
}

/// Si el proceso sigue vivo en este equipo. Ante la duda (sin permiso para mirarlo, un pid que
/// no cabe), vivo: dar por abandonado un bloqueo vivo es peor que esperar.
fn process_alive(pid: u32) -> bool {
    let Ok(raw) = i32::try_from(pid) else {
        return true;
    };
    if raw <= 0 {
        return true;
    }
    match nix::sys::signal::kill(nix::unistd::Pid::from_raw(raw), None) {
        Ok(()) => true,
        Err(nix::errno::Errno::ESRCH) => false,
        Err(_) => true,
    }
}

fn assess(lock: Lock, now: Timestamp, policy: &LockPolicy, hostname: &str) -> Assessed {
    let silent = elapsed(lock.refreshed, now);
    if silent > policy.stale_after {
        let reason = format!("not refreshed for {}", human(silent));
        return Assessed::Stale { lock, reason };
    }
    // Dos equipos con el mismo nombre se confundirían aquí, como en restic: el nombre es lo
    // único que hay para saber que el pid es de este equipo.
    if lock.hostname == hostname && lock.pid != std::process::id() && !process_alive(lock.pid) {
        let reason = format!("process {} no longer runs on this host", lock.pid);
        return Assessed::Stale { lock, reason };
    }
    Assessed::Live(lock)
}

fn describe(id: &ObjectId, lock: &Lock, now: Timestamp) -> String {
    let kind = if lock.exclusive {
        "exclusive"
    } else {
        "shared"
    };
    format!(
        "{kind} lock {} of process {} on {:?}, taken {} ago and refreshed {} ago",
        &id.to_hex()[..8],
        lock.pid,
        lock.hostname,
        human(elapsed(lock.created, now)),
        human(elapsed(lock.refreshed, now)),
    )
}

/// Todos los bloqueos del almacén. Uno que desaparece entre listar y leer (lo soltó su dueño) no
/// sale; uno que no se descifra sale como error de ese bloqueo, no corta la lectura.
fn read_locks(
    backend: &dyn Backend,
    key: &MasterKey,
) -> RepoResult<Vec<(ObjectId, Result<Lock, String>)>> {
    let mut locks = Vec::new();
    for id in list_locks(backend)? {
        if let Some(read) = read_lock(backend, key, &id)? {
            locks.push((id, read));
        }
    }
    Ok(locks)
}

fn list_locks(backend: &dyn Backend) -> RepoResult<Vec<ObjectId>> {
    let listed = backend.list(ObjectKind::Lock)?;
    Ok(listed.iter().filter_map(ObjectRef::id).collect())
}

/// Un bloqueo del almacén, o nada si ya no está.
fn read_lock(
    backend: &dyn Backend,
    key: &MasterKey,
    id: &ObjectId,
) -> RepoResult<Option<Result<Lock, String>>> {
    match backend.get(&ObjectRef::Lock(*id), None) {
        Ok(bytes) => Ok(Some(
            Lock::open(key, id, &bytes).map_err(|error| error.to_string()),
        )),
        Err(BackendError::NotFound { .. }) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

/// Borra un bloqueo. `false` si ya no estaba: lo quitó otro, o su dueño al soltarlo o renovarlo.
fn delete_lock(backend: &dyn Backend, id: &ObjectId) -> RepoResult<bool> {
    match backend.delete(&ObjectRef::Lock(*id)) {
        Ok(()) => Ok(true),
        Err(BackendError::NotFound { .. }) => Ok(false),
        Err(error) => Err(error.into()),
    }
}

/// Los bloqueos de otros que impiden coger uno de tipo `kind`, descritos para el error. Uno
/// ilegible también impide: no se sabe de qué tipo es (`keepsake unlock --all` lo quita).
fn blocking(
    locks: Vec<(ObjectId, Result<Lock, String>)>,
    own: Option<&ObjectId>,
    kind: LockKind,
    policy: &LockPolicy,
    hostname: &str,
) -> Vec<String> {
    let now = now();
    let mut holders = Vec::new();
    for (id, read) in locks {
        if Some(&id) == own {
            continue;
        }
        match read.map(|lock| assess(lock, now, policy, hostname)) {
            Ok(Assessed::Live(lock)) if kind.conflicts_with(&lock) => {
                holders.push(describe(&id, &lock, now));
            }
            Ok(Assessed::Live(_) | Assessed::Stale { .. }) => {}
            Err(error) => {
                holders.push(format!("unreadable lock {}: {error}", &id.to_hex()[..8]));
            }
        }
    }
    holders
}

/// Lo que comparten el bloqueo, su hilo de renovación y quien lo vigila.
struct Held {
    id: ObjectId,
    record: Lock,
    /// Última renovación según el reloj de pared, que es el que miran los demás.
    refreshed_wall: Timestamp,
    /// Y según el reloj monótono, por si el de pared salta hacia atrás.
    refreshed_at: Instant,
    /// Por qué se perdió, si se perdió: ya no se renueva y la copia tiene que parar.
    lost: Option<String>,
    /// Bloqueos viejos propios que no se pudieron borrar al renovar; se reintenta después.
    leftovers: Vec<ObjectId>,
}

struct State {
    held: Mutex<Held>,
    policy: LockPolicy,
}

impl State {
    fn held(&self) -> MutexGuard<'_, Held> {
        // Un pánico con el cerrojo cogido no deja `Held` a medias: cada campo se escribe de una.
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn check(&self) -> RepoResult<()> {
        let held = self.held();
        if let Some(reason) = &held.lost {
            return Err(RepoError::LockLost {
                reason: reason.clone(),
            });
        }
        // El reloj monótono no avanza con el equipo suspendido y el de pared puede saltar: vale
        // el mayor de los dos. Tras una suspensión larga, los demás ya pueden haberlo quitado.
        let silent = held
            .refreshed_at
            .elapsed()
            .max(elapsed(held.refreshed_wall, now()));
        if silent > self.policy.give_up_after {
            return Err(RepoError::LockLost {
                reason: format!("it could not be refreshed for {}", human(silent)),
            });
        }
        Ok(())
    }
}

/// Vigía del bloqueo para quien trabaja con él (la copia): barato de clonar y de consultar.
#[derive(Clone)]
pub struct LockMonitor {
    state: Arc<State>,
}

impl std::fmt::Debug for LockMonitor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LockMonitor")
            .field("lock", &self.state.held().id)
            .finish_non_exhaustive()
    }
}

impl LockMonitor {
    /// Error si el bloqueo se perdió o lleva demasiado sin renovarse: hay que parar antes de
    /// escribir nada más.
    pub fn check(&self) -> RepoResult<()> {
        self.state.check()
    }
}

/// Un bloqueo cogido. Se suelta con [`RepoLock::release`]; si se suelta sin más (un error a
/// mitad), se intenta borrar igual.
pub struct RepoLock {
    backend: Arc<dyn Backend>,
    kind: LockKind,
    state: Arc<State>,
    stop: Option<mpsc::Sender<()>>,
    refresher: Option<JoinHandle<()>>,
    notes: Vec<String>,
    released: bool,
}

impl Repository {
    /// Coge un bloqueo con la política por defecto. `hostname` es el nombre real del equipo
    /// (no el que se guarde en la instantánea): sirve para reconocer los procesos de aquí.
    pub fn lock(&self, kind: LockKind, hostname: &str) -> RepoResult<RepoLock> {
        self.lock_with(kind, hostname, LockPolicy::default())
    }

    pub fn lock_with(
        &self,
        kind: LockKind,
        hostname: &str,
        policy: LockPolicy,
    ) -> RepoResult<RepoLock> {
        let backend = self.shared_backend();
        let key = self.key().clone();
        let notes = remove_stale(&*backend, &key, &policy, hostname)?;
        let found = read_locks(&*backend, &key)?;
        let holders = blocking(found, None, kind, &policy, hostname);
        if !holders.is_empty() {
            return Err(RepoError::Locked {
                wanted: kind.as_str(),
                holders,
            });
        }

        let created = now();
        let record = Lock::new(
            kind == LockKind::Exclusive,
            hostname.to_owned(),
            std::process::id(),
            created,
        );
        let stored = record.seal(&key)?;
        backend.put(&ObjectRef::Lock(stored.id), &stored.bytes)?;
        // Otro proceso pudo pasar la primera mirada a la vez que este: con el propio ya
        // escrito, se mira otra vez. De dos que chocan, el segundo en escribir ve al primero
        // (y quizá los dos se ven y ninguno sigue, que es lo seguro).
        let second_look = read_locks(&*backend, &key)
            .map(|found| blocking(found, Some(&stored.id), kind, &policy, hostname));
        match second_look {
            Ok(holders) if holders.is_empty() => {}
            outcome => {
                delete_lock(&*backend, &stored.id)?;
                return Err(match outcome {
                    Ok(holders) => RepoError::Locked {
                        wanted: kind.as_str(),
                        holders,
                    },
                    Err(error) => error,
                });
            }
        }

        let state = Arc::new(State {
            held: Mutex::new(Held {
                id: stored.id,
                record,
                refreshed_wall: created,
                refreshed_at: Instant::now(),
                lost: None,
                leftovers: Vec::new(),
            }),
            policy,
        });
        let (stop, stopped) = mpsc::channel();
        let refresher = {
            let backend = backend.clone();
            let state = state.clone();
            thread::Builder::new()
                .name("keepsake-lock".to_owned())
                .spawn(move || refresh_loop(&*backend, &key, &state, &stopped))
                .map_err(RepoError::LockThread)
        };
        let refresher = match refresher {
            Ok(handle) => handle,
            Err(error) => {
                delete_lock(&*backend, &stored.id)?;
                return Err(error);
            }
        };
        Ok(RepoLock {
            backend,
            kind,
            state,
            stop: Some(stop),
            refresher: Some(refresher),
            notes,
            released: false,
        })
    }

    /// Quita los bloqueos abandonados o, con `all`, todos (también los vivos y los ilegibles:
    /// solo si se sabe que nadie más está usando el repositorio). Devuelve lo quitado.
    pub fn unlock(&self, hostname: &str, all: bool) -> RepoResult<Vec<String>> {
        let backend = self.shared_backend();
        let policy = LockPolicy::default();
        if !all {
            return remove_stale(&*backend, self.key(), &policy, hostname);
        }
        // Una sola pasada no basta: si el dueño renueva entre listar y borrar, el listado ya no
        // está y queda el nuevo, que nadie ha visto. Solo un listado vacío dice que no queda
        // ninguno; por eso se mira el listado y no lo que se pudo leer o borrar de él.
        let mut removed = Vec::new();
        for _ in 0..UNLOCK_PASSES {
            let listed = list_locks(&*backend)?;
            if listed.is_empty() {
                return Ok(removed);
            }
            let now = now();
            for id in listed {
                let Some(read) = read_lock(&*backend, self.key(), &id)? else {
                    continue;
                };
                if delete_lock(&*backend, &id)? {
                    removed.push(match read {
                        Ok(lock) => describe(&id, &lock, now),
                        Err(error) => format!("unreadable lock {}: {error}", &id.to_hex()[..8]),
                    });
                }
            }
        }
        if list_locks(&*backend)?.is_empty() {
            return Ok(removed);
        }
        Err(RepoError::LocksKeepComing {
            passes: UNLOCK_PASSES,
            removed: removed.len(),
        })
    }
}

/// Borra los bloqueos abandonados y dice cuáles.
fn remove_stale(
    backend: &dyn Backend,
    key: &MasterKey,
    policy: &LockPolicy,
    hostname: &str,
) -> RepoResult<Vec<String>> {
    let now = now();
    let mut removed = Vec::new();
    for (id, read) in read_locks(backend, key)? {
        let Ok(lock) = read else { continue };
        if let Assessed::Stale { lock, reason } = assess(lock, now, policy, hostname)
            && delete_lock(backend, &id)?
        {
            removed.push(format!(
                "removed abandoned {} ({reason})",
                describe(&id, &lock, now)
            ));
        }
    }
    Ok(removed)
}

fn refresh_loop(
    backend: &dyn Backend,
    key: &MasterKey,
    state: &State,
    stopped: &mpsc::Receiver<()>,
) {
    let policy = state.policy;
    let mut wait = policy.refresh_every;
    loop {
        match stopped.recv_timeout(wait) {
            Err(RecvTimeoutError::Timeout) => {}
            Ok(()) | Err(RecvTimeoutError::Disconnected) => return,
        }
        match refresh(backend, key, state) {
            Ok(true) => wait = policy.refresh_every,
            Ok(false) => return,
            // Un fallo (ya reintentado por el almacén) no pierde el bloqueo todavía: se prueba
            // antes de lo normal y, si dura hasta `give_up_after`, `check` para la copia.
            Err(_) => wait = (policy.refresh_every / 4).max(Duration::from_millis(10)),
        }
    }
}

/// Escribe el bloqueo renovado y borra el anterior. `false` si se perdió y ya no se renueva.
fn refresh(backend: &dyn Backend, key: &MasterKey, state: &State) -> RepoResult<bool> {
    if let Err(RepoError::LockLost { reason }) = state.check() {
        state.held().lost = Some(reason);
        return Ok(false);
    }
    let (old, record, leftovers) = {
        let held = state.held();
        (held.id, held.record.clone(), held.leftovers.clone())
    };
    let refreshed = now();
    let next = record.refreshed_at(refreshed);
    let stored = next.seal(key)?;
    backend.put(&ObjectRef::Lock(stored.id), &stored.bytes)?;
    {
        let mut held = state.held();
        held.id = stored.id;
        held.record = next;
        held.refreshed_wall = refreshed;
        held.refreshed_at = Instant::now();
    }
    match backend.delete(&ObjectRef::Lock(old)) {
        Ok(()) => {}
        Err(BackendError::NotFound { .. }) => {
            // Otro proceso lo dio por abandonado (o alguien hizo `unlock --all`): durante un
            // rato el repositorio estuvo sin este bloqueo, así que no vale seguir como si nada.
            let mut held = state.held();
            held.lost = Some(format!(
                "lock {} was removed by someone else",
                &old.to_hex()[..8]
            ));
            held.leftovers.push(stored.id);
            return Ok(false);
        }
        Err(error) => {
            state.held().leftovers.push(old);
            return Err(error.into());
        }
    }
    let mut pending = Vec::new();
    for id in leftovers {
        if delete_lock(backend, &id).is_err() {
            pending.push(id);
        }
    }
    state.held().leftovers.retain(|id| pending.contains(id));
    Ok(true)
}

impl RepoLock {
    pub fn kind(&self) -> LockKind {
        self.kind
    }

    /// El objeto `locks/<id>` que lo representa ahora (cambia con cada renovación).
    pub fn id(&self) -> ObjectId {
        self.state.held().id
    }

    pub fn monitor(&self) -> LockMonitor {
        LockMonitor {
            state: self.state.clone(),
        }
    }

    pub fn check(&self) -> RepoResult<()> {
        self.state.check()
    }

    /// Bloqueos abandonados de otros que se quitaron al cogerlo; quedan vacíos tras leerlos.
    pub fn take_notes(&mut self) -> Vec<String> {
        std::mem::take(&mut self.notes)
    }

    /// Para la renovación y borra el bloqueo.
    pub fn release(mut self) -> RepoResult<()> {
        self.released = true;
        self.shut_down()
    }

    fn shut_down(&mut self) -> RepoResult<()> {
        drop(self.stop.take());
        let joined = self.refresher.take().map(JoinHandle::join);
        let (current, leftovers) = {
            let held = self.state.held();
            (held.id, held.leftovers.clone())
        };
        delete_lock(&*self.backend, &current)?;
        for id in leftovers {
            delete_lock(&*self.backend, &id)?;
        }
        match joined {
            Some(Err(_)) => Err(RepoError::LockLost {
                reason: "the thread refreshing it panicked".to_owned(),
            }),
            _ => Ok(()),
        }
    }
}

impl Drop for RepoLock {
    fn drop(&mut self) {
        if !self.released {
            // Sin `release` (la operación salió por un error) no hay a quién dar un error de
            // aquí. Si borrarlo falla, el bloqueo queda y se dará por abandonado al pasar
            // `stale_after` sin renovar: estorba un rato, pero no rompe nada.
            let _best_effort = self.shut_down();
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use ks_core::{ChunkerParams, KdfParams, Passphrase};

    use super::*;
    use crate::backend::BackendResult;
    use crate::memory::MemoryBackend;

    const HOST: &str = "test-host";

    const FAST_KDF: KdfParams = KdfParams {
        memory_kib: 64,
        iterations: 1,
        parallelism: 1,
    };

    pub(crate) fn repository(backend: Arc<dyn Backend>) -> Repository {
        Repository::init(
            Box::new(backend),
            &Passphrase::new("test passphrase"),
            FAST_KDF,
            ChunkerParams::default(),
            1,
        )
        .unwrap()
    }

    fn quick() -> LockPolicy {
        LockPolicy {
            refresh_every: Duration::from_millis(50),
            give_up_after: Duration::from_millis(400),
            stale_after: Duration::from_millis(600),
        }
    }

    fn lock_ids(backend: &dyn Backend) -> Vec<ObjectRef> {
        backend.list(ObjectKind::Lock).unwrap()
    }

    /// Escribe a mano el bloqueo de otro proceso.
    fn plant(repo: &Repository, lock: &Lock) -> ObjectId {
        let stored = lock.seal(repo.key()).unwrap();
        repo.shared_backend()
            .put(&ObjectRef::Lock(stored.id), &stored.bytes)
            .unwrap();
        stored.id
    }

    fn ago(seconds: i64) -> Timestamp {
        let now = now();
        Timestamp {
            sec: now.sec - seconds,
            nsec: now.nsec,
        }
    }

    fn dead_pid() -> u32 {
        let mut child = std::process::Command::new("true").spawn().unwrap();
        let pid = child.id();
        child.wait().unwrap();
        pid
    }

    /// Lo que cualquier almacén tiene que cumplir con los bloqueos; lo pasan el de memoria, la
    /// carpeta local, S3 y SFTP.
    pub(crate) fn contract(backend: Arc<dyn Backend>) {
        let repo = repository(backend.clone());

        let first = repo.lock(LockKind::Shared, HOST).unwrap();
        let second = repo.lock(LockKind::Shared, HOST).unwrap();
        assert_eq!(lock_ids(&*backend).len(), 2);
        let refused = repo.lock(LockKind::Exclusive, HOST).err().unwrap();
        let message = refused.to_string();
        assert!(matches!(refused, RepoError::Locked { .. }), "{message}");
        assert!(message.contains("shared lock") && message.contains(HOST));
        // El intento fallido no deja su bloqueo atrás.
        assert_eq!(lock_ids(&*backend).len(), 2);
        first.release().unwrap();
        second.release().unwrap();
        assert!(lock_ids(&*backend).is_empty());

        let exclusive = repo.lock(LockKind::Exclusive, HOST).unwrap();
        assert!(matches!(
            repo.lock(LockKind::Shared, HOST),
            Err(RepoError::Locked { .. })
        ));
        assert_eq!(lock_ids(&*backend), vec![ObjectRef::Lock(exclusive.id())]);
        exclusive.release().unwrap();

        // Renovar cambia el objeto sin dejar el viejo. Un segundo entre renovaciones, para que la
        // siguiente no se cruce con las comprobaciones de abajo.
        let lock = repo
            .lock_with(
                LockKind::Shared,
                HOST,
                LockPolicy {
                    refresh_every: Duration::from_secs(1),
                    give_up_after: Duration::from_secs(20),
                    stale_after: Duration::from_secs(30),
                },
            )
            .unwrap();
        let taken = lock.id();
        let deadline = Instant::now() + Duration::from_secs(20);
        while lock.id() == taken {
            assert!(Instant::now() < deadline, "the lock was never refreshed");
            thread::sleep(Duration::from_millis(20));
        }
        let renewed = lock.id();
        lock.check().unwrap();
        // El id cambia en cuanto el nuevo está escrito y el viejo se borra justo después (nuevo
        // antes que viejo, nunca sin ninguno): en un almacén lento hay un momento con los dos.
        let mut listed = lock_ids(&*backend);
        while listed.contains(&ObjectRef::Lock(taken)) {
            assert!(Instant::now() < deadline, "the old lock was never removed");
            thread::sleep(Duration::from_millis(20));
            listed = lock_ids(&*backend);
        }
        assert!(listed.contains(&ObjectRef::Lock(renewed)), "{listed:?}");
        lock.release().unwrap();
        assert!(lock_ids(&*backend).is_empty());
    }

    #[test]
    fn memory_backend_satisfies_the_lock_contract() {
        contract(Arc::new(MemoryBackend::new()));
    }

    #[test]
    fn local_backend_satisfies_the_lock_contract() {
        let dir = tempfile::tempdir().unwrap();
        contract(Arc::new(crate::LocalBackend::new(dir.path())));
    }

    #[test]
    fn dropping_a_lock_without_releasing_still_removes_it() {
        let backend: Arc<dyn Backend> = Arc::new(MemoryBackend::new());
        let repo = repository(backend.clone());
        drop(repo.lock(LockKind::Exclusive, HOST).unwrap());
        assert!(lock_ids(&*backend).is_empty());
    }

    #[test]
    fn locks_not_refreshed_in_time_are_removed_as_abandoned() {
        let backend: Arc<dyn Backend> = Arc::new(MemoryBackend::new());
        let repo = repository(backend.clone());
        let old = Lock::new(true, "other-host".to_owned(), 7, ago(3600));
        let abandoned = plant(&repo, &old.refreshed_at(ago(31 * 60)));
        let recent = plant(
            &repo,
            &Lock::new(false, "other-host".to_owned(), 8, ago(29 * 60)),
        );

        // El compartido reciente no estorba a otro compartido; el exclusivo viejo se quita.
        let mut lock = repo.lock(LockKind::Shared, HOST).unwrap();
        let notes = lock.take_notes();
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(notes[0].contains(&abandoned.to_hex()[..8]), "{notes:?}");
        assert!(notes[0].contains("not refreshed for 31 min"), "{notes:?}");
        let listed = lock_ids(&*backend);
        assert!(!listed.contains(&ObjectRef::Lock(abandoned)));
        assert!(listed.contains(&ObjectRef::Lock(recent)));
        lock.release().unwrap();

        // Pero el compartido de hace 29 minutos sigue vivo para un exclusivo.
        assert!(matches!(
            repo.lock(LockKind::Exclusive, HOST),
            Err(RepoError::Locked { .. })
        ));
    }

    #[test]
    fn a_dead_process_on_this_host_frees_its_lock_at_once_but_not_on_another_host() {
        let backend: Arc<dyn Backend> = Arc::new(MemoryBackend::new());
        let repo = repository(backend.clone());
        let pid = dead_pid();
        let here = plant(&repo, &Lock::new(true, HOST.to_owned(), pid, now()));
        let elsewhere = plant(&repo, &Lock::new(true, "other-host".to_owned(), pid, now()));

        let refused = repo.lock(LockKind::Shared, HOST).err().unwrap();
        let message = refused.to_string();
        assert!(message.contains("other-host"), "{message}");
        let listed = lock_ids(&*backend);
        assert!(!listed.contains(&ObjectRef::Lock(here)), "{listed:?}");
        assert_eq!(listed, vec![ObjectRef::Lock(elsewhere)]);

        // Un proceso vivo de aquí (este mismo, con otro bloqueo) sí cuenta.
        let alive = plant(
            &repo,
            &Lock::new(true, HOST.to_owned(), std::process::id(), now()),
        );
        repo.unlock(HOST, false).unwrap();
        assert!(lock_ids(&*backend).contains(&ObjectRef::Lock(alive)));
    }

    #[test]
    fn unreadable_locks_block_until_unlock_all() {
        let backend = Arc::new(MemoryBackend::new());
        let repo = repository(backend.clone());
        let id = plant(&repo, &Lock::new(false, "other-host".to_owned(), 1, now()));
        backend
            .tamper(&ObjectRef::Lock(id), |bytes| bytes[30] ^= 1)
            .unwrap();

        let refused = repo.lock(LockKind::Shared, HOST).err().unwrap();
        assert!(refused.to_string().contains("unreadable lock"), "{refused}");
        assert!(repo.unlock(HOST, false).unwrap().is_empty());
        let removed = repo.unlock(HOST, true).unwrap();
        assert_eq!(removed.len(), 1);
        assert!(lock_ids(&*backend).is_empty());
        repo.lock(LockKind::Exclusive, HOST)
            .unwrap()
            .release()
            .unwrap();
    }

    #[test]
    fn a_lock_removed_by_someone_else_is_lost() {
        let backend: Arc<dyn Backend> = Arc::new(MemoryBackend::new());
        let repo = repository(backend.clone());
        let lock = repo.lock_with(LockKind::Shared, HOST, quick()).unwrap();
        let monitor = lock.monitor();
        repo.unlock(HOST, true).unwrap();
        let deadline = Instant::now() + Duration::from_secs(20);
        while monitor.check().is_ok() {
            assert!(Instant::now() < deadline, "the loss was never noticed");
            thread::sleep(Duration::from_millis(10));
        }
        let error = monitor.check().err().unwrap();
        assert!(
            error.to_string().contains("removed by someone else"),
            "{error}"
        );
        // Al soltarlo no queda nada: tampoco el bloqueo nuevo que escribió al renovar.
        lock.release().unwrap();
        assert!(lock_ids(&*backend).is_empty());
    }

    /// En qué momento de `unlock` se cuela la renovación del dueño.
    #[derive(Clone, Copy, PartialEq)]
    enum Renewal {
        BeforeRead,
        BeforeDelete,
    }

    /// Un almacén en el que el dueño del bloqueo lo renueva justo antes de que otro lea o borre
    /// un bloqueo, las veces que se le diga: el cruce de `unlock` con `refresh`, sin azar.
    struct RenewingOwner {
        inner: MemoryBackend,
        moment: Renewal,
        owner: Mutex<Option<(MasterKey, Arc<State>)>>,
        renewals: AtomicUsize,
    }

    impl RenewingOwner {
        fn new(moment: Renewal) -> Arc<Self> {
            Arc::new(Self {
                inner: MemoryBackend::new(),
                moment,
                owner: Mutex::new(None),
                renewals: AtomicUsize::new(0),
            })
        }

        fn arm(&self, repo: &Repository, lock: &RepoLock, renewals: usize) {
            *self.owner.lock().unwrap() = Some((repo.key().clone(), lock.state.clone()));
            self.renewals.store(renewals, Ordering::SeqCst);
        }

        fn reached(&self, moment: Renewal, object: &ObjectRef) {
            if moment != self.moment || object.kind() != ObjectKind::Lock {
                return;
            }
            let owner = self.owner.lock().unwrap();
            let Some((key, state)) = &*owner else { return };
            let left = self.renewals.load(Ordering::SeqCst);
            if left > 0 {
                self.renewals.store(left - 1, Ordering::SeqCst);
                assert!(refresh(&self.inner, key, state).unwrap());
            }
        }
    }

    impl Backend for RenewingOwner {
        fn location(&self) -> String {
            self.inner.location()
        }
        fn list(&self, kind: ObjectKind) -> BackendResult<Vec<ObjectRef>> {
            self.inner.list(kind)
        }
        fn size(&self, object: &ObjectRef) -> BackendResult<u64> {
            self.inner.size(object)
        }
        fn get(
            &self,
            object: &ObjectRef,
            range: Option<std::ops::Range<u64>>,
        ) -> BackendResult<Vec<u8>> {
            self.reached(Renewal::BeforeRead, object);
            self.inner.get(object, range)
        }
        fn put(&self, object: &ObjectRef, bytes: &[u8]) -> BackendResult<()> {
            self.inner.put(object, bytes)
        }
        fn delete(&self, object: &ObjectRef) -> BackendResult<()> {
            self.reached(Renewal::BeforeDelete, object);
            self.inner.delete(object)
        }
    }

    #[test]
    fn unlock_all_also_removes_a_lock_renewed_meanwhile() {
        for moment in [Renewal::BeforeRead, Renewal::BeforeDelete] {
            let backend = RenewingOwner::new(moment);
            let repo = repository(backend.clone());
            // Con la política por defecto el hilo no renueva durante la prueba: solo el almacén.
            let lock = repo.lock(LockKind::Shared, HOST).unwrap();
            let listed_first = lock.id();
            backend.arm(&repo, &lock, 1);

            let removed = repo.unlock(HOST, true).unwrap();
            let renewed = lock.id();
            assert_ne!(renewed, listed_first);
            assert!(lock_ids(&*backend).is_empty(), "the renewed lock survived");
            // Solo cuenta el que se quitó de verdad, no el que ya había borrado su dueño.
            assert_eq!(removed.len(), 1, "{removed:?}");
            assert!(removed[0].contains(&renewed.to_hex()[..8]), "{removed:?}");

            // Y el dueño se entera en su siguiente renovación.
            assert!(!refresh(&backend.inner, repo.key(), &lock.state).unwrap());
            assert!(matches!(lock.check(), Err(RepoError::LockLost { .. })));
            lock.release().unwrap();
            assert!(lock_ids(&*backend).is_empty());
        }
    }

    #[test]
    fn unlock_all_says_so_when_locks_keep_coming_back() {
        let backend = RenewingOwner::new(Renewal::BeforeDelete);
        let repo = repository(backend.clone());
        let lock = repo.lock(LockKind::Shared, HOST).unwrap();
        backend.arm(&repo, &lock, usize::MAX);
        let error = repo.unlock(HOST, true).err().unwrap();
        assert!(
            matches!(error, RepoError::LocksKeepComing { .. }),
            "{error}"
        );
        // Lo que dice es verdad: el bloqueo sigue ahí y su dueño lo conserva.
        assert_eq!(lock_ids(&*backend), vec![ObjectRef::Lock(lock.id())]);
        lock.check().unwrap();
        backend.renewals.store(0, Ordering::SeqCst);
        lock.release().unwrap();
    }

    /// Un almacén que deja de aceptar bloqueos nuevos cuando se le pide.
    struct FlakyLocks {
        inner: MemoryBackend,
        refuse: AtomicBool,
    }

    impl Backend for FlakyLocks {
        fn location(&self) -> String {
            self.inner.location()
        }
        fn list(&self, kind: ObjectKind) -> BackendResult<Vec<ObjectRef>> {
            self.inner.list(kind)
        }
        fn size(&self, object: &ObjectRef) -> BackendResult<u64> {
            self.inner.size(object)
        }
        fn get(
            &self,
            object: &ObjectRef,
            range: Option<std::ops::Range<u64>>,
        ) -> BackendResult<Vec<u8>> {
            self.inner.get(object, range)
        }
        fn put(&self, object: &ObjectRef, bytes: &[u8]) -> BackendResult<()> {
            if self.refuse.load(Ordering::Relaxed) && object.kind() == ObjectKind::Lock {
                return Err(BackendError::Unavailable {
                    location: self.location(),
                    source: std::io::Error::other("network down"),
                });
            }
            self.inner.put(object, bytes)
        }
        fn delete(&self, object: &ObjectRef) -> BackendResult<()> {
            self.inner.delete(object)
        }
    }

    #[test]
    fn a_lock_that_cannot_be_refreshed_gives_up_before_others_call_it_abandoned() {
        let flaky = Arc::new(FlakyLocks {
            inner: MemoryBackend::new(),
            refuse: AtomicBool::new(false),
        });
        let backend: Arc<dyn Backend> = flaky.clone();
        let repo = repository(backend.clone());
        let lock = repo.lock_with(LockKind::Shared, HOST, quick()).unwrap();
        flaky.refuse.store(true, Ordering::Relaxed);
        let started = Instant::now();
        let deadline = started + Duration::from_secs(20);
        while lock.check().is_ok() {
            assert!(Instant::now() < deadline, "it never gave up");
            thread::sleep(Duration::from_millis(10));
        }
        assert!(started.elapsed() < quick().stale_after);
        let error = lock.check().err().unwrap();
        assert!(
            error.to_string().contains("could not be refreshed"),
            "{error}"
        );
        flaky.refuse.store(false, Ordering::Relaxed);
        // El viejo sigue ahí (nadie lo quitó) y se borra al soltar.
        lock.release().unwrap();
        assert!(lock_ids(&*backend).is_empty());
    }

    #[test]
    fn racing_exclusive_locks_never_both_win() {
        let backend: Arc<dyn Backend> = Arc::new(MemoryBackend::new());
        let repo = repository(backend.clone());
        for _ in 0..20 {
            let barrier = std::sync::Barrier::new(8);
            let won: Vec<RepoLock> = thread::scope(|scope| {
                let handles: Vec<_> = (0..8)
                    .map(|n| {
                        let (repo, barrier) = (&repo, &barrier);
                        let kind = if n % 2 == 0 {
                            LockKind::Exclusive
                        } else {
                            LockKind::Shared
                        };
                        scope.spawn(move || {
                            barrier.wait();
                            repo.lock(kind, HOST).ok()
                        })
                    })
                    .collect();
                handles
                    .into_iter()
                    .filter_map(|handle| handle.join().unwrap())
                    .collect()
            });
            let exclusive = won
                .iter()
                .filter(|lock| lock.kind() == LockKind::Exclusive)
                .count();
            assert!(
                exclusive == 0 || won.len() == 1,
                "{exclusive} exclusive among {} winners",
                won.len()
            );
            for lock in won {
                lock.release().unwrap();
            }
            assert!(lock_ids(&*backend).is_empty());
        }
    }

    #[test]
    fn a_backup_that_lost_its_lock_saves_no_snapshot() {
        let source = tempfile::tempdir().unwrap();
        std::fs::write(source.path().join("file"), b"content").unwrap();
        let backend: Arc<dyn Backend> = Arc::new(MemoryBackend::new());
        let mut repo = repository(backend.clone());
        let lock = repo.lock_with(LockKind::Shared, HOST, quick()).unwrap();
        let monitor = lock.monitor();
        repo.unlock(HOST, true).unwrap();
        let deadline = Instant::now() + Duration::from_secs(20);
        while monitor.check().is_ok() {
            assert!(Instant::now() < deadline, "the loss was never noticed");
            thread::sleep(Duration::from_millis(10));
        }
        let options = crate::BackupOptions {
            hostname: HOST.to_owned(),
            tags: vec![],
            time: now(),
            threads: None,
            exclusions: crate::Exclusions::default(),
            progress: None,
            lock: Some(monitor),
        };
        let result = crate::backup(&mut repo, &[source.path().to_path_buf()], options);
        assert!(
            matches!(result, Err(RepoError::LockLost { .. })),
            "{result:?}"
        );
        assert!(backend.list(ObjectKind::Snapshot).unwrap().is_empty());
        lock.release().unwrap();
    }

    #[test]
    fn ages_are_measured_between_wall_clock_times() {
        let at = |sec, nsec| Timestamp { sec, nsec };
        assert_eq!(elapsed(at(10, 0), at(12, 500)), Duration::new(2, 500));
        assert_eq!(elapsed(at(12, 0), at(10, 0)), Duration::ZERO);
        assert_eq!(human(Duration::from_secs(90)), "90 s");
        assert_eq!(human(Duration::from_secs(31 * 60)), "31 min");
        assert_eq!(human(Duration::from_secs(3 * 3600)), "3 h");
    }
}
