//! Avisos de un perfil: una orden que se lanza cuando una pasada con el perfil falla, o cuando
//! pasa demasiado tiempo sin una copia buena.
//!
//! La hora de la última copia buena se guarda en el propio equipo, en la carpeta de la caché
//! (`profiles/NOMBRE.json`), y no en el repositorio: el aviso tiene que poder saltar justo
//! cuando el repositorio no se puede abrir. Si se borra la caché, la cuenta vuelve a empezar
//! desde ese momento: el aviso llega como mucho un plazo tarde, nunca de más.

use std::ffi::OsString;
use std::io::Write;
use std::os::fd::AsFd;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::passphrase::CommandLine;

/// Lo que se deja a la orden de aviso antes de matarla: un aviso colgado no puede dejar un
/// servicio programado sin terminar.
const COMMAND_TIMEOUT: Duration = Duration::from_secs(60);

/// Cada cuánto se repite el aviso de que no hay copia reciente mientras siga sin haberla.
pub const STALE_REPEAT: Duration = Duration::from_secs(24 * 3600);

/// La sección `[profiles.NOMBRE.notify]`, ya leída.
#[derive(Debug, Clone)]
pub struct Settings {
    pub command: CommandLine,
    pub stale_after: Option<Duration>,
}

/// Lo que el perfil dice de los avisos y si la copia de esta llamada es la del perfil; lo rellena
/// `Config::apply` para cualquier orden con perfil.
#[derive(Debug, Clone)]
pub struct ProfileWatch {
    pub profile: String,
    pub settings: Option<Settings>,
    /// La copia copia las rutas del perfil: una copia de otras rutas dadas a mano no cuenta
    /// como copia buena del perfil.
    pub backup_of_profile_paths: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    /// La orden terminó con error.
    Failure,
    /// La copia terminó pero se saltó algo (salida 3).
    Partial,
    /// Ninguna copia buena en más de `stale-after`.
    Stale,
}

impl Event {
    pub fn name(self) -> &'static str {
        match self {
            Self::Failure => "failure",
            Self::Partial => "partial",
            Self::Stale => "stale",
        }
    }
}

/// Lo que se le cuenta a la orden de aviso, en variables de entorno. Nunca lleva la frase.
#[derive(Debug)]
pub struct Notice<'a> {
    pub event: Event,
    pub profile: &'a str,
    /// La orden de keepsake que lo provocó (`backup`, `check`...).
    pub command: &'a str,
    pub message: &'a str,
    pub last_backup: Option<i64>,
    pub host: &'a str,
}

/// `2026-12-21T02:30:00Z`, o vacío si no hay fecha.
fn rfc3339(seconds: Option<i64>) -> String {
    seconds
        .and_then(|seconds| jiff::Timestamp::from_second(seconds).ok())
        .map(|time| time.strftime("%Y-%m-%dT%H:%M:%SZ").to_string())
        .unwrap_or_default()
}

/// Lanza la orden de aviso sin shell. Su salida va a la salida de errores de keepsake (al
/// registro del servicio): la salida normal puede ser el JSON que lee un script.
pub fn send(command: &CommandLine, notice: &Notice<'_>) -> Result<(), String> {
    let shown = command.display();
    let (program, args) = command
        .0
        .split_first()
        .ok_or_else(|| "the notify command is empty".to_owned())?;
    let stderr = std::io::stderr()
        .as_fd()
        .try_clone_to_owned()
        .map_err(|error| format!("cannot pass the error output to `{shown}`: {error}"))?;
    let stderr_too = stderr
        .try_clone()
        .map_err(|error| format!("cannot pass the error output to `{shown}`: {error}"))?;
    let mut child = Command::new(program)
        .args(args)
        .env("KEEPSAKE_EVENT", notice.event.name())
        .env("KEEPSAKE_PROFILE", notice.profile)
        .env("KEEPSAKE_COMMAND", notice.command)
        .env("KEEPSAKE_MESSAGE", notice.message)
        .env("KEEPSAKE_LAST_BACKUP", rfc3339(notice.last_backup))
        .env("KEEPSAKE_HOST", notice.host)
        .stdin(Stdio::null())
        .stdout(Stdio::from(stderr))
        .stderr(Stdio::from(stderr_too))
        .spawn()
        .map_err(|error| format!("cannot run the notify command `{shown}`: {error}"))?;
    let deadline = Instant::now() + COMMAND_TIMEOUT;
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => return Ok(()),
            Ok(Some(status)) => {
                return Err(format!("the notify command `{shown}` failed ({status})"));
            }
            Ok(None) if Instant::now() >= deadline => {
                // Si ya terminó entre medias, matarla falla y da igual: se recoge igual.
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!(
                    "the notify command `{shown}` did not finish in {} seconds and was stopped",
                    COMMAND_TIMEOUT.as_secs()
                ));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(50)),
            Err(error) => {
                return Err(format!(
                    "cannot wait for the notify command `{shown}`: {error}"
                ));
            }
        }
    }
}

/// Lo que se recuerda de un perfil en este equipo, en segundos Unix.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct State {
    /// Desde cuándo se vigila: el plazo se cuenta desde aquí mientras no haya ninguna copia.
    #[serde(default)]
    pub watching_since: Option<i64>,
    #[serde(default)]
    pub last_backup: Option<i64>,
    #[serde(default)]
    pub last_stale_notice: Option<i64>,
}

impl State {
    /// Desde cuándo corre el plazo de `stale-after`.
    pub fn reference(&self) -> Option<i64> {
        self.last_backup.or(self.watching_since)
    }
}

/// `RAÍZ/profiles/NOMBRE.json`. Un nombre de perfil puede llevar cualquier cosa (es una clave de
/// TOML): si no es solo letras, cifras, `-` y `_`, va en hexadecimal tras un `=`, que no puede
/// salir en un nombre sencillo y así no se confunden.
pub fn state_path(root: &Path, profile: &str) -> PathBuf {
    let simple = !profile.is_empty()
        && profile
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_');
    let name = if simple {
        profile.to_owned()
    } else {
        let hex: String = profile.bytes().map(|byte| format!("{byte:02x}")).collect();
        format!("={hex}")
    };
    root.join("profiles").join(format!("{name}.json"))
}

/// `None` si todavía no hay nada guardado.
pub fn load(path: &Path) -> Result<Option<State>, String> {
    let text = match std::fs::read(path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("cannot read {}: {error}", path.display())),
    };
    serde_json::from_slice(&text)
        .map(Some)
        .map_err(|error| format!("{} is damaged: {error}", path.display()))
}

/// Escribe aparte y renombra: un corte a medias deja el fichero de antes, no uno roto.
pub fn save(path: &Path, state: &State) -> Result<(), String> {
    let dir = path
        .parent()
        .ok_or_else(|| format!("{} has no folder", path.display()))?;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|error| format!("cannot create {}: {error}", dir.display()))?;
    let mut temporary_name = OsString::from(".");
    temporary_name.push(path.file_name().unwrap_or_default());
    temporary_name.push(".tmp");
    let temporary = dir.join(temporary_name);
    let text = serde_json::to_vec_pretty(state)
        .map_err(|error| format!("cannot encode {}: {error}", path.display()))?;
    let write = || -> std::io::Result<()> {
        let mut file = std::fs::File::create(&temporary)?;
        file.write_all(&text)?;
        file.write_all(b"\n")?;
        file.sync_all()
    };
    write().map_err(|error| format!("cannot write {}: {error}", temporary.display()))?;
    std::fs::rename(&temporary, path).map_err(|error| {
        // Sin el renombrado el temporal no sirve; si tampoco se borra, importa el primer error.
        let _ = std::fs::remove_file(&temporary);
        format!("cannot write {}: {error}", path.display())
    })
}

/// Lo guardado, o uno nuevo si no hay o está dañado: un fichero roto no puede impedir apuntar
/// una copia buena, y empezar de cero solo retrasa un aviso.
fn load_or_new(path: &Path) -> State {
    match load(path) {
        Ok(state) => state.unwrap_or_default(),
        Err(error) => {
            eprintln!("note: {error}; starting it again");
            State::default()
        }
    }
}

/// Apunta una copia buena del perfil.
pub fn record_backup(path: &Path, now: i64) -> Result<(), String> {
    let mut state = load_or_new(path);
    state.last_backup = Some(now);
    state.last_stale_notice = None;
    save(path, &state)
}

/// Qué dice `last-backup` y si hay que avisar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    /// Segundos desde la última copia buena, o desde que se vigila si no hubo ninguna.
    pub age: Option<i64>,
    pub overdue: bool,
    /// Toca avisar ahora: atrasado y sin un aviso en las últimas `STALE_REPEAT`.
    pub notify: bool,
}

/// Compara lo guardado con el plazo. Un reloj que va hacia atrás da edad 0, nunca negativa.
pub fn judge(state: &State, stale_after: Option<Duration>, now: i64) -> Verdict {
    let age = state
        .reference()
        .map(|since| now.saturating_sub(since).max(0));
    let overdue = match (age, stale_after) {
        (Some(age), Some(limit)) => u64::try_from(age).unwrap_or(0) > limit.as_secs(),
        _ => false,
    };
    let repeat = i64::try_from(STALE_REPEAT.as_secs()).unwrap_or(i64::MAX);
    let notify = overdue
        && state
            .last_stale_notice
            .is_none_or(|last| now.saturating_sub(last) >= repeat || last > now);
    Verdict {
        age,
        overdue,
        notify,
    }
}

/// `3d`, `36h`, `90m`, `1h 30m`; ni cero ni negativo. Los días se admiten aquí (y no en el margen
/// de `prune`) porque un plazo sin copia se piensa en días; cuentan como 24 h.
pub fn parse_stale_after(text: &str) -> Result<Duration, String> {
    let trimmed = text.trim();
    let duration = match trimmed.strip_suffix('d') {
        Some(days) if !days.is_empty() && days.bytes().all(|byte| byte.is_ascii_digit()) => {
            let days: u64 = days
                .parse()
                .map_err(|_| format!("{text:?} is too many days"))?;
            Duration::from_secs(
                days.checked_mul(24 * 3600)
                    .ok_or_else(|| format!("{text:?} is too many days"))?,
            )
        }
        _ => crate::parse_margin(trimmed)
            .map_err(|_| format!("{text:?} is not a time such as 3d, 36h or 90m"))?,
    };
    if duration.is_zero() {
        return Err(format!("{text:?} must be longer than zero"));
    }
    Ok(duration)
}

/// `2d 03h`, `5h 12m`, `40m`: la edad de una copia, sin segundos.
pub fn age(seconds: i64) -> String {
    let seconds = seconds.max(0);
    let (days, hours, minutes) = (
        seconds / 86_400,
        seconds % 86_400 / 3600,
        seconds % 3600 / 60,
    );
    if days > 0 {
        format!("{days}d {hours:02}h")
    } else if hours > 0 {
        format!("{hours}h {minutes:02}m")
    } else {
        format!("{minutes}m")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: i64 = 86_400;

    #[test]
    fn stale_after_takes_days_hours_and_minutes() {
        assert_eq!(
            parse_stale_after("3d").unwrap(),
            Duration::from_secs(3 * 86_400)
        );
        assert_eq!(
            parse_stale_after("36h").unwrap(),
            Duration::from_secs(36 * 3600)
        );
        assert_eq!(
            parse_stale_after("1h 30m").unwrap(),
            Duration::from_secs(5400)
        );
        for wrong in ["", "0d", "0h", "d", "three days", "-1h", "1.5d"] {
            assert!(parse_stale_after(wrong).is_err(), "{wrong:?}");
        }
    }

    #[test]
    fn profile_names_map_to_distinct_file_names() {
        let root = Path::new("/home/alice/.cache/keepsake");
        assert_eq!(
            state_path(root, "home"),
            root.join("profiles").join("home.json")
        );
        assert_eq!(
            state_path(root, "a/b"),
            root.join("profiles").join("=612f62.json")
        );
        assert_ne!(state_path(root, "612f62"), state_path(root, "a/b"));
        assert_ne!(state_path(root, ".."), state_path(root, ""));
    }

    #[test]
    fn the_limit_counts_from_the_last_backup_or_from_when_watching_started() {
        let limit = Some(Duration::from_secs(3 * 86_400));
        let now = 100 * DAY;
        let fresh = State {
            last_backup: Some(now - DAY),
            ..State::default()
        };
        assert_eq!(
            judge(&fresh, limit, now),
            Verdict {
                age: Some(DAY),
                overdue: false,
                notify: false
            }
        );
        let old = State {
            watching_since: Some(now - 10 * DAY),
            last_backup: Some(now - 4 * DAY),
            last_stale_notice: None,
        };
        assert!(judge(&old, limit, now).notify);
        let never = State {
            watching_since: Some(now - 4 * DAY),
            ..State::default()
        };
        assert!(judge(&never, limit, now).overdue);
        // Sin plazo no hay nada con qué comparar.
        assert!(!judge(&old, None, now).overdue);
        // Un reloj atrasado no da edades negativas ni avisos.
        let future = State {
            last_backup: Some(now + DAY),
            ..State::default()
        };
        assert_eq!(judge(&future, limit, now).age, Some(0));
    }

    #[test]
    fn the_stale_notice_repeats_once_a_day_at_most() {
        let limit = Some(Duration::from_secs(86_400));
        let now = 100 * DAY;
        let mut state = State {
            last_backup: Some(now - 5 * DAY),
            last_stale_notice: Some(now - 3600),
            ..State::default()
        };
        let verdict = judge(&state, limit, now);
        assert!(verdict.overdue && !verdict.notify);
        state.last_stale_notice = Some(now - DAY);
        assert!(judge(&state, limit, now).notify);
        // Un aviso «del futuro» (reloj cambiado) no lo calla para siempre.
        state.last_stale_notice = Some(now + DAY);
        assert!(judge(&state, limit, now).notify);
    }

    #[test]
    fn state_survives_a_round_trip_and_a_damaged_file_starts_again() {
        let dir = tempfile::tempdir().unwrap();
        let path = state_path(dir.path(), "home");
        assert_eq!(load(&path).unwrap(), None);
        record_backup(&path, 1_000).unwrap();
        let state = load(&path).unwrap().unwrap();
        assert_eq!(state.last_backup, Some(1_000));

        std::fs::write(&path, b"{ not json").unwrap();
        assert!(load(&path).unwrap_err().contains("damaged"));
        record_backup(&path, 2_000).unwrap();
        assert_eq!(load(&path).unwrap().unwrap().last_backup, Some(2_000));
    }

    #[test]
    fn ages_read_in_days_hours_or_minutes() {
        assert_eq!(age(40 * 60), "40m");
        assert_eq!(age(5 * 3600 + 12 * 60), "5h 12m");
        assert_eq!(age(2 * DAY + 3 * 3600), "2d 03h");
        assert_eq!(age(-5), "0m");
    }

    #[test]
    fn the_command_gets_the_notice_in_its_environment() {
        let dir = tempfile::tempdir().unwrap();
        let seen = dir.path().join("seen");
        let script = dir.path().join("notify.sh");
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\nprintf '%s|%s|%s|%s|%s|%s' \"$KEEPSAKE_EVENT\" \"$KEEPSAKE_PROFILE\" \
                 \"$KEEPSAKE_COMMAND\" \"$KEEPSAKE_MESSAGE\" \"$KEEPSAKE_LAST_BACKUP\" \
                 \"$KEEPSAKE_HOST\" > {}\n",
                seen.display()
            ),
        )
        .unwrap();
        let command = CommandLine(vec![OsString::from("/bin/sh"), script.into_os_string()]);
        let notice = Notice {
            event: Event::Failure,
            profile: "home",
            command: "backup",
            message: "cannot reach backup.example.com",
            last_backup: Some(1_766_102_400),
            host: "laptop",
        };
        send(&command, &notice).unwrap();
        assert_eq!(
            std::fs::read_to_string(&seen).unwrap(),
            "failure|home|backup|cannot reach backup.example.com|2025-12-19T00:00:00Z|laptop"
        );

        let failing = CommandLine(vec![OsString::from("false")]);
        assert!(send(&failing, &notice).unwrap_err().contains("failed"));
        let missing = CommandLine(vec![OsString::from("/nonexistent/notify")]);
        assert!(send(&missing, &notice).unwrap_err().contains("cannot run"));
    }
}
