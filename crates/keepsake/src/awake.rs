//! `--keep-awake`: que macOS no se duerma a mitad de una copia o de un mantenimiento.
//!
//! Dormido, nadie renueva el bloqueo del repositorio: al despertar, la orden lo da por perdido y
//! para. Se usa `caffeinate`, que viene con macOS, vigilando a este proceso (`-w`) en vez de
//! lanzándolo: así launchd sigue lanzando a keepsake, que es a quien el usuario da el permiso de
//! acceso al disco.
//!
//! No llega a todo: `-i` evita el sueño por inactividad y `-s` cualquier otro, pero macOS solo
//! atiende a `-s` con el equipo enchufado. Con batería y la tapa cerrada se duerme igual.

use std::process::{Child, Command, Stdio};

const CAFFEINATE: &str = "/usr/bin/caffeinate";

/// Mientras vive, macOS no se duerme (con los límites de arriba).
pub struct Awake {
    caffeinate: Child,
}

impl Awake {
    /// Sin `caffeinate` la orden sigue: es una ayuda, no algo que justifique quedarse sin copia.
    pub fn start() -> Option<Self> {
        if !cfg!(target_os = "macos") {
            return None;
        }
        let started = Command::new(CAFFEINATE)
            .args(["-i", "-s", "-w", &std::process::id().to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
        match started {
            Ok(caffeinate) => Some(Self { caffeinate }),
            Err(error) => {
                eprintln!("note: cannot keep the system awake with {CAFFEINATE}: {error}");
                None
            }
        }
    }
}

impl Drop for Awake {
    fn drop(&mut self) {
        // Si no se deja matar, acaba solo cuando termine este proceso (`-w`).
        if self.caffeinate.kill().is_ok() {
            let _ = self.caffeinate.wait();
        }
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use std::time::{Duration, Instant};

    use super::*;

    /// Lo que macOS dice que impide dormir por culpa de ese `caffeinate`.
    fn assertions_of(pid: u32) -> std::io::Result<String> {
        let output = Command::new("/usr/bin/pmset")
            .args(["-g", "assertions"])
            .output()?;
        Ok(String::from_utf8_lossy(&output.stdout)
            .lines()
            .filter(|line| line.contains(&format!("pid {pid}(caffeinate)")))
            .collect::<Vec<_>>()
            .join("\n"))
    }

    #[test]
    fn the_system_stays_awake_only_while_it_lives() {
        let awake = Awake::start().unwrap();
        let pid = awake.caffeinate.id();
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let held = assertions_of(pid).unwrap();
            if held.contains("PreventUserIdleSystemSleep") && held.contains("PreventSystemSleep") {
                break;
            }
            assert!(Instant::now() < deadline, "not held: {held:?}");
            std::thread::sleep(Duration::from_millis(50));
        }
        drop(awake);
        while !assertions_of(pid).unwrap().is_empty() {
            assert!(Instant::now() < deadline, "still held after dropping it");
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}
