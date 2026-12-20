//! Progreso en vivo de una copia: una línea en la terminal de errores que se repinta cada
//! cuarto de segundo desde un hilo aparte, para no frenar la copia ni ensuciar la salida.

use std::io::Write;
use std::sync::Arc;
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use ks_repo::{BackupProgress, ProgressReport};

use crate::format;

const REFRESH: Duration = Duration::from_millis(250);
/// Ancho si la terminal no lo dice en `COLUMNS` (casi nunca se exporta).
const DEFAULT_WIDTH: usize = 80;
/// Borra la línea entera y vuelve al principio.
pub const CLEAR_LINE: &str = "\r\x1b[2K";

pub struct Live {
    stop: Sender<()>,
    painter: JoinHandle<()>,
}

impl Live {
    pub fn start(progress: Arc<BackupProgress>) -> Self {
        let (stop, stopped) = mpsc::channel::<()>();
        let width = std::env::var("COLUMNS")
            .ok()
            .and_then(|columns| columns.trim().parse::<usize>().ok())
            .filter(|columns| *columns > 0)
            .unwrap_or(DEFAULT_WIDTH);
        let started = Instant::now();
        let painter = thread::spawn(move || {
            let mut err = std::io::stderr();
            loop {
                match stopped.recv_timeout(REFRESH) {
                    Err(RecvTimeoutError::Timeout) => {
                        // La última columna se deja libre: escribir en ella hace saltar de línea
                        // en algunas terminales.
                        let text = line(&progress.report(), started.elapsed(), width - 1);
                        // Si no se puede escribir en la terminal, se deja de pintar; la copia
                        // sigue igual.
                        if write!(err, "{CLEAR_LINE}{text}")
                            .and_then(|()| err.flush())
                            .is_err()
                        {
                            return;
                        }
                    }
                    Ok(()) | Err(RecvTimeoutError::Disconnected) => {
                        let _ = write!(err, "{CLEAR_LINE}").and_then(|()| err.flush());
                        return;
                    }
                }
            }
        });
        Self { stop, painter }
    }

    /// Para el hilo y deja la línea limpia para el resumen.
    pub fn finish(self) {
        drop(self.stop);
        if self.painter.join().is_err() {
            eprintln!("note: the progress display stopped early");
        }
    }
}

fn line(report: &ProgressReport, elapsed: Duration, width: usize) -> String {
    let seconds = elapsed.as_secs();
    let speed = if elapsed.as_secs_f64() > 0.0 {
        (report.bytes_read as f64 / elapsed.as_secs_f64()) as u64
    } else {
        0
    };
    let counters = format!(
        "[{}:{:02}] {} files, {} read ({}/s), {} uploaded",
        seconds / 60,
        seconds % 60,
        report.files,
        format::bytes(report.bytes_read),
        format::bytes(speed),
        format::bytes(report.bytes_uploaded),
    );
    let used = counters.chars().count();
    match &report.current {
        // Dos espacios de separación y al menos unos caracteres de ruta, o nada.
        Some(path) if width >= used + 2 + 8 => format!(
            "{counters}  {}",
            format::fit_left(&path.display().to_string(), width - used - 2)
        ),
        _ => format::fit_left(&counters, width),
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    fn report(current: Option<&str>) -> ProgressReport {
        ProgressReport {
            files: 12,
            bytes_read: 3 * 1024 * 1024,
            bytes_uploaded: 1024 * 1024,
            current: current.map(PathBuf::from),
        }
    }

    #[test]
    fn the_line_shows_counters_speed_and_the_current_file() {
        let text = line(
            &report(Some("/home/alice/docs/report.pdf")),
            Duration::from_secs(2),
            100,
        );
        assert_eq!(
            text,
            "[0:02] 12 files, 3.0 MiB read (1.5 MiB/s), 1.0 MiB uploaded  /home/alice/docs/report.pdf"
        );
    }

    #[test]
    fn the_line_never_goes_past_the_width() {
        let long = format!("/home/alice/{}", "x".repeat(200));
        for width in [10, 40, 79, 120] {
            let text = line(&report(Some(&long)), Duration::from_secs(65), width);
            assert!(text.chars().count() <= width, "{width}: {text}");
        }
        let text = line(&report(Some(&long)), Duration::from_secs(65), 79);
        assert!(text.starts_with("[1:05] 12 files"), "{text}");
        assert!(text.ends_with("xxx"), "{text}");
    }
}
