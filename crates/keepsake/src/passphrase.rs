//! De dónde sale la frase: un fichero que solo pueda leer su dueño, una orden que la escribe, el
//! llavero del sistema o la terminal. Nunca un argumento de la línea de órdenes, que verían otros
//! usuarios con `ps`.

use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Stdio};

use ks_core::Passphrase;
use zeroize::Zeroizing;

/// Una orden como lista de argumentos, sin shell: nada de comillas ni variables que interpretar.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommandLine(pub Vec<OsString>);

impl CommandLine {
    /// En la línea de órdenes y en el entorno, las palabras separadas por espacios. Un argumento
    /// con espacios dentro va en el fichero de configuración, como lista.
    pub fn parse(text: &str) -> Result<Self, String> {
        let words: Vec<OsString> = text.split_whitespace().map(OsString::from).collect();
        if words.is_empty() {
            return Err("the command is empty".to_owned());
        }
        Ok(Self(words))
    }

    pub fn display(&self) -> String {
        self.0
            .iter()
            .map(|word| word.to_string_lossy())
            .collect::<Vec<_>>()
            .join(" ")
    }
}

/// Lee un fichero de secretos y se niega si otros usuarios pueden leerlo.
pub fn read_private(path: &Path) -> Result<Zeroizing<Vec<u8>>, String> {
    let metadata =
        fs::metadata(path).map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    if metadata.permissions().mode() & 0o077 != 0 {
        return Err(format!(
            "{} can be read by other users; run `chmod 600` on it first",
            path.display()
        ));
    }
    fs::read(path)
        .map(Zeroizing::new)
        .map_err(|error| format!("cannot read {}: {error}", path.display()))
}

pub fn from_file(path: &Path) -> Result<Passphrase, String> {
    let bytes = read_private(path)?;
    from_bytes(&bytes).ok_or_else(|| format!("{} is empty", path.display()))
}

/// Ejecuta la orden y toma lo que escribe en su salida. La terminal y los errores siguen siendo
/// los de keepsake, para que un gestor de contraseñas pueda preguntar o explicar por qué falla.
pub fn from_command(command: &CommandLine) -> Result<Passphrase, String> {
    let shown = command.display();
    let (program, args) = command
        .0
        .split_first()
        .ok_or_else(|| "the password command is empty".to_owned())?;
    let output = Command::new(program)
        .args(args)
        .stdin(Stdio::inherit())
        .stderr(Stdio::inherit())
        .output()
        .map_err(|error| format!("cannot run the password command `{shown}`: {error}"))?;
    let stdout = Zeroizing::new(output.stdout);
    if !output.status.success() {
        return Err(format!(
            "the password command `{shown}` failed ({})",
            output.status
        ));
    }
    from_bytes(&stdout).ok_or_else(|| format!("the password command `{shown}` printed nothing"))
}

/// Un salto de línea final lo añaden casi todos los editores y órdenes; no es parte de la frase.
pub fn from_bytes(bytes: &[u8]) -> Option<Passphrase> {
    let mut end = bytes.len();
    if end > 0 && bytes[end - 1] == b'\n' {
        end -= 1;
        if end > 0 && bytes[end - 1] == b'\r' {
            end -= 1;
        }
    }
    (end > 0).then(|| Passphrase::new(&bytes[..end]))
}

/// Pregunta en la terminal. `what` dice qué frase es («Repository passphrase», «New
/// passphrase»...); con `confirm`, se pide dos veces.
pub fn prompt(what: &str, confirm: bool) -> Result<Passphrase, String> {
    let read = |label: &str| {
        rpassword::prompt_password(label)
            .map_err(|error| format!("cannot read the passphrase from the terminal: {error}"))
    };
    let first = read(&format!("{what}: "))?;
    if first.is_empty() {
        return Err("the passphrase cannot be empty".to_owned());
    }
    if confirm && read(&format!("Repeat the {}: ", what.to_lowercase()))? != first {
        return Err("the two passphrases do not match".to_owned());
    }
    Ok(Passphrase::from(first))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_a_private_file_without_the_trailing_newline() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("passphrase");
        fs::write(&path, "correct horse\n").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(from_file(&path).unwrap().as_bytes(), b"correct horse");
    }

    #[test]
    fn refuses_files_readable_by_others_and_empty_ones() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("passphrase");
        fs::write(&path, "secret").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(from_file(&path).is_err());
        fs::write(&path, "\n").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(from_file(&path).is_err());
    }

    #[test]
    fn runs_the_command_without_a_shell_and_takes_its_output() {
        let command = CommandLine::parse("printf correct\\thorse\\r\\n").unwrap();
        assert_eq!(
            from_command(&command).unwrap().as_bytes(),
            b"correct\thorse"
        );
        // Sin shell, `$HOME` llega tal cual a `printf`.
        let command = CommandLine(vec!["printf".into(), "$HOME %s".into(), "x y".into()]);
        assert_eq!(from_command(&command).unwrap().as_bytes(), b"$HOME x y");
    }

    #[test]
    fn a_failing_missing_or_silent_command_is_an_error() {
        let failing = CommandLine::parse("false").unwrap();
        assert!(from_command(&failing).unwrap_err().contains("failed"));
        let missing = CommandLine::parse("keepsake-no-such-program").unwrap();
        assert!(from_command(&missing).unwrap_err().contains("cannot run"));
        let silent = CommandLine::parse("true").unwrap();
        assert!(
            from_command(&silent)
                .unwrap_err()
                .contains("printed nothing")
        );
        assert!(CommandLine::parse("  ").is_err());
    }
}
