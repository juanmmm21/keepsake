//! De dónde sale la frase: un fichero que solo pueda leer su dueño o la terminal. Nunca un
//! argumento de la línea de órdenes, que verían otros usuarios con `ps`.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use ks_core::Passphrase;

pub fn from_file(path: &Path) -> Result<Passphrase, String> {
    let metadata =
        fs::metadata(path).map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    if metadata.permissions().mode() & 0o077 != 0 {
        return Err(format!(
            "{} can be read by other users; run `chmod 600` on it first",
            path.display()
        ));
    }
    let mut bytes =
        fs::read(path).map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    // Un salto de línea final lo añaden casi todos los editores; no es parte de la frase.
    if bytes.last() == Some(&b'\n') {
        bytes.pop();
        if bytes.last() == Some(&b'\r') {
            bytes.pop();
        }
    }
    if bytes.is_empty() {
        return Err(format!("{} is empty", path.display()));
    }
    Ok(Passphrase::new(bytes))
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
}
