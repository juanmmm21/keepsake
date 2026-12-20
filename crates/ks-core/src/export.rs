//! Clave exportada (`key export`, ADR 0001): un fichero de clave fuera del almacén, en texto
//! para poder guardarlo en otro sitio o imprimirlo. Es la clave maestra envuelta con
//! Argon2id(frase), igual que en `keys/`, más el id del repositorio al que pertenece.
//!
//! ```text
//! -----BEGIN KEEPSAKE KEY-----
//! repository: <id del repositorio>
//! key: <BLAKE3 del fichero de clave, que lo nombra y detecta erratas>
//! <fichero de clave en CBOR, en hexadecimal, 64 caracteres por línea>
//! -----END KEEPSAKE KEY-----
//! ```
//!
//! Lo que haya fuera de las líneas BEGIN y END se ignora, para poder acompañarlo de una
//! explicación. Dentro, los espacios no cuentan: se puede volver a teclear desde el papel.

use crate::error::{Error, Result};
use crate::id::ObjectId;
use crate::keyfile::KeyFile;

const BEGIN: &str = "-----BEGIN KEEPSAKE KEY-----";
const END: &str = "-----END KEEPSAKE KEY-----";
const REPOSITORY: &str = "repository:";
const KEY: &str = "key:";
const HEX_PER_LINE: usize = 64;
const OBJECT: &str = "exported key";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportedKey {
    /// Id de `config` del repositorio: permite decir que la clave es de otro repositorio antes
    /// de pedir la frase.
    pub repository: ObjectId,
    pub key_file: KeyFile,
}

impl ExportedKey {
    pub fn to_text(&self) -> Result<String> {
        let bytes = self.key_file.to_bytes()?;
        let hex = hex_encode(&bytes);
        let mut text = format!(
            "{BEGIN}\n{REPOSITORY} {}\n{KEY} {}\n",
            self.repository,
            ObjectId::of_stored(&bytes)
        );
        for line in hex.as_bytes().chunks(HEX_PER_LINE) {
            // Los trozos de una cadena hexadecimal ASCII siguen siendo UTF-8 válido.
            text.push_str(&String::from_utf8_lossy(line));
            text.push('\n');
        }
        text.push_str(END);
        text.push('\n');
        Ok(text)
    }

    pub fn from_text(text: &str) -> Result<Self> {
        let malformed = |reason: &str| Error::malformed(OBJECT, reason);
        let mut lines = text.lines().map(str::trim);
        if !lines.by_ref().any(|line| line == BEGIN) {
            return Err(malformed("no BEGIN KEEPSAKE KEY line"));
        }
        let mut repository = None;
        let mut key = None;
        let mut hex = String::new();
        let mut ended = false;
        for line in lines.by_ref() {
            if line == END {
                ended = true;
                break;
            }
            if let Some(value) = line.strip_prefix(REPOSITORY) {
                repository = Some(parse_id(value, "repository id")?);
            } else if let Some(value) = line.strip_prefix(KEY) {
                key = Some(parse_id(value, "key id")?);
            } else {
                hex.extend(line.chars().filter(|c| !c.is_whitespace()));
            }
        }
        if !ended {
            return Err(malformed("no END KEEPSAKE KEY line"));
        }
        let repository = repository.ok_or_else(|| malformed("no repository line"))?;
        let key = key.ok_or_else(|| malformed("no key line"))?;
        let bytes = hex_decode(&hex).ok_or_else(|| malformed("the key is not hexadecimal"))?;
        if ObjectId::of_stored(&bytes) != key {
            return Err(malformed(
                "the key does not match its key line: a character was changed or left out",
            ));
        }
        Ok(Self {
            repository,
            key_file: KeyFile::from_stored(&key, &bytes)?,
        })
    }
}

fn parse_id(value: &str, what: &str) -> Result<ObjectId> {
    // Al volver a teclearlo puede llegar en mayúsculas; un id solo se escribe en minúsculas.
    let compact: String = value
        .chars()
        .filter(|c| !c.is_whitespace())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    compact
        .parse()
        .map_err(|_| Error::malformed(OBJECT, format!("invalid {what}")))
}

fn hex_encode(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        text.push(char::from(DIGITS[usize::from(byte >> 4)]));
        text.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    text
}

fn hex_decode(text: &str) -> Option<Vec<u8>> {
    let digits = text.as_bytes();
    if !digits.len().is_multiple_of(2) {
        return None;
    }
    digits
        .chunks(2)
        .map(|pair| {
            let high = char::from(pair[0]).to_digit(16)?;
            let low = char::from(pair[1]).to_digit(16)?;
            u8::try_from(high * 16 + low).ok()
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::MasterKey;
    use crate::keyfile::{KdfParams, Passphrase};

    const FAST: KdfParams = KdfParams {
        memory_kib: 64,
        iterations: 1,
        parallelism: 1,
    };

    fn exported() -> (MasterKey, ExportedKey) {
        let master = MasterKey::generate().unwrap();
        let key_file = KeyFile::create(&master, &Passphrase::new("paper"), FAST, 7).unwrap();
        let repository = ObjectId::of_stored(b"some repository");
        (
            master,
            ExportedKey {
                repository,
                key_file,
            },
        )
    }

    #[test]
    fn round_trips_through_text_and_still_opens() {
        let (master, exported) = exported();
        let text = exported.to_text().unwrap();
        assert!(text.lines().all(|line| line.len() <= 80));
        let parsed = ExportedKey::from_text(&text).unwrap();
        assert_eq!(parsed, exported);
        let unlocked = parsed
            .key_file
            .unlock(&Passphrase::new("paper"), "k")
            .unwrap();
        assert_eq!(unlocked.to_bytes(), master.to_bytes());
    }

    #[test]
    fn ignores_surrounding_text_and_retyping_whitespace() {
        let (_, exported) = exported();
        let text = exported.to_text().unwrap();
        let retyped: String = text
            .lines()
            .enumerate()
            .map(|(number, line)| match number {
                // Mayúsculas y espacios cada cuatro caracteres, como al copiar a mano.
                1 | 2 => line
                    .to_uppercase()
                    .replace("REPOSITORY:", "repository:")
                    .replace("KEY:", "key:"),
                _ if line.starts_with("-----") => line.to_owned(),
                _ => line
                    .to_uppercase()
                    .chars()
                    .collect::<Vec<_>>()
                    .chunks(4)
                    .map(|group| group.iter().collect::<String>())
                    .collect::<Vec<_>>()
                    .join(" "),
            })
            .collect::<Vec<_>>()
            .join("\n");
        let wrapped = format!("Keep this somewhere safe.\n\n{retyped}\nprinted on paper\n");
        assert_eq!(ExportedKey::from_text(&wrapped).unwrap(), exported);
    }

    #[test]
    fn a_typo_is_caught_by_the_key_line() {
        let (_, exported) = exported();
        let text = exported.to_text().unwrap();
        let mut lines: Vec<String> = text.lines().map(str::to_owned).collect();
        let body = &mut lines[3];
        let first = body.remove(0);
        body.insert(0, if first == '0' { '1' } else { '0' });
        let typo = lines.join("\n");
        let error = ExportedKey::from_text(&typo).unwrap_err().to_string();
        assert!(error.contains("does not match its key line"), "{error}");
    }

    #[test]
    fn refuses_cut_or_foreign_text() {
        let (_, exported) = exported();
        let text = exported.to_text().unwrap();
        let without_end = text.replace(END, "");
        assert!(ExportedKey::from_text(&without_end).is_err());
        assert!(ExportedKey::from_text("just some notes").is_err());
        let without_repository: String = text
            .lines()
            .filter(|line| !line.starts_with(REPOSITORY))
            .map(|line| format!("{line}\n"))
            .collect();
        assert!(ExportedKey::from_text(&without_repository).is_err());
        let odd = text.replacen("\n-----END", "a\n-----END", 1);
        assert!(ExportedKey::from_text(&odd).is_err());
    }
}
