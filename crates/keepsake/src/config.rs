//! Fichero de configuración en TOML con perfiles con nombre. Un perfil guarda lo mismo que se
//! puede dar en la línea de órdenes (dónde está el repositorio, qué copiar, qué dejar fuera,
//! cuánto guardar) para no repetirlo en cada llamada ni en el servicio que la programa.
//!
//! Lo que se da en la línea de órdenes o en una variable de entorno manda sobre el perfil, y el
//! perfil sobre los valores por defecto. Las listas que filtran (rutas, etiquetas, equipos) se
//! sustituyen; las exclusiones se suman, con las de la línea de órdenes después, para que un `!`
//! dado a mano pueda recuperar algo que el perfil deja fuera.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::time::Duration;

use ks_repo::{DrillSample, GroupBy};
use serde::Deserialize;
use serde::de::{self, Deserializer, Visitor};
use toml::Spanned;

use crate::notify::{ProfileWatch, Settings};
use crate::passphrase::CommandLine;
use crate::schedule::{PassphraseSource, ProfileSchedule, ScheduleSection};
use crate::{Cli, Command};

/// El fichero entero: solo perfiles, para que una clave mal escrita fuera de ellos no pase
/// desapercibida.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigFile {
    #[serde(default)]
    profiles: BTreeMap<String, Profile>,
}

/// Rutas con su posición en el fichero: se expanden después (`~/`), cuando se sabe qué es
/// HOME, y si están mal el error dice la línea.
type ConfigPath = Spanned<String>;

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Profile {
    repository: Option<ConfigPath>,
    password_file: Option<ConfigPath>,
    password_command: Option<CommandField>,
    #[serde(default)]
    keyring: bool,
    s3_credentials_file: Option<ConfigPath>,
    cache_dir: Option<ConfigPath>,
    #[serde(default)]
    no_cache: bool,
    retries: Option<u32>,
    limit_upload: Option<u64>,
    limit_download: Option<u64>,
    s3_region: Option<String>,
    #[serde(default)]
    s3_virtual_host: bool,
    sftp_key: Option<ConfigPath>,
    sftp_known_hosts: Option<ConfigPath>,
    #[serde(default)]
    backup: BackupSection,
    #[serde(default)]
    forget: ForgetSection,
    #[serde(default)]
    prune: PruneSection,
    #[serde(default)]
    check: CheckSection,
    /// Con la sección, aunque esté vacía, el mantenimiento programado acaba con un simulacro.
    drill: Option<DrillSection>,
    #[serde(default)]
    schedule: ScheduleSection,
    notify: Option<NotifySection>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct BackupSection {
    #[serde(default)]
    paths: Vec<ConfigPath>,
    #[serde(default)]
    tags: Vec<String>,
    host: Option<String>,
    threads: Option<NonZeroUsize>,
    #[serde(default)]
    exclude: Vec<String>,
    #[serde(default)]
    exclude_file: Vec<ConfigPath>,
    #[serde(default)]
    exclude_caches: bool,
    #[serde(default)]
    exclude_if_present: Vec<String>,
    #[serde(default)]
    one_file_system: bool,
    #[serde(default)]
    exclude_cloud_only: bool,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct ForgetSection {
    keep_last: Option<u32>,
    keep_hourly: Option<u32>,
    keep_daily: Option<u32>,
    keep_weekly: Option<u32>,
    keep_monthly: Option<u32>,
    keep_yearly: Option<u32>,
    #[serde(default)]
    keep_tag: Vec<String>,
    #[serde(default)]
    host: Vec<String>,
    #[serde(default)]
    tag: Vec<String>,
    group_by: Option<GroupByField>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct PruneSection {
    margin: Option<Margin>,
    max_unused: Option<MaxUnused>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct CheckSection {
    read_data: Option<ReadData>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct DrillSection {
    sample: Option<Sample>,
}

/// `sample = 20` (ficheros) o `"5%"` (un porcentaje de ellos).
#[derive(Debug)]
struct Sample(DrillSample);

impl<'de> Deserialize<'de> for Sample {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct SampleVisitor;

        impl Visitor<'_> for SampleVisitor {
            type Value = Sample;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("a number of files such as 20 or a percentage such as \"5%\"")
            }

            fn visit_str<E: de::Error>(self, text: &str) -> Result<Sample, E> {
                crate::parse_sample(text).map(Sample).map_err(E::custom)
            }

            fn visit_i64<E: de::Error>(self, value: i64) -> Result<Sample, E> {
                self.visit_str(&value.to_string())
            }

            fn visit_u64<E: de::Error>(self, value: u64) -> Result<Sample, E> {
                self.visit_str(&value.to_string())
            }
        }

        deserializer.deserialize_any(SampleVisitor)
    }
}

/// Sin `command` no hay sección: un plazo sin nadie a quien avisar no serviría de nada.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct NotifySection {
    command: CommandField,
    stale_after: Option<StaleAfter>,
}

#[derive(Debug)]
struct StaleAfter(Duration);

impl<'de> Deserialize<'de> for StaleAfter {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        crate::notify::parse_stale_after(&text)
            .map(Self)
            .map_err(de::Error::custom)
    }
}

/// Los valores con su propio formato se comprueban al leer el fichero, con las mismas reglas que
/// en la línea de órdenes: así el error sale con la línea del TOML.
#[derive(Debug)]
struct GroupByField(GroupBy);

impl<'de> Deserialize<'de> for GroupByField {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        crate::parse_group_by(&text)
            .map(Self)
            .map_err(de::Error::custom)
    }
}

/// `password-command = "pass show keepsake"` (palabras separadas por espacios, como en la línea
/// de órdenes) o `["pass", "show", "my keepsake"]`, para argumentos con espacios dentro. Igual
/// para la orden de aviso.
#[derive(Debug)]
struct CommandField(CommandLine);

impl<'de> Deserialize<'de> for CommandField {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Written {
            Words(String),
            List(Vec<String>),
        }

        let command = match Written::deserialize(deserializer).map_err(|_| {
            de::Error::custom("expected the command as a string or a list of strings")
        })? {
            Written::Words(text) => CommandLine::parse(&text).map_err(de::Error::custom)?,
            Written::List(words) if words.first().is_some_and(|program| !program.is_empty()) => {
                CommandLine(words.into_iter().map(OsString::from).collect())
            }
            Written::List(_) => return Err(de::Error::custom("the command is empty")),
        };
        Ok(Self(command))
    }
}

#[derive(Debug)]
struct Margin(Duration);

impl<'de> Deserialize<'de> for Margin {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        crate::parse_margin(&text)
            .map(Self)
            .map_err(de::Error::custom)
    }
}

#[derive(Debug)]
struct MaxUnused(u8);

impl<'de> Deserialize<'de> for MaxUnused {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = u8::deserialize(deserializer)?;
        if value > 100 {
            return Err(de::Error::custom(format!(
                "{value} is not a percentage from 0 to 100"
            )));
        }
        Ok(Self(value))
    }
}

/// `read-data = 10`, `2.5` o `"10%"`: el porcentaje de paquetes que baja `check`.
#[derive(Debug)]
struct ReadData(f64);

impl<'de> Deserialize<'de> for ReadData {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct PercentVisitor;

        impl Visitor<'_> for PercentVisitor {
            type Value = ReadData;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("a percentage such as 10, 2.5 or \"10%\"")
            }

            fn visit_str<E: de::Error>(self, text: &str) -> Result<ReadData, E> {
                crate::parse_percent(text).map(ReadData).map_err(E::custom)
            }

            fn visit_i64<E: de::Error>(self, value: i64) -> Result<ReadData, E> {
                self.visit_str(&value.to_string())
            }

            fn visit_u64<E: de::Error>(self, value: u64) -> Result<ReadData, E> {
                self.visit_str(&value.to_string())
            }

            fn visit_f64<E: de::Error>(self, value: f64) -> Result<ReadData, E> {
                self.visit_str(&value.to_string())
            }
        }

        deserializer.deserialize_any(PercentVisitor)
    }
}

/// Un fichero ya leído, con su texto para poder decir en qué línea está cada ruta.
pub struct Config {
    path: PathBuf,
    text: String,
    profiles: BTreeMap<String, Profile>,
}

impl Config {
    pub fn load(path: &Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
        Self::parse(path, text)
    }

    fn parse(path: &Path, text: String) -> Result<Self, String> {
        let file: ConfigFile = toml::from_str(&text)
            .map_err(|error| format!("{}: {}", path.display(), error.to_string().trim_end()))?;
        Ok(Self {
            path: path.to_owned(),
            text,
            profiles: file.profiles,
        })
    }

    /// Saca el perfil pedido; si no está, el error dice cuáles hay.
    pub fn take_profile(&mut self, name: &str) -> Result<Profile, String> {
        self.profiles.remove(name).ok_or_else(|| {
            let known: Vec<&str> = self.profiles.keys().map(String::as_str).collect();
            if known.is_empty() {
                format!("{} has no profiles", self.path.display())
            } else {
                format!(
                    "{} has no profile {name:?}; it has {}",
                    self.path.display(),
                    known.join(", ")
                )
            }
        })
    }

    fn line(&self, offset: usize) -> usize {
        self.text
            .get(..offset)
            .map_or(0, |before| before.matches('\n').count())
            + 1
    }

    /// `~/` se expande con HOME; cualquier otra ruta relativa es un error: el fichero lo leen
    /// servicios que arrancan en cualquier carpeta, y una ruta relativa cambiaría de sitio.
    fn path(&self, value: &ConfigPath, home: Option<&Path>) -> Result<PathBuf, String> {
        let text = value.get_ref();
        let wrong = |why: String| {
            format!(
                "{}, line {}: {text:?} {why}",
                self.path.display(),
                self.line(value.span().start)
            )
        };
        let path = if let Some(rest) = text.strip_prefix("~/") {
            home.ok_or_else(|| wrong("starts with ~/ but HOME is not set".to_owned()))?
                .join(rest)
        } else if text == "~" {
            home.ok_or_else(|| wrong("is ~ but HOME is not set".to_owned()))?
                .to_owned()
        } else {
            PathBuf::from(text)
        };
        if !path.is_absolute() {
            return Err(wrong(
                "is relative: use an absolute path or one starting with ~/".to_owned(),
            ));
        }
        Ok(path)
    }

    fn paths(&self, values: &[ConfigPath], home: Option<&Path>) -> Result<Vec<PathBuf>, String> {
        values.iter().map(|value| self.path(value, home)).collect()
    }

    /// Un almacén remoto va tal cual; una carpeta local, como cualquier otra ruta.
    fn repository(&self, value: &ConfigPath, home: Option<&Path>) -> Result<OsString, String> {
        let text = value.get_ref();
        if text.starts_with(ks_repo::s3::URL_SCHEME) || text.starts_with(ks_repo::sftp::URL_SCHEME)
        {
            Ok(OsString::from(text))
        } else {
            Ok(self.path(value, home)?.into_os_string())
        }
    }

    /// Rellena en `cli` lo que no se dio a mano con lo que dice el perfil.
    pub fn apply(
        &self,
        name: &str,
        profile: Profile,
        cli: &mut Cli,
        home: Option<&Path>,
    ) -> Result<(), String> {
        // `schedule` mira el perfil tal cual, antes de mezclarlo con la línea de órdenes.
        let schedule = ProfileSchedule {
            has_repository: profile.repository.is_some(),
            has_paths: !profile.backup.paths.is_empty(),
            has_policy: [
                profile.forget.keep_last,
                profile.forget.keep_hourly,
                profile.forget.keep_daily,
                profile.forget.keep_weekly,
                profile.forget.keep_monthly,
                profile.forget.keep_yearly,
            ]
            .iter()
            .any(|count| count.is_some_and(|count| count > 0))
                || !profile.forget.keep_tag.is_empty(),
            passphrase: if profile.password_file.is_some() || profile.password_command.is_some() {
                PassphraseSource::FileOrCommand
            } else if profile.keyring {
                PassphraseSource::Keyring
            } else {
                PassphraseSource::Terminal
            },
            watch: profile
                .notify
                .as_ref()
                .is_some_and(|notify| notify.stale_after.is_some()),
            drill: profile.drill.is_some(),
            backup: Vec::new(),
            maintenance: Vec::new(),
        };
        let mut watch = ProfileWatch {
            profile: name.to_owned(),
            settings: profile.notify.map(|notify| Settings {
                command: notify.command.0,
                stale_after: notify.stale_after.map(|limit| limit.0),
            }),
            backup_of_profile_paths: false,
        };
        let optional_path = |value: &Option<ConfigPath>| {
            value
                .as_ref()
                .map(|value| self.path(value, home))
                .transpose()
        };
        if cli.repo.is_none() {
            cli.repo = profile
                .repository
                .as_ref()
                .map(|value| self.repository(value, home))
                .transpose()?;
        }
        // La frase sale de un solo sitio: si se da a mano un fichero o una orden, no se mira
        // ninguno de los dos en el perfil.
        if cli.password_file.is_none() && cli.password_command.is_none() {
            cli.password_file = optional_path(&profile.password_file)?;
            cli.password_command = profile.password_command.map(|command| command.0);
        }
        cli.keyring |= profile.keyring;
        fill(
            &mut cli.s3_credentials_file,
            optional_path(&profile.s3_credentials_file)?,
        );
        fill(&mut cli.cache_dir, optional_path(&profile.cache_dir)?);
        cli.no_cache |= profile.no_cache;
        fill(&mut cli.retries, profile.retries);
        fill(&mut cli.limit_upload, profile.limit_upload);
        fill(&mut cli.limit_download, profile.limit_download);
        fill(&mut cli.s3_region, profile.s3_region);
        cli.s3_virtual_host |= profile.s3_virtual_host;
        fill(&mut cli.sftp_key, optional_path(&profile.sftp_key)?);
        fill(
            &mut cli.sftp_known_hosts,
            optional_path(&profile.sftp_known_hosts)?,
        );

        match &mut cli.command {
            Command::Backup {
                paths,
                tags,
                host,
                threads,
                exclude,
                ..
            } => {
                let section = profile.backup;
                if paths.is_empty() {
                    *paths = self.paths(&section.paths, home)?;
                    watch.backup_of_profile_paths = !paths.is_empty();
                }
                if tags.is_empty() {
                    *tags = section.tags;
                }
                fill(host, section.host);
                fill(threads, section.threads);
                exclude.patterns.splice(0..0, section.exclude);
                exclude
                    .files
                    .splice(0..0, self.paths(&section.exclude_file, home)?);
                exclude.markers.splice(
                    0..0,
                    section.exclude_if_present.into_iter().map(OsString::from),
                );
                exclude.exclude_caches |= section.exclude_caches;
                exclude.one_file_system |= section.one_file_system;
                exclude.exclude_cloud_only |= section.exclude_cloud_only;
            }
            Command::Forget {
                policy,
                hosts,
                tags,
                group_by,
                ..
            } => {
                let section = profile.forget;
                // La política va entera: mezclar reglas de los dos sitios daría una que no está
                // escrita en ninguno.
                if policy.is_unset() {
                    policy.keep_last = section.keep_last;
                    policy.keep_hourly = section.keep_hourly;
                    policy.keep_daily = section.keep_daily;
                    policy.keep_weekly = section.keep_weekly;
                    policy.keep_monthly = section.keep_monthly;
                    policy.keep_yearly = section.keep_yearly;
                    policy.keep_tag = section.keep_tag;
                }
                if hosts.is_empty() {
                    *hosts = section.host;
                }
                if tags.is_empty() {
                    *tags = section.tag;
                }
                fill(group_by, section.group_by.map(|field| field.0));
            }
            Command::Prune {
                margin, max_unused, ..
            } => {
                fill(margin, profile.prune.margin.map(|margin| margin.0));
                fill(max_unused, profile.prune.max_unused.map(|max| max.0));
            }
            Command::Check { read_data, .. } => {
                fill(read_data, profile.check.read_data.map(|percent| percent.0));
            }
            Command::Drill { sample, host, .. } => {
                fill(
                    sample,
                    profile.drill.and_then(|drill| drill.sample).map(|s| s.0),
                );
                // Las instantáneas de este equipo llevan el nombre que les pone la copia.
                fill(host, profile.backup.host);
            }
            Command::Schedule(args) => {
                args.profile = Some(ProfileSchedule {
                    backup: profile.schedule.backup.0,
                    maintenance: profile.schedule.maintenance.0,
                    ..schedule
                });
            }
            Command::Init
            | Command::Snapshots
            | Command::Ls { .. }
            | Command::Restore { .. }
            | Command::Diff { .. }
            | Command::Key { .. }
            | Command::Repair { .. }
            | Command::Unlock { .. }
            | Command::Keyring { .. }
            | Command::LastBackup => {}
        }
        cli.watch = Some(watch);
        Ok(())
    }
}

fn fill<T>(slot: &mut Option<T>, value: Option<T>) {
    if slot.is_none() {
        *slot = value;
    }
}

/// `$XDG_CONFIG_HOME/keepsake/config.toml` o `~/.config/keepsake/config.toml`, también en macOS:
/// es donde se busca en las herramientas de terminal, y así el mismo montaje vale en los dos.
pub fn default_path(home: Option<&Path>) -> Option<PathBuf> {
    let base = match std::env::var_os("XDG_CONFIG_HOME").filter(|dir| !dir.is_empty()) {
        Some(dir) => PathBuf::from(dir),
        None => home?.join(".config"),
    };
    Some(base.join("keepsake").join("config.toml"))
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::*;

    const EXAMPLE: &str = r#"
# Copia diaria de la carpeta de casa.
[profiles.home]
repository = "sftp://alice@backup.example.com/srv/keepsake"
password-file = "~/.config/keepsake/home.passphrase"
sftp-known-hosts = "/home/alice/.ssh/known_hosts"
retries = 8
limit-upload = 2048

[profiles.home.backup]
paths = ["~/Documents", "/home/alice/Pictures"]
tags = ["daily"]
exclude = ["*.tmp", "/home/alice/Documents/scratch"]
exclude-file = ["~/.config/keepsake/home.exclude"]
exclude-caches = true
exclude-cloud-only = true
exclude-if-present = [".nobackup"]
one-file-system = true

[profiles.home.forget]
keep-daily = 7
keep-weekly = 4
keep-monthly = 12
group-by = "host"

[profiles.home.prune]
margin = "48h"
max-unused = 10

[profiles.home.check]
read-data = "5%"

[profiles.offsite]
repository = "s3:https://backup.example.com/example-bucket/alice"
s3-region = "eu-west-1"
"#;

    const HOME: &str = "/home/alice";

    fn config(text: &str) -> Result<Config, String> {
        Config::parse(Path::new("config.toml"), text.to_owned())
    }

    fn applied(text: &str, profile: &str, args: &[&str]) -> Result<Cli, String> {
        let mut config = config(text)?;
        let profile = config.take_profile(profile)?;
        let mut cli = Cli::try_parse_from(args).map_err(|error| error.to_string())?;
        config.apply("test", profile, &mut cli, Some(Path::new(HOME)))?;
        Ok(cli)
    }

    #[test]
    fn a_profile_fills_what_the_command_line_leaves_out() {
        let cli = applied(EXAMPLE, "home", &["keepsake", "backup"]).unwrap();
        assert_eq!(
            cli.repo.as_deref(),
            Some(std::ffi::OsStr::new(
                "sftp://alice@backup.example.com/srv/keepsake"
            ))
        );
        assert_eq!(
            cli.password_file.as_deref(),
            Some(Path::new("/home/alice/.config/keepsake/home.passphrase"))
        );
        assert_eq!(cli.retries, Some(8));
        assert_eq!(cli.limit_upload, Some(2048));
        let Command::Backup {
            paths,
            tags,
            exclude,
            ..
        } = &cli.command
        else {
            panic!("not a backup: {:?}", cli.command);
        };
        assert_eq!(
            paths,
            &[
                PathBuf::from("/home/alice/Documents"),
                PathBuf::from("/home/alice/Pictures")
            ]
        );
        assert_eq!(tags, &["daily"]);
        assert_eq!(exclude.patterns, ["*.tmp", "/home/alice/Documents/scratch"]);
        assert_eq!(
            exclude.files,
            [PathBuf::from("/home/alice/.config/keepsake/home.exclude")]
        );
        assert_eq!(exclude.markers, [OsString::from(".nobackup")]);
        assert!(exclude.exclude_caches && exclude.one_file_system && exclude.exclude_cloud_only);
    }

    #[test]
    fn the_command_line_wins_and_exclusions_add_up() {
        let cli = applied(
            EXAMPLE,
            "home",
            &[
                "keepsake",
                "--repo",
                "/srv/other",
                "--retries",
                "0",
                "backup",
                "/home/alice/Music",
                "--tag",
                "manual",
                "--exclude",
                "!/home/alice/Documents/scratch/keep",
            ],
        )
        .unwrap();
        assert_eq!(
            cli.repo.as_deref(),
            Some(std::ffi::OsStr::new("/srv/other"))
        );
        assert_eq!(cli.retries, Some(0));
        let Command::Backup {
            paths,
            tags,
            exclude,
            ..
        } = &cli.command
        else {
            panic!("not a backup: {:?}", cli.command);
        };
        assert_eq!(paths, &[PathBuf::from("/home/alice/Music")]);
        assert_eq!(tags, &["manual"]);
        // Las del perfil primero: la de la línea de órdenes puede recuperar lo que dejan fuera.
        assert_eq!(
            exclude.patterns,
            [
                "*.tmp",
                "/home/alice/Documents/scratch",
                "!/home/alice/Documents/scratch/keep"
            ]
        );
    }

    #[test]
    fn forget_takes_the_whole_policy_from_one_place() {
        let cli = applied(EXAMPLE, "home", &["keepsake", "forget"]).unwrap();
        let Command::Forget {
            policy, group_by, ..
        } = &cli.command
        else {
            panic!("not a forget: {:?}", cli.command);
        };
        let policy = policy.policy();
        assert_eq!((policy.daily, policy.weekly, policy.monthly), (7, 4, 12));
        assert_eq!(
            *group_by,
            Some(GroupBy {
                host: true,
                paths: false,
                tags: false
            })
        );

        let cli = applied(EXAMPLE, "home", &["keepsake", "forget", "--keep-last", "3"]).unwrap();
        let Command::Forget { policy, .. } = &cli.command else {
            panic!("not a forget: {:?}", cli.command);
        };
        let policy = policy.policy();
        assert_eq!((policy.last, policy.daily, policy.monthly), (3, 0, 0));
    }

    #[test]
    fn prune_and_check_settings_come_from_the_profile() {
        let cli = applied(EXAMPLE, "home", &["keepsake", "prune"]).unwrap();
        let Command::Prune {
            margin, max_unused, ..
        } = &cli.command
        else {
            panic!("not a prune: {:?}", cli.command);
        };
        assert_eq!(*margin, Some(Duration::from_secs(48 * 3600)));
        assert_eq!(*max_unused, Some(10));

        let cli = applied(EXAMPLE, "home", &["keepsake", "check"]).unwrap();
        let Command::Check { read_data, .. } = &cli.command else {
            panic!("not a check: {:?}", cli.command);
        };
        assert_eq!(*read_data, Some(0.05));

        let cli = applied(EXAMPLE, "offsite", &["keepsake", "check"]).unwrap();
        assert_eq!(
            cli.repo.as_deref(),
            Some(std::ffi::OsStr::new(
                "s3:https://backup.example.com/example-bucket/alice"
            ))
        );
        assert_eq!(cli.s3_region.as_deref(), Some("eu-west-1"));
        let Command::Check { read_data, .. } = &cli.command else {
            panic!("not a check: {:?}", cli.command);
        };
        assert_eq!(*read_data, None);
    }

    #[test]
    fn read_data_takes_numbers_and_percent_strings() {
        for (value, expected) in [("10", 0.1), ("2.5", 0.025), ("\"100%\"", 1.0)] {
            let text = format!("[profiles.a.check]\nread-data = {value}\n");
            let cli = applied(&text, "a", &["keepsake", "check"]).unwrap();
            let Command::Check { read_data, .. } = &cli.command else {
                panic!("not a check");
            };
            assert_eq!(*read_data, Some(expected), "{value}");
        }
    }

    #[test]
    fn drill_takes_its_sample_and_the_backup_host_from_the_profile() {
        let text = "[profiles.a.backup]\nhost = \"laptop\"\n[profiles.a.drill]\nsample = 7\n";
        let cli = applied(text, "a", &["keepsake", "drill"]).unwrap();
        let Command::Drill { sample, host, .. } = &cli.command else {
            panic!("not a drill: {:?}", cli.command);
        };
        assert_eq!(*sample, Some(DrillSample::Files(7)));
        assert_eq!(host.as_deref(), Some("laptop"));

        let text = "[profiles.a.drill]\nsample = \"5%\"\n";
        let cli = applied(text, "a", &["keepsake", "drill", "--sample", "3"]).unwrap();
        let Command::Drill { sample, host, .. } = &cli.command else {
            panic!("not a drill");
        };
        assert_eq!(*sample, Some(DrillSample::Files(3)));
        assert_eq!(*host, None);
        let cli = applied(text, "a", &["keepsake", "drill"]).unwrap();
        let Command::Drill { sample, .. } = &cli.command else {
            panic!("not a drill");
        };
        assert_eq!(*sample, Some(DrillSample::Share(0.05)));

        for bad in ["0", "\"lots\"", "-2", "\"0%\""] {
            let text = format!("[profiles.a.drill]\nsample = {bad}\n");
            let error = applied(&text, "a", &["keepsake", "drill"]).unwrap_err();
            assert!(error.contains("line 2"), "{bad}: {error}");
        }
    }

    #[test]
    fn a_drill_section_adds_the_drill_to_the_scheduled_maintenance() {
        let schedule_of = |text: &str| {
            let cli = applied(text, "a", &["keepsake", "schedule"]).unwrap();
            let Command::Schedule(args) = cli.command else {
                panic!("not a schedule");
            };
            args.profile.unwrap()
        };
        assert!(!schedule_of("[profiles.a]\n").drill);
        assert!(schedule_of("[profiles.a.drill]\n").drill);
    }

    fn error_of(text: &str) -> String {
        match applied(text, "a", &["keepsake", "backup"]) {
            Ok(cli) => panic!("{text:?} was accepted: {cli:?}"),
            Err(error) => error,
        }
    }

    #[test]
    fn mistakes_name_the_line() {
        let cases = [
            (
                "[profiles.a]\nrepository = \"/srv/r\"\nretires = 3\n",
                "line 3",
            ),
            (
                "[profiles.a]\n\n[profiles.a.prune]\nmargin = \"1 fortnight\"\n",
                "line 4",
            ),
            ("[profiles.a.prune]\nmax-unused = 120\n", "line 2"),
            ("[profiles.a.forget]\ngroup-by = \"host,owner\"\n", "line 2"),
            ("[profiles.a.check]\nread-data = 0\n", "line 2"),
            ("[profiles.a.backup]\nthreads = 0\n", "line 2"),
            ("[profiles.a]\nrepository = 3\n", "line 2"),
            ("[profile.a]\n", "line 1"),
            ("[profiles.a]\n\npassword-command = []\n", "line 3"),
            ("[profiles.a]\npassword-command = \"  \"\n", "line 2"),
            ("[profiles.a]\npassword-command = 7\n", "line 2"),
        ];
        for (text, line) in cases {
            let error = error_of(text);
            assert!(error.contains(line), "{text:?}: {error}");
            assert!(error.starts_with("config.toml"), "{text:?}: {error}");
        }
    }

    #[test]
    fn where_the_secrets_come_from() {
        let text = r#"
[profiles.a]
repository = "s3:https://backup.example.com/example-bucket"
password-command = "pass show keepsake"
keyring = true
s3-credentials-file = "~/.config/keepsake/s3.credentials"

[profiles.b]
password-command = ["secret-tool", "lookup", "app", "my keepsake"]
password-file = "/home/alice/p"
"#;
        let cli = applied(text, "a", &["keepsake", "snapshots"]).unwrap();
        assert_eq!(
            cli.password_command,
            Some(CommandLine::parse("pass show keepsake").unwrap())
        );
        assert!(cli.keyring);
        assert_eq!(
            cli.s3_credentials_file.as_deref(),
            Some(Path::new("/home/alice/.config/keepsake/s3.credentials"))
        );

        // Una lista guarda los espacios dentro de un argumento; el perfil puede traer los dos
        // y es al usarlos cuando se avisa.
        let cli = applied(text, "b", &["keepsake", "snapshots"]).unwrap();
        assert_eq!(
            cli.password_command.map(|command| command.0),
            Some(
                ["secret-tool", "lookup", "app", "my keepsake"]
                    .map(OsString::from)
                    .to_vec()
            )
        );
        assert!(cli.password_file.is_some());

        // Un fichero dado a mano deja fuera la orden del perfil, y al revés.
        let cli = applied(
            text,
            "a",
            &["keepsake", "--password-file", "/home/alice/q", "snapshots"],
        )
        .unwrap();
        assert_eq!(cli.password_command, None);
        assert!(cli.keyring);
        let cli = applied(
            text,
            "b",
            &[
                "keepsake",
                "--password-command",
                "cat /home/alice/q",
                "snapshots",
            ],
        )
        .unwrap();
        assert_eq!(cli.password_file, None);
        assert_eq!(
            cli.password_command,
            Some(CommandLine::parse("cat /home/alice/q").unwrap())
        );
    }

    #[test]
    fn relative_paths_are_refused_with_their_line() {
        let error = error_of("[profiles.a]\n\n[profiles.a.backup]\npaths = [\"Documents\"]\n");
        assert!(error.contains("line 4"), "{error}");
        assert!(error.contains("\"Documents\" is relative"), "{error}");
        let error = error_of("[profiles.a]\nrepository = \"backups\"\n");
        assert!(error.contains("line 2"), "{error}");
    }

    #[test]
    fn a_tilde_needs_a_home() {
        let mut config = config("[profiles.a]\npassword-file = \"~/p\"\n").unwrap();
        let profile = config.take_profile("a").unwrap();
        let mut cli = Cli::try_parse_from(["keepsake", "snapshots"]).unwrap();
        let error = config.apply("test", profile, &mut cli, None).unwrap_err();
        assert!(error.contains("HOME is not set"), "{error}");
    }

    #[test]
    fn an_unknown_profile_lists_the_known_ones() {
        let mut example = config(EXAMPLE).unwrap();
        let error = example.take_profile("work").err().unwrap();
        assert!(error.contains("home, offsite"), "{error}");
        let mut empty = config("").unwrap();
        let error = empty.take_profile("work").err().unwrap();
        assert!(error.contains("has no profiles"), "{error}");
    }

    fn schedule_of(text: &str) -> crate::schedule::ProfileSchedule {
        let cli = applied(text, "home", &["keepsake", "--repo", "/srv/r", "schedule"]).unwrap();
        let Command::Schedule(args) = cli.command else {
            panic!("not a schedule: {:?}", cli.command);
        };
        args.profile.unwrap()
    }

    #[test]
    fn the_schedule_comes_from_the_profile_alone() {
        let text = format!(
            "{EXAMPLE}\n[profiles.home.schedule]\nbackup = [\"daily 02:30\", \"daily 14:30\"]\n\
             maintenance = \"weekly sun 04:00\"\n"
        );
        let schedule = schedule_of(&text);
        assert_eq!(schedule.backup.len(), 2);
        assert_eq!(schedule.maintenance.len(), 1);
        assert_eq!(schedule.backup[1].to_string(), "daily at 14:30");
        assert!(schedule.has_repository && schedule.has_paths && schedule.has_policy);
        assert_eq!(schedule.passphrase, PassphraseSource::FileOrCommand);

        // `--repo` dado a mano no cuenta: el servicio solo tendrá el perfil.
        let bare = schedule_of("[profiles.home]\nkeyring = true\n");
        assert!(!bare.has_repository && !bare.has_paths && !bare.has_policy);
        assert!(bare.backup.is_empty() && bare.maintenance.is_empty());
        assert_eq!(bare.passphrase, PassphraseSource::Keyring);
        let zero = schedule_of("[profiles.home.forget]\nkeep-daily = 0\n");
        assert!(!zero.has_policy);
        assert_eq!(zero.passphrase, PassphraseSource::Terminal);
    }

    #[test]
    fn the_notify_section_reaches_the_watch_and_the_schedule() {
        let text = format!(
            "{EXAMPLE}\n[profiles.home.notify]\ncommand = [\"notify-send\", \"keepsake failed\"]\n\
             stale-after = \"3d\"\n"
        );
        let cli = applied(&text, "home", &["keepsake", "backup"]).unwrap();
        let watch = cli.watch.unwrap();
        assert_eq!(watch.profile, "test");
        assert!(watch.backup_of_profile_paths);
        let settings = watch.settings.unwrap();
        assert_eq!(
            settings.command,
            CommandLine(vec!["notify-send".into(), "keepsake failed".into()])
        );
        assert_eq!(settings.stale_after, Some(Duration::from_secs(3 * 86_400)));
        assert!(schedule_of(&text).watch);

        // Una copia de otras rutas dadas a mano no es la copia del perfil.
        let cli = applied(&text, "home", &["keepsake", "backup", "/tmp/elsewhere"]).unwrap();
        assert!(!cli.watch.unwrap().backup_of_profile_paths);
        // Sin plazo, solo avisos al fallar y nada que vigilar cada hora.
        let plain = "[profiles.home.notify]\ncommand = \"logger keepsake\"\n";
        assert!(!schedule_of(plain).watch);
        let cli = applied(plain, "home", &["keepsake", "--repo", "/srv/r", "check"]).unwrap();
        assert_eq!(cli.watch.unwrap().settings.unwrap().stale_after, None);
        // Sin sección, el perfil se sigue vigilando (se apuntan sus copias) pero sin orden.
        let cli = applied(EXAMPLE, "home", &["keepsake", "snapshots"]).unwrap();
        assert!(cli.watch.unwrap().settings.is_none());
    }

    #[test]
    fn a_wrong_notify_section_names_the_line() {
        let error = error_of("[profiles.a.notify]\nstale-after = \"3d\"\n");
        assert!(error.contains("command"), "{error}");
        let error = error_of("[profiles.a.notify]\ncommand = \"true\"\nstale-after = \"soon\"\n");
        assert!(error.contains("line 3"), "{error}");
        assert!(error.contains("3d, 36h or 90m"), "{error}");
        let error = error_of("[profiles.a.notify]\ncommand = []\n");
        assert!(error.contains("empty"), "{error}");
    }

    #[test]
    fn a_wrong_schedule_names_the_line() {
        let error = error_of("[profiles.a]\n\n[profiles.a.schedule]\nbackup = \"daily 25:00\"\n");
        assert!(error.contains("line 4"), "{error}");
        assert!(error.contains("not a schedule"), "{error}");
        let error = error_of("[profiles.a.schedule]\nbackup = []\n");
        assert!(error.contains("list is empty"), "{error}");
        let error = error_of("[profiles.a.schedule]\nbackups = \"daily\"\n");
        assert!(error.contains("backups"), "{error}");
    }
}
