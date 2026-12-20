//! Política de retención: dada la lista de instantáneas, qué se queda y por qué regla. Es una
//! función pura (sin almacén ni reloj); `forget` la usa y borra el resto.
//!
//! Mismo criterio que restic: las instantáneas se agrupan (por defecto, por equipo y rutas) y,
//! dentro de cada grupo y de la más reciente a la más antigua, cada regla «una por periodo» se
//! queda con la más reciente de cada hora, día, semana, mes o año hasta agotar su cuenta. A
//! diferencia de restic, la más reciente de cada grupo se queda siempre: una política mal
//! escrita no puede dejar un grupo sin copias.

use std::collections::BTreeMap;
use std::fmt;

use jiff::Timestamp as JiffTimestamp;
use jiff::civil::DateTime;
use jiff::tz::TimeZone;
use ks_core::{ObjectId, Snapshot};

/// Cuántas instantáneas guardar por cada regla. Un 0 desactiva la regla.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RetentionPolicy {
    pub last: u32,
    pub hourly: u32,
    pub daily: u32,
    pub weekly: u32,
    pub monthly: u32,
    pub yearly: u32,
    /// Las instantáneas con alguna de estas etiquetas se quedan siempre.
    pub tags: Vec<String>,
}

impl RetentionPolicy {
    pub fn is_empty(&self) -> bool {
        [
            self.last,
            self.hourly,
            self.daily,
            self.weekly,
            self.monthly,
            self.yearly,
        ]
        .iter()
        .all(|count| *count == 0)
            && self.tags.is_empty()
    }
}

/// Qué tienen que compartir dos instantáneas para que la política las cuente juntas.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GroupBy {
    pub host: bool,
    pub paths: bool,
    pub tags: bool,
}

impl Default for GroupBy {
    /// Por equipo y rutas: las copias de dos carpetas distintas no se pisan la cuota.
    fn default() -> Self {
        Self {
            host: true,
            paths: true,
            tags: false,
        }
    }
}

impl GroupBy {
    fn key(&self, snapshot: &Snapshot) -> GroupKey {
        GroupKey {
            hostname: self.host.then(|| snapshot.hostname.clone()),
            paths: self.paths.then(|| {
                let mut paths: Vec<Vec<u8>> =
                    snapshot.paths.iter().map(|path| path.to_vec()).collect();
                paths.sort();
                paths
            }),
            tags: self.tags.then(|| {
                let mut tags = snapshot.tags.clone();
                tags.sort();
                tags.dedup();
                tags
            }),
        }
    }
}

/// Lo que comparten las instantáneas de un grupo; `None` en lo que no se agrupa.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GroupKey {
    pub hostname: Option<String>,
    /// Ordenadas, en bytes.
    pub paths: Option<Vec<Vec<u8>>>,
    /// Ordenadas y sin repetir.
    pub tags: Option<Vec<String>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeepReason {
    Last,
    Hourly,
    Daily,
    Weekly,
    Monthly,
    Yearly,
    Tag(String),
    /// La más reciente del grupo, que nunca se quita.
    Newest,
    /// La fecha no cabe en el calendario (un reloj disparatado al hacerla): sin saber en qué
    /// periodo cae, no se quita.
    UnknownDate,
}

impl fmt::Display for KeepReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Last => f.write_str("last"),
            Self::Hourly => f.write_str("hourly"),
            Self::Daily => f.write_str("daily"),
            Self::Weekly => f.write_str("weekly"),
            Self::Monthly => f.write_str("monthly"),
            Self::Yearly => f.write_str("yearly"),
            Self::Tag(tag) => write!(f, "tag {tag}"),
            Self::Newest => f.write_str("newest"),
            Self::UnknownDate => f.write_str("date out of range"),
        }
    }
}

/// Una instantánea y por qué se queda; sin razones, se quita.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verdict {
    pub id: ObjectId,
    pub snapshot: Snapshot,
    pub reasons: Vec<KeepReason>,
}

impl Verdict {
    pub fn keep(&self) -> bool {
        !self.reasons.is_empty()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupPlan {
    pub key: GroupKey,
    /// De la más reciente a la más antigua.
    pub verdicts: Vec<Verdict>,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum RetentionError {
    #[error(
        "no retention rule given: say what to keep (--keep-last, --keep-daily, --keep-tag...), \
         an empty policy would remove everything"
    )]
    EmptyPolicy,
}

/// Una regla «una por periodo»: cuántas quedan por guardar y el periodo de la última guardada.
struct Bucket {
    reason: KeepReason,
    remaining: u32,
    last: Option<i64>,
    period: fn(&DateTime, i64) -> i64,
}

impl Bucket {
    fn new(reason: KeepReason, count: u32, period: fn(&DateTime, i64) -> i64) -> Self {
        Self {
            reason,
            remaining: count,
            last: None,
            period,
        }
    }
}

fn ymd(date: &DateTime) -> i64 {
    i64::from(date.year()) * 10_000 + i64::from(date.month()) * 100 + i64::from(date.day())
}

/// Las reglas activas. Cada periodo se codifica en un número que solo comparten las fechas del
/// mismo periodo; `last` usa la posición, así que cada instantánea es un periodo propio.
fn buckets(policy: &RetentionPolicy) -> Vec<Bucket> {
    vec![
        Bucket::new(KeepReason::Last, policy.last, |_, position| position),
        Bucket::new(KeepReason::Hourly, policy.hourly, |date, _| {
            ymd(date) * 100 + i64::from(date.hour())
        }),
        Bucket::new(KeepReason::Daily, policy.daily, |date, _| ymd(date)),
        Bucket::new(KeepReason::Weekly, policy.weekly, |date, _| {
            // Semana ISO: la del 31 de diciembre puede ser la 1 del año siguiente.
            let week = date.date().iso_week_date();
            i64::from(week.year()) * 100 + i64::from(week.week())
        }),
        Bucket::new(KeepReason::Monthly, policy.monthly, |date, _| {
            i64::from(date.year()) * 100 + i64::from(date.month())
        }),
        Bucket::new(KeepReason::Yearly, policy.yearly, |date, _| {
            i64::from(date.year())
        }),
    ]
    .into_iter()
    .filter(|bucket| bucket.remaining > 0)
    .collect()
}

fn civil(snapshot: &Snapshot, zone: &TimeZone) -> Option<DateTime> {
    let nanos = i32::try_from(snapshot.time.nsec).ok()?;
    let instant = JiffTimestamp::new(snapshot.time.sec, nanos).ok()?;
    Some(zone.to_datetime(instant))
}

/// Decide qué instantáneas se quedan. Los periodos (hora, día, semana...) se cuentan en la zona
/// horaria `zone`, la del usuario. El resultado no depende del orden de la entrada: grupos
/// ordenados por su clave y, dentro, de la más reciente a la más antigua (a igual fecha, por id).
pub fn plan(
    snapshots: Vec<(ObjectId, Snapshot)>,
    policy: &RetentionPolicy,
    group_by: GroupBy,
    zone: &TimeZone,
) -> Result<Vec<GroupPlan>, RetentionError> {
    if policy.is_empty() {
        return Err(RetentionError::EmptyPolicy);
    }
    let mut groups: BTreeMap<GroupKey, Vec<(ObjectId, Snapshot)>> = BTreeMap::new();
    for (id, snapshot) in snapshots {
        groups
            .entry(group_by.key(&snapshot))
            .or_default()
            .push((id, snapshot));
    }
    Ok(groups
        .into_iter()
        .map(|(key, mut members)| {
            members.sort_by(|(a_id, a), (b_id, b)| (b.time, b_id).cmp(&(a.time, a_id)));
            GroupPlan {
                key,
                verdicts: decide(members, policy, zone),
            }
        })
        .collect())
}

/// `members` ya va de la más reciente a la más antigua.
fn decide(
    members: Vec<(ObjectId, Snapshot)>,
    policy: &RetentionPolicy,
    zone: &TimeZone,
) -> Vec<Verdict> {
    let mut buckets = buckets(policy);
    let mut verdicts = Vec::with_capacity(members.len());
    for (position, (id, snapshot)) in members.into_iter().enumerate() {
        let mut reasons = Vec::new();
        if position == 0 {
            reasons.push(KeepReason::Newest);
        }
        match civil(&snapshot, zone) {
            Some(date) => {
                let position = i64::try_from(position).unwrap_or(i64::MAX);
                for bucket in &mut buckets {
                    let period = (bucket.period)(&date, position);
                    if bucket.remaining > 0 && bucket.last != Some(period) {
                        bucket.remaining -= 1;
                        bucket.last = Some(period);
                        reasons.push(bucket.reason.clone());
                    }
                }
            }
            None => reasons.push(KeepReason::UnknownDate),
        }
        if let Some(tag) = snapshot.tags.iter().find(|tag| policy.tags.contains(tag)) {
            reasons.push(KeepReason::Tag(tag.clone()));
        }
        verdicts.push(Verdict {
            id,
            snapshot,
            reasons,
        });
    }
    verdicts
}

#[cfg(test)]
mod tests {
    use jiff::civil::date;
    use jiff::tz::{self, TimeZone};
    use ks_core::Timestamp;
    use proptest::prelude::*;

    use super::*;

    fn snapshot(sec: i64, host: &str, path: &str, tags: &[&str]) -> (ObjectId, Snapshot) {
        let snapshot = Snapshot::new(
            Timestamp { sec, nsec: 0 },
            host.to_owned(),
            vec![path.as_bytes().to_vec()],
            tags.iter().map(|tag| (*tag).to_owned()).collect(),
            ObjectId::of_stored(b"tree"),
        );
        let id = ObjectId::of_stored(format!("{sec}{host}{path}{tags:?}").as_bytes());
        (id, snapshot)
    }

    fn at(zone: &TimeZone, y: i16, m: i8, d: i8, h: i8) -> i64 {
        date(y, m, d)
            .at(h, 0, 0, 0)
            .to_zoned_datetime(zone.clone())
            .unwrap()
            .timestamp()
            .as_second()
    }

    fn kept(plan: &[GroupPlan]) -> Vec<i64> {
        plan.iter()
            .flat_map(|group| &group.verdicts)
            .filter(|verdict| verdict.keep())
            .map(|verdict| verdict.snapshot.time.sec)
            .collect()
    }

    #[test]
    fn an_empty_policy_is_refused() {
        let snapshots = vec![snapshot(1, "a", "/home/alice", &[])];
        assert_eq!(
            plan(
                snapshots,
                &RetentionPolicy::default(),
                GroupBy::default(),
                &TimeZone::UTC
            ),
            Err(RetentionError::EmptyPolicy)
        );
    }

    #[test]
    fn daily_keeps_the_newest_of_each_day_in_the_given_zone() {
        // A las 23:30 UTC ya es el día siguiente en UTC+1: los días cambian con la zona.
        let utc = TimeZone::UTC;
        let times = [
            at(&utc, 2026, 12, 1, 9),
            at(&utc, 2026, 12, 1, 23) + 1800,
            at(&utc, 2026, 12, 2, 9),
            at(&utc, 2026, 12, 2, 23) + 1800,
            at(&utc, 2026, 12, 3, 9),
        ];
        let snapshots: Vec<_> = times
            .iter()
            .map(|sec| snapshot(*sec, "a", "/home/alice", &[]))
            .collect();
        let policy = RetentionPolicy {
            daily: 10,
            ..RetentionPolicy::default()
        };
        let in_utc = plan(snapshots.clone(), &policy, GroupBy::default(), &utc).unwrap();
        assert_eq!(kept(&in_utc), vec![times[4], times[3], times[1]]);
        let plus_one = TimeZone::fixed(tz::offset(1));
        let shifted = plan(snapshots, &policy, GroupBy::default(), &plus_one).unwrap();
        assert_eq!(kept(&shifted), vec![times[4], times[2], times[0]]);
    }

    #[test]
    fn rules_combine_and_say_why() {
        let utc = TimeZone::UTC;
        // Una copia diaria durante 70 días, del 1 de octubre al 9 de diciembre de 2026.
        let start = at(&utc, 2026, 10, 1, 12);
        let snapshots: Vec<_> = (0..70)
            .map(|day| snapshot(start + day * 86_400, "a", "/home/alice", &[]))
            .collect();
        let policy = RetentionPolicy {
            last: 2,
            daily: 3,
            weekly: 2,
            monthly: 3,
            ..RetentionPolicy::default()
        };
        let plan = plan(snapshots, &policy, GroupBy::default(), &utc).unwrap();
        let verdicts = &plan[0].verdicts;
        let reasons = |sec: i64| {
            verdicts
                .iter()
                .find(|verdict| verdict.snapshot.time.sec == sec)
                .unwrap()
                .reasons
                .clone()
        };
        use KeepReason::*;
        assert_eq!(
            reasons(at(&utc, 2026, 12, 9, 12)),
            vec![Newest, Last, Daily, Weekly, Monthly]
        );
        assert_eq!(reasons(at(&utc, 2026, 12, 8, 12)), vec![Last, Daily]);
        assert_eq!(reasons(at(&utc, 2026, 12, 7, 12)), vec![Daily]);
        // El 9 de diciembre de 2026 es miércoles: la semana anterior acaba el domingo 6.
        assert_eq!(reasons(at(&utc, 2026, 12, 6, 12)), vec![Weekly]);
        assert_eq!(reasons(at(&utc, 2026, 11, 30, 12)), vec![Monthly]);
        assert_eq!(reasons(at(&utc, 2026, 10, 31, 12)), vec![Monthly]);
        assert_eq!(kept(&plan).len(), 6);
    }

    #[test]
    fn groups_are_counted_apart_and_tags_always_stay() {
        let snapshots = vec![
            snapshot(100, "laptop", "/home/alice", &[]),
            snapshot(200, "laptop", "/home/alice", &["keep"]),
            snapshot(300, "laptop", "/home/alice", &[]),
            snapshot(400, "laptop", "/home/alice", &[]),
            snapshot(150, "desktop", "/home/alice", &[]),
            snapshot(250, "desktop", "/home/alice", &[]),
            snapshot(350, "laptop", "/srv", &[]),
        ];
        let policy = RetentionPolicy {
            last: 1,
            tags: vec!["keep".to_owned()],
            ..RetentionPolicy::default()
        };
        let plan = plan(snapshots, &policy, GroupBy::default(), &TimeZone::UTC).unwrap();
        let hosts: Vec<_> = plan
            .iter()
            .map(|group| group.key.hostname.clone().unwrap())
            .collect();
        assert_eq!(hosts, ["desktop", "laptop", "laptop"]);
        assert_eq!(kept(&plan), vec![250, 400, 200, 350]);
        let tagged = plan[1]
            .verdicts
            .iter()
            .find(|verdict| verdict.snapshot.time.sec == 200)
            .unwrap();
        assert_eq!(tagged.reasons, vec![KeepReason::Tag("keep".to_owned())]);

        let everything = GroupBy {
            host: false,
            paths: false,
            tags: false,
        };
        let snapshots = vec![
            snapshot(100, "laptop", "/home/alice", &[]),
            snapshot(150, "desktop", "/home/alice", &[]),
        ];
        let single = super::plan(snapshots, &policy, everything, &TimeZone::UTC).unwrap();
        assert_eq!(single.len(), 1);
        assert_eq!(kept(&single), vec![150]);
    }

    #[test]
    fn the_newest_stays_even_when_no_rule_picks_it() {
        let snapshots = vec![
            snapshot(100, "a", "/home/alice", &["keep"]),
            snapshot(200, "a", "/home/alice", &[]),
        ];
        let policy = RetentionPolicy {
            tags: vec!["keep".to_owned()],
            ..RetentionPolicy::default()
        };
        let plan = plan(snapshots, &policy, GroupBy::default(), &TimeZone::UTC).unwrap();
        assert_eq!(plan[0].verdicts[0].reasons, vec![KeepReason::Newest]);
        assert_eq!(kept(&plan), vec![200, 100]);
    }

    #[test]
    fn an_impossible_date_is_kept() {
        let snapshots = vec![
            snapshot(i64::MAX, "a", "/home/alice", &[]),
            snapshot(i64::MIN, "a", "/home/alice", &[]),
            snapshot(100, "a", "/home/alice", &[]),
            snapshot(50, "a", "/home/alice", &[]),
        ];
        let policy = RetentionPolicy {
            last: 1,
            ..RetentionPolicy::default()
        };
        let plan = plan(snapshots, &policy, GroupBy::default(), &TimeZone::UTC).unwrap();
        assert_eq!(kept(&plan), vec![i64::MAX, 100, i64::MIN]);
        assert_eq!(
            plan[0].verdicts[0].reasons,
            vec![KeepReason::Newest, KeepReason::UnknownDate]
        );
    }

    fn arbitrary_snapshots() -> impl Strategy<Value = Vec<(ObjectId, Snapshot)>> {
        // Unos tres años de copias, a veces varias en la misma hora, de dos equipos, dos rutas
        // y alguna etiqueta.
        prop::collection::vec(
            (
                1_700_000_000i64..1_800_000_000,
                0usize..2,
                0usize..2,
                prop::option::of(0usize..2),
            ),
            0..60,
        )
        .prop_map(|items| {
            items
                .into_iter()
                .map(|(sec, host, path, tag)| {
                    let tags: &[&str] = match tag {
                        Some(0) => &["daily"],
                        Some(_) => &["keep"],
                        None => &[],
                    };
                    snapshot(
                        sec - sec % 600,
                        ["laptop", "desktop"][host],
                        ["/home/alice", "/srv"][path],
                        tags,
                    )
                })
                .collect()
        })
    }

    fn arbitrary_policy() -> impl Strategy<Value = RetentionPolicy> {
        (
            0u32..4,
            0u32..4,
            0u32..8,
            0u32..5,
            0u32..13,
            0u32..3,
            any::<bool>(),
        )
            .prop_map(
                |(last, hourly, daily, weekly, monthly, yearly, tag)| RetentionPolicy {
                    last,
                    hourly,
                    daily,
                    weekly,
                    monthly,
                    yearly,
                    tags: if tag { vec!["keep".to_owned()] } else { vec![] },
                },
            )
            .prop_filter("a policy with some rule", |policy| !policy.is_empty())
    }

    fn period_of(reason: &KeepReason, date: &DateTime) -> Option<(i16, i8, i8, i8)> {
        let week = date.date().iso_week_date();
        match reason {
            KeepReason::Hourly => Some((date.year(), date.month(), date.day(), date.hour())),
            KeepReason::Daily => Some((date.year(), date.month(), date.day(), 0)),
            KeepReason::Weekly => Some((week.year(), week.week(), 0, 0)),
            KeepReason::Monthly => Some((date.year(), date.month(), 0, 0)),
            KeepReason::Yearly => Some((date.year(), 0, 0, 0)),
            _ => None,
        }
    }

    proptest! {
        #[test]
        fn every_group_keeps_its_newest_and_order_does_not_matter(
            snapshots in arbitrary_snapshots(),
            policy in arbitrary_policy(),
            offset in -12i8..14,
            seed in any::<u64>(),
        ) {
            let zone = TimeZone::fixed(tz::offset(offset));
            let planned = plan(snapshots.clone(), &policy, GroupBy::default(), &zone).unwrap();

            // Todas salen una vez, y la más reciente de cada grupo se queda.
            let total: usize = planned.iter().map(|group| group.verdicts.len()).sum();
            prop_assert_eq!(total, snapshots.len());
            for group in &planned {
                prop_assert!(group.verdicts[0].keep());
                let newest = snapshots
                    .iter()
                    .filter(|(_, s)| GroupBy::default().key(s) == group.key)
                    .map(|(id, s)| (s.time, *id))
                    .max()
                    .unwrap();
                prop_assert_eq!((group.verdicts[0].snapshot.time, group.verdicts[0].id), newest);
            }

            // Misma entrada en otro orden, mismo resultado.
            let mut shuffled = snapshots.clone();
            let mut state = seed | 1;
            for i in (1..shuffled.len()).rev() {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                shuffled.swap(i, (state % (i as u64 + 1)) as usize);
            }
            prop_assert_eq!(&plan(shuffled, &policy, GroupBy::default(), &zone).unwrap(), &planned);

            for group in &planned {
                // Cada regla guarda como mucho su cuenta, en periodos distintos, y nunca
                // deja sin guardar un periodo más reciente que el último que guardó.
                for (reason, count) in [
                    (KeepReason::Last, policy.last),
                    (KeepReason::Hourly, policy.hourly),
                    (KeepReason::Daily, policy.daily),
                    (KeepReason::Weekly, policy.weekly),
                    (KeepReason::Monthly, policy.monthly),
                    (KeepReason::Yearly, policy.yearly),
                ] {
                    let chosen: Vec<_> = group
                        .verdicts
                        .iter()
                        .filter(|verdict| verdict.reasons.contains(&reason))
                        .collect();
                    let all_periods: std::collections::BTreeSet<_> = group
                        .verdicts
                        .iter()
                        .map(|verdict| period_of(&reason, &civil(&verdict.snapshot, &zone).unwrap()))
                        .collect();
                    if reason == KeepReason::Last {
                        prop_assert_eq!(chosen.len(), (count as usize).min(group.verdicts.len()));
                        continue;
                    }
                    let periods: std::collections::BTreeSet<_> = chosen
                        .iter()
                        .map(|verdict| period_of(&reason, &civil(&verdict.snapshot, &zone).unwrap()))
                        .collect();
                    prop_assert_eq!(periods.len(), chosen.len());
                    prop_assert_eq!(chosen.len(), (count as usize).min(all_periods.len()));
                }
                for verdict in &group.verdicts {
                    let tagged = verdict.snapshot.tags.iter().any(|tag| policy.tags.contains(tag));
                    prop_assert_eq!(
                        tagged,
                        verdict.reasons.iter().any(|reason| matches!(reason, KeepReason::Tag(_)))
                    );
                }
            }
        }
    }
}
