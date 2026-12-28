//! Repositorio de keepsake sobre un almacén: dónde vive cada objeto, cómo se leen y escriben, y
//! la copia y restauración de carpetas.

pub mod archiver;
pub mod backend;
pub mod cache;
pub mod check;
pub mod diff;
pub mod drill;
pub mod error;
pub mod exclude;
pub mod keys;
pub mod layout;
pub mod local;
pub mod lock;
pub mod memory;
mod packer;
pub mod progress;
pub mod prune;
pub mod repair;
pub mod repository;
pub mod restorer;
pub mod retention;
pub mod retry;
mod runtime;
pub mod s3;
mod sample;
pub mod sftp;
pub mod throttle;
mod tree_packs;
pub mod walk;

pub use archiver::{BackupOptions, BackupSummary, Changes, backup};
pub use backend::{Backend, BackendError, BackendResult};
pub use cache::{Cache, source_id};
pub use check::{CheckOptions, CheckReport, Finding, ReadData};
pub use diff::{DiffChange, DiffEntry, DiffReport, diff};
pub use drill::{DrillFile, DrillOptions, DrillOutcome, DrillReport, DrillSample, drill};
pub use error::{RepoError, RepoResult};
pub use exclude::{CACHEDIR_TAG, Exclusions, ExclusionsBuilder};
pub use keys::{KeyEntry, KeyState};
pub use layout::{LayoutError, ObjectKind, ObjectRef};
pub use local::LocalBackend;
pub use lock::{LockKind, LockMonitor, LockPolicy, RepoLock};
pub use memory::MemoryBackend;
pub use packer::WriteStats;
pub use progress::{BackupProgress, ProgressReport};
pub use prune::{
    DEFAULT_MARGIN, DEFAULT_MAX_UNUSED, MarkReport, PruneOptions, PruneReport, SweepReport,
    WaitingDeletion,
};
pub use repair::{IndexProblem, RemovedIndex, RepairOptions, RepairReport};
pub use repository::Repository;
pub use restorer::{
    ConflictReason, EntryKind, PlannedEntry, RestoreAction, RestoreConflict, RestoreFilter,
    RestoreOptions, RestorePlan, RestoreSummary, plan_restore, restore, restore_with,
};
pub use retention::{
    GroupBy, GroupKey, GroupPlan, KeepReason, RetentionError, RetentionPolicy, Verdict,
};
pub use retry::{RetryEvent, RetryNotifier, RetryPolicy, RetryingBackend};
pub use s3::{S3Backend, S3Config, S3Credentials, S3UrlError};
pub use sftp::{SftpBackend, SftpConfig, SftpUrlError};
pub use throttle::{Rate, ThrottledBackend};
pub use walk::walk;
