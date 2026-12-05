//! Converts an NTFS volume to ext4 in place, and takes the conversion back.
//!
//! [`migrate_run`] carries out what `ext4_plan` lays out and `ext4_synth`
//! serializes:
//!
//! 1. Everything of ext4's but its header is staged in blocks that NTFS has free, through a
//!    [`StagingGuard`]. The volume still is the NTFS volume that it was.
//! 2. The result is verified with the header in place, on a preview that leaves the volume
//!    alone, by e2fsprogs, util-linux and, on a block device, the kernel.
//! 3. An [`UndoRecord`] with the old header and the new one is written twice, to a file on
//!    the host and into the volume, and only then the header itself: the group descriptors
//!    first and block 0 last, each made durable before the next.
//!
//! From then on, the volume is ext4 on probation. Every file that it took over from NTFS is
//! immutable, and so is the file that holds whatever else NTFS has allocated, so that the
//! kernel keeps every block of NTFS's as it is. For as long as that seal holds,
//! [`migrate_rollback`] brings the NTFS volume back by writing the old header, bit for bit.
//! [`migrate_recover`] settles a commit or a rollback that was interrupted, either way, and
//! [`migrate_finalize`] ends the probation: it lifts the seal, frees what only NTFS needed,
//! and adds a journal.
//!
//! All `unsafe` is in one private module of system calls.

mod commit;
mod device;
mod guard;
mod part;
mod preview;
mod progress;
mod seal;
#[allow(unsafe_code)]
mod sys;
mod undo;

use std::io;
use std::path::{Path, PathBuf};

use crate::ext4_plan::Refusal;

pub use commit::{
    Direction, FinalizeOptions, FinalizeReport, MigrateReport, Outcome, RecoverReport, RunOptions,
    Timings, migrate_finalize, migrate_recover, migrate_rollback, migrate_run,
};
pub use device::{BlockDevice, CommitShield, OsDevice};
pub use guard::StagingGuard;
pub use part::{PartitionType, PartitionTypeBackup, Patch, Retype, partition_type, retype};
pub use progress::{Progress, Stage};
pub use undo::{SealSummary, UndoHost, UndoRecord, UndoSource, UndoState};

/// Why a volume was not converted, restored or finalized.
#[derive(Debug, thiserror::Error)]
pub enum MigrateError {
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    Ntfs(#[from] crate::ntfs_core::Error),
    /// A file or a disk other than the volume could not be read or written.
    #[error("{}: {source}", path.display())]
    Host { path: PathBuf, source: io::Error },
    #[error("a block device is only converted by root")]
    NotRoot,
    #[error(
        "the volume is mounted on {}; {}",
        point.display(),
        if *system {
            "it is part of the running system, so boot a live USB and convert it from there"
        } else {
            "unmount it first"
        }
    )]
    Mounted { point: PathBuf, system: bool },
    #[error("the volume is in use: something else has it open as its own")]
    Busy,
    /// The planner has reasons not to convert the volume.
    #[error("the volume is not eligible for conversion: {}", .0.iter().map(ToString::to_string).collect::<Vec<_>>().join("; "))]
    Ineligible(Vec<Refusal>),
    #[error("{0}")]
    Refused(String),
    /// A tool that the conversion relies on could not be run, or failed.
    #[error("{tool}: {problem}")]
    Tool { tool: &'static str, problem: String },
    #[error(
        "the staged filesystem did not pass verification, and nothing of NTFS's was touched: {0}"
    )]
    Verification(String),
    #[error("the volume changed while it was being converted; nothing of NTFS's was touched")]
    SourceChanged,
    /// A commit, a rollback or a finalization stopped once it had begun to write.
    #[error(
        "stopped while {step}: {source}; the volume may be neither what it was nor what it \
         was to be now, and nothing must mount it before `fswitch migrate {resume}` has run"
    )]
    Interrupted {
        step: &'static str,
        /// The step of a conversion that takes it up again: `recover`, or `finalize`.
        resume: &'static str,
        source: io::Error,
    },
    #[error("no undo record was found, on the host or on the volume")]
    NoUndo,
    #[error("the undo record is of another volume")]
    WrongVolume,
    #[error("the seal of the probation is broken: {0}")]
    SealBroken(String),
    #[error("the volume is not an ext4 filesystem on probation: {0}")]
    NotInProbation(String),
}

/// Adapter for `map_err` that says which file on the host an error is about.
fn on_host(path: &Path) -> impl FnOnce(io::Error) -> MigrateError {
    let path = path.to_owned();
    move |source| MigrateError::Host { path, source }
}
