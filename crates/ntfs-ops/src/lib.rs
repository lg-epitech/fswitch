//! Native NTFS operations on an unmounted volume: audit, search, disk usage, record
//! inspection and salvage.
//!
//! Everything works from a [`VolumeModel`](ntfs_core::VolumeModel) and the [`PathIndex`]
//! built from it, and nothing ever writes to the volume.
#![forbid(unsafe_code)]

mod audit;
mod path;
mod query;
mod salvage;

pub use audit::{AuditReport, Claimant, Feature, Finding, Issue, Severity, Summary, audit};
pub use path::{LOST_FOUND, Node, PathIndex};
pub use query::{
    DuEntry, FindEntry, FindFilter, InspectTarget, Inspection, Kind, NameInfo, ReparseInfo,
    RunInfo, StreamInfo, VolumeInfo, WslInfo, du, find, info, inspect,
};
pub use salvage::{BadRange, SalvageOptions, SalvageReport, SkipReason, Skipped, salvage};
