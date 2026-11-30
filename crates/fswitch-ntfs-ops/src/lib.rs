//! Native NTFS operations on an unmounted volume: audit, search, disk usage, record
//! inspection and salvage.
//!
//! Everything works from a [`VolumeModel`](fswitch_ntfs_core::VolumeModel) and the [`PathIndex`]
//! built from it, and nothing ever writes to the volume.
#![forbid(unsafe_code)]

mod audit;
mod path;
mod query;
mod salvage;

pub use audit::{AuditReport, Claimant, Feature, Finding, Issue, Severity, Summary, audit};
pub use path::{LOST_FOUND, Node, PathIndex};
pub use query::{
    DuEntry, FileTime, FindEntry, FindFilter, InspectTarget, Inspection, InvalidTime, Kind,
    NameInfo, ReparseInfo, RunInfo, StreamInfo, VolumeInfo, WslInfo, du, find, info, inspect,
};
pub use salvage::{
    BadRange, Reparsed, SalvageOptions, SalvageReport, SkipReason, Skipped, salvage,
};
