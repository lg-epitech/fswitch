//! Fatal errors and non-fatal damage reports.

use std::io;

use crate::{AttrType, BootError, FixupError, lznt1::Lznt1Error};

/// A failure that stops the current operation.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("I/O error at byte offset {offset}: {source}")]
    Io { offset: u64, source: io::Error },
    #[error(transparent)]
    Boot(#[from] BootError),
    #[error("cannot bootstrap $MFT: {0}")]
    MftBootstrap(&'static str),
    #[error("MFT record {record} has no usable attribute {ty} stream")]
    MissingStream { record: u64, ty: AttrType },
    #[error("no cluster is mapped at VCN {vcn}")]
    Unmapped { vcn: u64 },
    #[error("run at LCN {lcn} lies outside the volume")]
    OutOfVolume { lcn: u64 },
    #[error("stream is encrypted")]
    Encrypted,
    #[error("unsupported compression unit of 2^{0} clusters")]
    CompressionUnit(u8),
    #[error(transparent)]
    Lznt1(#[from] Lznt1Error),
    #[error("stream of {0} bytes is too large to load")]
    TooLarge(u64),
}

impl Error {
    /// Adapter for `map_err` that records where on the device a read failed.
    pub(crate) fn io(offset: u64) -> impl FnOnce(io::Error) -> Self {
        move |source| Self::Io { offset, source }
    }
}

/// Damage found while parsing. Never fatal on its own: the affected structure is skipped and
/// parsing continues.
#[derive(Debug, thiserror::Error)]
pub enum Diagnostic {
    #[error("backup boot sector differs from the primary")]
    BackupBootMismatch,
    #[error("backup boot sector at byte offset {offset} lies beyond the end of the device")]
    BackupBootMissing { offset: u64 },
    #[error("backup boot sector cannot be compared: {0}")]
    BackupBootUnreadable(Error),
    #[error("$MFTMirr copy of record {record} differs from $MFT")]
    MftMirrorMismatch { record: u64 },
    #[error("$MFTMirr copy of record {record} cannot be compared: {error}")]
    MftMirrorUnreadable { record: u64, error: Error },
    #[error("MFT record {record} is unreadable: {error}")]
    UnreadableRecord { record: u64, error: Error },
    #[error("MFT record {record} is damaged: {error}")]
    DamagedRecord { record: u64, error: RecordError },
    #[error("MFT record {record}: attribute {ty} is malformed")]
    MalformedAttribute { record: u64, ty: AttrType },
    #[error("MFT record {record}: attribute {ty} is missing")]
    MissingStream { record: u64, ty: AttrType },
    #[error("MFT record {record}: attribute {ty} is unreadable: {error}")]
    UnreadableStream { record: u64, ty: AttrType, error: Error },
    #[error("MFT record {record}: extension record {extension} is missing or belongs elsewhere")]
    MissingExtension { record: u64, extension: u64 },
    #[error("MFT record {record} extends record {base}, which does not list it")]
    OrphanExtension { record: u64, base: u64 },
    #[error("MFT record {record}: attribute {ty} has no extent ending at VCN {vcn}")]
    ExtentGap { record: u64, ty: AttrType, vcn: u64 },
    #[error("directory {directory}: {} is damaged: {error}", index_node(*.block))]
    DamagedIndex { directory: u64, block: Option<u64>, error: IndexError },
}

fn index_node(block: Option<u64>) -> String {
    block.map_or_else(|| "$INDEX_ROOT".into(), |block| format!("index block {block}"))
}

/// Why an MFT record was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RecordError {
    #[error("bad magic")]
    BadMagic,
    #[error(transparent)]
    Fixup(#[from] FixupError),
    #[error("header or attribute chain is inconsistent")]
    Malformed,
    #[error("record carries another record's number")]
    WrongNumber,
}

/// Why a `$I30` index node was rejected.
#[derive(Debug, thiserror::Error)]
pub enum IndexError {
    #[error("{0}")]
    Unreadable(Error),
    #[error("bad magic")]
    BadMagic,
    #[error(transparent)]
    Fixup(#[from] FixupError),
    #[error("block carries another block's VCN")]
    WrongVcn,
    #[error("malformed index entries")]
    Malformed,
}
