//! Fatal errors and non-fatal damage reports.

use std::io;

use crate::ntfs_core::{AttrType, BootError, FixupError, Lznt1Error};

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
    #[error("NTFS defines no compression for {0}-byte clusters")]
    CompressedClusterSize(u32),
    #[error("compression unit at VCN {vcn} stores clusters after a hole")]
    CompressionLayout { vcn: u64 },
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
    /// `error` is why record 0 could not locate `$MFT`; the damage to any other record has a
    /// diagnostic of its own.
    #[error("MFT record {record} is unusable{}; its $MFTMirr copy stands in for it", cause(.error))]
    MftFromMirror { record: u64, error: Option<Error> },
    #[error("$MFTMirr copy of record {record} differs from $MFT")]
    MftMirrorMismatch { record: u64 },
    #[error("$MFTMirr copy of record {record} cannot be compared: {error}")]
    MftMirrorUnreadable { record: u64, error: Error },
    #[error("$MFTMirr holds only {records} of the four records it must mirror")]
    MftMirrorTruncated { records: u64 },
    #[error("MFT record {record} is unreadable: {error}")]
    UnreadableRecord { record: u64, error: Error },
    #[error("MFT record {record} is damaged: {error}")]
    DamagedRecord { record: u64, error: RecordError },
    #[error("MFT record {record} is allocated in $MFT's bitmap but holds no live record")]
    MissingRecord { record: u64 },
    #[error("MFT record {record} is in use but free in $MFT's bitmap")]
    UnallocatedRecord { record: u64 },
    #[error("$MFT is cut short: only its first {records} records can be scanned")]
    TruncatedMft { records: u64 },
    #[error("MFT record {record}: attribute {ty} is malformed")]
    MalformedAttribute { record: u64, ty: AttrType },
    #[error("MFT record {record}: attribute {ty} is missing")]
    MissingStream { record: u64, ty: AttrType },
    #[error("MFT record {record}: attribute {ty} is unreadable: {error}")]
    UnreadableStream {
        record: u64,
        ty: AttrType,
        error: Error,
    },
    #[error(
        "MFT record {record}: $ATTRIBUTE_LIST places attribute {ty} from VCN {vcn} in record \
         {holder}, which holds no such attribute of this file"
    )]
    UnmatchedListEntry {
        record: u64,
        ty: AttrType,
        vcn: u64,
        holder: u64,
    },
    #[error("MFT record {record} extends record {base}, which does not list it")]
    OrphanExtension { record: u64, base: u64 },
    #[error("MFT record {record}: attribute {ty} has no extent ending at VCN {vcn}")]
    ExtentGap { record: u64, ty: AttrType, vcn: u64 },
    #[error("MFT record {record}: attribute {ty} is present twice")]
    DuplicateStream { record: u64, ty: AttrType },
    #[error(
        "MFT record {record}: attribute {ty} has sizes that contradict one another or its runs"
    )]
    InconsistentSizes { record: u64, ty: AttrType },
    #[error("MFT record {record}: attribute {ty} has a run at LCN {lcn} that leaves the volume")]
    RunOutOfVolume { record: u64, ty: AttrType, lcn: u64 },
    #[error("directory {directory}: {} is damaged: {error}", index_node(*.block))]
    DamagedIndex {
        directory: u64,
        block: Option<u64>,
        error: IndexError,
    },
}

impl Diagnostic {
    /// Whether the damage could keep a file, or one of its names, out of the model.
    pub(crate) fn hides_files(&self) -> bool {
        let naming = |ty: &AttrType| matches!(*ty, AttrType::FILE_NAME | AttrType::ATTRIBUTE_LIST);
        // Without all of `$MFT`'s bitmap, a record that only it still vouches for goes unnoticed.
        let mft_bitmap = |record: &u64, ty: &AttrType| (*record, *ty) == (0, AttrType::BITMAP);
        match self {
            Self::UnreadableRecord { .. }
            | Self::DamagedRecord { .. }
            | Self::MissingRecord { .. }
            | Self::TruncatedMft { .. }
            // What it holds, a `$FILE_NAME` perhaps, reached no file.
            | Self::OrphanExtension { .. } => true,
            Self::MissingStream { record, ty } => mft_bitmap(record, ty),
            Self::MalformedAttribute { record, ty } => naming(ty) || mft_bitmap(record, ty),
            Self::UnmatchedListEntry { ty, .. } => naming(ty),
            // A stretch of `$MFT` itself, or an attribute list that could not be followed.
            Self::UnreadableStream { record, ty, .. } => {
                naming(ty) || (*record, *ty) == (0, AttrType::DATA) || mft_bitmap(record, ty)
            }
            _ => false,
        }
    }
}

fn cause(error: &Option<Error>) -> String {
    error
        .as_ref()
        .map_or_else(String::new, |error| format!(" ({error})"))
}

fn index_node(block: Option<u64>) -> String {
    block.map_or_else(
        || "$INDEX_ROOT".into(),
        |block| format!("index block {block}"),
    )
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
    #[error("index block size {0} differs from the volume's")]
    BlockSize(u32),
    #[error("the index allocation ends before the block does")]
    Truncated,
    #[error("the index bitmap ends before the block")]
    Unlisted,
    #[error("the index bitmap does not store a bit for every block")]
    Unstored,
    #[error("malformed index entries")]
    Malformed,
}
