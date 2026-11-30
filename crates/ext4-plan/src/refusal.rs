//! Why a volume is not converted.

use std::fmt;

use serde::Serialize;

use crate::BLOCK_SIZE;

/// How many paths a refusal about many files quotes.
pub(crate) const EXAMPLES: usize = 5;

/// One reason not to convert a volume. Nothing is ever written to a volume that draws one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Refusal {
    /// The volume is damaged, or part of its state cannot be read.
    Corrupt { corruptions: u64 },
    /// The backup boot sector is not where a conversion would wipe it, or not what it expects
    /// to find there.
    BackupBoot { problem: String },
    /// `$Volume` flags the volume as not cleanly dismounted, or as left to chkdsk.
    Dirty,
    /// `$LogFile` holds transactions that were never replayed.
    UnreplayedJournal,
    /// Windows is hibernated, or shut down with Fast Startup, or was interrupted while
    /// resuming: its memory image expects the volume as it is.
    Hibernated,
    /// Clusters smaller than an ext4 block, or no multiple of one.
    ClusterSize { cluster_size: u32 },
    /// Files that hold or are something that ext4 cannot take over.
    Files {
        blocker: Blocker,
        files: u64,
        /// Paths of the first few.
        examples: Vec<String>,
    },
    /// `$BadClus` lists bad clusters. With `under_header` set, some of them lie where the
    /// ext4 header must go, which no option makes up for.
    BadClusters { clusters: u64, under_header: bool },
    /// More files than the volume's block groups have room to number.
    TooManyFiles { inodes: u64, capacity: u64 },
    /// More blocks left to NTFS alone than one ext4 file can hold on to.
    PinnedTooLarge { bytes: u64 },
    /// No arrangement of inode tables fits the free space: each table is one run of blocks,
    /// and the smallest that would do takes `blocks` of them.
    InodeTables { blocks: u64 },
    /// Not enough free space for what a conversion adds and the reserve that it leaves.
    InsufficientSpace {
        needed_blocks: u64,
        free_blocks: u64,
    },
}

impl Refusal {
    /// Whether the volume is refused for being damaged rather than for what it holds.
    pub fn is_corruption(&self) -> bool {
        matches!(self, Self::Corrupt { .. })
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Corrupt { corruptions } => write!(
                f,
                "the volume is damaged in {corruptions} places; `fst audit` lists them and \
                 `fst salvage` gets the files off it"
            ),
            Self::BackupBoot { problem } => write!(f, "{problem}"),
            Self::Dirty => f.write_str(
                "$Volume flags the volume dirty; have Windows run chkdsk, or mount and unmount \
                 it cleanly",
            ),
            Self::UnreplayedJournal => f.write_str(
                "$LogFile holds transactions that were never replayed; mount and unmount the \
                 volume cleanly",
            ),
            Self::Hibernated => f.write_str(
                "Windows is hibernated or was shut down with Fast Startup; boot it and shut it \
                 down with `shutdown /s /f /t 0`",
            ),
            Self::ClusterSize { cluster_size } => write!(
                f,
                "clusters of {cluster_size} bytes are no multiple of the 4096 bytes of an ext4 \
                 block"
            ),
            Self::Files {
                blocker,
                files,
                examples,
            } => {
                let more = if *files > examples.len() as u64 {
                    ", …"
                } else {
                    ""
                };
                let (what, examples) = (blocker.describe(), examples.join(", "));
                write!(f, "{what}: {files}: {examples}{more}")
            }
            Self::BadClusters {
                clusters,
                under_header: false,
            } => write!(
                f,
                "$BadClus lists {clusters} bad clusters; --map-bad-blocks has ext4 avoid them"
            ),
            Self::BadClusters { clusters, .. } => write!(
                f,
                "$BadClus lists {clusters} bad clusters, some of them where the ext4 header \
                 must go"
            ),
            Self::TooManyFiles { inodes, capacity } => write!(
                f,
                "{inodes} inodes are needed, but a volume of this size numbers no more than \
                 {capacity}"
            ),
            Self::PinnedTooLarge { bytes } => write!(
                f,
                "{bytes} bytes belong to NTFS alone, more than one ext4 file can hold on to"
            ),
            Self::InodeTables { blocks } => write!(
                f,
                "the free space is too fragmented: no {blocks} free blocks in a row for each \
                 group's inode table"
            ),
            Self::InsufficientSpace {
                needed_blocks,
                free_blocks,
            } => write!(
                f,
                "not enough free space: a conversion takes {} bytes, reserve included, and {} \
                 are free",
                needed_blocks * BLOCK_SIZE,
                free_blocks * BLOCK_SIZE
            ),
        }
    }
}

/// What about a file keeps its volume from being converted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Blocker {
    Encrypted,
    Compressed,
    Wof,
    Dedup,
    Cloud,
    UnknownReparse,
    /// A name that ext4 cannot hold: over 255 bytes in UTF-8, invalid UTF-16, `/` or NUL,
    /// or one of `.` and `..`.
    Name,
    /// A name that another entry of the same directory has too.
    DuplicateName,
    /// A name in the root directory that the conversion needs for itself.
    ReservedName,
    /// A link whose target ext4 cannot hold, or a link that is a directory with entries.
    Link,
    TooLarge,
    AlternateStream,
    /// No alternate stream but `Zone.Identifier`.
    ZoneIdentifier,
}

impl Blocker {
    fn describe(self) -> &'static str {
        match self {
            Self::Encrypted => "EFS-encrypted files, which only Windows can decrypt",
            Self::Compressed => "LZNT1-compressed files; `compact /u` on Windows expands them",
            Self::Wof => "WOF-compressed files; `compact /u /exe` on Windows expands them",
            Self::Dedup => "deduplicated files, whose contents lie in the chunk store",
            Self::Cloud => "cloud placeholders, whose contents may not be on the volume",
            Self::UnknownReparse => "reparse points of a kind that has no ext4 counterpart",
            Self::Name => "names that ext4 cannot hold",
            Self::DuplicateName => "names that occur twice in their directory",
            Self::ReservedName => "names in the root directory that the conversion uses itself",
            Self::Link => "links that ext4 cannot hold",
            Self::TooLarge => "files larger than the 16 TiB that an ext4 file holds",
            Self::AlternateStream => {
                "files with alternate data streams; --drop-ads leaves the streams out"
            }
            Self::ZoneIdentifier => {
                "files with a Zone.Identifier stream; --drop-zone-identifier leaves it out"
            }
        }
    }
}
