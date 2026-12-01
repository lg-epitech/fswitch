//! Why a volume is not converted.

use std::fmt;

use serde::Serialize;

use crate::ext4_plan::BLOCK_SIZE;

/// How many paths a refusal about many files quotes.
pub(crate) const EXAMPLES: usize = 5;

/// How many there are of something, and what the first few of them are.
pub(crate) fn listed(count: u64, examples: &[String]) -> String {
    let more = if count > examples.len() as u64 {
        ", …"
    } else {
        ""
    };
    format!("{count}: {}{more}", examples.join(", "))
}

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
    /// `$Bitmap` has clusters allocated that belong to nothing. A conversion would keep them
    /// from ever being used, and they show that the volume is not what its metadata says.
    LeakedClusters { clusters: u64 },
    /// `$LogFile` holds transactions that were never replayed.
    UnreplayedJournal,
    /// The restart pages of `$LogFile` are torn or invalid, so there is no telling whether
    /// it holds transactions.
    UnknownJournal,
    /// Windows is hibernated, or shut down with Fast Startup, or was interrupted while
    /// resuming: its memory image expects the volume as it is.
    Hibernated,
    /// `hiberfil.sys` cannot be read, or may be hidden by damage, so there is no telling
    /// whether Windows is hibernated.
    UnknownHibernation,
    /// Clusters smaller than an ext4 block, or no multiple of one.
    ClusterSize { cluster_size: u32 },
    /// More blocks than the group descriptors behind block 0 can describe.
    VolumeTooLarge { bytes: u64 },
    /// Files that hold or are something that ext4 cannot take over.
    Files {
        blocker: Blocker,
        files: u64,
        /// What the files hold once they are expanded, if being compressed is the matter
        /// with them.
        #[serde(skip_serializing_if = "Option::is_none")]
        uncompressed_bytes: Option<u64>,
        /// Paths of the first few.
        examples: Vec<String>,
    },
    /// `$BadClus` lists bad clusters. With `under_header` set, some of them lie where the
    /// ext4 header must go. With `past_bad_blocks_inode` set, some lie at or past block
    /// 2^32 - 1, where e2fsprogs no longer reads the list of the inode that would hold them.
    /// No option makes up for either.
    BadClusters {
        clusters: u64,
        under_header: bool,
        past_bad_blocks_inode: bool,
    },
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
                "the volume is damaged in {corruptions} places; `fswitch audit` lists them and \
                 `fswitch salvage` gets the files off it"
            ),
            Self::BackupBoot { problem } => write!(f, "{problem}"),
            Self::Dirty => f.write_str(
                "$Volume flags the volume dirty; have Windows run chkdsk, or mount and unmount \
                 it cleanly",
            ),
            Self::LeakedClusters { clusters } => write!(
                f,
                "$Bitmap has {clusters} clusters allocated that belong to nothing; have Windows \
                 run chkdsk"
            ),
            Self::UnreplayedJournal => f.write_str(
                "$LogFile holds transactions that were never replayed; mount and unmount the \
                 volume cleanly",
            ),
            Self::UnknownJournal => f.write_str(
                "$LogFile does not say whether it holds transactions: its restart pages are \
                 torn or invalid; mount and unmount the volume cleanly",
            ),
            Self::Hibernated => f.write_str(
                "Windows is hibernated or was shut down with Fast Startup; boot it and shut it \
                 down with `shutdown /s /f /t 0`",
            ),
            Self::UnknownHibernation => f.write_str(
                "there is no telling whether Windows is hibernated: hiberfil.sys cannot be \
                 read; boot Windows and shut it down with `shutdown /s /f /t 0`",
            ),
            Self::ClusterSize { cluster_size } => write!(
                f,
                "clusters of {cluster_size} bytes are no multiple of the 4096 bytes of an ext4 \
                 block"
            ),
            Self::VolumeTooLarge { bytes } => write!(
                f,
                "a volume of {bytes} bytes is past the 256 TiB that ext4 takes without meta_bg"
            ),
            Self::Files {
                blocker,
                files,
                uncompressed_bytes,
                examples,
            } => {
                write!(f, "{}: {}", blocker.describe(), listed(*files, examples))?;
                match uncompressed_bytes {
                    Some(bytes) => write!(f, "; {bytes} bytes once expanded"),
                    None => Ok(()),
                }
            }
            Self::BadClusters {
                clusters,
                under_header: false,
                past_bad_blocks_inode: false,
            } => write!(
                f,
                "$BadClus lists {clusters} bad clusters; --map-bad-blocks has ext4 avoid them"
            ),
            Self::BadClusters {
                clusters,
                under_header: true,
                ..
            } => write!(
                f,
                "$BadClus lists {clusters} bad clusters, some of them where the ext4 header \
                 must go"
            ),
            Self::BadClusters { clusters, .. } => write!(
                f,
                "$BadClus lists {clusters} bad clusters, some of them past the 16 TiB that the \
                 ext4 bad blocks inode maps"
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
                u128::from(*needed_blocks) * u128::from(BLOCK_SIZE),
                u128::from(*free_blocks) * u128::from(BLOCK_SIZE)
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
    /// More links than the 65,000 that ext4 counts: a file with as many names, or a
    /// directory with over 64,998 directories in it, each of which links back to it.
    TooManyLinks,
    /// A FIFO, socket or device node, as WSL 1 and the kernel's ntfs3 mark them in `$LXMOD`,
    /// WSL 2 by a reparse tag, and Interix and ntfs-3g a device node by its contents.
    SpecialFile,
    TooLarge,
    AlternateStream,
    /// No alternate stream but `Zone.Identifier`.
    ZoneIdentifier,
}

impl Blocker {
    pub(crate) fn describe(self) -> &'static str {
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
            Self::TooManyLinks => {
                "files with over 65,000 names and directories with over 64,998 directories \
                 in them, which is more links than ext4 counts without a hash tree"
            }
            Self::SpecialFile => "FIFOs, sockets and device nodes (WSL / ntfs3 / Interix)",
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
