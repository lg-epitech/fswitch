//! Plans the conversion of an NTFS volume to ext4 in place.
//!
//! A plan says where every ext4 structure goes, which blocks stay exactly where NTFS has them,
//! and which few are copied. It is a pure function of a [`VolumeModel`] and [`PlanOptions`]:
//! nothing is read from the volume and nothing is written, so the same volume always yields
//! the same plan. What stands in the way of a conversion comes back as a list of [`Refusal`]s
//! instead.
//!
//! The volume's 4 KiB blocks fall into four sets that never overlap:
//!
//! - the header, block 0 and the group descriptors behind it, which is the only part of the
//!   volume that a conversion overwrites;
//! - blocks of file data that an ext4 extent maps where NTFS has them;
//! - every other block that NTFS has allocated, all of them held by `/.fswitch/ntfs-anchor`;
//! - blocks that NTFS has free, which take everything that ext4 adds.
//!
//! As long as the files and the anchor stay immutable, whatever NTFS has allocated is
//! allocated in ext4 too. Both filesystems then describe the same volume, and putting the old
//! header back is all it takes to return to NTFS.

mod budget;
mod geometry;
mod invariant;
mod place;
mod preflight;
mod ranges;
mod refusal;

use std::borrow::Cow;
use std::ops::Range;

use crate::ntfs_core::VolumeModel;
use crate::ntfs_ops::{AuditReport, PathIndex};

pub use budget::PlanBudget;
pub use geometry::{Geometry, Group};
pub(crate) use preflight::{Listed, Triage, triage};
pub use refusal::{Blocker, Refusal};

/// The only block size that is planned for: every cluster size that converts is a multiple.
pub const BLOCK_SIZE: u64 = 4096;
pub const BLOCKS_PER_GROUP: u64 = 32768;
/// Size of a group descriptor on a `64bit` filesystem.
pub const DESC_SIZE: u64 = 64;
pub const INODE_SIZE: u64 = 256;
pub const INODES_PER_BLOCK: u64 = BLOCK_SIZE / INODE_SIZE;

/// The inode that owns bad blocks, so that nothing else ever does.
pub const BAD_INO: u32 = 1;
pub const ROOT_INO: u32 = 2;
/// The first inode that is not reserved, which by convention is `/lost+found`.
pub const FIRST_INO: u32 = 11;
pub const LOST_FOUND_INO: u32 = FIRST_INO;
/// `/.fswitch`, which holds what the conversion needs until it is finalized.
pub const FSWITCH_INO: u32 = 12;
/// `/.fswitch/ntfs-anchor`: every block that NTFS has allocated and no migrated file maps.
pub const ANCHOR_INO: u32 = 13;
/// `/.fswitch/undo`: blocks set aside for the on-disk copy of the undo record.
pub const UNDO_INO: u32 = 14;

/// The longest extent that holds data.
pub const EXT_INIT_MAX_LEN: u32 = 32768;
/// The longest extent that is unwritten: a length above [`EXT_INIT_MAX_LEN`] is what marks one.
pub const EXT_UNWRITTEN_MAX_LEN: u32 = 32767;
/// How many extents or index entries an inode holds itself.
pub const EXTENTS_IN_INODE: usize = 4;
/// How many a block holds, between its header and its checksum.
pub const EXTENTS_PER_BLOCK: usize = 340;
/// The longest symlink target that an inode holds itself, a NUL behind it.
pub const FAST_SYMLINK_MAX: usize = 59;
/// The most blocks that one file maps: logical block numbers are 32 bits wide, and the last
/// of them stays unused so that an extent's end still is one.
pub const MAX_FILE_BLOCKS: u64 = u32::MAX as u64;

/// What a conversion is free to decide.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlanOptions {
    /// Owner of whatever carries no Linux owner of its own, as WSL would have left one.
    pub uid: u32,
    pub gid: u32,
    /// Permission bits withheld from whatever carries no Linux mode of its own.
    pub umask: u16,
    /// Leave out the `Zone.Identifier` streams that browsers attach to downloads.
    pub drop_zone_identifier: bool,
    /// Leave out every alternate data stream.
    pub drop_ads: bool,
    /// Carry over the Windows system files in the root directory too: the page, swap and
    /// hibernation files and `System Volume Information`.
    pub include_system: bool,
    /// Hand the clusters that `$BadClus` lists to the bad blocks inode instead of refusing.
    pub map_bad_blocks: bool,
    /// Blocks that must stay free once everything is staged. `None` asks for a quarter of
    /// what is staged, and no less than an eighth of the volume or 64 MiB, whichever is less.
    pub min_reserve_blocks: Option<u64>,
    /// The most inodes to make beyond those that the files take. Every block of an inode
    /// table is written, so a large volume cannot have one for every 16 KiB that is free, as
    /// a small one does. `None` stops at 262,144 of them, or at a quarter of the inodes that
    /// the files take if that is more. This is what to aim for and no hard limit: every
    /// group gets the same count of inodes, rounded up to the 16 that fill a block of its
    /// table.
    pub max_extra_inodes: Option<u64>,
    /// The filesystem's UUID. `None` derives one from the volume's serial number, its size
    /// and these options.
    pub uuid: Option<[u8; 16]>,
}

impl Default for PlanOptions {
    fn default() -> Self {
        Self {
            uid: 0,
            gid: 0,
            umask: 0o022,
            drop_zone_identifier: false,
            drop_ads: false,
            include_system: false,
            map_bad_blocks: false,
            min_reserve_blocks: None,
            max_extra_inodes: None,
            uuid: None,
        }
    }
}

/// A complete ext4 filesystem laid out over an NTFS volume. Block numbers count 4 KiB blocks
/// from the start of the volume.
///
/// The plan borrows the contents of the files that NTFS keeps in their MFT records from the
/// model, rather than hold a second copy of each.
#[derive(Debug)]
pub struct Ext4Plan<'m> {
    pub geometry: Geometry,
    /// Where each block group keeps its bitmaps and inode table.
    pub groups: Vec<Group>,
    /// Every inode that holds something, in ascending order. Inodes are numbered without
    /// gaps, so that all up to the last one are in use: the reserved ones too, and
    /// [`BAD_INO`] whether it is listed here or not.
    pub inodes: Vec<Inode>,
    /// The blocks to fill with contents: file data that ext4 cannot map where NTFS has it,
    /// symlink targets too long for their inodes, and the zeroes that `/.fswitch/undo` starts
    /// out as.
    pub staged: Vec<Staged<'m>>,
    /// The blocks of `/.fswitch/undo`, in the order in which the file maps them.
    pub undo: Vec<u64>,
    /// Every block that NTFS has allocated, as sorted ranges that neither overlap nor touch:
    /// what `$Bitmap` or any run of any stream claims.
    pub ntfs_allocated: Vec<Range<u64>>,
    /// Every block that the planned filesystem has allocated, in the same form.
    pub ext4_allocated: Vec<Range<u64>>,
    pub budget: PlanBudget,
}

impl Ext4Plan<'_> {
    /// How many inodes are in use: the number of the last one.
    pub fn inodes_used(&self) -> u32 {
        self.inodes.last().map_or(FIRST_INO - 1, |inode| inode.ino)
    }
}

/// A block to fill before the conversion is committed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Staged<'m> {
    pub block: u64,
    pub source: Source<'m>,
}

/// Where the first bytes of a staged block come from; zeroes fill the rest of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Source<'m> {
    /// `len` bytes of the volume from byte `offset` on, as NTFS left them.
    Device {
        offset: u64,
        len: u32,
    },
    Bytes(Cow<'m, [u8]>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// [`BAD_INO`], which has no type.
    BadBlocks,
    Regular,
    Directory,
    Symlink,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Inode {
    pub ino: u32,
    pub kind: Kind,
    /// Permission bits, without the type.
    pub mode: u16,
    pub uid: u32,
    pub gid: u32,
    pub links: u16,
    /// Size in bytes.
    pub size: u64,
    pub times: Times,
    /// Whether the kernel is to refuse every change, which is what keeps the blocks that the
    /// inode shares with NTFS as they are.
    pub immutable: bool,
    pub body: Body,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Body {
    /// Blocks that hold the contents already, or are listed in [`Ext4Plan::staged`].
    Extents(Tree),
    /// One list of entries for each block that `tree` maps, `.` and `..` leading the first.
    Directory {
        tree: Tree,
        blocks: Vec<Vec<DirEntry>>,
    },
    /// A symlink target short enough for the inode to hold.
    FastSymlink(Box<[u8]>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirEntry {
    pub ino: u32,
    pub kind: Kind,
    pub name: String,
}

impl DirEntry {
    /// Bytes that the entry takes up in a directory block.
    pub fn size(&self) -> usize {
        (8 + self.name.len()).next_multiple_of(4)
    }
}

/// The blocks of an inode, as its extent tree maps them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Tree {
    /// In logical order, each as long as an extent can be before the next one starts.
    pub extents: Vec<Extent>,
    /// The blocks that hold the nodes of the tree below the inode: first those of the leaves,
    /// then those of each level above them, all in logical order. See [`tree_levels`].
    pub index: Vec<u64>,
}

impl Tree {
    /// The blocks that the extents map, in logical order.
    pub fn blocks(&self) -> impl Iterator<Item = u64> {
        let extents = self.extents.iter();
        extents.flat_map(|extent| extent.physical..extent.physical + u64::from(extent.len))
    }

    /// How many blocks the extents map.
    pub fn mapped(&self) -> u64 {
        let extents = self.extents.iter();
        extents.map(|extent| u64::from(extent.len)).sum()
    }

    /// How many blocks the inode takes up: those that it maps, and the tree's own.
    pub fn allocated(&self) -> u64 {
        self.mapped() + self.index.len() as u64
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Extent {
    pub logical: u32,
    pub physical: u64,
    /// No more than [`EXT_INIT_MAX_LEN`], or [`EXT_UNWRITTEN_MAX_LEN`] if `unwritten`.
    pub len: u32,
    /// Allocated, but reading as zeroes whatever the blocks hold.
    pub unwritten: bool,
}

/// How many nodes each level of an extent tree takes below the inode, from the leaves up, for
/// a tree of `extents` extents in which every node but the last of its level is full. A tree
/// that fits the inode has no such levels.
pub fn tree_levels(extents: usize) -> Vec<usize> {
    let mut levels = Vec::new();
    let mut entries = extents;
    while entries > EXTENTS_IN_INODE {
        entries = entries.div_ceil(EXTENTS_PER_BLOCK);
        levels.push(entries);
    }
    levels
}

/// Seconds and nanoseconds since 1970-01-01 UTC.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Timestamp {
    pub secs: i64,
    pub nanos: u32,
}

impl Timestamp {
    /// Converts a FILETIME: 100 ns ticks since 1601-01-01 UTC.
    pub fn from_filetime(ticks: u64) -> Self {
        const TICKS_PER_SECOND: u64 = 10_000_000;
        /// Seconds from 1601 to 1970.
        const EPOCH: i64 = 11_644_473_600;
        Self {
            secs: (ticks / TICKS_PER_SECOND) as i64 - EPOCH,
            nanos: (ticks % TICKS_PER_SECOND) as u32 * 100,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Times {
    pub accessed: Timestamp,
    /// When the inode last changed, which is when NTFS last changed the MFT record.
    pub changed: Timestamp,
    pub modified: Timestamp,
    pub created: Timestamp,
}

/// Every block that NTFS has allocated on the volume, as [`Ext4Plan::ntfs_allocated`] has
/// them: what `$Bitmap` or any run of any stream claims. `None` if `$Bitmap` could not be read.
///
/// A plan is not needed for it, so that what a conversion sealed can be held against the
/// volume as it is long after the plan is gone.
pub fn ntfs_allocated(model: &VolumeModel) -> Option<Vec<Range<u64>>> {
    Some(place::allocated(model, model.bitmap.as_ref()?))
}

/// Lays an ext4 filesystem out over the volume, or says why none can be.
///
/// `audit` and `index` must have been built from `model`. Every refusal that can be told
/// without a layout is reported at once; only a volume that passes them all is laid out, which
/// can still fail for want of space.
pub fn plan<'m>(
    model: &'m VolumeModel,
    audit: &AuditReport,
    index: &PathIndex,
    options: &PlanOptions,
) -> Result<Ext4Plan<'m>, Vec<Refusal>> {
    let mut refusals = preflight::state(model, audit, options);
    // A tree that is damaged says nothing reliable about the files in it.
    let bitmap = model.bitmap.as_ref();
    let Some(bitmap) = bitmap.filter(|_| !refusals.iter().any(Refusal::is_corruption)) else {
        return Err(refusals);
    };
    let namespace = match preflight::walk(model, index, options) {
        Ok(namespace) if refusals.is_empty() => namespace,
        Ok(_) => return Err(refusals),
        Err(blockers) => {
            refusals.extend(blockers);
            return Err(refusals);
        }
    };
    place::place(model, bitmap, options, namespace).map_err(|refusal| vec![refusal])
}
