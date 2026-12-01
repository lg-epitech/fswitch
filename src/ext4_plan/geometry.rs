//! The shape of the filesystem: block groups, where the one backup of the superblock goes, and
//! how many inodes each group gets.

use crate::ntfs_core::BootSector;

use crate::ext4_plan::ranges::{Blocks, covers};
use crate::ext4_plan::{
    BLOCK_SIZE, BLOCKS_PER_GROUP, DESC_SIZE, INODES_PER_BLOCK, Refusal, Timestamp,
};

/// The most inodes that one group numbers: its inode bitmap is one block.
const MAX_INODES_PER_GROUP: u64 = BLOCKS_PER_GROUP;
/// The spare inodes that a volume gets at most unless more are asked for, or a quarter of the
/// inodes that it needs is more: every block of an inode table is written, and these fill
/// 64 MiB of them.
const DEFAULT_EXTRA_INODES: u64 = 262_144;
/// Where block numbers end: an extent has 48 bits for the block that it starts at.
const MAX_BLOCKS: u64 = 1 << 48;

/// How a volume divides into blocks and block groups.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Span {
    /// Byte offset of the NTFS backup boot sector, which is where the volume ends.
    pub(crate) backup_vbr_offset: u64,
    pub(crate) total_blocks: u64,
    pub(crate) groups: u64,
    pub(crate) gdt_blocks: u64,
}

impl Span {
    pub(crate) fn of(boot: &BootSector) -> Self {
        // Whatever is left of the volume past its last whole block is nothing that ext4 lays
        // claim to, so the filesystem and the backup boot sector never meet.
        let backup_vbr_offset = boot.total_sectors * u64::from(boot.bytes_per_sector);
        let total_blocks = backup_vbr_offset / BLOCK_SIZE;
        let groups = total_blocks.div_ceil(BLOCKS_PER_GROUP);
        Self {
            backup_vbr_offset,
            total_blocks,
            groups,
            gdt_blocks: (groups * DESC_SIZE).div_ceil(BLOCK_SIZE),
        }
    }

    /// Blocks that the header takes: block 0 and the group descriptors.
    pub(crate) fn header(&self) -> u64 {
        1 + self.gdt_blocks
    }

    /// Whether the volume is past what this layout has numbers for. Without `meta_bg`, the
    /// group descriptors must end within the first group, which they stop doing at 256 TiB:
    /// long before groups outnumber 32 bits, or blocks the 48 of an extent.
    pub(crate) fn too_large(&self) -> bool {
        self.header() > BLOCKS_PER_GROUP
            || self.groups > u64::from(u32::MAX)
            || self.total_blocks >= MAX_BLOCKS
    }
}

/// What the superblock states, and what a conversion needs to know besides.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Geometry {
    /// Whole 4 KiB blocks of the NTFS volume. The backup boot sector lies past the volume,
    /// and so past the last of them.
    pub total_blocks: u64,
    pub groups: u64,
    /// Blocks of group descriptors, which follow block 0.
    pub gdt_blocks: u64,
    /// A multiple of the 16 that fill one block of an inode table.
    pub inodes_per_group: u32,
    /// The one group besides the first that holds a copy of the superblock and the group
    /// descriptors: the first whose head NTFS has free. `None` if there is no such group.
    pub backup_group: Option<u64>,
    pub uuid: [u8; 16],
    /// The NTFS label, cut down to the 16 bytes that ext4 has room for.
    pub label: String,
    /// When the NTFS root directory last changed. It stands in for the clock that a plan
    /// must not read, as the time of every inode that the conversion adds.
    pub stamp: Timestamp,
    /// Byte offset of the NTFS backup boot sector, which a conversion wipes.
    pub backup_vbr_offset: u64,
    pub sector_size: u32,
}

impl Geometry {
    /// Blocks that the conversion overwrites: block 0 and the group descriptors.
    pub fn header_blocks(&self) -> u64 {
        1 + self.gdt_blocks
    }

    /// Blocks in each group's inode table.
    pub fn inode_table_blocks(&self) -> u64 {
        u64::from(self.inodes_per_group) / INODES_PER_BLOCK
    }

    /// The blocks of `group`, of which only the last may hold fewer than the others.
    pub fn group_blocks(&self, group: u64) -> std::ops::Range<u64> {
        let start = group * BLOCKS_PER_GROUP;
        start..(start + BLOCKS_PER_GROUP).min(self.total_blocks)
    }
}

/// Where one block group keeps its metadata. With `flex_bg`, that is anywhere on the volume.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Group {
    pub block_bitmap: u64,
    pub inode_bitmap: u64,
    /// The first block of a run of [`Geometry::inode_table_blocks`].
    pub inode_table: u64,
}

/// The first group past group 0 whose superblock and group descriptor copies would lie
/// entirely in `free`, so that writing them overwrites nothing of NTFS's. A superblock
/// numbers its group in 16 bits, and `e2fsck -b` reads no backup in a group past them.
pub(crate) fn backup_group(free: &[Blocks], groups: u64, header: u64) -> Option<u64> {
    (1..groups.min(1 << 16)).find(|group| {
        let start = group * BLOCKS_PER_GROUP;
        covers(free, &(start..start + header))
    })
}

/// The numbers of inodes per group worth trying, most first: from the `needed` ones and a
/// spare one for every 16 KiB that is free, though no more spare ones than `max_extra` or,
/// failing that, the default, halving down to what just holds the needed ones. A smaller
/// count makes for inode tables that fit more fragmented free space, and that leave more of
/// it over.
pub(crate) fn inode_counts(
    needed: u64,
    groups: u64,
    free_blocks: u64,
    max_extra: Option<u64>,
) -> Result<impl Iterator<Item = u32>, Refusal> {
    let round = |inodes: u64| inodes.next_multiple_of(INODES_PER_BLOCK);
    // An inode number is 32 bits wide, and so is the count of them all.
    let most = (u64::from(u32::MAX) / groups).min(MAX_INODES_PER_GROUP);
    let most = most - most % INODES_PER_BLOCK;
    let least = round(needed.div_ceil(groups));
    if least > most {
        let (inodes, capacity) = (needed, most * groups);
        return Err(Refusal::TooManyFiles { inodes, capacity });
    }
    let extra = max_extra.unwrap_or((needed / 4).max(DEFAULT_EXTRA_INODES));
    let wanted = needed.saturating_add((free_blocks / 4).min(extra));
    let wanted = round(wanted.div_ceil(groups)).clamp(least, most);
    let smaller = move |&count: &u64| (count > least).then(|| round(count / 2).max(least));
    Ok(std::iter::successors(Some(wanted), smaller).map(|count| count as u32))
}
