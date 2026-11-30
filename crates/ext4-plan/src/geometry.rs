//! The shape of the filesystem: block groups, where the one backup of the superblock goes, and
//! how many inodes each group gets.

use crate::ranges::{Blocks, covers};
use crate::{BLOCKS_PER_GROUP, INODES_PER_BLOCK, Refusal, Timestamp};

/// The most inodes that one group numbers: its inode bitmap is one block.
const MAX_INODES_PER_GROUP: u64 = BLOCKS_PER_GROUP;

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
/// entirely in `free`, so that writing them overwrites nothing of NTFS's.
pub(crate) fn backup_group(free: &[Blocks], groups: u64, header: u64) -> Option<u64> {
    (1..groups).find(|group| {
        let start = group * BLOCKS_PER_GROUP;
        covers(free, &(start..start + header))
    })
}

/// The numbers of inodes per group worth trying, most first: from one inode for every 16 KiB
/// that is free and a quarter more than the `needed` ones, halving down to what just holds
/// them. A smaller count makes for inode tables that fit more fragmented free space, and that
/// leave more of it over.
pub(crate) fn inode_counts(
    needed: u64,
    groups: u64,
    free_blocks: u64,
) -> Result<impl Iterator<Item = u32>, Refusal> {
    let round = |inodes: u64| inodes.next_multiple_of(INODES_PER_BLOCK);
    // An inode number is 32 bits wide.
    let most = (u64::from(u32::MAX) / groups).min(MAX_INODES_PER_GROUP);
    let most = most - most % INODES_PER_BLOCK;
    let least = round(needed.div_ceil(groups));
    if least > most {
        let (inodes, capacity) = (needed, most * groups);
        return Err(Refusal::TooManyFiles { inodes, capacity });
    }
    let wanted = needed + needed / 4 + free_blocks / 4;
    let wanted = round(wanted.div_ceil(groups)).clamp(least, most);
    let smaller = move |&count: &u64| (count > least).then(|| round(count / 2).max(least));
    Ok(std::iter::successors(Some(wanted), smaller).map(|count| count as u32))
}
