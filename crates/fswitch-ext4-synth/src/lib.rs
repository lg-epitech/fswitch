//! Writes the ext4 filesystem that an [`Ext4Plan`] lays out, in two parts that are kept
//! strictly apart.
//!
//! [`synthesize_staging`] writes everything that goes into blocks that NTFS has free: bitmaps,
//! inode tables, extent tree nodes, directories, the few blocks of file contents that have to
//! be copied, and the backup of the superblock. The volume is still NTFS afterwards, and reads
//! as it did before.
//!
//! [`synthesize_header`] returns the blocks that turn the volume into ext4 once they are
//! written over its start. Writing them, which is the one step that overwrites anything of
//! NTFS's, is left to the caller, and so is taking it back.
//!
//! Both are pure functions of the plan and of the file contents that staging copies, so the
//! same volume always yields the same filesystem, byte for byte.
#![forbid(unsafe_code)]

mod crc;
mod dir;
mod extent;
mod inode;
mod super_gd;

use std::convert::Infallible;
use std::io;
use std::ops::Range;

use fswitch_ext4_plan::{BLOCKS_PER_GROUP, Ext4Plan, Group, INODES_PER_BLOCK, Kind, Source};
use fswitch_ntfs_core::BlockReader;

pub use crate::crc::crc32c;
use crate::super_gd::{Usage, descriptor, superblock};

/// One 4 KiB block.
pub type Block = [u8; 4096];

/// Where staged blocks go: a device, an image, or memory.
pub trait BlockSink {
    /// Writes the 4 KiB block numbered `block` from the start of the volume.
    fn write_block(&mut self, block: u64, data: &Block) -> io::Result<()>;
}

fn put<const N: usize>(buf: &mut [u8], at: usize, value: [u8; N]) {
    buf[at..at + N].copy_from_slice(&value);
}

/// Sets the bits of `range` in a bitmap, whose first bit is the lowest of its first byte.
fn set_bits(bitmap: &mut [u8], range: Range<usize>) {
    // No byte holds a bit of an empty range, wherever in one it starts.
    if range.is_empty() {
        return;
    }
    let bytes = range.start / 8..range.end.div_ceil(8);
    for (index, byte) in bytes.clone().zip(&mut bitmap[bytes]) {
        let (start, end) = (range.start.max(index * 8), range.end.min(index * 8 + 8));
        *byte |= (0xFF >> (8 - (end - start))) << (start % 8);
    }
}

/// What the filesystem's checksums start from: the checksum of its UUID.
fn seed(plan: &Ext4Plan<'_>) -> u32 {
    crc32c(!0, &plan.geometry.uuid)
}

/// Works out the bitmaps of each group and hands them to `each`. Returns the group
/// descriptors, in as many whole blocks as they take, and how many blocks are free in all.
fn groups<E>(
    plan: &Ext4Plan<'_>,
    mut each: impl FnMut(&Group, &Block, &Block) -> Result<(), E>,
) -> Result<(Vec<u8>, u64), E> {
    let geometry = &plan.geometry;
    let seed = seed(plan);
    let per_group = u64::from(geometry.inodes_per_group);
    let mut directories = vec![0; plan.groups.len()];
    for inode in plan
        .inodes
        .iter()
        .filter(|inode| inode.kind == Kind::Directory)
    {
        directories[((u64::from(inode.ino) - 1) / per_group) as usize] += 1;
    }

    let mut gdt = vec![0; geometry.gdt_blocks as usize * 4096];
    let mut free = 0;
    for ((number, group), descriptors) in (0..).zip(&plan.groups).zip(gdt.chunks_mut(64)) {
        let blocks = geometry.group_blocks(number);
        let mut block_bitmap = [0; 4096];
        let allocated = &plan.ext4_allocated;
        let first = allocated.partition_point(|range| range.end <= blocks.start);
        let within = allocated[first..].iter();
        for range in within.take_while(|range| range.start < blocks.end) {
            let (start, end) = (range.start.max(blocks.start), range.end.min(blocks.end));
            let bits = (start - blocks.start) as usize..(end - blocks.start) as usize;
            set_bits(&mut block_bitmap, bits);
        }
        let used: u32 = block_bitmap.iter().map(|byte| byte.count_ones()).sum();
        let len = (blocks.end - blocks.start) as usize;
        // Blocks that a short last group lacks are no one's to allocate.
        set_bits(&mut block_bitmap, len..BLOCKS_PER_GROUP as usize);

        // Inodes are numbered without gaps, so those in use are the first of each group.
        let used_inodes = u64::from(plan.inodes_used()).saturating_sub(number * per_group);
        let used_inodes = used_inodes.min(per_group) as usize;
        let mut inode_bitmap = [0; 4096];
        set_bits(&mut inode_bitmap, 0..used_inodes);
        set_bits(
            &mut inode_bitmap,
            per_group as usize..BLOCKS_PER_GROUP as usize,
        );
        each(group, &block_bitmap, &inode_bitmap)?;

        let usage = Usage {
            free_blocks: len as u32 - used,
            free_inodes: (per_group as usize - used_inodes) as u32,
            directories: directories[number as usize],
            block_bitmap_checksum: crc32c(seed, &block_bitmap),
            inode_bitmap_checksum: crc32c(seed, &inode_bitmap[..per_group as usize / 8]),
        };
        free += u64::from(usage.free_blocks);
        descriptors.copy_from_slice(&descriptor(group, number, &usage, seed));
    }
    Ok((gdt, free))
}

/// A sink that takes nothing but what staging may write.
struct Guard<'a> {
    plan: &'a Ext4Plan<'a>,
    sink: &'a mut dyn BlockSink,
}

impl BlockSink for Guard<'_> {
    fn write_block(&mut self, block: u64, data: &Block) -> io::Result<()> {
        let geometry = &self.plan.geometry;
        let allocated = &self.plan.ntfs_allocated;
        let next = allocated.partition_point(|range| range.end <= block);
        let free = allocated.get(next).is_none_or(|range| block < range.start);
        // The plan has been held to this already. Staging answers for itself all the same:
        // nothing here may cost the volume a byte that NTFS still reads.
        assert!(
            free && (geometry.header_blocks()..geometry.total_blocks).contains(&block),
            "staging must not write block {block}: it is NTFS's, the header's, or not there"
        );
        self.sink.write_block(block, data)
    }
}

/// Writes every block of the planned filesystem that lies in what NTFS has free: all of it
/// but the header. `reader` is the volume, which the blocks that are copied come from.
///
/// Nothing that NTFS has allocated is written, and neither is the header: an attempt at
/// either is a bug, and panics before the write.
pub fn synthesize_staging(
    plan: &Ext4Plan<'_>,
    reader: &dyn BlockReader,
    sink: &mut dyn BlockSink,
) -> io::Result<()> {
    let sink = &mut Guard { plan, sink };
    let geometry = &plan.geometry;
    for staged in &plan.staged {
        let mut block = [0; 4096];
        match &staged.source {
            Source::Device { offset, len } => {
                reader.read_exact_at(*offset, &mut block[..*len as usize])?;
            }
            Source::Bytes(bytes) => block[..bytes.len()].copy_from_slice(bytes),
        }
        sink.write_block(staged.block, &block)?;
    }

    // Every block of every inode table is written, so that none shows what NTFS left there.
    let seed = seed(plan);
    let per_group = u64::from(geometry.inodes_per_group);
    let mut inodes = plan.inodes.iter().peekable();
    for (number, group) in (0..).zip(&plan.groups) {
        for index in 0..geometry.inode_table_blocks() {
            let first = number * per_group + index * INODES_PER_BLOCK + 1;
            let mut block = [0; 4096];
            let within =
                |inode: &&fswitch_ext4_plan::Inode| u64::from(inode.ino) < first + INODES_PER_BLOCK;
            while let Some(inode) = inodes.next_if(within) {
                let at = (u64::from(inode.ino) - first) as usize * 256;
                put(&mut block, at, inode::encode(inode, seed, sink)?);
            }
            sink.write_block(group.inode_table + index, &block)?;
        }
    }

    let (gdt, free) = groups(plan, |group, block_bitmap, inode_bitmap| {
        sink.write_block(group.block_bitmap, block_bitmap)?;
        sink.write_block(group.inode_bitmap, inode_bitmap)
    })?;
    if let Some(group) = geometry.backup_group {
        // A backup superblock opens its block; only the one in block 0 lies 1024 bytes in.
        let mut block = [0; 4096];
        put(
            &mut block,
            0,
            superblock(geometry, plan.inodes_used(), free, group),
        );
        let start = group * BLOCKS_PER_GROUP;
        sink.write_block(start, &block)?;
        for (index, descriptors) in (1..).zip(gdt.as_chunks().0) {
            sink.write_block(start + index, descriptors)?;
        }
    }
    Ok(())
}

/// Returns the blocks that make the volume ext4 once they are written from block 0 on, over
/// what NTFS has there: the superblock, then the group descriptors.
///
/// The first 1024 bytes of block 0, where the NTFS boot sector lies, are zeroes, so that
/// nothing takes the volume for NTFS afterwards.
pub fn synthesize_header(plan: &Ext4Plan<'_>) -> Vec<Block> {
    let Ok((gdt, free)) = groups::<Infallible>(plan, |_, _, _| Ok(()));
    let mut first = [0; 4096];
    let superblock = superblock(&plan.geometry, plan.inodes_used(), free, 0);
    put(&mut first, 1024, superblock);
    let mut header = vec![first];
    header.extend_from_slice(gdt.as_chunks().0);
    header
}

#[cfg(test)]
mod tests {
    use super::set_bits;

    #[test]
    fn set_bits_stops_at_the_ends_of_a_range_within_its_bytes() {
        let mut bitmap = [0; 3];
        set_bits(&mut bitmap, 5..5);
        assert_eq!(bitmap, [0; 3]);
        set_bits(&mut bitmap, 5..18);
        assert_eq!(bitmap, [0xE0, 0xFF, 0x03]);
    }
}
