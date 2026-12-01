//! The superblock and the group descriptors.

use crate::ext4_plan::{BLOCKS_PER_GROUP, DESC_SIZE, FIRST_INO, Geometry, Group, INODE_SIZE};

use crate::ext4_synth::crc::crc32c;
use crate::ext4_synth::put;

const MAGIC: u16 = 0xEF53;
/// Backups of the superblock in no group but the two that it names itself.
const COMPAT_SPARSE_SUPER2: u32 = 0x0200;
const INCOMPAT_FILETYPE: u32 = 0x0002;
const INCOMPAT_EXTENTS: u32 = 0x0040;
const INCOMPAT_64BIT: u32 = 0x0080;
const INCOMPAT_FLEX_BG: u32 = 0x0200;
const RO_COMPAT_LARGE_FILE: u32 = 0x0002;
const RO_COMPAT_HUGE_FILE: u32 = 0x0008;
const RO_COMPAT_DIR_NLINK: u32 = 0x0020;
const RO_COMPAT_EXTRA_ISIZE: u32 = 0x0040;
const RO_COMPAT_METADATA_CSUM: u32 = 0x0400;
/// The group's inode table holds nothing stale: every block of it was written.
const BG_INODE_ZEROED: u16 = 0x0004;
/// Where the superblock's checksum lies, which covers everything before it.
const CHECKSUM: usize = 0x3FC;

/// Serializes the superblock of a filesystem with `used_inodes` inodes in use and
/// `free_blocks` blocks free, as the copy that lies in `group`.
///
/// There is no journal, no room to grow the group descriptors into and no hash tree in any
/// directory yet: finalizing the conversion is what adds the first and the last of these.
/// The times of its making, last write and last check stay unset, as nothing here reads a
/// clock, and a time that a checker took to lie in the future would be held against it.
pub(crate) fn superblock(
    geometry: &Geometry,
    used_inodes: u32,
    free_blocks: u64,
    group: u64,
) -> [u8; 1024] {
    let inodes = u64::from(geometry.inodes_per_group) * geometry.groups;
    let incompat = INCOMPAT_FILETYPE | INCOMPAT_EXTENTS | INCOMPAT_64BIT | INCOMPAT_FLEX_BG;
    let ro_compat = RO_COMPAT_LARGE_FILE
        | RO_COMPAT_HUGE_FILE
        | RO_COMPAT_DIR_NLINK
        | RO_COMPAT_EXTRA_ISIZE
        | RO_COMPAT_METADATA_CSUM;

    let mut raw = [0; 1024];
    put(&mut raw, 0x00, (inodes as u32).to_le_bytes());
    put(&mut raw, 0x04, (geometry.total_blocks as u32).to_le_bytes());
    put(&mut raw, 0x0C, (free_blocks as u32).to_le_bytes());
    let free_inodes = inodes - u64::from(used_inodes);
    put(&mut raw, 0x10, (free_inodes as u32).to_le_bytes());
    // Blocks and clusters of 1024 << 2 bytes.
    put(&mut raw, 0x18, 2u32.to_le_bytes());
    put(&mut raw, 0x1C, 2u32.to_le_bytes());
    put(&mut raw, 0x20, (BLOCKS_PER_GROUP as u32).to_le_bytes());
    put(&mut raw, 0x24, (BLOCKS_PER_GROUP as u32).to_le_bytes());
    put(&mut raw, 0x28, geometry.inodes_per_group.to_le_bytes());
    // No number of mounts makes a check due.
    put(&mut raw, 0x36, u16::MAX.to_le_bytes());
    put(&mut raw, 0x38, MAGIC.to_le_bytes());
    // Cleanly unmounted; an error has the kernel remount the filesystem read-only.
    put(&mut raw, 0x3A, 1u16.to_le_bytes());
    put(&mut raw, 0x3C, 2u16.to_le_bytes());
    // The revision that has features and inodes of a chosen size.
    put(&mut raw, 0x4C, 1u32.to_le_bytes());
    put(&mut raw, 0x54, FIRST_INO.to_le_bytes());
    put(&mut raw, 0x58, (INODE_SIZE as u16).to_le_bytes());
    // Sixteen bits do not number every group, and mke2fs too has the last number that they
    // hold stand for all the groups past it.
    let number = u16::try_from(group).unwrap_or(u16::MAX);
    put(&mut raw, 0x5A, number.to_le_bytes());
    // Without `sparse_super2`, every group would be expected to hold a backup. With it, only
    // the groups named below do, and naming group 0 names none.
    put(&mut raw, 0x5C, COMPAT_SPARSE_SUPER2.to_le_bytes());
    put(&mut raw, 0x60, incompat.to_le_bytes());
    put(&mut raw, 0x64, ro_compat.to_le_bytes());
    put(&mut raw, 0x68, geometry.uuid);
    raw[0x78..0x78 + geometry.label.len()].copy_from_slice(geometry.label.as_bytes());
    // Half MD4 and its seed, for the day that directories get their hash trees. The seed is
    // drawn from the UUID: e2fsck would make one up at random in place of zeroes.
    let mut word = crc32c(!0, &geometry.uuid);
    for at in (0xEC..0xFC).step_by(4) {
        word = crc32c(word, &geometry.uuid);
        put(&mut raw, at, word.to_le_bytes());
    }
    raw[0xFC] = 1;
    put(&mut raw, 0xFE, (DESC_SIZE as u16).to_le_bytes());
    put(
        &mut raw,
        0x150,
        ((geometry.total_blocks >> 32) as u32).to_le_bytes(),
    );
    put(&mut raw, 0x158, ((free_blocks >> 32) as u32).to_le_bytes());
    // What every inode has of extra fields, and what new ones are to get.
    put(&mut raw, 0x15C, 32u16.to_le_bytes());
    put(&mut raw, 0x15E, 32u16.to_le_bytes());
    // Directory hashes take characters as signed, as mke2fs has it on most machines.
    put(&mut raw, 0x160, 1u32.to_le_bytes());
    // Sixteen groups to a flex group, and CRC32C for checksums.
    raw[0x174] = 4;
    raw[0x175] = 1;
    let backup = geometry.backup_group.unwrap_or(0);
    put(&mut raw, 0x24C, (backup as u32).to_le_bytes());
    let checksum = crc32c(!0, &raw[..CHECKSUM]);
    put(&mut raw, CHECKSUM, checksum.to_le_bytes());
    raw
}

/// What a group descriptor says besides where the group's metadata lies.
pub(crate) struct Usage {
    pub(crate) free_blocks: u32,
    pub(crate) free_inodes: u32,
    pub(crate) directories: u32,
    pub(crate) block_bitmap_checksum: u32,
    pub(crate) inode_bitmap_checksum: u32,
}

/// Serializes the descriptor of group `number`. `seed` is what the filesystem's checksums
/// start from.
pub(crate) fn descriptor(group: &Group, number: u64, usage: &Usage, seed: u32) -> [u8; 64] {
    let mut raw = [0; DESC_SIZE as usize];
    // Each field is split in two: the half that 32-bit descriptors had, and the rest.
    let mut split32 = |low: usize, high: usize, value: u64| {
        put(&mut raw, low, (value as u32).to_le_bytes());
        put(&mut raw, high, ((value >> 32) as u32).to_le_bytes());
    };
    split32(0x00, 0x20, group.block_bitmap);
    split32(0x04, 0x24, group.inode_bitmap);
    split32(0x08, 0x28, group.inode_table);
    let mut split16 = |low: usize, high: usize, value: u32| {
        put(&mut raw, low, (value as u16).to_le_bytes());
        put(&mut raw, high, ((value >> 16) as u16).to_le_bytes());
    };
    split16(0x0C, 0x2C, usage.free_blocks);
    split16(0x0E, 0x2E, usage.free_inodes);
    split16(0x10, 0x30, usage.directories);
    split16(0x18, 0x38, usage.block_bitmap_checksum);
    split16(0x1A, 0x3A, usage.inode_bitmap_checksum);
    // Inodes are numbered without gaps, so the free ones are the unused end of the table.
    split16(0x1C, 0x32, usage.free_inodes);
    put(&mut raw, 0x12, BG_INODE_ZEROED.to_le_bytes());
    // The checksum goes on from the group's number, over a descriptor whose own field for
    // it is still zero, and only half of it is kept.
    let checksum = crc32c(crc32c(seed, &(number as u32).to_le_bytes()), &raw);
    put(&mut raw, 0x1E, (checksum as u16).to_le_bytes());
    raw
}

#[cfg(test)]
mod tests {
    use crate::ext4_plan::{Geometry, Timestamp};

    use super::superblock;

    #[test]
    fn backup_superblock_past_the_groups_that_16_bits_number_says_the_last_of_them() {
        let geometry = Geometry {
            total_blocks: 70_000 * 32_768,
            groups: 70_000,
            gdt_blocks: 1_094,
            inodes_per_group: 16,
            backup_group: Some(66_000),
            uuid: [7; 16],
            label: String::new(),
            stamp: Timestamp::default(),
            backup_vbr_offset: 0,
            sector_size: 512,
        };
        let number = |group| {
            let raw = superblock(&geometry, 10, 0, group);
            u16::from_le_bytes([raw[0x5A], raw[0x5B]])
        };
        let numbers = [0, 65_535, 65_536, 66_000].map(number);
        assert_eq!(numbers, [0, 65_535, 65_535, 65_535]);
    }
}
