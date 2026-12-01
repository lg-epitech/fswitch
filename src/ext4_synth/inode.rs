//! 256-byte inodes.

use std::io;

use crate::ext4_plan::{BLOCK_SIZE, Body, INODE_SIZE, Inode, Kind, Timestamp};

use crate::ext4_synth::crc::crc32c;
use crate::ext4_synth::{BlockSink, dir, extent, put};

const IMMUTABLE_FL: u32 = 0x0000_0010;
const EXTENTS_FL: u32 = 0x0008_0000;
/// Bytes of an inode past the first 128 that hold fields: everything up to `i_projid`.
const EXTRA_ISIZE: u16 = 32;
/// The first second that an inode's timestamps can no longer tell: 34 bits of them count on
/// from the start of 1901.
const TIME_END: i64 = (1 << 34) - (1 << 31);

/// The seconds of `time` in the two parts that an inode keeps them in. The second part holds
/// what the first has no room for of the seconds, below the nanoseconds. Times that ext4
/// cannot tell become the nearest that it can, as the kernel has them.
fn time(time: Timestamp) -> (u32, u32) {
    let secs = time.secs.clamp(i64::from(i32::MIN), TIME_END - 1);
    let low = secs as i32;
    let epoch = (secs - i64::from(low)) >> 32;
    (low as u32, time.nanos << 2 | epoch as u32)
}

/// Serializes `inode`, and writes the blocks that only it can: those of its extent tree and,
/// for a directory, those of its entries. `seed` is what the filesystem's checksums start
/// from.
pub(crate) fn encode(inode: &Inode, seed: u32, sink: &mut dyn BlockSink) -> io::Result<[u8; 256]> {
    // An inode's checksums go on from its number and its generation, which is always zero.
    let seed = crc32c(crc32c(seed, &inode.ino.to_le_bytes()), &[0; 4]);
    let (i_block, blocks, mut flags) = match &inode.body {
        Body::Extents(tree) => (
            extent::encode(tree, seed, sink)?,
            tree.allocated(),
            EXTENTS_FL,
        ),
        Body::Directory { tree, blocks } => {
            for (entries, block) in blocks.iter().zip(tree.blocks()) {
                sink.write_block(block, &dir::encode(entries, seed))?;
            }
            (
                extent::encode(tree, seed, sink)?,
                tree.allocated(),
                EXTENTS_FL,
            )
        }
        Body::FastSymlink(target) => {
            let mut i_block = [0; 60];
            i_block[..target.len()].copy_from_slice(target);
            (i_block, 0, 0)
        }
    };
    if inode.immutable {
        flags |= IMMUTABLE_FL;
    }
    let file_type = match inode.kind {
        Kind::BadBlocks => 0,
        Kind::Regular => 0o100_000,
        Kind::Directory => 0o040_000,
        Kind::Symlink => 0o120_000,
    };
    // Counted in units of 512 bytes, of which 48 bits hold more than any file takes.
    let sectors = blocks * (BLOCK_SIZE / 512);
    let (atime, atime_extra) = time(inode.times.accessed);
    let (ctime, ctime_extra) = time(inode.times.changed);
    let (mtime, mtime_extra) = time(inode.times.modified);
    let (crtime, crtime_extra) = time(inode.times.created);

    let mut raw = [0; INODE_SIZE as usize];
    put(&mut raw, 0x00, (file_type | inode.mode).to_le_bytes());
    put(&mut raw, 0x02, (inode.uid as u16).to_le_bytes());
    put(&mut raw, 0x04, (inode.size as u32).to_le_bytes());
    put(&mut raw, 0x08, atime.to_le_bytes());
    put(&mut raw, 0x0C, ctime.to_le_bytes());
    put(&mut raw, 0x10, mtime.to_le_bytes());
    put(&mut raw, 0x18, (inode.gid as u16).to_le_bytes());
    put(&mut raw, 0x1A, inode.links.to_le_bytes());
    put(&mut raw, 0x1C, (sectors as u32).to_le_bytes());
    put(&mut raw, 0x20, flags.to_le_bytes());
    put(&mut raw, 0x28, i_block);
    put(&mut raw, 0x6C, ((inode.size >> 32) as u32).to_le_bytes());
    put(&mut raw, 0x74, ((sectors >> 32) as u16).to_le_bytes());
    put(&mut raw, 0x78, ((inode.uid >> 16) as u16).to_le_bytes());
    put(&mut raw, 0x7A, ((inode.gid >> 16) as u16).to_le_bytes());
    put(&mut raw, 0x80, EXTRA_ISIZE.to_le_bytes());
    put(&mut raw, 0x84, ctime_extra.to_le_bytes());
    put(&mut raw, 0x88, mtime_extra.to_le_bytes());
    put(&mut raw, 0x8C, atime_extra.to_le_bytes());
    put(&mut raw, 0x90, crtime.to_le_bytes());
    put(&mut raw, 0x94, crtime_extra.to_le_bytes());
    // The checksum covers the whole inode, its own two halves as the zeroes that they still are.
    let checksum = crc32c(seed, &raw);
    put(&mut raw, 0x7C, (checksum as u16).to_le_bytes());
    put(&mut raw, 0x82, ((checksum >> 16) as u16).to_le_bytes());
    Ok(raw)
}
