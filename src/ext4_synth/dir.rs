//! Linear directory blocks.

use crate::ext4_plan::{DirEntry, Kind};

use crate::ext4_synth::crc::crc32c;
use crate::ext4_synth::{Block, put};

/// Where the entry that holds a block's checksum starts.
const TAIL: usize = 4096 - 12;
/// The type that sets the checksum's entry apart from a file's.
const TAIL_TYPE: u8 = 0xDE;

/// Serializes one block of a directory whose checksums start from `seed`. The entries are
/// known to fit: the planner split them by the size that each takes here.
pub(crate) fn encode(entries: &[DirEntry], seed: u32) -> Block {
    let mut block = [0; 4096];
    let mut at = 0;
    for (index, entry) in entries.iter().enumerate() {
        // The last entry spans whatever the others leave of the block.
        let len = match entries.len() - index {
            1 => TAIL - at,
            _ => entry.size(),
        };
        let file_type = match entry.kind {
            Kind::BadBlocks => 0,
            Kind::Regular => 1,
            Kind::Directory => 2,
            Kind::Symlink => 7,
        };
        put(&mut block, at, entry.ino.to_le_bytes());
        put(&mut block, at + 4, (len as u16).to_le_bytes());
        put(&mut block, at + 6, [entry.name.len() as u8, file_type]);
        block[at + 8..at + 8 + entry.name.len()].copy_from_slice(entry.name.as_bytes());
        at += len;
    }
    // An entry for no inode, twelve bytes long, with a name of no length.
    put(&mut block, TAIL + 4, [12, 0, 0, TAIL_TYPE]);
    let checksum = crc32c(seed, &block[..TAIL]);
    put(&mut block, TAIL + 8, checksum.to_le_bytes());
    block
}
