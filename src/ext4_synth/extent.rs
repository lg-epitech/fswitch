//! Extent trees, built from the leaves up.

use std::io;

use crate::ext4_plan::{EXT_INIT_MAX_LEN, EXTENTS_IN_INODE, EXTENTS_PER_BLOCK, Extent, Tree};

use crate::ext4_synth::crc::crc32c;
use crate::ext4_synth::{Block, BlockSink, put};

const MAGIC: u16 = 0xF30A;
/// Size of a node's header, and of each entry behind it.
const ENTRY: usize = 12;
/// Where a block's checksum lies: behind the room for all the entries that it can hold.
const TAIL: usize = ENTRY * (1 + EXTENTS_PER_BLOCK);

/// Writes the header of a node that holds `entries` of the `max` that it has room for,
/// `depth` levels above the leaves.
fn header(node: &mut [u8], entries: usize, max: usize, depth: u16) {
    put(node, 0, MAGIC.to_le_bytes());
    put(node, 2, (entries as u16).to_le_bytes());
    put(node, 4, (max as u16).to_le_bytes());
    put(node, 6, depth.to_le_bytes());
}

fn leaf(extent: &Extent) -> [u8; ENTRY] {
    let mut entry = [0; ENTRY];
    // A length past the longest that holds data is what marks an extent as unwritten.
    let len = extent.len
        + if extent.unwritten {
            EXT_INIT_MAX_LEN
        } else {
            0
        };
    put(&mut entry, 0, extent.logical.to_le_bytes());
    put(&mut entry, 4, (len as u16).to_le_bytes());
    put(
        &mut entry,
        6,
        ((extent.physical >> 32) as u16).to_le_bytes(),
    );
    put(&mut entry, 8, (extent.physical as u32).to_le_bytes());
    entry
}

/// Serializes `tree` for the inode whose checksums start from `seed`: writes the blocks of
/// its nodes, and returns the root, which the inode holds itself.
pub(crate) fn encode(tree: &Tree, seed: u32, sink: &mut dyn BlockSink) -> io::Result<[u8; 60]> {
    // Each entry of the level being built, with the first logical block that it covers.
    let extents = tree.extents.iter();
    let mut level: Vec<_> = extents
        .map(|extent| (extent.logical, leaf(extent)))
        .collect();
    let mut blocks = tree.index.iter();
    let mut depth = 0;
    while level.len() > EXTENTS_IN_INODE {
        let mut above = Vec::with_capacity(level.len().div_ceil(EXTENTS_PER_BLOCK));
        for entries in level.chunks(EXTENTS_PER_BLOCK) {
            let Some(&block) = blocks.next() else {
                return Err(io::Error::other(
                    "the plan lacks a block for an extent node",
                ));
            };
            let mut node: Block = [0; 4096];
            header(&mut node, entries.len(), EXTENTS_PER_BLOCK, depth);
            for (at, (_, entry)) in entries.iter().enumerate() {
                put(&mut node, ENTRY * (1 + at), *entry);
            }
            let checksum = crc32c(seed, &node[..TAIL]);
            put(&mut node, TAIL, checksum.to_le_bytes());
            sink.write_block(block, &node)?;

            let first = entries[0].0;
            let mut entry = [0; ENTRY];
            put(&mut entry, 0, first.to_le_bytes());
            put(&mut entry, 4, (block as u32).to_le_bytes());
            put(&mut entry, 8, ((block >> 32) as u16).to_le_bytes());
            above.push((first, entry));
        }
        level = above;
        depth += 1;
    }
    let mut root = [0; 60];
    header(&mut root, level.len(), EXTENTS_IN_INODE, depth);
    for (at, (_, entry)) in level.iter().enumerate() {
        put(&mut root, ENTRY * (1 + at), *entry);
    }
    Ok(root)
}
