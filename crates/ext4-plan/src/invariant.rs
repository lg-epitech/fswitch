//! The check that a finished plan must pass before anyone gets to see it.

use std::slice;

use crate::ranges::{Blocks, covers, merged, overlaps, subtract};
use crate::{BLOCKS_PER_GROUP, Body, Ext4Plan, Kind};

/// Works out which blocks the planned filesystem has allocated, and holds the plan to what
/// makes a conversion safe to stage and to take back:
///
/// - no block has two owners;
/// - whatever is written before the commit lies in `free`, which is what NTFS has free less
///   the header and its backup, or is that backup;
/// - every block that NTFS has allocated outside the header belongs to an inode that the
///   kernel lets nobody change, so that ext4 never hands it out again.
///
/// A plan that fails is a bug in the planner, and nothing may be written from it.
pub(crate) fn verify(plan: &Ext4Plan<'_>, free: &[Blocks]) -> Vec<Blocks> {
    let geometry = &plan.geometry;
    let header = geometry.header_blocks();
    let one = |block: u64| block..block + 1;

    // The blocks of each owner, and whether it is one that holds on to what NTFS has there.
    let mut added = Vec::new();
    for group in &plan.groups {
        let table = group.inode_table..group.inode_table + geometry.inode_table_blocks();
        added.extend([one(group.block_bitmap), one(group.inode_bitmap), table]);
    }
    let mut kept = Vec::new();
    for inode in &plan.inodes {
        let (tree, pins) = match &inode.body {
            Body::Extents(tree) => (tree, inode.immutable || inode.kind == Kind::BadBlocks),
            Body::Directory { tree, .. } => (tree, false),
            Body::FastSymlink(_) => continue,
        };
        added.extend(tree.index.iter().map(|&block| one(block)));
        let extents = tree.extents.iter();
        let mapped = extents.map(|extent| extent.physical..extent.physical + u64::from(extent.len));
        if pins {
            kept.extend(mapped);
        } else {
            added.extend(mapped);
        }
    }
    for blocks in &added {
        assert!(
            covers(free, blocks),
            "blocks {blocks:?} are not free to take"
        );
    }
    for staged in &plan.staged {
        let block = one(staged.block);
        assert!(covers(free, &block), "block {block:?} is not free to write");
    }

    let backup = geometry.backup_group.map(|group| {
        let start = group * BLOCKS_PER_GROUP;
        start..start + header
    });
    let mut owned = added;
    owned.push(0..header);
    owned.extend(backup);
    owned.extend(kept.iter().cloned());
    owned.sort_unstable_by_key(|blocks| blocks.start);
    for pair in owned.windows(2) {
        let (first, second) = (&pair[0], &pair[1]);
        assert!(
            first.end <= second.start,
            "{first:?} and {second:?} overlap"
        );
    }
    let end = owned.last().map_or(0, |last| last.end);
    assert!(
        end <= geometry.total_blocks,
        "block {end} is past the volume"
    );

    let outside = subtract(&plan.ntfs_allocated, slice::from_ref(&(0..header)));
    let loose = subtract(&outside, &merged(kept));
    assert!(loose.is_empty(), "nothing pins blocks {loose:?} of NTFS's");
    assert!(!overlaps(free, &(0..header)), "the header is free to take");
    merged(owned)
}
