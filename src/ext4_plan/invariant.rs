//! The check that a finished plan must pass before anyone gets to see it.

use std::slice;

use crate::ext4_plan::ranges::{Blocks, covers, len, merged, overlaps, subtract};
use crate::ext4_plan::{BLOCKS_PER_GROUP, Body, Ext4Plan, Kind};

/// Works out which blocks the planned filesystem has allocated, and holds the plan to what
/// makes a conversion safe to stage and to take back:
///
/// - no block has two owners;
/// - whatever is written before the commit lies in `free`, which is what NTFS has free less
///   the header and its backup, or is that backup;
/// - no block is staged twice, or where the filesystem keeps metadata of its own;
/// - every block that NTFS has allocated outside the header belongs to an inode that the
///   kernel lets nobody change, so that ext4 never hands it out again;
/// - such an inode holds nothing else but blocks that were staged for it;
/// - the inodes are no more than 32 bits count.
///
/// A plan that fails is a bug in the planner, and nothing may be written from it.
pub(crate) fn verify(plan: &Ext4Plan<'_>, free: &[Blocks]) -> Vec<Blocks> {
    let geometry = &plan.geometry;
    let header = geometry.header_blocks();
    let one = |block: u64| block..block + 1;
    let inodes = geometry.groups * u64::from(geometry.inodes_per_group);
    assert!(
        u64::from(plan.inodes_used()) <= inodes && inodes <= u64::from(u32::MAX),
        "{inodes} inodes are too few or too many"
    );

    // The blocks of each owner, by what holds them: metadata that the filesystem writes of
    // its own, a symlink whose target is staged, or an inode that holds on to what is there.
    let mut metadata = Vec::new();
    for group in &plan.groups {
        let table = group.inode_table..group.inode_table + geometry.inode_table_blocks();
        metadata.extend([one(group.block_bitmap), one(group.inode_bitmap), table]);
    }
    let (mut linked, mut kept) = (Vec::new(), Vec::new());
    for inode in &plan.inodes {
        let (tree, pins) = match &inode.body {
            Body::Extents(tree) => (tree, inode.immutable || inode.kind == Kind::BadBlocks),
            Body::Directory { tree, .. } => (tree, false),
            Body::FastSymlink(_) => continue,
        };
        metadata.extend(tree.index.iter().map(|&block| one(block)));
        let extents = tree.extents.iter();
        let mapped = extents.map(|extent| extent.physical..extent.physical + u64::from(extent.len));
        if pins {
            kept.extend(mapped);
        } else if inode.kind == Kind::Directory {
            metadata.extend(mapped);
        } else {
            linked.extend(mapped);
        }
    }
    for blocks in metadata.iter().chain(&linked) {
        assert!(
            covers(free, blocks),
            "blocks {blocks:?} are not free to take"
        );
    }
    let staged = merged(plan.staged.iter().map(|staged| one(staged.block)).collect());
    assert_eq!(
        len(&staged),
        plan.staged.len() as u64,
        "a block is staged twice"
    );
    for blocks in &staged {
        assert!(
            covers(free, blocks),
            "blocks {blocks:?} are not free to write"
        );
    }
    for blocks in &metadata {
        assert!(
            !overlaps(&staged, blocks),
            "blocks {blocks:?} of metadata are staged"
        );
    }
    for blocks in &linked {
        assert!(covers(&staged, blocks), "blocks {blocks:?} are not staged");
    }
    let sources = merged([&plan.ntfs_allocated[..], &staged].concat());
    for blocks in &kept {
        assert!(
            covers(&sources, blocks),
            "blocks {blocks:?} are sealed, but neither NTFS's nor staged"
        );
    }

    let backup = geometry.backup_group.map(|group| {
        let start = group * BLOCKS_PER_GROUP;
        start..start + header
    });
    let mut owned = [metadata, linked].concat();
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
