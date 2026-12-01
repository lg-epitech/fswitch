//! The last check before a staged block reaches the volume.

use std::{fmt, io};

use crate::ext4_plan::{BLOCK_SIZE, Ext4Plan};
use crate::ext4_synth::{Block, BlockSink};

use crate::migrate::BlockDevice;

/// Writes staged blocks to a volume, and nothing else: no block of the header, none that
/// NTFS has allocated, and none past the end.
///
/// The planner lays staging out within what NTFS has free, and the synthesizer holds itself
/// to that. This holds both of them to it once more, from the plan's own account of what is
/// NTFS's, at the one place where a mistake would cost a byte that NTFS still reads.
pub struct StagingGuard<'a> {
    plan: &'a Ext4Plan<'a>,
    device: &'a dyn BlockDevice,
}

impl<'a> StagingGuard<'a> {
    pub fn new(plan: &'a Ext4Plan<'a>, device: &'a dyn BlockDevice) -> Self {
        Self { plan, device }
    }
}

impl BlockSink for StagingGuard<'_> {
    fn write_block(&mut self, block: u64, data: &Block) -> io::Result<()> {
        let geometry = &self.plan.geometry;
        let staging = geometry.header_blocks()..geometry.total_blocks;
        let taken = &self.plan.ntfs_allocated;
        let next = taken.partition_point(|range| range.end <= block);
        let ntfs = taken.get(next).is_some_and(|range| range.start <= block);
        if ntfs || !staging.contains(&block) {
            return Err(io::Error::other(format!(
                "staging must not write block {block}: it is NTFS's, the header's, or not there"
            )));
        }
        self.device.write_all_at(block * BLOCK_SIZE, data)
    }
}

impl fmt::Debug for StagingGuard<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StagingGuard").finish_non_exhaustive()
    }
}
