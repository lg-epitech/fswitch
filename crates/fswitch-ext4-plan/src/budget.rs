//! What a conversion costs, in numbers.

use serde::Serialize;

/// The exact cost of carrying a plan out, and what is left afterwards.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PlanBudget {
    pub total_blocks: u64,
    pub block_groups: u64,
    pub inodes_total: u64,
    pub inodes_used: u64,
    /// The group that holds the backup superblock, if any does.
    pub backup_group: Option<u64>,
    /// Bytes written into NTFS free space before anything of NTFS's is touched: all of ext4's
    /// metadata, and the file contents counted in `bytes_relocated`.
    pub bytes_staged: u64,
    /// File contents that are copied rather than left in place, in whole blocks: what lies
    /// where the ext4 header goes, what NTFS keeps in MFT records, and the last valid block
    /// of files whose valid data ends within one.
    pub bytes_relocated: u64,
    /// Bytes of NTFS's that the commit overwrites: what it has allocated under the ext4
    /// header, and its backup boot sector.
    pub bytes_source_overwritten: u64,
    /// Bytes that only NTFS accounts for, held by `/.fswitch/ntfs-anchor` until the conversion is
    /// finalized.
    pub bytes_anchor_pinned: u64,
    pub bytes_free_after_staging: u64,
    /// What the conversion does other than one might expect.
    pub warnings: Vec<String>,
}
