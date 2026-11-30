//! `$I30` directory indexes.

use crate::attr::{AttrType, Content, FileName, FileRef};
use crate::stream::{read_stream_range, zeroed};
use crate::{BlockReader, BootSector, Diagnostic, File, IndexError, fixup, le};

const LAST_ENTRY: u16 = 0x0002;

/// One name a directory's index lists.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndexEntry {
    pub file: FileRef,
    /// The indexed copy of the file's `$FILE_NAME`.
    pub name: FileName,
}

/// Collects every entry of a directory's `$I30` index: those in `$INDEX_ROOT`, then those of
/// each in-use `$INDEX_ALLOCATION` block.
///
/// Blocks are visited through the allocation bitmap rather than by descending the B+ tree, so
/// a damaged node costs only its own entries. It is reported and the rest are still returned.
pub fn read_directory(
    reader: &dyn BlockReader,
    boot: &BootSector,
    directory: &File,
    diagnostics: &mut Vec<Diagnostic>,
) -> Vec<IndexEntry> {
    let mut entries = Vec::new();
    let mut damaged = |block, error| {
        diagnostics.push(Diagnostic::DamagedIndex { directory: directory.record, block, error });
    };
    let stream = |ty| directory.stream(ty, "$I30");

    // An index root is always resident; its node header follows a 16-byte header of its own.
    let root = match stream(AttrType::INDEX_ROOT).map(|root| &root.content) {
        Some(Content::Resident(root)) => {
            node_entries(root.get(16..).unwrap_or_default(), &mut entries)
        }
        _ => Err(IndexError::Malformed),
    };
    if let Err(error) = root {
        damaged(None, error);
    }

    let Some(allocation) = stream(AttrType::INDEX_ALLOCATION) else {
        return entries;
    };
    let size = u64::from(boot.index_block_size);
    let blocks = allocation.size() / size;
    // Sized by the allocation, so a bitmap that is too short just leaves its tail unused.
    let in_use = stream(AttrType::BITMAP).ok_or(IndexError::Malformed).and_then(|bitmap| {
        let mut in_use = zeroed(blocks.div_ceil(8)).map_err(IndexError::Unreadable)?;
        let read = read_stream_range(reader, boot, bitmap, 0, &mut in_use);
        read.map_err(IndexError::Unreadable).map(|_| in_use)
    });
    let in_use = match in_use {
        Ok(in_use) => in_use,
        Err(error) => {
            damaged(None, error);
            return entries;
        }
    };
    // Blocks are numbered in clusters, or in 512-byte units when a cluster holds several.
    let vcn_size = if boot.cluster_size <= boot.index_block_size { boot.cluster_size } else { 512 };
    let mut raw = vec![0; size as usize];
    for block in (0..blocks).filter(|block| in_use[(block / 8) as usize] >> (block % 8) & 1 != 0) {
        let read = read_stream_range(reader, boot, allocation, block * size, &mut raw);
        let parsed = read.map_err(IndexError::Unreadable).and_then(|_| {
            if raw[..4] != *b"INDX" {
                return Err(IndexError::BadMagic);
            }
            fixup::apply(&mut raw)?;
            if le::u64(&raw, 16) != Some(block * size / u64::from(vcn_size)) {
                return Err(IndexError::WrongVcn);
            }
            node_entries(&raw[24..], &mut entries)
        });
        if let Err(error) = parsed {
            damaged(Some(block), error);
        }
    }
    entries
}

/// Appends the entries of the index node whose header starts `node`.
fn node_entries(node: &[u8], entries: &mut Vec<IndexEntry>) -> Result<(), IndexError> {
    let mut walk = || {
        let (first, end) = (le::u32(node, 0)? as usize, le::u32(node, 4)? as usize);
        let mut rest = node.get(first..end)?;
        // The final entry carries no key; it only anchors a subtree pointer.
        while le::u16(rest, 12)? & LAST_ENTRY == 0 {
            let key = rest.get(16..)?.get(..usize::from(le::u16(rest, 10)?))?;
            let file = FileRef::from_raw(le::u64(rest, 0)?);
            entries.push(IndexEntry { file, name: FileName::parse(key)? });
            // No entry is shorter than its 16-byte header; insisting on it guarantees progress.
            rest = rest.get(usize::from(le::u16(rest, 8)?).max(16)..)?;
        }
        Some(())
    };
    walk().ok_or(IndexError::Malformed)
}
