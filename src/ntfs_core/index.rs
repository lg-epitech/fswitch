//! `$I30` directory indexes.

use crate::ntfs_core::attr::{AttrType, Content, FileName, FileRef};
use crate::ntfs_core::bitmap::is_stored;
use crate::ntfs_core::stream::{read_stream_range, zeroed};
use crate::ntfs_core::{BlockReader, BootSector, Diagnostic, File, IndexError, fixup, le};

const LAST_ENTRY: u16 = 0x0002;
/// An `INDX` block opens with a header of this size, ahead of its node's.
const BLOCK_HEADER: usize = 24;
const NODE_HEADER: usize = 16;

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
        diagnostics.push(Diagnostic::DamagedIndex {
            directory: directory.record,
            block,
            error,
        });
    };
    let stream = |ty| directory.stream(ty, "$I30");

    // An index root is always resident; its node header follows a 16-byte header of its own.
    let root = match stream(AttrType::INDEX_ROOT).map(|root| &root.content) {
        Some(Content::Resident(root)) => &root[..],
        _ => &[],
    };
    match node_entries(root.get(16..).unwrap_or_default()) {
        Ok(found) => entries = found,
        Err(error) => damaged(None, error),
    }

    let Some(allocation) = stream(AttrType::INDEX_ALLOCATION) else {
        return entries;
    };
    // Every index states its own block size, which Windows never sets apart from the volume's.
    let size = match le::u32(root, 8) {
        Some(size) if size == boot.index_block_size => u64::from(size),
        Some(size) => {
            damaged(None, IndexError::BlockSize(size));
            return entries;
        }
        // No root at all, as already reported.
        None => return entries,
    };
    // Sizes come from the volume and may be forged, so the block count is held to what the
    // runs map and, as no index outgrows its volume, to the volume itself.
    let cluster = u64::from(boot.cluster_size);
    let backed = allocation
        .backed_size(boot.cluster_size)
        .min(boot.total_clusters() * cluster);
    let mut blocks = backed / size;
    if allocation.size() != blocks * size {
        damaged(Some(blocks), IndexError::Truncated);
    }
    let in_use = stream(AttrType::BITMAP)
        .ok_or(IndexError::Malformed)
        .and_then(|bitmap| {
            let listed = bitmap.size().saturating_mul(8);
            if listed < blocks {
                damaged(Some(listed), IndexError::Unlisted);
                blocks = listed;
            }
            // Blocks listed in a hole or past the valid data would read as unused and go
            // unvisited; those that are stored are visited all the same.
            let len = blocks.div_ceil(8);
            if !is_stored(bitmap, len, cluster) {
                damaged(None, IndexError::Unstored);
            }
            let mut in_use = zeroed(len).map_err(IndexError::Unreadable)?;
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
    let vcn_size = if boot.cluster_size <= boot.index_block_size {
        boot.cluster_size
    } else {
        512
    };
    let mut raw = vec![0; size as usize];
    let set = in_use
        .iter()
        .zip((0..).step_by(8))
        .flat_map(|(&bits, first)| {
            (0..8)
                .filter(move |bit| bits >> bit & 1 != 0)
                .map(move |bit| first + bit)
        });
    for block in set.take_while(|&block| block < blocks) {
        let read = read_stream_range(reader, boot, allocation, block * size, &mut raw);
        let parsed = read.map_err(IndexError::Unreadable).and_then(|_| {
            if raw[..4] != *b"INDX" {
                return Err(IndexError::BadMagic);
            }
            fixup::apply(&mut raw, BLOCK_HEADER + NODE_HEADER)?;
            if le::u64(&raw, 16) != Some(block * size / u64::from(vcn_size)) {
                return Err(IndexError::WrongVcn);
            }
            node_entries(&raw[BLOCK_HEADER..])
        });
        match parsed {
            Ok(found) => entries.extend(found),
            Err(error) => damaged(Some(block), error),
        }
    }
    entries
}

/// Decodes the entries of the index node whose header starts `node`: all of them, or none if
/// any is malformed.
fn node_entries(node: &[u8]) -> Result<Vec<IndexEntry>, IndexError> {
    let walk = || {
        let (first, end) = (le::u32(node, 0)? as usize, le::u32(node, 4)? as usize);
        // Entries start behind the header, never within it.
        let mut rest = node.get(first..end).filter(|_| first >= NODE_HEADER)?;
        let mut entries = Vec::new();
        loop {
            // Nothing of an entry may be read from beyond the length it states.
            let (entry, tail) = rest.split_at_checked(usize::from(le::u16(rest, 8)?))?;
            let (header, key) = entry.split_at_checked(16)?;
            // The final entry carries no key; it only anchors a subtree pointer.
            if le::u16(header, 12)? & LAST_ENTRY != 0 {
                return Some(entries);
            }
            let key = key.get(..usize::from(le::u16(header, 10)?))?;
            let file = FileRef::from_raw(le::u64(header, 0)?);
            entries.push(IndexEntry {
                file,
                name: FileName::parse(key)?,
            });
            rest = tail;
        }
    };
    walk().ok_or(IndexError::Malformed)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An index entry for a file called `name`, or the keyless final entry.
    fn entry(name: Option<&str>) -> Vec<u8> {
        let mut key = Vec::new();
        if let Some(name) = name {
            key.resize(0x42, 0);
            key[0x40] = name.encode_utf16().count() as u8;
            key[0x41] = 1; // Win32 namespace
            key.extend(name.encode_utf16().flat_map(u16::to_le_bytes));
        }
        let mut entry = vec![0; 16];
        entry[10..12].copy_from_slice(&(key.len() as u16).to_le_bytes());
        entry[12] = if name.is_some() { 0 } else { LAST_ENTRY as u8 };
        entry.extend(key);
        entry.resize(entry.len().next_multiple_of(8), 0);
        let len = entry.len() as u16;
        entry[8..10].copy_from_slice(&len.to_le_bytes());
        entry
    }

    /// An index node: its 16-byte header, then `entries`.
    fn node(entries: &[Vec<u8>]) -> Vec<u8> {
        let entries = entries.concat();
        let end = (16 + entries.len() as u32).to_le_bytes();
        [&16u32.to_le_bytes()[..], &end, &end, &[0; 4], &entries].concat()
    }

    #[test]
    fn keeps_each_entry_within_its_own_length() {
        let (a, b, last) = (entry(Some("a")), entry(Some("b")), entry(None));
        let names = |node: &[u8]| {
            let entries = node_entries(node)?;
            Ok(entries
                .into_iter()
                .map(|entry| entry.name.name.to_string())
                .collect::<Vec<_>>())
        };
        let sound = node(&[a.clone(), b.clone(), last.clone()]);
        assert_eq!(names(&sound).unwrap(), ["a", "b"]);

        // A key that claims bytes of the entry after it; nothing of the node is kept, "a"
        // included.
        let mut spilling = b.clone();
        spilling[10] += 16;
        let torn = names(&node(&[a.clone(), spilling, last.clone()]));
        assert!(matches!(torn, Err(IndexError::Malformed)), "{torn:?}");
        // Entries placed over the node header, which here reads as a final entry and so as a
        // node that lists nothing.
        let mut overlapping = node(&[a.clone(), last.clone()]);
        (overlapping[0], overlapping[12]) = (0, LAST_ENTRY as u8);
        let torn = names(&overlapping);
        assert!(matches!(torn, Err(IndexError::Malformed)), "{torn:?}");
        // An entry too short to hold even its own header.
        let mut stub = b;
        stub[8] = 8;
        let torn = names(&node(&[a, stub, last]));
        assert!(matches!(torn, Err(IndexError::Malformed)), "{torn:?}");
    }
}
