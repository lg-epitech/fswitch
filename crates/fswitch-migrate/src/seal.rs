//! The seal of the probation: what must still be as the commit left it for the old header to
//! bring back the NTFS volume that was.
//!
//! Everything is read from the volume itself, without mounting it and without e2fsprogs:
//! the superblock, the group descriptors, the block bitmaps and the inode tables of the
//! filesystem that `fswitch-ext4-synth` made, whose shape is the only one that is read.

use std::io;
use std::ops::Range;

use fswitch_ext4_plan::{ANCHOR_INO, BLOCK_SIZE, BLOCKS_PER_GROUP, DESC_SIZE, EXT_INIT_MAX_LEN};
use fswitch_ext4_plan::{EXTENTS_PER_BLOCK, Extent, INODE_SIZE};
use fswitch_ext4_synth::{Block, crc32c};
use fswitch_ntfs_core::{BlockReader, VolumeModel};

use crate::MigrateError;
use crate::undo::{SealSummary, UndoRecord};

const MAGIC: u16 = 0xEF53;
const COMPAT_HAS_JOURNAL: u32 = 0x0004;
/// Group descriptors that lie elsewhere than behind the superblock.
const INCOMPAT_META_BG: u32 = 0x0010;
/// Checksums that start from a seed of the superblock's rather than from its UUID.
const INCOMPAT_CSUM_SEED: u32 = 0x2000;
const RO_COMPAT_METADATA_CSUM: u32 = 0x0400;
/// A group whose bitmap on the volume was never written, and stands for nothing.
const BG_INODE_UNINIT: u16 = 0x0001;
const BG_BLOCK_UNINIT: u16 = 0x0002;
pub(crate) const IMMUTABLE_FL: u32 = 0x0000_0010;
const EXTENTS_FL: u32 = 0x0008_0000;
const S_IFMT: u16 = 0o170_000;
const S_IFREG: u16 = 0o100_000;
const EXTENT_MAGIC: u16 = 0xF30A;
/// Size of an extent node's header, and of each entry behind it.
const ENTRY: usize = 12;
/// No tree that maps 2^32 blocks is deeper.
const MAX_DEPTH: u16 = 5;

fn u16_at(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([bytes[at], bytes[at + 1]])
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}

/// A number that is stored as 32 bits in one place and the bits above them in another.
fn split(bytes: &[u8], low: usize, high: usize) -> u64 {
    u64::from(u32_at(bytes, low)) | u64::from(u32_at(bytes, high)) << 32
}

fn invalid(what: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what.into())
}

/// The UUID of the ext4 superblock in `raw`, if it is one and whole: its magic number and
/// its checksum both hold, which no torn write leaves them doing.
pub(crate) fn superblock_uuid(raw: &[u8; 1024]) -> Option<[u8; 16]> {
    let whole = u16_at(raw, 0x38) == MAGIC && crc32c(!0, &raw[..0x3FC]) == u32_at(raw, 0x3FC);
    whole.then(|| raw[0x68..0x78].try_into().unwrap())
}

/// Hashes ranges of blocks, so that two lists of them can be told to be the same.
pub(crate) fn ranges_hash(ranges: &[Range<u64>]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    for range in ranges {
        hasher.update(&range.start.to_le_bytes());
        hasher.update(&range.end.to_le_bytes());
    }
    *hasher.finalize().as_bytes()
}

/// One inode, as its table holds it.
pub(crate) struct Inode {
    pub(crate) ino: u32,
    raw: [u8; INODE_SIZE as usize],
}

impl Inode {
    pub(crate) fn flags(&self) -> u32 {
        u32_at(&self.raw, 0x20)
    }

    pub(crate) fn size(&self) -> u64 {
        split(&self.raw, 0x04, 0x6C)
    }

    /// When the inode last changed: 32 bits of seconds, then the nanoseconds above the two
    /// bits that the seconds overflow into.
    fn ctime(&self) -> (u32, u32) {
        (u32_at(&self.raw, 0x0C), u32_at(&self.raw, 0x84))
    }

    /// Whether this is a regular file that is in use and that the kernel lets nobody change.
    pub(crate) fn is_sealed(&self) -> bool {
        let regular = u16_at(&self.raw, 0x00) & S_IFMT == S_IFREG;
        regular && u16_at(&self.raw, 0x1A) != 0 && self.flags() & IMMUTABLE_FL != 0
    }
}

/// A filesystem of the shape that `fswitch-ext4-synth` makes, read where it lies.
pub(crate) struct Ext4<'a> {
    reader: &'a dyn BlockReader,
    pub(crate) uuid: [u8; 16],
    pub(crate) label: String,
    pub(crate) total_blocks: u64,
    /// How many inodes the filesystem numbers, in use or not.
    pub(crate) inodes: u32,
    inodes_per_group: u32,
    pub(crate) has_journal: bool,
    /// What the checksums of the filesystem start from.
    seed: u32,
    descriptors: Vec<u8>,
}

impl<'a> Ext4<'a> {
    /// Reads the superblock and the group descriptors that `group` holds: the ones that
    /// count if it is 0, or else a backup, which is as staging left it. The descriptors
    /// must be as whole as the superblock: half of them make no filesystem, whatever the
    /// superblock says.
    pub(crate) fn open(reader: &'a dyn BlockReader, group: u64) -> io::Result<Self> {
        let fs = Self::read(reader, group)?;
        if !fs.descriptors_whole() {
            return Err(invalid("the group descriptors fail their checksums"));
        }
        Ok(fs)
    }

    /// Whether the volume holds, from block 0 on, a filesystem for the kernel to mount: a
    /// superblock that is whole. Unless, that is, it is one of this shape whose group
    /// descriptors are not, which nothing mounts: a rollback that stopped before it got to
    /// block 0 leaves that.
    pub(crate) fn mountable(reader: &'a dyn BlockReader) -> io::Result<bool> {
        let mut raw = [0; 1024];
        reader.read_exact_at(1024, &mut raw)?;
        if superblock_uuid(&raw).is_none() {
            return Ok(false);
        }
        match Self::read(reader, 0) {
            Ok(fs) => Ok(fs.descriptors_whole()),
            Err(error) if error.kind() == io::ErrorKind::InvalidData => Ok(true),
            Err(error) => Err(error),
        }
    }

    /// Reads the superblock that `group` holds, and the group descriptors behind it as
    /// they are.
    fn read(reader: &'a dyn BlockReader, group: u64) -> io::Result<Self> {
        let first = group * BLOCKS_PER_GROUP;
        // Only the superblock of block 0 leaves room for a boot sector before it.
        let at = if group == 0 { 1024 } else { first * BLOCK_SIZE };
        let mut raw = [0; 1024];
        reader.read_exact_at(at, &mut raw)?;
        let uuid = superblock_uuid(&raw).ok_or_else(|| invalid("no ext4 superblock"))?;
        let total_blocks = split(&raw, 0x04, 0x150);
        let inodes_per_group = u32_at(&raw, 0x28);
        let incompat = u32_at(&raw, 0x60);
        let groups = total_blocks.div_ceil(BLOCKS_PER_GROUP);
        // No count of groups is so large that this overflows.
        let len = (groups * DESC_SIZE).next_multiple_of(BLOCK_SIZE);
        let shape = [
            u32_at(&raw, 0x18) == 2,
            u64::from(u32_at(&raw, 0x20)) == BLOCKS_PER_GROUP,
            u64::from(u16_at(&raw, 0x58)) == INODE_SIZE,
            u64::from(u16_at(&raw, 0xFE)) == DESC_SIZE,
            u64::from(u16_at(&raw, 0x5A)) == group.min(u64::from(u16::MAX)),
            (1..=BLOCKS_PER_GROUP).contains(&inodes_per_group.into()),
            total_blocks
                .checked_mul(BLOCK_SIZE)
                .is_some_and(|len| len <= reader.len()),
            // The descriptors lie behind the superblock, all of them, and are checked by
            // CRC32C as the superblock is.
            first + 1 + len / BLOCK_SIZE <= total_blocks,
            incompat & INCOMPAT_META_BG == 0,
            u32_at(&raw, 0x64) & RO_COMPAT_METADATA_CSUM != 0,
        ];
        if shape.contains(&false) {
            return Err(invalid(
                "an ext4 filesystem, but not one of the shape that fswitch makes",
            ));
        }
        let mut descriptors = vec![0; len as usize];
        reader.read_exact_at((first + 1) * BLOCK_SIZE, &mut descriptors)?;
        let label = raw[0x78..0x88].split(|&byte| byte == 0).next();
        let seeded = incompat & INCOMPAT_CSUM_SEED != 0;
        Ok(Self {
            reader,
            uuid,
            label: String::from_utf8_lossy(label.unwrap_or_default()).into_owned(),
            total_blocks,
            inodes: u32_at(&raw, 0x00),
            inodes_per_group,
            has_journal: u32_at(&raw, 0x5C) & COMPAT_HAS_JOURNAL != 0,
            seed: if seeded {
                u32_at(&raw, 0x270)
            } else {
                crc32c(!0, &uuid)
            },
            descriptors,
        })
    }

    /// Blocks of the header: block 0 and the group descriptors.
    pub(crate) fn header_blocks(&self) -> u64 {
        1 + self.descriptors.len() as u64 / BLOCK_SIZE
    }

    /// Whether every group descriptor passes its checksum, and has the bitmaps and the
    /// inode table of its group on the volume and past the header.
    fn descriptors_whole(&self) -> bool {
        let (descriptors, _) = self.descriptors.as_chunks::<{ DESC_SIZE as usize }>();
        let groups = self.total_blocks.div_ceil(BLOCKS_PER_GROUP) as usize;
        let placed = self.header_blocks()..self.total_blocks;
        let whole = |(number, descriptor): (u32, &[u8; DESC_SIZE as usize])| {
            // The checksum goes on from the group's number, over a descriptor whose own
            // field for it is zero, and only half of it is kept.
            let mut covered = *descriptor;
            covered[0x1E..0x20].fill(0);
            let checksum = crc32c(crc32c(self.seed, &number.to_le_bytes()), &covered);
            let places = [(0x00, 0x20), (0x04, 0x24), (0x08, 0x28)];
            let mut places = places.iter();
            checksum as u16 == u16_at(descriptor, 0x1E)
                && places.all(|&(low, high)| placed.contains(&split(descriptor, low, high)))
        };
        (0..).zip(descriptors).take(groups).all(whole)
    }

    /// The descriptor of `group`, or an error if the filesystem has no such group.
    fn descriptor(&self, group: u64) -> io::Result<&[u8; DESC_SIZE as usize]> {
        let (descriptors, _) = self.descriptors.as_chunks::<{ DESC_SIZE as usize }>();
        let groups = self.total_blocks.div_ceil(BLOCKS_PER_GROUP);
        let descriptor = descriptors.iter().take(groups as usize).nth(group as usize);
        descriptor.ok_or_else(|| invalid(format!("the filesystem has no group {group}")))
    }

    /// The blocks that hold what the filesystem is made of rather than what is in it: the
    /// header, and the bitmaps and the inode table of every group.
    pub(crate) fn metadata(&self) -> Vec<Range<u64>> {
        let (descriptors, _) = self.descriptors.as_chunks::<{ DESC_SIZE as usize }>();
        let groups = self.total_blocks.div_ceil(BLOCKS_PER_GROUP) as usize;
        let table = u64::from(self.inodes_per_group).div_ceil(BLOCK_SIZE / INODE_SIZE);
        let of_group = |descriptor: &[u8; DESC_SIZE as usize]| {
            let places = [(0x00, 0x20, 1), (0x04, 0x24, 1), (0x08, 0x28, table)];
            places.map(|(low, high, len)| {
                let start = split(descriptor, low, high);
                start..start.saturating_add(len)
            })
        };
        let groups = descriptors.iter().take(groups).flat_map(of_group);
        std::iter::once(0..self.header_blocks())
            .chain(groups)
            .collect()
    }

    /// Reads the first `count` inodes of `group`.
    fn table(&self, group: u64, count: u32) -> io::Result<Vec<u8>> {
        let table = split(self.descriptor(group)?, 0x08, 0x28);
        let mut raw = vec![0; count as usize * INODE_SIZE as usize];
        let end = table
            .checked_mul(BLOCK_SIZE)
            .and_then(|at| at.checked_add(raw.len() as u64));
        if end.is_none_or(|end| end > self.total_blocks * BLOCK_SIZE) {
            return Err(invalid(format!(
                "the inode table of group {group} is not on the volume"
            )));
        }
        self.reader.read_exact_at(table * BLOCK_SIZE, &mut raw)?;
        Ok(raw)
    }

    pub(crate) fn inode(&self, ino: u32) -> io::Result<Inode> {
        let index = ino
            .checked_sub(1)
            .ok_or_else(|| invalid("inodes are numbered from 1"))?;
        let (group, index) = (index / self.inodes_per_group, index % self.inodes_per_group);
        let table = self.table(group.into(), index + 1)?;
        let raw = table[index as usize * INODE_SIZE as usize..]
            .try_into()
            .unwrap();
        Ok(Inode { ino, raw })
    }

    /// Reads the bitmap of `group` that the descriptor has at `low` and `high`. A bitmap
    /// that was never written, which `uninit` is the mark of, has nothing in use.
    fn bitmap(&self, group: u64, (low, high): (usize, usize), uninit: u16) -> io::Result<Block> {
        let descriptor = self.descriptor(group)?;
        let mut bitmap = [0; BLOCK_SIZE as usize];
        if u16_at(descriptor, 0x12) & uninit != 0 {
            return Ok(bitmap);
        }
        let at = split(descriptor, low, high);
        if at >= self.total_blocks {
            return Err(invalid(format!(
                "a bitmap of group {group} is not on the volume"
            )));
        }
        self.reader.read_exact_at(at * BLOCK_SIZE, &mut bitmap)?;
        Ok(bitmap)
    }

    /// Whether the inode bitmap of its group has inode `ino` in use.
    pub(crate) fn allocated(&self, ino: u32) -> io::Result<bool> {
        let index = ino
            .checked_sub(1)
            .ok_or_else(|| invalid("inodes are numbered from 1"))?;
        let (group, bit) = (index / self.inodes_per_group, index % self.inodes_per_group);
        let bitmap = self.bitmap(group.into(), (0x04, 0x24), BG_INODE_UNINIT)?;
        Ok(bitmap[bit as usize / 8] >> (bit % 8) & 1 != 0)
    }

    /// The inode that the directory `directory` has under `name`, if it has one. Its
    /// blocks are read as the lists of entries that a directory without a hash tree keeps,
    /// which is what every directory is until the conversion is finalized.
    pub(crate) fn lookup(&self, directory: u32, name: &str) -> io::Result<Option<u32>> {
        let mut block = [0; BLOCK_SIZE as usize];
        for extent in self.extents(&self.inode(directory)?)? {
            for index in 0..u64::from(extent.len) {
                let at = (extent.physical + index) * BLOCK_SIZE;
                self.reader.read_exact_at(at, &mut block)?;
                let mut rest = &block[..];
                // An entry is its inode, its length, the length of its name and its type,
                // and then the name: all of it within the length, which is a multiple of
                // four and takes the entry to the next one, or to the end of the block.
                while !rest.is_empty() {
                    let entry = rest.get(..8).unwrap_or(&[0; 8]);
                    let (len, named) = (usize::from(u16_at(entry, 4)), 8 + usize::from(entry[6]));
                    let sound = len >= 8 && len % 4 == 0 && named <= len;
                    let (true, Some(named), Some(next)) =
                        (sound, rest.get(8..named), rest.get(len..))
                    else {
                        return Err(invalid(format!("directory {directory} is damaged")));
                    };
                    if u32_at(entry, 0) != 0 && named == name.as_bytes() {
                        return Ok(Some(u32_at(entry, 0)));
                    }
                    rest = next;
                }
            }
        }
        Ok(None)
    }

    /// Hands every inode up to number `limit` that [is sealed](Inode::is_sealed) to `each`,
    /// in ascending order.
    pub(crate) fn sealed(
        &self,
        limit: u32,
        mut each: impl FnMut(&Inode) -> Result<(), MigrateError>,
    ) -> Result<(), MigrateError> {
        let per_group = self.inodes_per_group;
        for group in 0..limit.min(self.inodes).div_ceil(per_group) {
            let first = group * per_group + 1;
            let count = (limit.min(self.inodes) - first + 1).min(per_group);
            let table = self.table(group.into(), count)?;
            let (table, _) = table.as_chunks();
            for (ino, &raw) in (first..).zip(table) {
                let inode = Inode { ino, raw };
                if inode.is_sealed() {
                    each(&inode)?;
                }
            }
        }
        Ok(())
    }

    /// The blocks that `inode` maps, in logical order, as its extent tree has them.
    pub(crate) fn extents(&self, inode: &Inode) -> io::Result<Vec<Extent>> {
        Ok(self.tree(inode)?.0)
    }

    /// The blocks that `inode` maps, in logical order, and the blocks that hold the nodes
    /// of its extent tree below the inode.
    pub(crate) fn tree(&self, inode: &Inode) -> io::Result<(Vec<Extent>, Vec<u64>)> {
        if inode.flags() & EXTENTS_FL == 0 {
            return Err(invalid(format!("inode {} has no extent tree", inode.ino)));
        }
        let mut tree = (Vec::new(), Vec::new());
        self.node(&inode.raw[0x28..0x64], None, &mut tree)?;
        Ok(tree)
    }

    /// Appends the extents below the node in `raw`, which is `depth` levels above the leaves
    /// unless it is the root, whose header is what says how deep the tree is, and the blocks
    /// of the nodes below it.
    fn node(
        &self,
        raw: &[u8],
        depth: Option<u16>,
        tree: &mut (Vec<Extent>, Vec<u64>),
    ) -> io::Result<()> {
        let (entries, max) = (usize::from(u16_at(raw, 2)), usize::from(u16_at(raw, 4)));
        let level = u16_at(raw, 6);
        let fits = entries <= max && ENTRY * (1 + max) <= raw.len() && max <= EXTENTS_PER_BLOCK;
        let placed = depth.map_or(level <= MAX_DEPTH, |depth| depth == level);
        if u16_at(raw, 0) != EXTENT_MAGIC || !fits || !placed {
            return Err(invalid("a node of an extent tree is damaged"));
        }
        let within = |block: u64, len: u64| {
            block
                .checked_add(len)
                .is_some_and(|end| end <= self.total_blocks)
        };
        for entry in raw[ENTRY..ENTRY * (1 + entries)].as_chunks::<ENTRY>().0 {
            if level != 0 {
                let below = u64::from(u32_at(entry, 4)) | u64::from(u16_at(entry, 8)) << 32;
                if !within(below, 1) {
                    return Err(invalid("an extent tree leaves the volume"));
                }
                let mut node = [0; BLOCK_SIZE as usize];
                self.reader.read_exact_at(below * BLOCK_SIZE, &mut node)?;
                tree.1.push(below);
                self.node(&node, Some(level - 1), tree)?;
                continue;
            }
            // A length past the longest that holds data is what marks an extent as unwritten.
            let len = u32::from(u16_at(entry, 4));
            let unwritten = len > EXT_INIT_MAX_LEN;
            let extent = Extent {
                logical: u32_at(entry, 0),
                physical: u64::from(u16_at(entry, 6)) << 32 | u64::from(u32_at(entry, 8)),
                len: if unwritten {
                    len - EXT_INIT_MAX_LEN
                } else {
                    len
                },
                unwritten,
            };
            if !within(extent.physical, extent.len.into()) {
                return Err(invalid("an extent leaves the volume"));
            }
            tree.0.push(extent);
        }
        Ok(())
    }

    /// The first block of `ranges`, in their order, that the block bitmaps have free. A
    /// group whose bitmap was never written has every block free that these could be.
    pub(crate) fn first_free(&self, ranges: &[Range<u64>]) -> io::Result<Option<u64>> {
        let mut bitmap = [0; BLOCK_SIZE as usize];
        let mut loaded = None;
        for block in ranges.iter().cloned().flatten() {
            let group = block / BLOCKS_PER_GROUP;
            if loaded != Some(group) {
                bitmap = self.bitmap(group, (0x00, 0x20), BG_BLOCK_UNINIT)?;
                loaded = Some(group);
            }
            let bit = (block % BLOCKS_PER_GROUP) as usize;
            if bitmap[bit / 8] >> (bit % 8) & 1 == 0 {
                return Ok(Some(block));
            }
        }
        Ok(None)
    }
}

/// Takes the seal of a filesystem whose inodes up to `inodes_used` are the conversion's:
/// a digest of what each sealed file is and where it lies, however its extents are cut.
///
/// Returns the first sealed inode that changed after `since`, too, if one did.
fn seal(
    fs: &Ext4<'_>,
    inodes_used: u32,
    since: u64,
) -> Result<(u32, [u8; 32], Option<u32>), MigrateError> {
    let mut hasher = blake3::Hasher::new();
    let (mut count, mut late) = (0, None);
    fs.sealed(inodes_used, |inode| {
        let (seconds, extra) = inode.ctime();
        hasher.update(&inode.ino.to_le_bytes());
        hasher.update(&inode.size().to_le_bytes());
        hasher.update(&seconds.to_le_bytes());
        hasher.update(&extra.to_le_bytes());
        // Where one extent goes on from the last, they count as the one run that they are:
        // where it starts in the file and on the volume, how long it is, and whether it was
        // ever written.
        let mut runs: Vec<(u64, u64, u64, bool)> = Vec::new();
        for extent in fs.extents(inode)? {
            let (logical, len) = (u64::from(extent.logical), u64::from(extent.len));
            let next = (logical, extent.physical, extent.unwritten);
            match runs.last_mut() {
                Some(run) if (run.0 + run.2, run.1 + run.2, run.3) == next => run.2 += len,
                _ => runs.push((logical, extent.physical, len, extent.unwritten)),
            }
        }
        hasher.update(&(runs.len() as u64).to_le_bytes());
        for (logical, physical, len, unwritten) in runs {
            hasher.update(&logical.to_le_bytes());
            hasher.update(&physical.to_le_bytes());
            hasher.update(&len.to_le_bytes());
            hasher.update(&[u8::from(unwritten)]);
        }
        count += 1;
        let changed = i64::from(seconds.cast_signed()) + (i64::from(extra & 3) << 32);
        if changed > since.cast_signed() {
            late = late.or(Some(inode.ino));
        }
        Ok(())
    })?;
    Ok((count, *hasher.finalize().as_bytes(), late))
}

/// Takes the seal of a filesystem that is staged and has its header, for the undo record
/// to keep: nothing has had the time to change in it.
pub(crate) fn summarize(
    fs: &Ext4<'_>,
    inodes_used: u32,
    ntfs_allocated: &[Range<u64>],
) -> Result<SealSummary, MigrateError> {
    let (sealed_inode_count, digest, _) = seal(fs, inodes_used, u64::MAX)?;
    Ok(SealSummary {
        digest,
        ntfs_allocated_hash: ranges_hash(ntfs_allocated),
        inodes_used,
        sealed_inode_count,
    })
}

/// Checks that the filesystem on `volume` still holds every block of NTFS's as the commit
/// that `undo` is of left it, so that putting the old header back brings back the volume
/// that was.
///
/// That takes the same filesystem, not finalized; every file that the commit sealed still
/// immutable, of the same size, last changed when it was and in the same blocks, the anchor
/// among them; NTFS's own metadata reading as it did; and every block that NTFS has
/// allocated still in use in ext4's bitmaps. Nothing is written.
pub(crate) fn verify(volume: &dyn BlockReader, undo: &UndoRecord) -> Result<(), MigrateError> {
    let broken = |why: String| MigrateError::SealBroken(why);
    // A filesystem that no longer reads is none that has kept anything as it was.
    let fs = Ext4::open(volume, 0).map_err(|error| match error.kind() {
        io::ErrorKind::InvalidData => broken(format!("the filesystem does not read: {error}")),
        _ => error.into(),
    })?;
    if fs.uuid != undo.ext4_uuid {
        return Err(MigrateError::WrongVolume);
    }
    if fs.has_journal {
        return Err(broken(
            "the filesystem has a journal, so the conversion was finalized".into(),
        ));
    }
    if !fs.inode(ANCHOR_INO)?.is_sealed() {
        return Err(broken(
            "/.fswitch/ntfs-anchor is no longer an immutable file".into(),
        ));
    }
    let sealed = &undo.seal;
    let (count, digest, late) = seal(&fs, sealed.inodes_used, undo.commit_timestamp)?;
    if count != sealed.sealed_inode_count {
        let expected = sealed.sealed_inode_count;
        return Err(broken(format!(
            "{count} files are immutable of the {expected} that the commit left so"
        )));
    }
    if digest != sealed.digest {
        let late = late.map(|ino| format!(": inode {ino} changed after the commit"));
        return Err(broken(format!(
            "a file that the commit sealed has another size, time of change or place{}",
            late.unwrap_or_default()
        )));
    }

    // NTFS as it would read again, which must be as it read when it was planned for.
    let ntfs = undo.ntfs(volume);
    let unreadable =
        |error: fswitch_ntfs_core::Error| broken(format!("NTFS would no longer read: {error}"));
    let model = VolumeModel::open(&ntfs).map_err(unreadable)?;
    let fingerprint = model.fingerprint(&ntfs).map_err(unreadable)?;
    let allocated = fswitch_ext4_plan::ntfs_allocated(&model).unwrap_or_default();
    let same = *fingerprint.as_bytes() == undo.ntfs_fingerprint;
    if !same || ranges_hash(&allocated) != sealed.ntfs_allocated_hash {
        return Err(broken(
            "the metadata of NTFS is not what it was at the commit".into(),
        ));
    }
    // The header is the one part of NTFS's that ext4 was given to overwrite.
    let kept = allocated
        .iter()
        .map(|range| range.start.max(undo.header_blocks)..range.end);
    let kept: Vec<_> = kept.collect();
    if let Some(block) = fs.first_free(&kept)? {
        return Err(broken(format!(
            "block {block} is NTFS's, and ext4 has it free"
        )));
    }
    Ok(())
}
