//! `FSWITCH_UNDO_V1`: the record that a commit can be taken back from, or carried through with.
//!
//! It holds the header of the volume as NTFS had it and as ext4 has it, and the boot sector
//! that NTFS keeps a copy of past the end of the volume. Two copies of it are written before
//! the commit overwrites anything: a file on the host, and the blocks of `/.fswitch/undo` on the
//! volume itself, which is the copy that is still there when the host is not.
//!
//! ```text
//! block 0       the fields below, then the runs of blocks that the copy on the volume lies in
//! block 1       the backup boot sector
//! then          the old header, block for block
//! then          the new header, likewise
//! ```
//!
//! All integers are little-endian. A CRC32C covers the whole record, and lies with the state
//! in its first sector, so that a change of state is one sector written.
//!
//! The two copies are of one conversion, and every change of state is written to each that
//! can be reached. Where they differ, one of them could not be: the state that is furthest
//! along is the one that the conversion is in.

use std::fs::{self, File};
use std::io::{self, Read};
use std::ops::Range;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use crate::ext4_plan::{BLOCK_SIZE, BLOCKS_PER_GROUP, DESC_SIZE, FSWITCH_INO, ROOT_INO, UNDO_INO};
use crate::ext4_synth::crc32c;
use crate::ntfs_core::{BlockReader, VolumeModel};

use crate::migrate::MigrateError;
use crate::migrate::device::{self, Overlay};
use crate::migrate::part::{PartitionType, PartitionTypeBackup};
use crate::migrate::seal::{Ext4, superblock_uuid};

const MAGIC: &[u8; 8] = b"FSWUNDO1";
const VERSION: u32 = 1;
const BLOCK: usize = BLOCK_SIZE as usize;
/// The sector that holds the state and the checksum.
const SECTOR: usize = 512;
/// Where the state lies.
const STATE: usize = 0x0C;
/// Where the checksum lies, which covers the record with zeroes in its own place.
const CHECKSUM: Range<usize> = 0x10..0x14;
/// Where the name of the disk lies, zeroes behind it.
const DISK: Range<usize> = 0xE0..0x120;
/// Where the runs of the copy on the volume are listed, 16 bytes each, to the end of the
/// first block.
const RUNS: usize = 0x200;
/// What the superblock of an ext4 filesystem has 0x38 bytes in.
const EXT4_MAGIC: u16 = 0xEF53;

/// How far the conversion that a record is of has got. A state that comes later here is
/// further along: where the copies of a record differ, it is the one that counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum UndoState {
    /// The commit has begun, and may have stopped anywhere.
    Armed = 1,
    /// The commit is through: the volume is ext4, on probation.
    Committed = 2,
    /// The old header is being put back, and may be there in part.
    RollingBack = 3,
    /// The probation is being ended, and blocks that NTFS had may have been written to:
    /// there is no way back.
    Finalizing = 4,
}

/// What the commit sealed: enough to tell later whether anything of NTFS's may have changed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealSummary {
    /// BLAKE3 over the number, size, time of last change and extents of every immutable
    /// regular file, `/.fswitch/ntfs-anchor` among them.
    pub digest: [u8; 32],
    /// BLAKE3 over the ranges of blocks that NTFS has allocated.
    pub ntfs_allocated_hash: [u8; 32],
    /// The last inode that the conversion made. Whatever has a higher number came later.
    pub inodes_used: u32,
    pub sealed_inode_count: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UndoRecord {
    pub state: UndoState,
    pub ext4_uuid: [u8; 16],
    pub ntfs_serial: u64,
    /// [`VolumeModel::fingerprint`](crate::ntfs_core::VolumeModel::fingerprint) of the volume as
    /// it was planned for.
    pub ntfs_fingerprint: [u8; 32],
    /// Seconds since 1970 at which the commit began.
    pub commit_timestamp: u64,
    pub total_blocks: u64,
    /// Blocks of the header: block 0 and the group descriptors.
    pub header_blocks: u64,
    /// Byte offset of the backup boot sector.
    pub backup_vbr_offset: u64,
    pub partition: Option<PartitionTypeBackup>,
    pub seal: SealSummary,
    /// The blocks that the copy on the volume lies in, in order, as runs. No more than
    /// [`MAX_RUNS`](Self::MAX_RUNS) of them are listed.
    pub location: Vec<Range<u64>>,
    /// One sector, of 512 to 4096 bytes.
    pub old_backup_vbr: Vec<u8>,
    /// As long as the header is.
    pub old_header: Vec<u8>,
    pub new_header: Vec<u8>,
}

fn put<const N: usize>(raw: &mut [u8], at: usize, value: [u8; N]) {
    raw[at..at + N].copy_from_slice(&value);
}

fn get<const N: usize>(raw: &[u8], at: usize) -> [u8; N] {
    raw[at..at + N].try_into().unwrap()
}

fn u32_at(raw: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(get(raw, at))
}

fn u64_at(raw: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(get(raw, at))
}

fn invalid(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what)
}

/// The runs that the first block of a record lists, if they are those of the copy of a
/// record whose header is `header_blocks` long on a volume of `total_blocks`: as many
/// blocks as the record takes, each of them once, all past the header and on the volume.
fn runs(first: &[u8], header_blocks: u64, total_blocks: u64) -> Option<Vec<Range<u64>>> {
    let count = u32_at(first, 0x120) as usize;
    if count > UndoRecord::MAX_RUNS {
        return None;
    }
    let (listed, _) = first.get(RUNS..RUNS + 16 * count)?.as_chunks::<16>();
    let run = |run: &[u8; 16]| {
        let (start, len) = (u64_at(run, 0), u64_at(run, 8));
        let end = start.checked_add(len).filter(|&end| end <= total_blocks)?;
        (len != 0 && start >= header_blocks).then_some(start..end)
    };
    let runs: Vec<_> = listed.iter().map(run).collect::<Option<_>>()?;
    let blocks: u64 = runs.iter().map(|run| run.end - run.start).sum();
    let mut sorted = runs.clone();
    sorted.sort_by_key(|run| run.start);
    let apart = sorted.windows(2).all(|pair| pair[0].end <= pair[1].start);
    (apart && header_blocks.checked_mul(2)?.checked_add(2)? == blocks).then_some(runs)
}

/// Whether `header_blocks` is the length of the header of a filesystem of `total_blocks`:
/// block 0, and the descriptors of its groups. No commit writes a record of any other.
fn header_of(header_blocks: u64, total_blocks: u64) -> bool {
    let descriptors = total_blocks.div_ceil(BLOCKS_PER_GROUP) * DESC_SIZE;
    total_blocks != 0 && header_blocks == 1 + descriptors.div_ceil(BLOCK_SIZE)
}

/// Adapter that takes what is not there for what it is, and leaves a failure to read as
/// the error that it is: the one says something of the volume, and the other does not.
pub(crate) fn absent<T>(read: io::Result<T>) -> io::Result<Option<T>> {
    match read {
        Ok(found) => Ok(Some(found)),
        Err(error) if error.kind() == io::ErrorKind::InvalidData => Ok(None),
        Err(error) => Err(error),
    }
}

impl UndoRecord {
    /// The most runs that the copy on the volume may lie in, for the record to say where.
    pub const MAX_RUNS: usize = (BLOCK - RUNS) / 16;
    /// Where the files on the host are kept unless another place is named, each in a
    /// directory named after the serial number of its volume.
    pub const HOST_DIR: &str = "/var/lib/fswitch";

    /// Where the file on the host goes unless another place is named.
    pub fn default_path(ntfs_serial: u64) -> PathBuf {
        Path::new(Self::HOST_DIR).join(format!("{ntfs_serial:016x}/undo.bin"))
    }

    /// Serializes the record, which takes `2 + 2 * header_blocks` blocks.
    ///
    /// # Panics
    ///
    /// If a part of the record is longer than the room that it has.
    pub fn to_bytes(&self) -> Vec<u8> {
        let header = self.header_blocks as usize * BLOCK;
        let mut raw = vec![0; 2 * BLOCK + 2 * header];
        put(&mut raw, 0x00, *MAGIC);
        put(&mut raw, 0x08, VERSION.to_le_bytes());
        put(&mut raw, STATE, (self.state as u32).to_le_bytes());
        put(
            &mut raw,
            0x14,
            (self.old_backup_vbr.len() as u32).to_le_bytes(),
        );
        put(&mut raw, 0x18, self.ext4_uuid);
        put(&mut raw, 0x28, self.ntfs_serial.to_le_bytes());
        put(&mut raw, 0x30, self.ntfs_fingerprint);
        put(&mut raw, 0x50, self.commit_timestamp.to_le_bytes());
        put(&mut raw, 0x58, self.total_blocks.to_le_bytes());
        put(&mut raw, 0x60, self.header_blocks.to_le_bytes());
        put(&mut raw, 0x68, self.backup_vbr_offset.to_le_bytes());
        put(&mut raw, 0x70, self.seal.digest);
        put(&mut raw, 0x90, self.seal.ntfs_allocated_hash);
        put(&mut raw, 0xB0, self.seal.inodes_used.to_le_bytes());
        put(&mut raw, 0xB4, self.seal.sealed_inode_count.to_le_bytes());
        if let Some(partition) = &self.partition {
            let code = |kind: PartitionType| match kind {
                PartitionType::Gpt(guid) => (1u32, guid),
                PartitionType::Mbr(byte) => {
                    (2, [byte, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
                }
            };
            let ((scheme, old), (_, new)) = (code(partition.old), code(partition.new));
            put(&mut raw, 0xB8, scheme.to_le_bytes());
            put(&mut raw, 0xBC, partition.index.to_le_bytes());
            put(&mut raw, 0xC0, old);
            put(&mut raw, 0xD0, new);
            let disk = partition.disk.as_bytes();
            let disk = &disk[..disk.len().min(DISK.len())];
            raw[DISK][..disk.len()].copy_from_slice(disk);
        }
        assert!(self.location.len() <= Self::MAX_RUNS, "too many runs");
        put(&mut raw, 0x120, (self.location.len() as u32).to_le_bytes());
        for (run, at) in self.location.iter().zip((RUNS..).step_by(16)) {
            put(&mut raw, at, run.start.to_le_bytes());
            put(&mut raw, at + 8, (run.end - run.start).to_le_bytes());
        }
        let parts = [&self.old_backup_vbr, &self.old_header, &self.new_header];
        for (part, at) in parts
            .into_iter()
            .zip([BLOCK, 2 * BLOCK, 2 * BLOCK + header])
        {
            raw[at..at + part.len()].copy_from_slice(part);
        }
        let checksum = crc32c(!0, &raw);
        put(&mut raw, CHECKSUM.start, checksum.to_le_bytes());
        raw
    }

    /// Reads back what [`to_bytes`](Self::to_bytes) wrote, and nothing that is not all of it.
    pub fn parse(raw: &[u8]) -> io::Result<Self> {
        if raw.len() < 2 * BLOCK || !raw.starts_with(MAGIC) {
            return Err(invalid("not an undo record"));
        }
        if u32_at(raw, 0x08) != VERSION {
            return Err(invalid("an undo record of a version that is not known"));
        }
        let header_blocks = u64_at(raw, 0x60);
        let len = header_blocks.checked_mul(2 * BLOCK_SIZE);
        if len.and_then(|len| len.checked_add(2 * BLOCK_SIZE)) != Some(raw.len() as u64) {
            return Err(invalid("an undo record that is cut short"));
        }
        let checksum = crc32c(crc32c(!0, &raw[..CHECKSUM.start]), &[0; 4]);
        if crc32c(checksum, &raw[CHECKSUM.end..]) != u32_at(raw, CHECKSUM.start) {
            return Err(invalid("an undo record that fails its checksum"));
        }
        // A checksum is no secret, and whoever can write a file can write one that passes.
        // What follows is what a commit writes and nothing else: a header of block 0 and
        // the descriptors of every group; a boot sector of one sector, which lies behind
        // the last whole block; and a copy on the volume that is all there.
        let unknown = || invalid("an undo record with a field that is not known");
        let state = match u32_at(raw, STATE) {
            1 => UndoState::Armed,
            2 => UndoState::Committed,
            3 => UndoState::RollingBack,
            4 => UndoState::Finalizing,
            _ => return Err(unknown()),
        };
        let sector = u32_at(raw, 0x14) as usize;
        let (total_blocks, backup_vbr_offset) = (u64_at(raw, 0x58), u64_at(raw, 0x68));
        let shaped = backup_vbr_offset / BLOCK_SIZE == total_blocks
            && header_of(header_blocks, total_blocks)
            && (SECTOR..=BLOCK).contains(&sector)
            && sector.is_power_of_two();
        if !shaped {
            return Err(unknown());
        }
        let kind = match u32_at(raw, 0xB8) {
            0 => None,
            1 => Some(PartitionType::Gpt as fn([u8; 16]) -> PartitionType),
            2 => Some((|code: [u8; 16]| PartitionType::Mbr(code[0])) as _),
            _ => return Err(unknown()),
        };
        let partition = kind.map(|kind| {
            let disk = raw[DISK]
                .split(|&byte| byte == 0)
                .next()
                .unwrap_or_default();
            PartitionTypeBackup {
                disk: String::from_utf8_lossy(disk).into_owned(),
                index: u32_at(raw, 0xBC),
                old: kind(get(raw, 0xC0)),
                new: kind(get(raw, 0xD0)),
            }
        });
        let header = header_blocks as usize * BLOCK;
        Ok(Self {
            state,
            ext4_uuid: get(raw, 0x18),
            ntfs_serial: u64_at(raw, 0x28),
            ntfs_fingerprint: get(raw, 0x30),
            commit_timestamp: u64_at(raw, 0x50),
            total_blocks,
            header_blocks,
            backup_vbr_offset,
            partition,
            seal: SealSummary {
                digest: get(raw, 0x70),
                ntfs_allocated_hash: get(raw, 0x90),
                inodes_used: u32_at(raw, 0xB0),
                sealed_inode_count: u32_at(raw, 0xB4),
            },
            location: runs(&raw[..BLOCK], header_blocks, total_blocks).ok_or_else(unknown)?,
            old_backup_vbr: raw[BLOCK..BLOCK + sector].to_vec(),
            old_header: raw[2 * BLOCK..2 * BLOCK + header].to_vec(),
            new_header: raw[2 * BLOCK + header..].to_vec(),
        })
    }

    /// The first sector of the record as it is in `state`: all that a change of state takes
    /// writing, and one sector is written whole or not at all.
    pub(crate) fn sector(&mut self, state: UndoState) -> Vec<u8> {
        self.state = state;
        let mut raw = self.to_bytes();
        raw.truncate(SECTOR);
        raw
    }

    /// Whether the commit that this is the record of has got as far as its switch: block 0
    /// holds the superblock of the filesystem that it made, whole.
    pub(crate) fn is_committed(&self, block0: &[u8; BLOCK]) -> bool {
        superblock_uuid(block0[1024..2048].try_into().unwrap()) == Some(self.ext4_uuid)
    }

    /// Whether the volume whose first block is `block0` is the one that this is the record
    /// of: the block holds the superblock, or each of its sectors is as the old header or
    /// the new one has it, which is what a write of the one over the other leaves wherever
    /// it stops.
    ///
    /// A rollback writes the old header over a superblock that whoever mounted the
    /// filesystem has written anew, and is as the commit left it no longer: where it stops,
    /// the two sectors of the superblock may hold what neither header does. The first of
    /// them still says whose superblock it is, by the magic number and the UUID of the
    /// filesystem that the commit made: every other ext4 filesystem has zeroes around its
    /// superblock as this one does, and is not explained by them. The second holds nothing
    /// to tell it by, and may hold anything. That the volume is the one that the old header
    /// was taken from is then for the fingerprint of NTFS to tell, which a rollback that is
    /// taken up again holds it to.
    pub(crate) fn explains(&self, block0: &[u8; BLOCK]) -> bool {
        let (old, new) = (&self.old_header[..BLOCK], &self.new_header[..BLOCK]);
        let sectors = [&block0[..], old, new].map(|block| block.as_chunks::<SECTOR>().0.iter());
        let [found, old, new] = sectors;
        let rewritten = |sector, found: &[u8; SECTOR]| {
            self.state == UndoState::RollingBack
                && (sector == 3
                    || (sector == 2
                        && found[0x38..0x3A] == EXT4_MAGIC.to_le_bytes()
                        && found[0x68..0x78] == self.ext4_uuid))
        };
        let mut torn = (0..).zip(found.zip(old.zip(new)));
        let explained = |(sector, (found, (old, new)))| {
            found == old || found == new || rewritten(sector, found)
        };
        self.is_committed(block0) || torn.all(explained)
    }

    /// The volume as it reads once the old header and the backup boot sector are back.
    pub(crate) fn ntfs<'a>(&'a self, volume: &'a dyn BlockReader) -> Overlay<'a> {
        let patches = vec![
            (0, &self.old_header[..]),
            (self.backup_vbr_offset, &self.old_backup_vbr[..]),
        ];
        Overlay::new(volume, patches)
    }

    /// Whether this record and `other` are of one conversion: of the same volume, as it
    /// was then, to the same filesystem.
    pub(crate) fn same_conversion(&self, other: &Self) -> bool {
        (self.ext4_uuid, self.ntfs_fingerprint) == (other.ext4_uuid, other.ntfs_fingerprint)
    }

    /// Whether a volume of `len` bytes holds everything that the record names.
    fn fits(&self, len: u64) -> bool {
        let end = self
            .backup_vbr_offset
            .checked_add(self.old_backup_vbr.len() as u64);
        end.is_some_and(|end| end <= len)
    }

    /// Whether the copy on the volume lies where NTFS has nothing, once the old header is
    /// back: that is where staging put it, and where the contents of no file are.
    pub(crate) fn in_free_space(&self, volume: &dyn BlockReader) -> io::Result<bool> {
        let ntfs = self.ntfs(volume);
        let allocated = match VolumeModel::open(&ntfs) {
            Ok(model) => crate::ext4_plan::ntfs_allocated(&model),
            Err(crate::ntfs_core::Error::Io { source, .. }) => return Err(source),
            Err(_) => None,
        };
        let free = |run: &Range<u64>| {
            let allocated = allocated.as_deref().unwrap_or_default();
            let next = allocated.partition_point(|taken| taken.end <= run.start);
            allocated
                .get(next)
                .is_none_or(|taken| run.end <= taken.start)
        };
        Ok(allocated.is_some() && self.location.iter().all(free))
    }

    /// Reads the copy on the volume whose first block is `block`, if one is there.
    pub(crate) fn read_at(volume: &dyn BlockReader, block: u64) -> io::Result<Option<Self>> {
        let blocks = volume.len() / BLOCK_SIZE;
        let mut raw = vec![0; BLOCK];
        if block >= blocks {
            return Ok(None);
        }
        volume.read_exact_at(block * BLOCK_SIZE, &mut raw)?;
        // No record is of a filesystem that the volume has no room for, and none has a
        // header of another length than that filesystem has, so that nothing is read for
        // one that is none, and no more than a record of this volume takes.
        let (total_blocks, header_blocks) = (u64_at(&raw, 0x58), u64_at(&raw, 0x60));
        let listed = raw.starts_with(MAGIC)
            && total_blocks <= blocks
            && header_of(header_blocks, total_blocks);
        let runs = listed.then(|| runs(&raw, header_blocks, total_blocks));
        let Some(runs) = runs.flatten().filter(|runs| runs[0].start == block) else {
            return Ok(None);
        };
        raw.clear();
        for run in runs {
            let at = raw.len();
            raw.resize(at + (run.end - run.start) as usize * BLOCK, 0);
            volume.read_exact_at(run.start * BLOCK_SIZE, &mut raw[at..])?;
        }
        Ok(Self::parse(&raw)
            .ok()
            .filter(|record| record.fits(volume.len())))
    }

    /// Reads the copy on the volume that the superblock in `group` leads to: the blocks of
    /// `/.fswitch/undo` in a filesystem on probation, which is a file that is in use and that
    /// nothing may write to, and the record of that very filesystem that says of itself
    /// that those are the blocks that it lies in. `InvalidData` if there is no such copy.
    ///
    /// The number of the inode is not enough to go by: finalizing frees it, and the next
    /// file that is made may get it.
    fn through(volume: &dyn BlockReader, group: u64) -> io::Result<Self> {
        let fs = Ext4::open(volume, group)?;
        if fs.has_journal {
            return Err(invalid(
                "a filesystem with a journal is on probation no more",
            ));
        }
        Self::kept_in(volume, &fs)
    }

    /// Reads the copy on a volume that finalizing gave its journal and then stopped on,
    /// before `/.fswitch/undo` went: the record that says so of itself, as nothing but
    /// finalizing leaves it there. `InvalidData` if there is no such copy.
    ///
    /// This is for finalizing alone to take itself up again by. Whatever goes back or
    /// settles a commit goes [`through`](Self::through) a filesystem without a journal.
    pub(crate) fn left_finalizing(volume: &dyn BlockReader) -> io::Result<Self> {
        let fs = Ext4::open(volume, 0)?;
        let record = Self::kept_in(volume, &fs)?;
        if !fs.has_journal || record.state != UndoState::Finalizing {
            return Err(invalid("no undo record of a finalization that stopped"));
        }
        Ok(record)
    }

    /// Reads the record that `/.fswitch/undo` holds in `fs`, which is on `volume`, by all that
    /// [`through`](Self::through) asks of it but for what `fs` is.
    fn kept_in(volume: &dyn BlockReader, fs: &Ext4<'_>) -> io::Result<Self> {
        let undo = fs.inode(UNDO_INO)?;
        let named = fs.lookup(ROOT_INO, ".fswitch")? == Some(FSWITCH_INO)
            && fs.lookup(FSWITCH_INO, "undo")? == Some(UNDO_INO);
        if !named || !(fs.allocated(UNDO_INO)? && undo.is_sealed()) {
            return Err(invalid("/.fswitch/undo is no file that is sealed"));
        }
        let extents = fs.extents(&undo)?;
        let first = extents.first().map(|extent| extent.physical);
        let record = first
            .map(|first| Self::read_at(volume, first))
            .transpose()?;
        let record = record.flatten().ok_or_else(|| invalid("no undo record"))?;
        let written = extents.iter().all(|extent| !extent.unwritten);
        let mapped = extents
            .iter()
            .flat_map(|extent| extent.physical..extent.physical + u64::from(extent.len));
        if !(written && mapped.eq(record.location.iter().cloned().flatten())) {
            return Err(invalid("an undo record that lies elsewhere than it says"));
        }
        if record.ext4_uuid != fs.uuid {
            return Err(invalid("an undo record of another filesystem"));
        }
        Ok(record)
    }
}

/// Where the copy of an undo record on the host is looked for.
#[derive(Clone, Copy, Debug)]
pub enum UndoHost<'a> {
    /// In the one file that was named.
    File(&'a Path),
    /// In the files that conversions keep in a directory, one for each volume: that is
    /// [`UndoRecord::HOST_DIR`] for every conversion that was told no other place.
    Dir(&'a Path),
}

/// Where an undo record was found.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UndoSource {
    /// A file on the host.
    File(PathBuf),
    /// The volume, through `/.fswitch/undo` as the superblock in `group` leads to it: the one in
    /// block 0, or the backup of it that staging wrote.
    Superblock { group: u64 },
    /// The volume, read from its start for the block that the record begins with.
    Scan,
}

/// An undo record, and the copies of it that there are.
#[derive(Debug)]
pub(crate) struct Found {
    /// The record, in the state that is furthest along of those that its copies are in.
    pub(crate) record: UndoRecord,
    pub(crate) source: UndoSource,
    /// The file on the host that holds a copy, and the state that the copy is in.
    pub(crate) host: Option<(PathBuf, UndoState)>,
    /// Where the copy on the volume starts, in bytes, and the state that it is in.
    pub(crate) on_volume: Option<(u64, UndoState)>,
}

/// Reads a file on the host that is to be an undo file: no link to one.
pub(crate) fn read_file(file: &Path) -> io::Result<Vec<u8>> {
    let mut options = File::options();
    let mut file = options
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(file)?;
    let mut raw = Vec::new();
    file.read_to_end(&mut raw)?;
    Ok(raw)
}

/// Finds the undo record of `volume`, which is at `path`: on the host, where `host` says to
/// look, and on the volume itself, each time. The copies are held against one another: they
/// must be of one conversion, and the state of the record is the one that is furthest along.
///
/// A file that is missing, torn or damaged is passed over with a warning, as the copy on the
/// volume may still do. A file that is whole and of another volume is the wrong one to have
/// named, and an error; found among the files of a directory, it is passed over, and worth a
/// warning if none of them is of this volume. A volume that does not read is an error too:
/// what could not be looked at is not known to hold no record.
///
/// A filesystem that mounts keeps its record where `/.fswitch/undo` is, or has none: whatever
/// else looks like one there is the contents of a file, which anyone may have written, and
/// the blocks that a file on the host names may be those of any file once finalizing has
/// freed them. Nothing is read from such a volume, or written to it later, but through
/// `/.fswitch/undo`.
pub(crate) fn discover(
    volume: &dyn BlockReader,
    path: &Path,
    host: UndoHost<'_>,
    warnings: &mut Vec<String>,
) -> Result<Option<Found>, MigrateError> {
    let mut block0 = [0; BLOCK];
    volume.read_exact_at(0, &mut block0)?;
    let (files, named) = match host {
        UndoHost::File(file) => {
            device::undo_file(file, path)?;
            (vec![file.to_owned()], true)
        }
        UndoHost::Dir(dir) => {
            let kept = fs::read_dir(dir);
            if let Err(error) = kept.as_ref().map_err(io::Error::kind)
                && error != io::ErrorKind::NotFound
            {
                let dir = dir.display();
                warnings.push(format!("the undo files in {dir} cannot be listed: {error}"));
            }
            let kept = kept.into_iter().flatten().flatten();
            let files = kept.map(|volume| volume.path().join("undo.bin"));
            (files.collect(), false)
        }
    };
    let mounts = Ext4::mountable(volume)?;
    let led = match mounts {
        true => absent(UndoRecord::through(volume, 0))?,
        false => None,
    };
    // The copy on the volume that a file on the host is the other copy of.
    let copy_of = |record: &UndoRecord| -> io::Result<Option<UndoRecord>> {
        let copy = match mounts {
            true => led.clone(),
            false => UndoRecord::read_at(volume, record.location[0].start)?,
        };
        Ok(copy.filter(|copy| copy.same_conversion(record)))
    };
    let mut on_host = None;
    let mut others = Vec::new();
    for file in files {
        let record = match read_file(&file).and_then(|raw| UndoRecord::parse(&raw)) {
            Ok(record) => record,
            Err(error) if !named && error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => {
                warnings.push(format!(
                    "{} is of no use, so the copy on the volume is looked for: {error}",
                    file.display()
                ));
                continue;
            }
        };
        // What block 0 may hold is told by the state that is furthest along, which the
        // file is behind if the volume was taken further on another machine.
        let fits = record.fits(volume.len());
        let copy = if fits { copy_of(&record)? } else { None };
        let behind = record.state;
        let state = copy.as_ref().map_or(behind, |copy| copy.state.max(behind));
        let record = UndoRecord { state, ..record };
        if fits && record.explains(&block0) {
            on_host = Some((file, behind, record, copy));
            break;
        }
        if named {
            return Err(MigrateError::WrongVolume);
        }
        others.push(file);
    }
    if on_host.is_none() {
        warnings.extend(others.iter().map(|file| {
            let file = file.display();
            format!("{file} is the undo record of another volume, and is passed over")
        }));
    }
    // The copy on the volume is the one that the file is a copy of, or else whatever the
    // volume leads to: a record of another conversion is one too, and the two are not to be
    // mixed.
    let paired = on_host.as_mut().and_then(|(.., copy)| copy.take());
    let (copy, led) = match (paired, mounts) {
        (Some(copy), _) => (Some(copy), None),
        (None, true) => (led, Some(UndoSource::Superblock { group: 0 })),
        (None, false) => on_volume(volume, &block0)?.unzip(),
    };
    if let (Some((file, _, record, _)), Some(copy)) = (&on_host, &copy)
        && !copy.same_conversion(record)
    {
        return Err(MigrateError::Refused(format!(
            "{} and the undo record on the volume are of two conversions of it, and only one \
             of them is the way back; --undo-file names the file that is, or a place where \
             there is none",
            file.display()
        )));
    }
    let host = on_host
        .as_ref()
        .map(|(file, behind, ..)| (file.clone(), *behind));
    let on_volume = copy
        .as_ref()
        .map(|copy| (copy.location[0].start * BLOCK_SIZE, copy.state));
    let source = host
        .as_ref()
        .map(|(file, _)| UndoSource::File(file.clone()));
    let record = on_host.map(|(_, _, record, _)| record).or(copy);
    let (Some(record), Some(source)) = (record, source.or(led)) else {
        return Ok(None);
    };
    let state = on_volume.map_or(record.state, |(_, state)| state.max(record.state));
    Ok(Some(Found {
        record: UndoRecord { state, ..record },
        source,
        host,
        on_volume,
    }))
}

/// Finds the copy on a volume that holds no filesystem for the kernel to mount, and is NTFS
/// or between the two: through `/.fswitch/undo` if a backup of the superblock leads to it, which
/// staging wrote; and failing that by reading the volume from its start for the block that
/// the record begins with. What is found must lie in what NTFS has free, which the contents
/// of no file do.
fn on_volume(
    volume: &dyn BlockReader,
    block0: &[u8; BLOCK],
) -> io::Result<Option<(UndoRecord, UndoSource)>> {
    let blocks = volume.len() / BLOCK_SIZE;
    // A superblock numbers its group in 16 bits, so no backup lies in a group past them.
    let groups = blocks.div_ceil(BLOCKS_PER_GROUP).min(1 << 16);
    for group in 1..groups {
        let record = absent(UndoRecord::through(volume, group))?;
        let record = record.filter(|record| record.explains(block0));
        if let Some(record) = record
            && record.in_free_space(volume)?
        {
            return Ok(Some((record, UndoSource::Superblock { group })));
        }
    }
    // Read in chunks, of which the first eight bytes of each block are looked at.
    const CHUNK: u64 = 256;
    let mut chunk = vec![0; CHUNK as usize * BLOCK];
    for first in (0..blocks).step_by(CHUNK as usize) {
        let len = (blocks - first).min(CHUNK) as usize * BLOCK;
        volume.read_exact_at(first * BLOCK_SIZE, &mut chunk[..len])?;
        let starts = chunk[..len].as_chunks::<BLOCK>().0.iter().zip(first..);
        for (_, block) in starts.filter(|(block, _)| block.starts_with(MAGIC)) {
            let record = UndoRecord::read_at(volume, block)?;
            let record = record.filter(|record| record.explains(block0));
            if let Some(record) = record
                && record.in_free_space(volume)?
            {
                return Ok(Some((record, UndoSource::Scan)));
            }
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The record of a filesystem of `groups` block groups, as a commit writes one but for
    /// what the test is about: `header_blocks`, and the `location` of the copy on the volume.
    fn record(groups: u64, header_blocks: u64, location: Vec<Range<u64>>) -> UndoRecord {
        let total_blocks = groups * BLOCKS_PER_GROUP;
        let header = vec![0; header_blocks as usize * BLOCK];
        UndoRecord {
            state: UndoState::Committed,
            ext4_uuid: [1; 16],
            ntfs_serial: 2,
            ntfs_fingerprint: [3; 32],
            commit_timestamp: 4,
            total_blocks,
            header_blocks,
            backup_vbr_offset: total_blocks * BLOCK_SIZE,
            partition: None,
            seal: SealSummary {
                digest: [5; 32],
                ntfs_allocated_hash: [6; 32],
                inodes_used: 7,
                sealed_inode_count: 8,
            },
            location,
            old_backup_vbr: vec![0; SECTOR],
            old_header: header.clone(),
            new_header: header,
        }
    }

    #[test]
    fn rollback_under_way_explains_no_superblock_but_that_of_its_own_filesystem() {
        // The header of NTFS, and that of ext4: zeroes around a superblock.
        let superblock = |uuid: [u8; 16], mounts: u8| {
            let mut block = [0; BLOCK];
            put(&mut block, 1024 + 0x34, [mounts]);
            put(&mut block, 1024 + 0x38, EXT4_MAGIC.to_le_bytes());
            put(&mut block, 1024 + 0x68, uuid);
            block[1024 + SECTOR..2048].fill(mounts);
            block
        };
        let mut rolling = record(1, 2, vec![2..4, 4..8]);
        rolling.state = UndoState::RollingBack;
        rolling.old_header[..BLOCK].fill(0x4E);
        rolling.new_header[..BLOCK].copy_from_slice(&superblock(rolling.ext4_uuid, 0));

        // Its own volume, mounted on probation since the commit, with the old header written
        // over some sectors of block 0 and not over others: neither sector of the
        // superblock is what either header has there.
        let mut torn = superblock(rolling.ext4_uuid, 7);
        for sector in [0, 5] {
            torn[sector * SECTOR..][..SECTOR].fill(0x4E);
        }
        assert!(rolling.explains(&torn));
        torn[2 * SECTOR..3 * SECTOR].fill(0x4E);
        assert!(rolling.explains(&torn));
        // Another ext4 filesystem is all zeroes around its superblock too, and is another
        // for all that. So is whatever has no superblock there.
        let other = superblock([9; 16], 7);
        assert!(!rolling.explains(&other));
        let mut none = other;
        none[2 * SECTOR + 0x38..][..2].fill(0);
        none[2 * SECTOR + 0x68..][..16].copy_from_slice(&rolling.ext4_uuid);
        assert!(!rolling.explains(&none));
        // And no superblock that was written anew is explained before a rollback began.
        let committed = UndoRecord {
            state: UndoState::Committed,
            ..rolling
        };
        assert!(!committed.explains(&superblock(committed.ext4_uuid, 7)));
    }

    #[test]
    fn file_that_only_passes_its_checksum_is_no_undo_record() {
        let whole = record(1, 2, vec![2..4, 4..8]);
        assert_eq!(UndoRecord::parse(&whole.to_bytes()).unwrap(), whole);
        // 65 block groups have descriptors of two blocks, and a header of three.
        let short = record(65, 2, vec![2..4, 4..8]);
        assert!(UndoRecord::parse(&short.to_bytes()).is_err());

        // A record of 226 blocks may list them in as many runs as its first block has room
        // for, and in no more: one more is listed where the backup boot sector lies, and
        // is no run to write back when the state of the record changes.
        let single = |block: u64| block..block + 1;
        let mut runs: Vec<_> = (1000..1222).map(single).collect();
        let full = record(7041, 112, [&runs[..], &[2000..2002, 3000..3002]].concat());
        assert_eq!(full.location.len(), UndoRecord::MAX_RUNS);
        assert_eq!(UndoRecord::parse(&full.to_bytes()).unwrap(), full);
        runs.extend([1222, 1223].map(single));
        let mut forged = record(7041, 112, runs);
        forged.old_backup_vbr[..8].copy_from_slice(&2000u64.to_le_bytes());
        forged.old_backup_vbr[8..16].copy_from_slice(&2u64.to_le_bytes());
        let mut forged = forged.to_bytes();
        let listed = UndoRecord::MAX_RUNS as u32 + 1;
        put(&mut forged, 0x120, listed.to_le_bytes());
        put(&mut forged, CHECKSUM.start, [0; 4]);
        let checksum = crc32c(!0, &forged);
        put(&mut forged, CHECKSUM.start, checksum.to_le_bytes());
        assert!(UndoRecord::parse(&forged).is_err());
    }
}
