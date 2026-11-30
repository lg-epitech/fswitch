//! `FST_UNDO_V1`: the record that a commit can be taken back from, or carried through with.
//!
//! It holds the header of the volume as NTFS had it and as ext4 has it, and the boot sector
//! that NTFS keeps a copy of past the end of the volume. Two copies of it are written before
//! the commit overwrites anything: a file on the host, and the blocks of `/.fst/undo` on the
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

use std::fs;
use std::io;
use std::ops::Range;
use std::path::{Path, PathBuf};

use ext4_plan::{BLOCK_SIZE, BLOCKS_PER_GROUP, UNDO_INO};
use ext4_synth::crc32c;
use ntfs_core::BlockReader;

use crate::MigrateError;
use crate::device::Overlay;
use crate::part::{PartitionType, PartitionTypeBackup};
use crate::seal::{Ext4, superblock_uuid};

const MAGIC: &[u8; 8] = b"FSTUNDO1";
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
/// Where the files on the host are kept unless another place is named, each in a directory
/// named after the serial number of its volume.
const HOST_DIR: &str = "/var/lib/fst";

/// How far the conversion that a record is of has got.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UndoState {
    /// The commit has begun, and may have stopped anywhere.
    Armed = 1,
    /// The commit is through: the volume is ext4, on probation.
    Committed = 2,
    /// The old header is being put back, and may be there in part.
    RollingBack = 3,
}

/// What the commit sealed: enough to tell later whether anything of NTFS's may have changed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealSummary {
    /// BLAKE3 over the number, size, time of last change and extents of every immutable
    /// regular file, `/.fst/ntfs-anchor` among them.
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
    /// [`VolumeModel::fingerprint`](ntfs_core::VolumeModel::fingerprint) of the volume as it
    /// was planned for.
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

/// The runs that the first block of a record lists, if they add up to a record whose header
/// is `header_blocks` long.
fn runs(first: &[u8], header_blocks: u64) -> Option<Vec<Range<u64>>> {
    let count = u32_at(first, 0x120) as usize;
    let (listed, _) = first.get(RUNS..RUNS + 16 * count)?.as_chunks::<16>();
    let listed = listed.iter();
    let runs = listed.map(|run| Some(u64_at(run, 0)..u64_at(run, 0).checked_add(u64_at(run, 8))?));
    let runs: Vec<_> = runs.collect::<Option<_>>()?;
    let blocks = runs
        .iter()
        .try_fold(0u64, |sum, run| sum.checked_add(run.end - run.start));
    (blocks == Some(2 + 2 * header_blocks)).then_some(runs)
}

impl UndoRecord {
    /// The most runs that the copy on the volume may lie in, for the record to say where.
    pub const MAX_RUNS: usize = (BLOCK - RUNS) / 16;

    /// Where the file on the host goes unless another place is named.
    pub fn default_path(ntfs_serial: u64) -> PathBuf {
        Path::new(HOST_DIR).join(format!("{ntfs_serial:016x}/undo.bin"))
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
        // What passes the checksum was written by this very code, so that what follows only
        // fails for a record from a version to come.
        let unknown = || invalid("an undo record with a field that is not known");
        let state = match u32_at(raw, STATE) {
            1 => UndoState::Armed,
            2 => UndoState::Committed,
            3 => UndoState::RollingBack,
            _ => return Err(unknown()),
        };
        let sector = u32_at(raw, 0x14) as usize;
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
            total_blocks: u64_at(raw, 0x58),
            header_blocks,
            backup_vbr_offset: u64_at(raw, 0x68),
            partition,
            seal: SealSummary {
                digest: get(raw, 0x70),
                ntfs_allocated_hash: get(raw, 0x90),
                inodes_used: u32_at(raw, 0xB0),
                sealed_inode_count: u32_at(raw, 0xB4),
            },
            location: runs(raw, header_blocks).ok_or_else(unknown)?,
            old_backup_vbr: raw.get(BLOCK..BLOCK + sector).ok_or_else(unknown)?.to_vec(),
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

    /// Where on the volume the copy of the record starts, in bytes, and which state it says
    /// that it is in, if the copy is there. Blocks that hold anything else are no longer
    /// the record's to write to: a filesystem that was finalized has given them to others.
    pub(crate) fn on_volume(&self, volume: &dyn BlockReader) -> io::Result<Option<(u64, u32)>> {
        let at = self.location[0].start * BLOCK_SIZE;
        let (mut found, own) = ([0; SECTOR], self.to_bytes());
        volume.read_exact_at(at, &mut found)?;
        // The state and the checksum, which lie side by side, are what changes.
        let same = |part: Range<usize>| found[part.clone()] == own[part];
        let there = same(0..STATE) && same(CHECKSUM.end..SECTOR);
        Ok(there.then(|| (at, u32_at(&found, STATE))))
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
    pub(crate) fn explains(&self, block0: &[u8; BLOCK]) -> bool {
        let (old, new) = (&self.old_header[..BLOCK], &self.new_header[..BLOCK]);
        let sectors = [&block0[..], old, new].map(|block| block.as_chunks::<SECTOR>().0.iter());
        let [found, old, new] = sectors;
        let mut torn = found.zip(old.zip(new));
        self.is_committed(block0) || torn.all(|(found, (old, new))| found == old || found == new)
    }

    /// The volume as it reads once the old header and the backup boot sector are back.
    pub(crate) fn ntfs<'a>(&'a self, volume: &'a dyn BlockReader) -> Overlay<'a> {
        let patches = vec![
            (0, &self.old_header[..]),
            (self.backup_vbr_offset, &self.old_backup_vbr[..]),
        ];
        Overlay::new(volume, patches)
    }

    /// Reads the copy on the volume whose first block is `block`, if one is there.
    fn read_at(volume: &dyn BlockReader, block: u64) -> Option<Self> {
        let mut raw = vec![0; BLOCK];
        volume
            .read_exact_at(block.checked_mul(BLOCK_SIZE)?, &mut raw)
            .ok()?;
        // No header is longer than a block group.
        let header_blocks = Some(u64_at(&raw, 0x60)).filter(|&blocks| blocks <= BLOCKS_PER_GROUP);
        let runs = runs(&raw, header_blocks.filter(|_| raw.starts_with(MAGIC))?)?;
        if runs.first()?.start != block {
            return None;
        }
        raw.clear();
        for run in runs {
            let at = raw.len();
            raw.resize(at + (run.end - run.start) as usize * BLOCK, 0);
            let read = volume.read_exact_at(run.start.checked_mul(BLOCK_SIZE)?, &mut raw[at..]);
            read.ok()?;
        }
        Self::parse(&raw).ok()
    }
}

/// Where an undo record was found.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UndoSource {
    /// A file on the host.
    File(PathBuf),
    /// The volume, through `/.fst/undo` as the superblock in `group` leads to it: the one in
    /// block 0, or the backup of it that staging wrote.
    Superblock { group: u64 },
    /// The volume, read from its start for the block that the record begins with.
    Scan,
}

impl UndoSource {
    /// The file on the host, if that is where the record is from.
    pub(crate) fn file(&self) -> Option<&Path> {
        match self {
            Self::File(file) => Some(file),
            _ => None,
        }
    }
}

#[derive(Debug)]
pub(crate) struct Found {
    pub(crate) record: UndoRecord,
    pub(crate) source: UndoSource,
}

/// Finds the undo record of `volume`: in `file` or, if none is named, in one of the files
/// that are kept on the host; failing that, on the volume itself.
///
/// A file that is missing, torn or damaged is passed over with a warning, as the copy on the
/// volume may still do. A file that is whole and of another volume is the wrong one to have
/// named, and an error.
pub(crate) fn discover(
    volume: &dyn BlockReader,
    file: Option<&Path>,
    warnings: &mut Vec<String>,
) -> Result<Option<Found>, MigrateError> {
    let mut block0 = [0; BLOCK];
    volume.read_exact_at(0, &mut block0)?;
    let files = match file {
        Some(file) => vec![file.to_owned()],
        None => {
            let kept = fs::read_dir(HOST_DIR).into_iter().flatten().flatten();
            kept.map(|volume| volume.path().join("undo.bin")).collect()
        }
    };
    for path in files {
        match fs::read(&path).and_then(|raw| UndoRecord::parse(&raw)) {
            Ok(record) if record.explains(&block0) => {
                let source = UndoSource::File(path);
                return Ok(Some(Found { record, source }));
            }
            Ok(_) if file.is_some() => return Err(MigrateError::WrongVolume),
            Ok(_) => {}
            Err(error) if file.is_none() && error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => warnings.push(format!(
                "{} is of no use, so the copy on the volume is looked for: {error}",
                path.display()
            )),
        }
    }
    Ok(on_volume(volume, &block0))
}

/// Finds the copy on the volume, which lies in the blocks of `/.fst/undo`: through the inode
/// if a superblock leads to it, the one in block 0 or the backup of it that staging wrote;
/// and failing that by reading the volume from its start for the block that the record
/// begins with.
fn on_volume(volume: &dyn BlockReader, block0: &[u8; BLOCK]) -> Option<Found> {
    let own = |block| UndoRecord::read_at(volume, block).filter(|record| record.explains(block0));
    let through = |group| {
        let fs = Ext4::open(volume, group).ok()?;
        let undo = fs.inode(UNDO_INO).ok()?;
        let record = own(fs.extents(&undo).ok()?.first()?.physical)?;
        let source = UndoSource::Superblock { group };
        Some(Found { record, source })
    };
    let blocks = volume.len() / BLOCK_SIZE;
    // A superblock numbers its group in 16 bits, so no backup lies in a group past them.
    let groups = blocks.div_ceil(BLOCKS_PER_GROUP).min(1 << 16);
    (0..groups).find_map(through).or_else(|| {
        // Read in chunks, of which the first eight bytes of each block are looked at.
        const CHUNK: u64 = 256;
        let mut chunk = vec![0; CHUNK as usize * BLOCK];
        let record = (0..blocks).step_by(CHUNK as usize).find_map(|first| {
            let len = (blocks - first).min(CHUNK) as usize * BLOCK;
            // What cannot be read holds no record that could be.
            let read = volume.read_exact_at(first * BLOCK_SIZE, &mut chunk[..len]);
            read.ok()?;
            let starts = chunk[..len].as_chunks::<BLOCK>().0.iter().zip(first..);
            let mut starts = starts.filter(|(block, _)| block.starts_with(MAGIC));
            starts.find_map(|(_, block)| own(block))
        })?;
        let source = UndoSource::Scan;
        Some(Found { record, source })
    })
}
