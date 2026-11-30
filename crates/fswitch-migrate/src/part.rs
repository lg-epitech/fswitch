//! The type that a partition table gives a partition, which says what to look for in it:
//! tools and installers take a partition marked as Windows data for one, whatever it holds.
//!
//! Nothing here writes. A change is worked out as the [`Patch`]es that make it, so that the
//! commit has no table left to read by the time it writes them.
//!
//! A GPT is kept twice, and the copies are changed one after the other, each made durable
//! before the next is begun: whenever the writing stops, one of the two is whole. Which of
//! them has which type then is for the change that is made next to settle, and it begins
//! with the copy that is not whole, so that the one that is stays so until the other is too.

use std::fmt;

use fswitch_ntfs_core::BlockReader;

/// "Linux filesystem data", `0FC63DAF-8483-4772-8E79-3D69D8477DE4`, as a GPT stores a GUID:
/// its first three fields little-endian.
const LINUX_GUID: [u8; 16] = [
    0xAF, 0x3D, 0xC6, 0x0F, 0x83, 0x84, 0x72, 0x47, 0x8E, 0x79, 0x3D, 0x69, 0xD8, 0x47, 0x7D, 0xE4,
];
const LINUX_MBR: u8 = 0x83;
const GPT_SIGNATURE: &[u8] = b"EFI PART";
/// The size of a GPT header that holds no more than the fields that are defined.
const GPT_HEADER: usize = 92;
/// More than any GPT has of partition entries, which is 16 KiB by default.
const MAX_ENTRIES: u64 = 1 << 20;
/// The sizes that a sector has: no fewer bytes than an MBR, and no more than any disk has.
const SECTOR_SIZES: std::ops::RangeInclusive<u64> = 512..=1 << 16;
/// The type that the MBR of a disk with a GPT gives the one partition that it has.
const PROTECTIVE_MBR: u8 = 0xEE;
/// The types of partitions that the firmware boots from, or that Windows recovers itself
/// from or keeps its own volumes in, as [`PartitionType`] writes them out, and what each is.
const PROTECTED: [(&str, &str); 8] = [
    (
        "C12A7328-F81F-11D2-BA4B-00A0C93EC93B",
        "an EFI system partition",
    ),
    (
        "E3C9E316-0B5C-4DB8-817D-F92DF00215AE",
        "the partition that Microsoft reserves",
    ),
    (
        "DE94BBA4-06D1-4D40-A16A-BFD50179D6AC",
        "a Windows recovery partition",
    ),
    (
        "5808C8AA-7E8F-42E0-85D2-E1E90434CFB3",
        "the metadata of a dynamic disk",
    ),
    (
        "AF9B60A0-1431-4F62-BC68-3311714A69AD",
        "the data of a dynamic disk",
    ),
    ("0x27", "a Windows recovery partition"),
    ("0x42", "a dynamic disk"),
    ("0xef", "an EFI system partition"),
];

/// A partition type, in the form of the table that holds it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PartitionType {
    /// A GUID as the table stores it.
    Gpt([u8; 16]),
    Mbr(u8),
}

impl PartitionType {
    /// The type of a Linux filesystem in the table that this type is from.
    pub fn linux(self) -> Self {
        match self {
            Self::Gpt(_) => Self::Gpt(LINUX_GUID),
            Self::Mbr(_) => Self::Mbr(LINUX_MBR),
        }
    }

    /// What a partition of this type is for, if that is something that a machine needs
    /// more than the files in it: such a partition is not one to convert.
    pub fn protected(self) -> Option<&'static str> {
        let kind = self.to_string();
        let protected = PROTECTED.iter().find(|(protected, _)| *protected == kind);
        protected.map(|&(_, what)| what)
    }
}

impl fmt::Display for PartitionType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Gpt(guid) => {
                // The first three fields are stored backwards.
                let order = [3, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15];
                for (at, byte) in order.iter().map(|&at| guid[at]).enumerate() {
                    let dash = if [4, 6, 8, 10].contains(&at) { "-" } else { "" };
                    write!(f, "{dash}{byte:02X}")?;
                }
                Ok(())
            }
            Self::Mbr(byte) => write!(f, "{byte:#04x}"),
        }
    }
}

impl serde::Serialize for PartitionType {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

/// The type that a partition had before its volume was converted, and the one that it got.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct PartitionTypeBackup {
    /// The disk as it was called at the commit. Disks are renamed from one boot to the next,
    /// so this is for a person to read: the disk to restore is found from the volume.
    pub disk: String,
    /// Which partition of the disk, counted from 1.
    pub index: u32,
    pub old: PartitionType,
    pub new: PartitionType,
}

/// Bytes to write at an offset.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Patch {
    pub offset: u64,
    pub bytes: Vec<u8>,
}

/// A change of partition type, worked out but not made.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Retype {
    /// The type that the partition has, which for a GPT is the one in its primary copy.
    pub old: PartitionType,
    pub new: PartitionType,
    /// What to write to the disk: each step made durable before the next is begun, which
    /// for a GPT is one of its copies and then the other. Empty if every copy of the table
    /// has `new` already.
    pub steps: Vec<Vec<Patch>>,
}

/// CRC-32 as a GPT has it, which is that of zlib.
fn crc32(data: &[u8]) -> u32 {
    let bit = |crc: u32, _| crc >> 1 ^ (0xEDB8_8320 & 0u32.wrapping_sub(crc & 1));
    let step = |crc: u32, &byte: &u8| (0..8).fold(crc ^ u32::from(byte), bit);
    !data.iter().fold(!0, step)
}

fn read(disk: &dyn BlockReader, offset: u64, len: usize) -> Result<Vec<u8>, String> {
    let mut bytes = vec![0; len];
    let read = disk.read_exact_at(offset, &mut bytes);
    read.map_err(|error| format!("the disk does not read at byte {offset}: {error}"))?;
    Ok(bytes)
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}

fn u64_at(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
}

/// One of the two copies of a GPT, whose header has passed its checksum.
struct Gpt {
    /// Byte offset of the header, and the header as far as its checksum covers it.
    at: u64,
    header: Vec<u8>,
    /// Byte offset of the partition entries, and all of them.
    entries_at: u64,
    entries: Vec<u8>,
    entry_size: usize,
}

impl Gpt {
    /// Reads the copy whose header is in sector `lba`. Whether its entries pass the
    /// checksum that the header has of them is [`whole`](Self::whole) to say.
    fn read(disk: &dyn BlockReader, sector_size: u64, lba: u64) -> Result<Self, String> {
        let invalid = |what: &str| format!("the GPT header in sector {lba} {what}");
        let at = lba
            .checked_mul(sector_size)
            .ok_or_else(|| invalid("is not on the disk"))?;
        let mut header = read(disk, at, sector_size as usize)?;
        let size = u32_at(&header, 12) as usize;
        if !header.starts_with(GPT_SIGNATURE) || !(GPT_HEADER..=header.len()).contains(&size) {
            return Err(invalid("is none"));
        }
        header.truncate(size);
        let checksum = u32_at(&header, 16);
        header[16..20].fill(0);
        if crc32(&header) != checksum || u64_at(&header, 24) != lba {
            return Err(invalid("fails its checksum"));
        }
        let (count, entry_size) = (
            u64::from(u32_at(&header, 80)),
            u64::from(u32_at(&header, 84)),
        );
        let len = count * entry_size;
        let entries_at = u64_at(&header, 72).checked_mul(sector_size);
        let entries_at = entries_at.filter(|_| entry_size >= 128 && len <= MAX_ENTRIES);
        let entries_at =
            entries_at.ok_or_else(|| invalid("has no partition entries to speak of"))?;
        Ok(Self {
            at,
            header,
            entries_at,
            entries: read(disk, entries_at, len as usize)?,
            entry_size: entry_size as usize,
        })
    }

    /// The type of the entry at byte `entry` of the entries.
    fn kind(&self, entry: usize) -> [u8; 16] {
        self.entries[entry..entry + 16].try_into().unwrap()
    }

    /// The entries as they are with the type `guid` in the entry at byte `entry`.
    fn typed(&self, entry: usize, guid: [u8; 16]) -> Vec<u8> {
        let mut entries = self.entries.clone();
        entries[entry..entry + 16].copy_from_slice(&guid);
        entries
    }

    /// Whether the entries pass the checksum that the header has of them.
    fn whole(&self) -> bool {
        crc32(&self.entries) == u32_at(&self.header, 88)
    }

    /// Gives the entry at byte `entry` of the entries the type `guid`, and returns what to
    /// write for it: the type, and the header with both checksums brought up to date.
    fn retype(mut self, entry: usize, guid: [u8; 16]) -> Vec<Patch> {
        self.entries = self.typed(entry, guid);
        let entries = crc32(&self.entries);
        self.header[88..92].copy_from_slice(&entries.to_le_bytes());
        let header = crc32(&self.header);
        self.header[16..20].copy_from_slice(&header.to_le_bytes());
        let patch = |offset, bytes: &[u8]| Patch {
            offset,
            bytes: bytes.to_vec(),
        };
        vec![
            patch(self.entries_at + entry as u64, &guid),
            patch(self.at, &self.header),
        ]
    }
}

/// Where a partition table keeps the type of one partition.
enum Table {
    /// The primary copy of a GPT, and the byte of its entries that the partition's starts at.
    Gpt { primary: Gpt, entry: usize },
    /// The byte of the MBR that the entry starts at.
    Mbr { entry: usize },
}

/// Finds partition `index` of `disk`, counted from 1, and the type that it has: in the MBR,
/// or in the primary copy of a GPT, which is the one that is read first by whatever reads
/// the table. `None` for a logical partition of an MBR, whose type is kept in a chain of
/// boot records and not in the MBR.
fn find(
    disk: &dyn BlockReader,
    sector_size: u64,
    index: u32,
    start: u64,
) -> Result<Option<(Table, PartitionType)>, String> {
    let slot = index
        .checked_sub(1)
        .ok_or("partitions are counted from 1")? as usize;
    let elsewhere = || format!("partition {index} does not start at byte {start}");
    // A table counts in sectors, and one that is read by another size of them is another.
    if !(SECTOR_SIZES.contains(&sector_size) && sector_size.is_power_of_two()) {
        return Err(format!("no disk has sectors of {sector_size} bytes"));
    }
    let first = read(disk, 0, sector_size as usize * 2)?;
    let (mbr, second) = first.split_at(sector_size as usize);
    if second.starts_with(GPT_SIGNATURE) {
        let primary = Gpt::read(disk, sector_size, 1)?;
        let entry = slot * primary.entry_size;
        let Some(raw) = primary.entries.get(entry..entry + primary.entry_size) else {
            return Err(format!("the GPT has no partition {index}"));
        };
        if u64_at(raw, 32).checked_mul(sector_size) != Some(start) {
            return Err(elsewhere());
        }
        let kind = PartitionType::Gpt(primary.kind(entry));
        return Ok(Some((Table::Gpt { primary, entry }, kind)));
    }
    if mbr[510..512] != [0x55, 0xAA] {
        return Err("the disk has no partition table".into());
    }
    // An MBR that stands in front of a GPT says nothing of the partitions of the disk.
    if (0..4).any(|slot| mbr[446 + 16 * slot + 4] == PROTECTIVE_MBR) {
        return Err("the disk has a GPT whose header is gone".into());
    }
    if slot >= 4 {
        return Ok(None);
    }
    let entry = 446 + 16 * slot;
    if u64::from(u32_at(mbr, entry + 8)) * sector_size != start {
        return Err(elsewhere());
    }
    let kind = PartitionType::Mbr(mbr[entry + 4]);
    Ok(Some((Table::Mbr { entry }, kind)))
}

/// Reads the type of partition `index` of `disk`, counted from 1, which starts at byte
/// `start`: from the MBR, or from the primary copy of a GPT if that copy is sound. `None`
/// for a logical partition of an MBR, whose type is not read.
pub fn partition_type(
    disk: &dyn BlockReader,
    sector_size: u64,
    index: u32,
    start: u64,
) -> Result<Option<PartitionType>, String> {
    match find(disk, sector_size, index, start)? {
        Some((Table::Gpt { primary, .. }, _)) if !primary.whole() => {
            Err("the GPT has partition entries that fail their checksum".into())
        }
        found => Ok(found.map(|(_, kind)| kind)),
    }
}

/// Reads the type of partition `index` of `disk`, counted from 1, and works out the writes
/// that make it what `to` returns for it.
///
/// `sector_size` is that of the disk, which is what its table counts in, and `start` the
/// byte that the partition starts at, by which the entry is told to be the right one. A
/// table that is not sound in every part is left alone: both copies of a GPT must pass their
/// checksums and agree. So is a logical partition of an MBR, whose type is kept in a chain of
/// boot records.
///
/// `between` names the two types that an earlier change of this partition went from and to.
/// If that change was cut short, the copies of a GPT may each have either type, and the
/// entries of one that was being written may have the one type while its header still has
/// the checksum of them with the other. Such a table is taken for what it is, and both of
/// its copies are given the new type: a header is one sector, written whole or not at all,
/// and so is a type. The copy that is not whole is the first to be: until it is, the other
/// is the only one that a table can be read from, and is left as it is.
pub fn retype(
    disk: &dyn BlockReader,
    sector_size: u64,
    index: u32,
    start: u64,
    between: Option<[PartitionType; 2]>,
    to: impl FnOnce(PartitionType) -> PartitionType,
) -> Result<Retype, String> {
    let logical = || format!("partition {index} is a logical one, whose type is not in the MBR");
    let (table, old) = find(disk, sector_size, index, start)?.ok_or_else(logical)?;
    let new = to(old);
    let (primary, entry, guid) = match (table, new) {
        (Table::Gpt { primary, entry }, PartitionType::Gpt(guid)) => (primary, entry, guid),
        (Table::Gpt { .. }, _) => return Err("a GPT takes a GUID for a type".into()),
        (Table::Mbr { .. }, PartitionType::Gpt(_)) => {
            return Err("an MBR takes a byte for a type".into());
        }
        (Table::Mbr { entry }, PartitionType::Mbr(byte)) => {
            let patch = Patch {
                offset: entry as u64 + 4,
                bytes: vec![byte],
            };
            let steps = if new == old {
                Vec::new()
            } else {
                vec![vec![patch]]
            };
            return Ok(Retype { old, new, steps });
        }
    };
    // The other copy is in another sector than this one, or there is none.
    let alternate = u64_at(&primary.header, 32);
    if alternate <= 1 {
        return Err("the GPT has no backup copy but itself".into());
    }
    let backup = Gpt::read(disk, sector_size, alternate)?;
    // The backup leads back to the primary, and both say the same of the disk: where
    // partitions may lie, which disk it is, and how many entries of what size there are.
    let paired = u64_at(&backup.header, 32) == 1
        && primary.header[40..72] == backup.header[40..72]
        && primary.header[80..88] == backup.header[80..88];
    if !paired {
        return Err("the two copies of the GPT are not copies of one table".into());
    }
    // One copy stays whole while the other is written, which takes the two to lie apart:
    // the header and the entries of each where nothing of the other is, so that no write
    // to the one changes what the checksums of the other are of.
    let header = |gpt: &Gpt| gpt.at..gpt.at.saturating_add(sector_size);
    let entries =
        |gpt: &Gpt| gpt.entries_at..gpt.entries_at.saturating_add(gpt.entries.len() as u64);
    let mut parts = [&primary, &backup].map(|gpt| [header(gpt), entries(gpt)]);
    let parts = parts.as_flattened_mut();
    parts.sort_by_key(|part| part.start);
    if parts.windows(2).any(|pair| pair[0].end > pair[1].start) {
        return Err("the two copies of the GPT overlap on the disk".into());
    }
    let cut_short = |gpt: &Gpt| {
        between.is_some_and(|types| types.contains(&PartitionType::Gpt(gpt.kind(entry))))
    };
    // Whole, or what a change that was cut short within this copy leaves of it.
    let sound = |gpt: &Gpt| {
        let passes = |kind: &PartitionType| {
            let checksum = u32_at(&gpt.header, 88);
            matches!(kind, PartitionType::Gpt(guid) if crc32(&gpt.typed(entry, *guid)) == checksum)
        };
        gpt.whole() || cut_short(gpt) && between.iter().flatten().any(passes)
    };
    let same =
        primary.kind(entry) == backup.kind(entry) || cut_short(&primary) && cut_short(&backup);
    let alike = primary.typed(entry, guid) == backup.typed(entry, guid);
    if !(same && alike && sound(&primary) && sound(&backup)) {
        return Err("the two copies of the GPT differ".into());
    }
    // The backup first, unless it is the only copy that is whole: whenever the writing
    // stops, and it may stop time and again, one of the two copies is.
    let behind = |gpt: &Gpt| !(gpt.whole() && gpt.kind(entry) == guid);
    let mut copies: Vec<Gpt> = [backup, primary].into_iter().filter(behind).collect();
    copies.sort_by_key(Gpt::whole);
    let steps = copies.into_iter().map(|gpt| gpt.retype(entry, guid));
    Ok(Retype {
        old,
        new,
        steps: steps.collect(),
    })
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};

    use fswitch_ntfs_core::MemReader;

    use super::{PartitionType, Patch, crc32, partition_type, retype};

    const WINDOWS: &str = "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7";
    const LINUX: &str = "0FC63DAF-8483-4772-8E79-3D69D8477DE4";
    /// Where the second partition of a [`disk`] starts, in bytes.
    const SECOND: u64 = 4096 * 512;

    /// Has `sfdisk`, which shares no code with this, partition a new disk of 4 MiB with two
    /// partitions of `kind`, and returns where its image is.
    fn disk(name: &str, label: &str, kind: &str) -> PathBuf {
        let path = std::env::current_exe().unwrap().with_extension(name);
        std::fs::File::create(&path)
            .unwrap()
            .set_len(4 << 20)
            .unwrap();
        let script = format!(
            "label: {label}\nstart=2048, size=2048, type={kind}\nstart=4096, size=2048, type={kind}\n"
        );
        let mut sfdisk = Command::new("sfdisk");
        let sfdisk = sfdisk.arg("--quiet").arg(&path).stdin(Stdio::piped());
        let mut sfdisk = sfdisk.spawn().unwrap();
        sfdisk
            .stdin
            .take()
            .unwrap()
            .write_all(script.as_bytes())
            .unwrap();
        assert!(sfdisk.wait().unwrap().success());
        path
    }

    /// The type that `sfdisk` reads for the second partition, and what it has to say of the
    /// table besides, which is nothing if the table is sound: for a GPT, both of its copies
    /// and all four checksums.
    fn second_type(image: &[u8], path: &Path) -> (String, String) {
        std::fs::write(path, image).unwrap();
        let mut sfdisk = Command::new("sfdisk");
        let sfdisk = sfdisk.arg("--part-type").arg(path).arg("2");
        let sfdisk = sfdisk.output().unwrap();
        let said = |bytes| String::from_utf8(bytes).unwrap().trim().to_string();
        (said(sfdisk.stdout), said(sfdisk.stderr))
    }

    fn apply<'a>(image: &mut MemReader, patches: impl IntoIterator<Item = &'a Patch>) {
        for patch in patches {
            let at = patch.offset as usize;
            image.0[at..at + patch.bytes.len()].copy_from_slice(&patch.bytes);
        }
    }

    /// Hands `each` the disk `image` as every cut of the power while `steps` are written
    /// can leave it: within a step, any of its writes may have made it and any not, on top
    /// of the steps before it, which were durable.
    fn cuts(image: &MemReader, steps: &[Vec<Patch>], each: &mut dyn FnMut(MemReader)) {
        let mut durable = MemReader(image.0.clone());
        for step in steps {
            for made in 0..1 << step.len() {
                let mut cut = MemReader(durable.0.clone());
                let made = step
                    .iter()
                    .enumerate()
                    .filter(|(at, _)| made >> at & 1 != 0);
                apply(&mut cut, made.map(|(_, patch)| patch));
                each(cut);
            }
            apply(&mut durable, step);
        }
    }

    /// Retypes the second partition of the disk at `path` to Linux and back, and returns
    /// the two types as they are written out.
    fn there_and_back(path: &Path, to: &str) -> (String, String) {
        let original = std::fs::read(path).unwrap();
        let mut image = MemReader(original.clone());
        let change = retype(&image, 512, 2, SECOND, None, PartitionType::linux).unwrap();
        apply(&mut image, change.steps.iter().flatten());
        assert_eq!(second_type(&image.0, path), (to.to_string(), String::new()));
        // Nothing but the one type has changed, and asking for it again changes nothing.
        let again = retype(&image, 512, 2, SECOND, None, PartitionType::linux).unwrap();
        assert_eq!((again.old, &again.steps[..]), (change.new, &[][..]));
        let first = retype(&image, 512, 1, 2048 * 512, None, |kind| kind).unwrap();
        assert_eq!(first.old, change.old);

        let back = retype(&image, 512, 2, SECOND, None, |_| change.old).unwrap();
        apply(&mut image, back.steps.iter().flatten());
        assert!(image.0 == original, "the disk is not what it was");
        // An entry that starts elsewhere is not the partition that was meant.
        assert!(retype(&image, 512, 2, SECOND + 512, None, PartitionType::linux).is_err());
        std::fs::remove_file(path).unwrap();
        (change.old.to_string(), change.new.to_string())
    }

    #[test]
    fn gpt_partition_becomes_linux_and_windows_again_with_every_checksum_valid() {
        let path = disk("gpt", "gpt", WINDOWS);
        let types = there_and_back(&path, LINUX);
        assert_eq!(types, (WINDOWS.to_string(), LINUX.to_string()));
    }

    #[test]
    fn mbr_partition_becomes_linux_and_windows_again() {
        let path = disk("mbr", "dos", "7");
        let types = there_and_back(&path, "83");
        assert_eq!(types, ("0x07".to_string(), "0x83".to_string()));
    }

    #[test]
    fn gpt_with_a_damaged_copy_is_left_alone() {
        let path = disk("torn", "gpt", WINDOWS);
        let mut image = MemReader(std::fs::read(&path).unwrap());
        std::fs::remove_file(&path).unwrap();
        // The last sector is the backup header.
        let last = image.0.len() - 512;
        image.0[last + 60] ^= 1;
        let refused = retype(&image, 512, 2, SECOND, None, PartitionType::linux);
        assert!(refused.unwrap_err().contains("fails its checksum"));
        // Nor is a table one to write to whose primary copy names itself as its backup: it
        // passes for both, and is one copy all the same.
        image.0[512 + 32..512 + 40].copy_from_slice(&1u64.to_le_bytes());
        image.0[512 + 16..512 + 20].fill(0);
        let checksum = crc32(&image.0[512..512 + 92]);
        image.0[512 + 16..512 + 20].copy_from_slice(&checksum.to_le_bytes());
        let refused = retype(&image, 512, 2, SECOND, None, PartitionType::linux);
        assert_eq!(
            refused.unwrap_err(),
            "the GPT has no backup copy but itself"
        );
    }

    #[test]
    fn gpt_whose_copies_share_their_entries_is_left_alone() {
        let path = disk("shared", "gpt", WINDOWS);
        let mut image = MemReader(std::fs::read(&path).unwrap());
        std::fs::remove_file(&path).unwrap();
        // The backup header, which is the last sector, has its entries where the primary
        // one has them, and a checksum that says so. Both copies pass every checksum, and
        // agree. A write to the entries of the one is a write to those of the other, and
        // stopped before either header is written, it leaves neither copy whole.
        let last = image.0.len() - 512;
        image.0.copy_within(512 + 72..512 + 80, last + 72);
        image.0[last + 16..last + 20].fill(0);
        let checksum = crc32(&image.0[last..last + 92]);
        image.0[last + 16..last + 20].copy_from_slice(&checksum.to_le_bytes());
        let kind = partition_type(&image, 512, 2, SECOND).unwrap().unwrap();
        assert_eq!(kind.to_string(), WINDOWS);
        let refused = retype(&image, 512, 2, SECOND, None, PartitionType::linux);
        assert_eq!(
            refused.unwrap_err(),
            "the two copies of the GPT overlap on the disk"
        );
    }

    #[test]
    fn table_is_read_by_no_size_of_sector_that_no_disk_has() {
        let path = disk("sectors", "dos", "7");
        let image = MemReader(std::fs::read(&path).unwrap());
        std::fs::remove_file(&path).unwrap();
        assert!(partition_type(&image, 512, 2, SECOND).is_ok());
        // Fewer bytes than an MBR has, no power of two, or more than the disk.
        for sector_size in [0, 1, 256, 511, 768, 1 << 17, u64::MAX] {
            let why = format!("no disk has sectors of {sector_size} bytes");
            let read = partition_type(&image, sector_size, 2, SECOND);
            assert_eq!(read.unwrap_err(), why);
            let refused = retype(&image, sector_size, 2, SECOND, None, PartitionType::linux);
            assert_eq!(refused.unwrap_err(), why);
        }
    }

    #[test]
    fn gpt_retype_that_is_cut_short_leaves_a_copy_that_reads_and_settles_either_way() {
        let path = disk("split", "gpt", WINDOWS);
        let original = MemReader(std::fs::read(&path).unwrap());
        let change = retype(&original, 512, 2, SECOND, None, PartitionType::linux).unwrap();
        // The backup copy, which ends the disk, and only then the primary one.
        let half = original.0.len() as u64 / 2;
        let ends = |step: &Vec<Patch>| step.iter().all(|patch| patch.offset > half);
        assert_eq!(
            change.steps.iter().map(ends).collect::<Vec<_>>(),
            [true, false]
        );
        let mut retyped = MemReader(original.0.clone());
        apply(&mut retyped, change.steps.iter().flatten());
        let between = Some([change.old, change.new]);

        // One copy of the table is whole, and whoever reads it has a type from it.
        let reads = |cut: &MemReader| {
            let (kind, said) = second_type(&cut.0, &path);
            assert!([WINDOWS, LINUX].contains(&&kind[..]), "{kind}: {said}");
        };
        cuts(&original, &change.steps, &mut |cut| {
            reads(&cut);
            // A table that is not known to have been cut short is left alone if it was,
            // and one that is known to is settled: back, or on.
            let whole = [&original.0, &retyped.0].contains(&&cut.0);
            let strict = retype(&cut, 512, 2, SECOND, None, PartitionType::linux);
            assert_eq!(strict.is_ok(), whole, "{strict:?}");
            for (to, settled) in [(change.old, &original), (change.new, &retyped)] {
                let settle = |cut: &MemReader| {
                    let settle = retype(cut, 512, 2, SECOND, between, |_| to).unwrap();
                    let mut cut = MemReader(cut.0.clone());
                    apply(&mut cut, settle.steps.iter().flatten());
                    assert!(cut.0 == settled.0, "{settle:?}");
                    assert_eq!(second_type(&cut.0, &path).1, "");
                    settle.steps
                };
                // The power may fail again while the table is settled, and a copy still
                // reads then, and the table is settled all the same by the next attempt.
                cuts(&cut, &settle(&cut), &mut |again| {
                    reads(&again);
                    settle(&again);
                });
            }
        });
        // That takes the copy that is not whole to be the first that is written: here the
        // primary one, of which the type made it and the header did not. The backup copy
        // is the only one that reads until then, and a write to it that stopped would leave
        // none.
        let mut torn = MemReader(original.0.clone());
        apply(&mut torn, &change.steps[0]);
        apply(&mut torn, &change.steps[1][..1]);
        let back = retype(&torn, 512, 2, SECOND, between, |_| change.old).unwrap();
        assert_eq!(
            back.steps.iter().map(ends).collect::<Vec<_>>(),
            [false, true]
        );

        // Copies that differ by another type than the two are no change cut short.
        let efi = PartitionType::Gpt([0xEF; 16]);
        let other = retype(&original, 512, 2, SECOND, None, |_| efi).unwrap();
        let mut apart = MemReader(original.0.clone());
        apply(&mut apart, &other.steps[0]);
        let refused = retype(&apart, 512, 2, SECOND, between, PartitionType::linux);
        assert_eq!(refused.unwrap_err(), "the two copies of the GPT differ");
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn partitions_that_a_machine_needs_as_they_are_are_told_by_their_type() {
        let recovery = "DE94BBA4-06D1-4D40-A16A-BFD50179D6AC";
        let what = Some("a Windows recovery partition");
        for (label, kind, written, protected) in [
            ("gpt", recovery, recovery, what),
            ("dos", "27", "0x27", what),
            ("gpt", WINDOWS, WINDOWS, None),
            ("dos", "7", "0x07", None),
        ] {
            let path = disk("protected", label, kind);
            let image = MemReader(std::fs::read(&path).unwrap());
            std::fs::remove_file(&path).unwrap();
            let kind = partition_type(&image, 512, 2, SECOND).unwrap().unwrap();
            assert_eq!(
                (&kind.to_string()[..], kind.protected()),
                (written, protected)
            );
        }
    }
}
