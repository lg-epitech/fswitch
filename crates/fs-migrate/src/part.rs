//! The type that a partition table gives a partition, which says what to look for in it:
//! tools and installers take a partition marked as Windows data for one, whatever it holds.
//!
//! Nothing here writes. A change is worked out as the [`Patch`]es that make it, so that the
//! commit has no table left to read by the time it writes them.

use std::fmt;

use ntfs_core::BlockReader;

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
    pub old: PartitionType,
    pub new: PartitionType,
    /// What to write to the disk, in this order. Empty if `new` is `old`.
    pub patches: Vec<Patch>,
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

/// One of the two copies of a GPT, both of its checksums verified.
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
    /// Reads the copy whose header is in sector `lba`.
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
        let entries = read(disk, entries_at, len as usize)?;
        if crc32(&entries) != u32_at(&header, 88) {
            return Err(invalid("has partition entries that fail their checksum"));
        }
        Ok(Self {
            at,
            header,
            entries_at,
            entries,
            entry_size: entry_size as usize,
        })
    }

    /// Gives the entry at byte `entry` of the entries the type `guid`, and returns what to
    /// write for it: the type, and the header with both checksums brought up to date.
    fn retype(mut self, entry: usize, guid: [u8; 16]) -> [Patch; 2] {
        self.entries[entry..entry + 16].copy_from_slice(&guid);
        let entries = crc32(&self.entries);
        self.header[88..92].copy_from_slice(&entries.to_le_bytes());
        let header = crc32(&self.header);
        self.header[16..20].copy_from_slice(&header.to_le_bytes());
        let patch = |offset, bytes: &[u8]| Patch {
            offset,
            bytes: bytes.to_vec(),
        };
        [
            patch(self.entries_at + entry as u64, &guid),
            patch(self.at, &self.header),
        ]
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
pub fn retype(
    disk: &dyn BlockReader,
    sector_size: u64,
    index: u32,
    start: u64,
    to: impl FnOnce(PartitionType) -> PartitionType,
) -> Result<Retype, String> {
    let slot = index
        .checked_sub(1)
        .ok_or("partitions are counted from 1")? as usize;
    let elsewhere = || format!("partition {index} does not start at byte {start}");
    let first = read(disk, 0, sector_size as usize * 2)?;
    let (mbr, second) = first.split_at(sector_size as usize);
    if second.starts_with(GPT_SIGNATURE) {
        let primary = Gpt::read(disk, sector_size, 1)?;
        let backup = Gpt::read(disk, sector_size, u64_at(&primary.header, 32))?;
        if primary.entries != backup.entries {
            return Err("the two copies of the GPT differ".into());
        }
        let entry = slot * primary.entry_size;
        let Some(raw) = primary.entries.get(entry..entry + primary.entry_size) else {
            return Err(format!("the GPT has no partition {index}"));
        };
        if u64_at(raw, 32).checked_mul(sector_size) != Some(start) {
            return Err(elsewhere());
        }
        let old = PartitionType::Gpt(raw[..16].try_into().unwrap());
        let new = to(old);
        let PartitionType::Gpt(guid) = new else {
            return Err("a GPT takes a GUID for a type".into());
        };
        // The backup first: whenever the writing stops, one of the two copies is whole.
        let patches = [backup.retype(entry, guid), primary.retype(entry, guid)].concat();
        let patches = if new == old { Vec::new() } else { patches };
        return Ok(Retype { old, new, patches });
    }
    if mbr[510..512] != [0x55, 0xAA] {
        return Err("the disk has no partition table".into());
    }
    if slot >= 4 {
        return Err(format!(
            "partition {index} is a logical one, whose type is not in the MBR"
        ));
    }
    let entry = 446 + 16 * slot;
    if u64::from(u32_at(mbr, entry + 8)) * sector_size != start {
        return Err(elsewhere());
    }
    let old = PartitionType::Mbr(mbr[entry + 4]);
    let new = to(old);
    let PartitionType::Mbr(byte) = new else {
        return Err("an MBR takes a byte for a type".into());
    };
    let patch = Patch {
        offset: entry as u64 + 4,
        bytes: vec![byte],
    };
    let patches = if new == old { Vec::new() } else { vec![patch] };
    Ok(Retype { old, new, patches })
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::process::{Command, Stdio};

    use ntfs_core::MemReader;

    use super::{PartitionType, Retype, retype};

    /// Has `sfdisk`, which shares no code with this, partition a new disk of 4 MiB with two
    /// partitions of `kind`, and returns where its image is.
    fn disk(name: &str, label: &str, kind: &str) -> std::path::PathBuf {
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

    /// The type that `sfdisk` reads for the second partition, which it only does without a
    /// word if the table is sound: for a GPT, both of its copies and all four checksums.
    fn second_type(image: &[u8], path: &std::path::Path) -> String {
        std::fs::write(path, image).unwrap();
        let mut sfdisk = Command::new("sfdisk");
        let sfdisk = sfdisk.arg("--part-type").arg(path).arg("2");
        let sfdisk = sfdisk.output().unwrap();
        assert_eq!(String::from_utf8_lossy(&sfdisk.stderr), "");
        String::from_utf8(sfdisk.stdout).unwrap().trim().to_string()
    }

    fn apply(image: &mut MemReader, change: &Retype) {
        for patch in &change.patches {
            let at = patch.offset as usize;
            image.0[at..at + patch.bytes.len()].copy_from_slice(&patch.bytes);
        }
    }

    /// Retypes the second partition of the disk at `path` to Linux and back, and returns
    /// the two types as they are written out.
    fn there_and_back(path: &std::path::Path, to: &str) -> (String, String) {
        let original = std::fs::read(path).unwrap();
        let mut image = MemReader(original.clone());
        let start = 4096 * 512;
        let change = retype(&image, 512, 2, start, PartitionType::linux).unwrap();
        apply(&mut image, &change);
        assert_eq!(second_type(&image.0, path), to);
        // Nothing but the one type has changed, and asking for it again changes nothing.
        let again = retype(&image, 512, 2, start, PartitionType::linux).unwrap();
        assert_eq!((again.old, &again.patches[..]), (change.new, &[][..]));
        let first = retype(&image, 512, 1, 2048 * 512, |kind| kind).unwrap();
        assert_eq!(first.old, change.old);

        let back = retype(&image, 512, 2, start, |_| change.old).unwrap();
        apply(&mut image, &back);
        assert!(image.0 == original, "the disk is not what it was");
        // An entry that starts elsewhere is not the partition that was meant.
        assert!(retype(&image, 512, 2, start + 512, PartitionType::linux).is_err());
        std::fs::remove_file(path).unwrap();
        (change.old.to_string(), change.new.to_string())
    }

    #[test]
    fn gpt_partition_becomes_linux_and_windows_again_with_every_checksum_valid() {
        let windows = "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7";
        let linux = "0FC63DAF-8483-4772-8E79-3D69D8477DE4";
        let path = disk("gpt", "gpt", windows);
        let types = there_and_back(&path, linux);
        assert_eq!(types, (windows.to_string(), linux.to_string()));
    }

    #[test]
    fn mbr_partition_becomes_linux_and_windows_again() {
        let path = disk("mbr", "dos", "7");
        let types = there_and_back(&path, "83");
        assert_eq!(types, ("0x07".to_string(), "0x83".to_string()));
    }

    #[test]
    fn gpt_with_a_damaged_copy_is_left_alone() {
        let path = disk("torn", "gpt", "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7");
        let mut image = MemReader(std::fs::read(&path).unwrap());
        std::fs::remove_file(&path).unwrap();
        // The last sector is the backup header.
        let last = image.0.len() - 512;
        image.0[last + 60] ^= 1;
        let refused = retype(&image, 512, 2, 4096 * 512, PartitionType::linux);
        assert!(refused.unwrap_err().contains("fails its checksum"));
    }
}
