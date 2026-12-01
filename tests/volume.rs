//! End-to-end tests on real volumes: formatted by `mkntfs`, populated by `ntfscp`, then damaged
//! or extended with hand-built records for whatever those tools cannot produce.

use std::collections::BTreeSet;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};
use std::{fs, io};

use fswitch::ntfs_core::{
    AttrType, BlockReader, BootError, Content, Diagnostic, Error, File, FileReader, FixupError,
    Hibernation, IndexError, LogFileState, Lznt1Error, MemReader, NonResident, RecordError,
    ReparseKind, Run, Stream, VolumeInformation, VolumeModel, WslMetadata, read_directory,
    read_stream, read_stream_range,
};

const IMAGE_SIZE: u64 = 16 << 20;
const CLUSTER: usize = 4096;
const RECORD: usize = 1024;
const ROOT: u64 = 5;
/// Records 16 to 23 are reserved but unused on a fresh volume, leaving room for hand-built ones.
const SPARE: u64 = 16;
const LABEL: &str = "fswitch test";

/// Runs one of the ntfs-3g tools and returns its standard output.
fn tool(name: &str, args: &[&str]) -> String {
    let output = Command::new(name)
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("{name}: {e}"));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{name} {args:?} failed: {stderr}");
    String::from_utf8(output.stdout).unwrap()
}

fn scratch(name: &str) -> PathBuf {
    Path::new(env!("CARGO_TARGET_TMPDIR")).join(name)
}

fn mkntfs(name: &str, cluster: usize) -> PathBuf {
    let path = scratch(name);
    fs::File::create(&path)
        .unwrap()
        .set_len(IMAGE_SIZE)
        .unwrap();
    let (cluster, image) = (cluster.to_string(), path.to_str().unwrap());
    tool(
        "mkntfs",
        &[
            "-F", "-q", "-f", "-s", "512", "-p", "0", "-H", "0", "-S", "0", "-L", LABEL, "-c",
            &cluster, image,
        ],
    );
    path
}

/// Looks up numeric fields of `ntfsinfo -m`: ntfs-3g's independent reading of a volume.
fn ntfsinfo(image: &Path) -> impl Fn(&str) -> u64 {
    let report = tool("ntfsinfo", &["-m", image.to_str().unwrap()]);
    move |field| {
        let value = report
            .lines()
            .find_map(|line| line.trim().strip_prefix(field));
        let value = value.unwrap_or_else(|| panic!("ntfsinfo reports no {field:?}"));
        value
            .trim_start_matches(':')
            .split_whitespace()
            .next()
            .unwrap()
            .parse()
            .unwrap()
    }
}

/// A copy of a fresh 4 KiB-cluster volume, for tests that go on to modify it.
fn fresh() -> MemReader {
    static IMAGE: OnceLock<Vec<u8>> = OnceLock::new();
    let image = IMAGE.get_or_init(|| {
        let mut volume = MemReader(fs::read(mkntfs("fresh.img", CLUSTER)).unwrap());
        // Windows keeps the reserved records allocated in $MFT's bitmap, as must whoever puts
        // one to use; mkntfs leaves them free.
        let bitmap = stream_offset(&open(&volume), 0, AttrType::BITMAP, "");
        volume.0[bitmap + SPARE as usize / 8] = 0xFF;
        volume.0
    });
    MemReader(image.clone())
}

fn open(volume: &dyn BlockReader) -> VolumeModel {
    VolumeModel::open(volume).unwrap()
}

/// Bytes that are never zero, so that zeroes in a read can only come from the reader.
fn pattern(seed: u64, len: usize) -> Vec<u8> {
    (0..len as u64)
        .map(|i| ((seed + i).wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 56) as u8 | 1)
        .collect()
}

fn find<'a>(model: &'a VolumeModel, name: &str) -> &'a File {
    let named = |file: &&File| file.names.iter().any(|link| link.name == *name);
    model
        .files
        .iter()
        .find(named)
        .unwrap_or_else(|| panic!("no file named {name}"))
}

fn record_offset(model: &VolumeModel, record: u64) -> usize {
    (model.boot.mft_lcn * u64::from(model.boot.cluster_size)) as usize + record as usize * RECORD
}

/// Where on the volume the first cluster of a non-resident stream lives.
fn stream_offset(model: &VolumeModel, record: u64, ty: AttrType, name: &str) -> usize {
    let stream = model.file(record).unwrap().stream(ty, name).unwrap();
    let Content::NonResident(data) = &stream.content else {
        panic!("stream is resident")
    };
    (data.runs[0].lcn.unwrap() * u64::from(model.boot.cluster_size)) as usize
}

/// Where in the image the first attribute of type `ty` of the record at `record` starts.
fn attribute_offset(volume: &MemReader, record: usize, ty: u8) -> usize {
    let field = |at: usize| usize::from(u16::from_le_bytes([volume.0[at], volume.0[at + 1]]));
    let mut attribute = record + field(record + 20);
    while volume.0[attribute] != ty {
        attribute += field(attribute + 4);
    }
    attribute
}

/// A volume with an unreadable byte range, like a disk with bad sectors.
struct BadSectors {
    volume: MemReader,
    bad: Range<u64>,
}

impl BlockReader for BadSectors {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if offset < self.bad.end && self.bad.start < offset + buf.len() as u64 {
            return Err(io::Error::other("bad sector"));
        }
        self.volume.read_at(offset, buf)
    }

    fn len(&self) -> u64 {
        self.volume.len()
    }
}

// Builders for on-disk structures, written from the format documentation rather than by
// inverting the parser.

fn put<const N: usize>(buf: &mut [u8], at: usize, value: [u8; N]) {
    buf[at..at + N].copy_from_slice(&value);
}

fn utf16(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn file_ref(record: u64, sequence: u16) -> u64 {
    record | u64::from(sequence) << 48
}

/// Installs update sequence fixups in a record whose header already locates the array.
fn protect(record: &mut [u8]) {
    let array = usize::from(u16::from_le_bytes([record[4], record[5]]));
    put(record, array, [0xA5, 0x5A]);
    for end in (512..=record.len()).step_by(512) {
        record.copy_within(end - 2..end, array + 2 * (end / 512));
        record.copy_within(array..array + 2, end - 2);
    }
}

fn resident(ty: u32, value: &[u8]) -> Vec<u8> {
    let len = (0x18 + value.len()).next_multiple_of(8);
    let mut attribute = vec![0; len];
    put(&mut attribute, 0, ty.to_le_bytes());
    put(&mut attribute, 4, (len as u32).to_le_bytes());
    put(&mut attribute, 16, (value.len() as u32).to_le_bytes());
    put(&mut attribute, 20, 0x18u16.to_le_bytes());
    attribute[0x18..0x18 + value.len()].copy_from_slice(value);
    attribute
}

/// One extent of a non-resident attribute mapping `vcns` with the mapping pairs `pairs`.
/// `sizes` is allocated, data and initialized size, which only an attribute's first extent
/// carries.
fn non_resident(
    ty: u32,
    compressed: bool,
    vcns: Range<u64>,
    pairs: &[u8],
    sizes: [u64; 3],
) -> Vec<u8> {
    // Compressed attributes have a longer header ending in their on-disk size.
    let pairs_at = if compressed { 0x48 } else { 0x40 };
    let len = (pairs_at + pairs.len() + 1).next_multiple_of(8);
    let mut attribute = vec![0; len];
    put(&mut attribute, 0, ty.to_le_bytes());
    put(&mut attribute, 4, (len as u32).to_le_bytes());
    attribute[8] = 1;
    put(&mut attribute, 12, u16::from(compressed).to_le_bytes());
    put(&mut attribute, 16, vcns.start.to_le_bytes());
    put(&mut attribute, 24, (vcns.end - 1).to_le_bytes());
    put(&mut attribute, 32, (pairs_at as u16).to_le_bytes());
    attribute[34] = if compressed { 4 } else { 0 };
    for (at, size) in [40, 48, 56].into_iter().zip(sizes) {
        put(&mut attribute, at, size.to_le_bytes());
    }
    attribute[pairs_at..pairs_at + pairs.len()].copy_from_slice(pairs);
    attribute
}

fn standard_information() -> Vec<u8> {
    resident(0x10, &[0; 48])
}

fn file_name(parent: u64, name: &str) -> Vec<u8> {
    let mut value = vec![0; 0x42];
    put(&mut value, 0, parent.to_le_bytes());
    value[0x40] = name.encode_utf16().count() as u8;
    value[0x41] = 1; // Win32 namespace
    value.extend(utf16(name));
    resident(0x30, &value)
}

/// An `$ATTRIBUTE_LIST` entry for the unnamed attribute that record `holder` knows by the
/// identifier `instance`.
fn attribute_list_entry(ty: u32, lowest_vcn: u64, holder: u64, instance: u16) -> Vec<u8> {
    let mut entry = vec![0; 0x20];
    put(&mut entry, 0, ty.to_le_bytes());
    put(&mut entry, 4, 0x20u16.to_le_bytes());
    entry[7] = 0x1A;
    put(&mut entry, 8, lowest_vcn.to_le_bytes());
    put(&mut entry, 16, holder.to_le_bytes());
    put(&mut entry, 24, instance.to_le_bytes());
    entry
}

/// An in-use NTFS 3.1 file record with sequence number 1; `base` is zero for a base record.
/// Each attribute is identified by its position among `attributes`.
fn file_record(number: u64, base: u64, attributes: &[Vec<u8>]) -> Vec<u8> {
    let mut record = vec![0; RECORD];
    put(&mut record, 0, *b"FILE");
    put(&mut record, 4, 0x30u16.to_le_bytes());
    put(&mut record, 6, 3u16.to_le_bytes());
    put(&mut record, 16, 1u16.to_le_bytes());
    put(&mut record, 18, 1u16.to_le_bytes());
    put(&mut record, 20, 0x38u16.to_le_bytes());
    put(&mut record, 22, 1u16.to_le_bytes());
    put(&mut record, 28, (RECORD as u32).to_le_bytes());
    put(&mut record, 32, base.to_le_bytes());
    put(&mut record, 40, (attributes.len() as u16).to_le_bytes());
    put(&mut record, 44, (number as u32).to_le_bytes());
    let mut end = 0x38;
    for (instance, attribute) in attributes.iter().enumerate() {
        record[end..end + attribute.len()].copy_from_slice(attribute);
        put(&mut record, end + 14, (instance as u16).to_le_bytes());
        end += attribute.len();
    }
    put(&mut record, end, u32::MAX.to_le_bytes());
    put(&mut record, 24, (end as u32 + 8).to_le_bytes());
    protect(&mut record);
    record
}

/// A version 1.1 `$LogFile` restart page whose restart area holds the given LSN, in-use client
/// list and flags, and has room for the one client NTFS ever attaches.
fn restart_page(lsn: u64, client_in_use: u16, flags: u16) -> Vec<u8> {
    const NO_CLIENT: u16 = 0xFFFF;
    let mut page = vec![0; 4096];
    put(&mut page, 0, *b"RSTR");
    put(&mut page, 4, 0x1Eu16.to_le_bytes());
    put(&mut page, 6, 9u16.to_le_bytes());
    put(&mut page, 16, 4096u32.to_le_bytes());
    put(&mut page, 20, 4096u32.to_le_bytes());
    put(&mut page, 24, 0x30u16.to_le_bytes());
    put(&mut page, 26, 1u16.to_le_bytes());
    put(&mut page, 28, 1u16.to_le_bytes());
    put(&mut page, 0x30, lsn.to_le_bytes());
    put(&mut page, 0x38, 1u16.to_le_bytes());
    // The one client is on either the free list or the in-use list.
    let client_free = if client_in_use == NO_CLIENT {
        0
    } else {
        NO_CLIENT
    };
    put(&mut page, 0x3A, client_free.to_le_bytes());
    put(&mut page, 0x3C, client_in_use.to_le_bytes());
    put(&mut page, 0x3E, flags.to_le_bytes());
    // The 2 MiB journal of a fresh volume: a size of 22 bits, which leaves 67 - 22 to a
    // sequence number.
    put(&mut page, 0x40, 45u32.to_le_bytes());
    put(&mut page, 0x48, (2u64 << 20).to_le_bytes());
    put(&mut page, 0x44, (0x40u16 + 160).to_le_bytes());
    put(&mut page, 0x46, 0x40u16.to_le_bytes());
    protect(&mut page);
    page
}

fn write(volume: &mut MemReader, offset: usize, bytes: &[u8]) {
    volume.0[offset..offset + bytes.len()].copy_from_slice(bytes);
}

/// Replaces record 0, in `$MFT` and in `$MFTMirr` alike.
fn replace_mft_record(volume: &mut MemReader, model: &VolumeModel, record: &[u8]) {
    write(volume, record_offset(model, 0), record);
    write(volume, model.boot.mft_mirr_lcn as usize * CLUSTER, record);
}

/// `$MFT`'s bitmap as [`fresh`] leaves it, in a resident attribute.
fn mft_bitmap() -> Vec<u8> {
    resident(0xB0, &[0xFF, 0xFF, 0xFF, 0x07])
}

#[test]
fn parses_fresh_volumes() {
    for cluster in [4096, 8192] {
        let path = mkntfs(&format!("fresh-{cluster}.img"), cluster);
        let info = ntfsinfo(&path);
        let reader = FileReader::open(&path).unwrap();
        let model = open(&reader);
        // The backup boot sector, $MFTMirr and every record check out.
        assert!(model.diagnostics.is_empty(), "{:?}", model.diagnostics);

        let boot = model.boot;
        assert_eq!(boot.bytes_per_sector, 512);
        assert_eq!(u64::from(boot.cluster_size), info("Cluster Size"));
        assert_eq!(boot.cluster_size as usize, cluster);
        assert_eq!(
            boot.total_sectors,
            IMAGE_SIZE / 512 - 1,
            "the last sector is the backup"
        );
        assert_eq!(boot.mft_lcn, info("LCN of Data Attribute for FILE_MFT"));
        assert_eq!(
            boot.mft_mirr_lcn,
            info("LCN of Data Attribute for File_MFTMirr")
        );
        assert_eq!(u64::from(boot.mft_record_size), info("MFT Record Size"));
        assert_eq!(u64::from(boot.index_block_size), info("Index Block Size"));
        assert_ne!(boot.volume_serial, 0);

        let bitmap = model.bitmap.as_ref().unwrap();
        assert_eq!(bitmap.clusters(), info("Volume Size in Clusters"));
        assert_eq!(
            bitmap.clusters() - bitmap.allocated(),
            info("Free Clusters")
        );
        assert!(bitmap.is_allocated(0) && bitmap.is_allocated(boot.mft_lcn));
        let mut free = 0;
        for extent in bitmap.free_extents() {
            free += extent.end - extent.start;
            assert!(!bitmap.is_allocated(extent.start) && !bitmap.is_allocated(extent.end - 1));
            let maximal = |lcn| lcn >= bitmap.clusters() || bitmap.is_allocated(lcn);
            assert!(
                maximal(extent.start.wrapping_sub(1)) && maximal(extent.end),
                "{extent:?}"
            );
        }
        assert_eq!(free, info("Free Clusters"));

        assert_eq!(
            model.volume_info,
            Some(VolumeInformation {
                major: 3,
                minor: 1,
                flags: 0
            })
        );
        assert_eq!(
            model
                .volume_name
                .as_ref()
                .map(ToString::to_string)
                .as_deref(),
            Some(LABEL)
        );
        assert_eq!(model.logfile, Some(LogFileState::Empty));
        assert_eq!(model.hibernation, Hibernation::Inactive);

        // Sixteen system files plus $Extend's $Quota, $ObjId and $Reparse.
        assert_eq!(model.files.len(), 19);
        assert_eq!(find(&model, "$MFT").record, 0);
        let root = model.file(ROOT).unwrap();
        assert!(root.is_directory);
        let created = root.standard_info.unwrap().created / 10_000_000 - 11_644_473_600;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        assert!(
            (now - 3600..=now).contains(&created),
            "root created at {created}, now {now}"
        );

        let copy = MemReader(fs::read(&path).unwrap());
        let fingerprint = model.fingerprint(&reader).unwrap();
        assert_eq!(open(&copy).fingerprint(&copy).unwrap(), fingerprint);
    }
}

#[test]
fn reads_what_ntfs3g_wrote() {
    for cluster in [4096, 8192] {
        let path = mkntfs(&format!("populated-{cluster}.img"), cluster);
        let image = path.to_str().unwrap();
        let (big, small) = (pattern(1, 300_000), pattern(2, 120));
        let (big_source, small_source) = (
            scratch(&format!("big-{cluster}")),
            scratch(&format!("small-{cluster}")),
        );
        fs::write(&big_source, &big).unwrap();
        fs::write(&small_source, &small).unwrap();
        let (big_source, small_source) =
            (big_source.to_str().unwrap(), small_source.to_str().unwrap());
        tool("ntfscp", &["-q", image, big_source, "big.bin"]);
        tool("ntfscp", &["-q", image, small_source, "small.txt"]);
        tool(
            "ntfscp",
            &["-q", "-N", "tag", image, small_source, "big.bin"],
        );
        // Long names overflow the root's resident index into several index blocks.
        for i in 0..24 {
            let name = format!("{i:02}-{}", "long-name-".repeat(12));
            tool("ntfscp", &["-q", image, small_source, &name]);
        }

        let reader = FileReader::open(&path).unwrap();
        let model = open(&reader);
        assert!(model.diagnostics.is_empty(), "{:?}", model.diagnostics);
        let bitmap = model.bitmap.as_ref().unwrap();
        assert_eq!(
            bitmap.clusters() - bitmap.allocated(),
            ntfsinfo(&path)("Free Clusters")
        );

        let file = find(&model, "big.bin");
        assert_eq!(
            file.names[0].name.to_path_component().as_deref(),
            Ok("big.bin")
        );
        assert_eq!(file.names[0].parent.record, ROOT);
        assert_eq!(file.links().count(), 1);
        let data = file.stream(AttrType::DATA, "").unwrap();
        assert!(matches!(data.content, Content::NonResident(_)));
        assert_eq!(read_stream(&reader, &model.boot, data).unwrap(), big);
        let mut window = [0; 10_000];
        let read = read_stream_range(&reader, &model.boot, data, 295_000, &mut window).unwrap();
        assert_eq!(
            window[..read],
            big[295_000..],
            "a read past the end is cut short"
        );
        let tag = file.stream(AttrType::DATA, "tag").unwrap();
        assert_eq!(read_stream(&reader, &model.boot, tag).unwrap(), small);

        let data = find(&model, "small.txt")
            .stream(AttrType::DATA, "")
            .unwrap();
        assert!(matches!(data.content, Content::Resident(_)));
        assert_eq!(read_stream(&reader, &model.boot, data).unwrap(), small);

        // The root index must list exactly the names whose $FILE_NAME points at the root.
        let root = model.file(ROOT).unwrap();
        assert!(root.stream(AttrType::INDEX_ALLOCATION, "$I30").is_some());
        let mut diagnostics = Vec::new();
        let entries = read_directory(&reader, &model.boot, root, &mut diagnostics);
        assert!(diagnostics.is_empty(), "{diagnostics:?}");
        let indexed = entries
            .iter()
            .map(|entry| (entry.file.record, entry.name.name.clone()));
        let indexed: BTreeSet<_> = indexed.collect();
        let children = model.files.iter().flat_map(|file| {
            let links = file.names.iter().filter(|link| link.parent.record == ROOT);
            links.map(|link| (file.record, link.name.clone()))
        });
        assert_eq!(indexed, children.collect());
        assert_eq!(indexed.len(), entries.len(), "no name is indexed twice");

        // Tear the first index block: it alone is lost, and reported.
        let mut copy = MemReader(fs::read(&path).unwrap());
        let block = stream_offset(&model, ROOT, AttrType::INDEX_ALLOCATION, "$I30");
        copy.0[block + 510] ^= 0xFF;
        let survivors = read_directory(&copy, &model.boot, root, &mut diagnostics);
        assert!(
            matches!(
                diagnostics[..],
                [Diagnostic::DamagedIndex {
                    directory: ROOT,
                    block: Some(0),
                    error: IndexError::Fixup(FixupError::Mismatch { sector: 0, .. })
                }]
            ),
            "{diagnostics:?}"
        );
        assert!(!survivors.is_empty() && survivors.len() < entries.len());
        assert!(survivors.iter().all(|entry| entries.contains(entry)));

        // A forged allocation size neither exhausts memory nor costs the blocks that exist.
        let mut forged = root.clone();
        let is_allocation = |stream: &&mut Stream| stream.ty == AttrType::INDEX_ALLOCATION;
        let allocation = forged.streams.iter_mut().find(is_allocation).unwrap();
        let Content::NonResident(mapping) = &mut allocation.content else {
            panic!("resident")
        };
        mapping.data_size = 1 << 60;
        diagnostics.clear();
        assert_eq!(
            read_directory(&reader, &model.boot, &forged, &mut diagnostics),
            entries
        );
        assert!(
            matches!(
                diagnostics[..],
                [Diagnostic::DamagedIndex {
                    block: Some(_),
                    error: IndexError::Truncated,
                    ..
                }]
            ),
            "{diagnostics:?}"
        );

        // A bitmap with no valid data reads as zeroes, which must not pass for a directory
        // whose blocks are all unused.
        let mut forged = root.clone();
        let is_bitmap = |stream: &&mut Stream| stream.ty == AttrType::BITMAP;
        forged.streams.iter_mut().find(is_bitmap).unwrap().content =
            Content::NonResident(NonResident {
                runs: vec![Run {
                    vcn: 0,
                    lcn: Some(0),
                    clusters: 1,
                }],
                allocated_size: cluster as u64,
                data_size: 8,
                initialized_size: 0,
                compression_unit: 0,
            });
        diagnostics.clear();
        let listed = read_directory(&reader, &model.boot, &forged, &mut diagnostics);
        assert!(
            matches!(
                diagnostics[..],
                [Diagnostic::DamagedIndex {
                    directory: ROOT,
                    block: None,
                    error: IndexError::Unstored
                }]
            ),
            "{diagnostics:?}"
        );
        assert!(listed.len() < entries.len());
    }
}

#[test]
fn rejects_foreign_and_invalid_boot_sectors() {
    let boot_error = |patch: &dyn Fn(&mut Vec<u8>)| {
        let mut volume = fresh();
        patch(&mut volume.0);
        match VolumeModel::open(&volume) {
            Err(Error::Boot(error)) => error,
            other => panic!("expected a boot error, got {other:?}"),
        }
    };
    assert_eq!(
        boot_error(&|image| put(image, 3, *b"-FVE-FS-")),
        BootError::BitLocker
    );
    assert_eq!(
        boot_error(&|image| put(image, 3, *b"EXFAT   ")),
        BootError::NotNtfs
    );
    assert_eq!(
        boot_error(&|image| image[0x0D] = 3),
        BootError::Invalid {
            field: "sectors per cluster",
            value: 3
        }
    );
    // An MFT that starts past the end of the volume.
    assert_eq!(
        boot_error(&|image| put(image, 0x30, 4095u64.to_le_bytes())),
        BootError::Invalid {
            field: "$MFT cluster",
            value: 4095
        }
    );
    assert_eq!(
        boot_error(&|image| image[0x40] = 0),
        BootError::Invalid {
            field: "MFT record size",
            value: 0
        }
    );
    // A forged size, from which a cluster bitmap of gigabytes would follow.
    let forged = 1u64 << 40;
    assert_eq!(
        boot_error(&|image| put(image, 0x28, forged.to_le_bytes())),
        BootError::BeyondDevice {
            volume: forged * 512,
            device: IMAGE_SIZE
        }
    );
}

#[test]
fn reports_backup_boot_sector_divergence() {
    let mut volume = fresh();
    let backup = volume.0.len() - 512;
    volume.0[backup + 0x48] ^= 1;
    assert!(matches!(
        open(&volume).diagnostics[..],
        [Diagnostic::BackupBootMismatch]
    ));

    // A device too short to hold the backup at all.
    volume.0.truncate(backup);
    let diagnostics = open(&volume).diagnostics;
    assert!(
        matches!(diagnostics[..], [Diagnostic::BackupBootMissing { offset }] if offset == backup as u64),
        "{diagnostics:?}"
    );
}

#[test]
fn reports_torn_record_and_keeps_scanning() {
    let mut volume = fresh();
    let model = open(&volume);
    let upcase = find(&model, "$UpCase").record;
    // The first sector of the record no longer ends with its update sequence number.
    volume.0[record_offset(&model, upcase) + 510] ^= 0xFF;

    let damaged = open(&volume);
    assert!(
        matches!(
            damaged.diagnostics[..],
            [Diagnostic::DamagedRecord {
                record,
                error: RecordError::Fixup(FixupError::Mismatch { sector: 0, .. })
            }] if record == upcase
        ),
        "{:?}",
        damaged.diagnostics
    );
    assert!(damaged.file(upcase).is_none());
    assert_eq!(
        damaged.files.len(),
        model.files.len() - 1,
        "every other record survives"
    );
    assert!(damaged.file(upcase + 1).is_some());
    assert_eq!(
        damaged.hibernation,
        Hibernation::Unknown,
        "the record may have been hiberfil.sys"
    );
}

#[test]
fn reports_allocated_slot_that_holds_no_record() {
    let model = open(&fresh());
    let upcase = find(&model, "$UpCase").record;
    let slot = record_offset(&model, upcase);
    // Marked free in its own header, or wiped altogether, while $MFT's bitmap still counts it.
    let vacate: [fn(&mut [u8]); 2] = [|record| record[22] = 0, |record| record.fill(0)];
    for vacate in vacate {
        let mut volume = fresh();
        vacate(&mut volume.0[slot..slot + RECORD]);
        let damaged = open(&volume);
        assert!(
            matches!(damaged.diagnostics[..], [Diagnostic::MissingRecord { record }] if record == upcase),
            "{:?}",
            damaged.diagnostics
        );
        assert!(damaged.file(upcase).is_none());
        assert_eq!(damaged.hibernation, Hibernation::Unknown);
    }
}

#[test]
fn distrusts_bitmap_that_is_not_stored_in_full() {
    const BITMAP: u64 = 6;
    let model = open(&fresh());
    let data = attribute_offset(&fresh(), record_offset(&model, BITMAP), 0x80);
    let pairs = data + usize::from(fresh().0[data + 32]);
    let patches: [&dyn Fn(&mut MemReader); 2] = [
        // Valid data ends one byte short of the last cluster's bit, which would read as zero.
        &|volume| {
            put(
                &mut volume.0,
                data + 56,
                (4095u64.div_ceil(8) - 1).to_le_bytes(),
            )
        },
        // The only run turned into a hole, which reads as nothing but free clusters.
        &|volume| put(&mut volume.0, pairs, [0x01, 0x01, 0x00]),
    ];
    for patch in patches {
        let mut volume = fresh();
        patch(&mut volume);
        let model = open(&volume);
        assert!(model.bitmap.is_none());
        assert!(
            matches!(
                model.diagnostics[..],
                [Diagnostic::MalformedAttribute {
                    record: BITMAP,
                    ty: AttrType::DATA
                }]
            ),
            "{:?}",
            model.diagnostics
        );
    }
}

#[test]
fn scans_no_further_than_the_mft_is_mapped() {
    let mut volume = fresh();
    let model = open(&volume);
    // Sizes forged far beyond the seven clusters that the runs map, in $MFT and $MFTMirr alike.
    for record in [
        record_offset(&model, 0),
        model.boot.mft_mirr_lcn as usize * CLUSTER,
    ] {
        let data = attribute_offset(&volume, record, 0x80);
        for size in [40, 48, 56] {
            put(&mut volume.0, data + size, (8u64 << 20).to_le_bytes());
        }
    }

    // One report each for the scan and the stream, not one per record that is not there.
    let forged = open(&volume);
    assert!(
        matches!(
            forged.diagnostics[..],
            [
                Diagnostic::TruncatedMft { records: 28 },
                Diagnostic::InconsistentSizes {
                    record: 0,
                    ty: AttrType::DATA
                }
            ]
        ),
        "{:?}",
        forged.diagnostics
    );
    assert_eq!(forged.files.len(), model.files.len());
}

#[test]
fn survives_unreadable_mft_sector() {
    let volume = fresh();
    let model = open(&volume);
    // The second sector of record 12, a reserved record outside the $MFTMirr range.
    let bad = record_offset(&model, 12) as u64 + 512;
    let volume = BadSectors {
        volume,
        bad: bad..bad + 512,
    };

    let damaged = open(&volume);
    assert!(
        matches!(
            damaged.diagnostics[..],
            [Diagnostic::UnreadableRecord {
                record: 12,
                error: Error::Io { .. }
            }]
        ),
        "{:?}",
        damaged.diagnostics
    );
    assert_eq!(
        damaged.files.len(),
        model.files.len() - 1,
        "only the unreadable record is lost"
    );
    assert!(damaged.file(11).is_some() && damaged.file(13).is_some());
}

#[test]
fn reports_dirty_flag_and_mirror_divergence() {
    let mut volume = fresh();
    let model = open(&volume);
    let clean = model.fingerprint(&volume).unwrap();

    let record = record_offset(&model, 3);
    let attribute = attribute_offset(&volume, record, 0x70);
    let flags = attribute + usize::from(volume.0[attribute + 20]) + 10 - record;
    volume.0[record + flags] |= 0x01;

    let dirty = open(&volume);
    let info = dirty.volume_info.unwrap();
    assert_eq!(
        info.flags & VolumeInformation::DIRTY,
        VolumeInformation::DIRTY
    );
    // $MFTMirr still holds the old record 3.
    assert!(
        matches!(
            dirty.diagnostics[..],
            [Diagnostic::MftMirrorMismatch { record: 3 }]
        ),
        "{:?}",
        dirty.diagnostics
    );
    assert_ne!(dirty.fingerprint(&volume).unwrap(), clean);

    // A writer that updates both copies leaves a consistent, still dirty, volume.
    let mirror = (model.boot.mft_mirr_lcn as usize) * CLUSTER + 3 * RECORD;
    volume.0[mirror + flags] |= 0x01;
    let dirty = open(&volume);
    assert!(dirty.diagnostics.is_empty(), "{:?}", dirty.diagnostics);
    assert_eq!(dirty.volume_info.unwrap().flags, VolumeInformation::DIRTY);
}

#[test]
fn fingerprint_covers_metadata_but_not_file_data() {
    let volume = fresh();
    let model = open(&volume);
    let clean = model.fingerprint(&volume).unwrap();
    let after_flipping = |offset: usize| {
        let mut changed = fresh();
        changed.0[offset] ^= 0x80;
        // Fingerprint with the model taken before the change, as a commit re-check would.
        model.fingerprint(&changed).unwrap()
    };

    let boot_code = 0x100;
    let spare_record = record_offset(&model, SPARE) + 100;
    let bitmap = stream_offset(&model, 6, AttrType::DATA, "");
    let restart_area = stream_offset(&model, 2, AttrType::DATA, "") + 4096 + 8;
    for metadata in [boot_code, spare_record, bitmap, restart_area] {
        assert_ne!(
            after_flipping(metadata),
            clean,
            "change at byte {metadata} went unnoticed"
        );
    }

    let free = model
        .bitmap
        .as_ref()
        .unwrap()
        .free_extents()
        .last()
        .unwrap();
    assert_eq!(after_flipping(free.start as usize * CLUSTER), clean);
    // Nor does the journal body count, only where its restart pages may lie: within twice the
    // largest page size, as this journal is erased and states none.
    assert_eq!(after_flipping(restart_area + (128 << 10)), clean);
}

#[test]
fn classifies_logfile_restart_pages() {
    const NO_CLIENT: u16 = 0xFFFF;
    const VOLUME_IS_CLEAN: u16 = 0x0002;
    let mut volume = fresh();
    let logfile = stream_offset(&open(&volume), 2, AttrType::DATA, "");
    let state = |volume: &MemReader| open(volume).logfile;

    // The newer restart page has a client attached and no clean flag: unreplayed transactions.
    write(&mut volume, logfile, &restart_page(10, NO_CLIENT, 0));
    write(&mut volume, logfile + 4096, &restart_page(20, 0, 0));
    assert_eq!(state(&volume), Some(LogFileState::Dirty));

    // Nothing behind the two pages is read, so a sector that fails further into the journal
    // has no say in their state. It does in whether an erased journal is erased all the way.
    let bad = logfile as u64 + (64 << 10);
    let failing = |volume: MemReader| {
        let bad = bad..bad + 512;
        open(&BadSectors { volume, bad }).logfile
    };
    assert_eq!(
        failing(MemReader(volume.0.clone())),
        Some(LogFileState::Dirty)
    );
    assert_eq!(failing(fresh()), None);
    // A first page that is neither a restart page nor erased settles it without reading on.
    let mut garbled = fresh();
    garbled.0[logfile] = 0;
    assert_eq!(failing(garbled), Some(LogFileState::Corrupt));

    // Tearing that page does not make the older, clean one authoritative: what the newer one
    // recorded is lost, and nothing here replays the journal to find out.
    volume.0[logfile + 4096 + 1022] ^= 0xFF;
    assert_eq!(state(&volume), Some(LogFileState::Corrupt));

    volume.0[logfile + 510] ^= 0xFF;
    assert_eq!(state(&volume), Some(LogFileState::Corrupt));

    // A client that is still attached but flagged the volume clean on its way out.
    write(&mut volume, logfile, &restart_page(30, 0, VOLUME_IS_CLEAN));
    write(&mut volume, logfile + 4096, &restart_page(20, 0, 0));
    assert_eq!(state(&volume), Some(LogFileState::Clean));

    // Neither of two pages with the same LSN outranks the other, so the dirty one counts.
    write(&mut volume, logfile + 4096, &restart_page(30, 0, 0));
    assert_eq!(state(&volume), Some(LogFileState::Dirty));

    // A restart page of a version whose layout is unknown says nothing reliable.
    let mut future = restart_page(40, NO_CLIENT, 0);
    put(&mut future, 28, 3u16.to_le_bytes());
    write(&mut volume, logfile + 4096, &future);
    assert_eq!(state(&volume), Some(LogFileState::Corrupt));

    // Nor does one whose sequence number bits contradict the size of the journal.
    let mut inconsistent = restart_page(40, NO_CLIENT, 0);
    write(&mut volume, logfile + 4096, &inconsistent);
    assert_eq!(state(&volume), Some(LogFileState::Clean));
    put(&mut inconsistent, 0x40, 44u32.to_le_bytes());
    write(&mut volume, logfile + 4096, &inconsistent);
    assert_eq!(state(&volume), Some(LogFileState::Corrupt));

    // Erased where pages of the default size lie, but not empty: 8192 is where a journal with
    // 8 KiB pages keeps its second restart page, and this one outlived the first.
    volume.0[logfile..logfile + 8192].fill(0xFF);
    write(&mut volume, logfile + 8192, &restart_page(50, 0, 0));
    assert_eq!(state(&volume), Some(LogFileState::Corrupt));
}

#[test]
fn detects_hibernation() {
    let model = open(&fresh());
    let with_file = |parent: u64, name: &str, header: &[u8]| {
        let mut volume = fresh();
        let attributes = [
            standard_information(),
            file_name(parent, name),
            resident(0x80, header),
        ];
        write(
            &mut volume,
            record_offset(&model, SPARE),
            &file_record(SPARE, 0, &attributes),
        );
        open(&volume)
    };
    let hibernation = |parent: u64, name: &str, header: &[u8]| {
        let model = with_file(parent, name, header);
        assert!(model.diagnostics.is_empty(), "{:?}", model.diagnostics);
        model.hibernation
    };
    let root = file_ref(ROOT, 5);
    assert_eq!(
        hibernation(root, "hiberfil.sys", b"HIBR\0\0\0\0"),
        Hibernation::Hibernated
    );
    assert_eq!(
        hibernation(root, "Hiberfil.sys", b"hibr\0\0\0\0"),
        Hibernation::Hibernated
    );
    assert_eq!(
        hibernation(root, "hiberfil.sys", b"WAKE\0\0\0\0"),
        Hibernation::Resuming
    );
    // Windows zeroes the header once it has resumed.
    assert_eq!(
        hibernation(root, "hiberfil.sys", &[0; 8]),
        Hibernation::Inactive
    );
    // Only the one in the root directory is Windows' own.
    let extend = file_ref(11, 11);
    assert_eq!(
        hibernation(extend, "hiberfil.sys", b"HIBR\0\0\0\0"),
        Hibernation::Inactive
    );

    // A header cut short of its signature proves nothing either way.
    let short = with_file(root, "hiberfil.sys", b"HIB");
    assert_eq!(short.hibernation, Hibernation::Unknown);
    assert!(
        matches!(
            short.diagnostics[..],
            [Diagnostic::MalformedAttribute {
                record: SPARE,
                ty: AttrType::DATA
            }]
        ),
        "{:?}",
        short.diagnostics
    );
}

/// Builds a file whose `$DATA` is fragmented across a base and an extension record:
///
/// | VCN  | LCN  | held by   | notes                                   |
/// |------|------|-----------|-----------------------------------------|
/// | 0–1  | 3000 | base      |                                         |
/// | 2–4  | 2700 | base      | two-byte negative delta                 |
/// | 5–6  | hole | base      |                                         |
/// | 7–8  | 3500 | extension | valid data ends 10 bytes into VCN 7     |
/// | 9    | 3499 | extension | one-byte negative delta, 100 bytes used |
///
/// Returns the volume and the contents a correct reader must produce.
fn fragmented_volume(resident_list: bool) -> (MemReader, Vec<u8>) {
    let mut volume = fresh();
    let model = open(&volume);
    let bitmap = model.bitmap.as_ref().unwrap();
    let mut expected = Vec::new();
    for (lcn, clusters, valid) in [
        (3000, 2, 2 * CLUSTER),
        (2700, 3, 3 * CLUSTER),
        (0, 2, 0),
        (3500, 2, 10),
        (3499, 1, 0),
    ] {
        let stored = pattern(lcn, clusters * CLUSTER);
        if lcn != 0 {
            assert!((lcn..lcn + clusters as u64).all(|lcn| !bitmap.is_allocated(lcn)));
            write(&mut volume, lcn as usize * CLUSTER, &stored);
        }
        expected.extend(&stored[..valid]);
        expected.resize(expected.len() + stored.len() - valid, 0);
    }
    let sizes = [10 * CLUSTER, 9 * CLUSTER + 100, 7 * CLUSTER + 10].map(|size| size as u64);
    expected.truncate(sizes[1] as usize);

    let (base, extension) = (file_ref(SPARE, 1), file_ref(SPARE + 1, 1));
    // Each entry names its attribute by position in the record built below.
    let list = [
        attribute_list_entry(0x10, 0, base, 0),
        attribute_list_entry(0x30, 0, base, 2),
        attribute_list_entry(0x80, 0, base, 3),
        attribute_list_entry(0x80, 7, extension, 0),
    ]
    .concat();
    let list = if resident_list {
        resident(0x20, &list)
    } else {
        write(&mut volume, 3600 * CLUSTER, &list);
        let size = list.len() as u64;
        non_resident(
            0x20,
            false,
            0..1,
            &[0x21, 0x01, 0x10, 0x0E],
            [CLUSTER as u64, size, size],
        )
    };
    let head = [0x21, 0x02, 0xB8, 0x0B, 0x21, 0x03, 0xD4, 0xFE, 0x01, 0x02];
    let tail = [0x21, 0x02, 0xAC, 0x0D, 0x11, 0x01, 0xFF];
    let attributes = [
        standard_information(),
        list,
        file_name(file_ref(ROOT, 5), "fragmented"),
        non_resident(0x80, false, 0..7, &head, sizes),
    ];
    write(
        &mut volume,
        record_offset(&model, SPARE),
        &file_record(SPARE, 0, &attributes),
    );
    let attributes = [non_resident(0x80, false, 7..10, &tail, [0; 3])];
    write(
        &mut volume,
        record_offset(&model, SPARE + 1),
        &file_record(SPARE + 1, base, &attributes),
    );
    (volume, expected)
}

#[test]
fn bootstraps_fragmented_mft_through_its_attribute_list() {
    for resident_list in [true, false] {
        let mut volume = fresh();
        let model = open(&volume);
        let mft = record_offset(&model, 0);
        assert_eq!(model.boot.mft_lcn, 4);

        // Move the last two of the MFT's seven clusters, home of $Quota, $ObjId and $Reparse,
        // and describe them in an extension record held in the part that stays put.
        let tail = volume.0[mft + 5 * CLUSTER..mft + 7 * CLUSTER].to_vec();
        write(&mut volume, 3000 * CLUSTER, &tail);
        volume.0[mft + 5 * CLUSTER..mft + 7 * CLUSTER].fill(0);

        let (base, extension) = (file_ref(0, 1), file_ref(SPARE, 1));
        let list = [
            attribute_list_entry(0x10, 0, base, 0),
            attribute_list_entry(0x30, 0, base, 2),
            attribute_list_entry(0x80, 0, base, 3),
            attribute_list_entry(0x80, 5, extension, 0),
            attribute_list_entry(0xB0, 0, base, 4),
        ]
        .concat();
        let list = if resident_list {
            resident(0x20, &list)
        } else {
            write(&mut volume, 3600 * CLUSTER, &list);
            let size = list.len() as u64;
            non_resident(
                0x20,
                false,
                0..1,
                &[0x21, 0x01, 0x10, 0x0E],
                [CLUSTER as u64, size, size],
            )
        };
        let attributes = [
            standard_information(),
            list,
            file_name(file_ref(ROOT, 5), "$MFT"),
            non_resident(
                0x80,
                false,
                0..5,
                &[0x11, 0x05, 0x04],
                [28_672, 27_648, 27_648],
            ),
            mft_bitmap(),
        ];
        replace_mft_record(&mut volume, &model, &file_record(0, 0, &attributes));
        let attributes = [non_resident(
            0x80,
            false,
            5..7,
            &[0x21, 0x02, 0xB8, 0x0B],
            [0; 3],
        )];
        write(
            &mut volume,
            mft + SPARE as usize * RECORD,
            &file_record(SPARE, base, &attributes),
        );

        let fragmented = open(&volume);
        assert!(
            fragmented.diagnostics.is_empty(),
            "{:?}",
            fragmented.diagnostics
        );
        let data = fragmented
            .file(0)
            .unwrap()
            .stream(AttrType::DATA, "")
            .unwrap();
        let Content::NonResident(mapping) = &data.content else {
            panic!("resident")
        };
        let run = |vcn, lcn, clusters| Run {
            vcn,
            lcn: Some(lcn),
            clusters,
        };
        assert_eq!(mapping.runs, [run(0, 4, 5), run(5, 3000, 2)]);
        // Records 24 to 26 are only reachable through the second run.
        let names = |model: &VolumeModel| -> Vec<_> {
            let links = model.files.iter().flat_map(|file| &file.names);
            links.map(|link| link.name.clone()).collect()
        };
        assert_eq!(names(&fragmented), names(&model));
        // The fingerprint follows the runlist too: it sees a change in the relocated part.
        let before = fragmented.fingerprint(&volume).unwrap();
        volume.0[3001 * CLUSTER] ^= 1;
        assert_ne!(fragmented.fingerprint(&volume).unwrap(), before);
    }
}

#[test]
fn stitches_fragmented_stream_across_extension_records() {
    for resident_list in [true, false] {
        let (volume, expected) = fragmented_volume(resident_list);
        let model = open(&volume);
        assert!(model.diagnostics.is_empty(), "{:?}", model.diagnostics);
        let file = find(&model, "fragmented");
        assert_eq!(file.record, SPARE);
        assert!(
            model.file(SPARE + 1).is_none(),
            "an extension record is not a file"
        );

        let data = file.stream(AttrType::DATA, "").unwrap();
        let Content::NonResident(mapping) = &data.content else {
            panic!("resident")
        };
        let run = |vcn, lcn, clusters| Run { vcn, lcn, clusters };
        assert_eq!(
            mapping.runs,
            [
                run(0, Some(3000), 2),
                run(2, Some(2700), 3),
                run(5, None, 2),
                run(7, Some(3500), 2),
                run(9, Some(3499), 1)
            ]
        );
        assert_eq!(
            (mapping.data_size, mapping.initialized_size),
            (36_964, 28_682)
        );

        // Holes and everything past the valid data length are zero, whatever the clusters hold.
        assert_eq!(read_stream(&volume, &model.boot, data).unwrap(), expected);
        // From inside the second run, across the hole and the valid data length, to the end.
        let mut window = vec![0xAA; 30_000];
        let read = read_stream_range(&volume, &model.boot, data, 10_000, &mut window).unwrap();
        assert_eq!(window[..read], expected[10_000..]);
    }
}

#[test]
fn never_substitutes_zeroes_for_unreadable_data() {
    let (volume, _) = fragmented_volume(true);
    // One bad sector in the middle of the second run.
    let bad = 2701 * CLUSTER as u64;
    let volume = BadSectors {
        volume,
        bad: bad..bad + 512,
    };
    // Metadata-only work never touches file data, so the volume still opens cleanly.
    let model = open(&volume);
    assert!(model.diagnostics.is_empty(), "{:?}", model.diagnostics);
    let data = find(&model, "fragmented")
        .stream(AttrType::DATA, "")
        .unwrap();

    let failed = read_stream(&volume, &model.boot, data);
    let run = 2700 * CLUSTER as u64;
    assert!(
        matches!(failed, Err(Error::Io { offset, .. }) if offset == run),
        "{failed:?}"
    );
    // What lies before the bad sector is still readable.
    let mut first_run = vec![0; 2 * CLUSTER];
    read_stream_range(&volume, &model.boot, data, 0, &mut first_run).unwrap();
    assert_eq!(first_run, pattern(3000, 2 * CLUSTER));
}

#[test]
fn reports_broken_extension_links() {
    let (mut volume, _) = fragmented_volume(true);
    let model = open(&volume);
    let in_use = |record| record_offset(&model, record) + 22;

    const DATA: AttrType = AttrType::DATA;
    // Whichever way the tail goes missing, the sizes are left promising more than is mapped.
    let cut_short = Diagnostic::InconsistentSizes {
        record: SPARE,
        ty: DATA,
    };
    let unmatched = |entry: &Diagnostic| {
        matches!(entry, Diagnostic::UnmatchedListEntry { record: SPARE, ty: DATA, vcn: 7, holder }
            if *holder == SPARE + 1)
    };

    // Free the extension record: the stream is cut short rather than padded with zeroes.
    volume.0[in_use(SPARE + 1)] = 0;
    let broken = open(&volume);
    assert!(
        matches!(&broken.diagnostics[..], [entry, sizes]
            if unmatched(entry) && matches!(sizes, Diagnostic::InconsistentSizes { .. })),
        "{:?} instead of an unmatched entry and {cut_short}",
        broken.diagnostics
    );
    let data = find(&broken, "fragmented").stream(DATA, "").unwrap();
    let cut = read_stream(&volume, &broken.boot, data);
    assert!(matches!(cut, Err(Error::Unmapped { vcn: 7 })), "{cut:?}");

    // Put it back, but mapping VCNs 8 to 10 where the list expects an extent from VCN 7: no
    // attribute is taken from an extension record unless the list names it exactly.
    volume.0[in_use(SPARE + 1)] = 1;
    let extent = record_offset(&model, SPARE + 1) + 0x38;
    volume.0[extent + 16] = 8;
    volume.0[extent + 24] = 10;
    let unlisted = open(&volume).diagnostics;
    assert!(
        matches!(&unlisted[..], [entry, Diagnostic::InconsistentSizes { .. }, Diagnostic::OrphanExtension { record, base: SPARE }]
            if unmatched(entry) && *record == SPARE + 1),
        "{unlisted:?}"
    );

    // Have the list agree with the extension, and they both disagree with the base, which
    // stops at VCN 6.
    let entry = attribute_offset(&volume, record_offset(&model, SPARE), 0x20) + 0x18 + 3 * 0x20;
    volume.0[entry + 8] = 8;
    let gapped = open(&volume).diagnostics;
    assert!(
        matches!(
            gapped[..],
            [
                Diagnostic::ExtentGap {
                    record: SPARE,
                    ty: DATA,
                    vcn: 8
                },
                Diagnostic::InconsistentSizes {
                    record: SPARE,
                    ty: DATA
                }
            ]
        ),
        "{gapped:?}"
    );
    volume.0[entry + 8] = 7;
    volume.0[extent + 16] = 7;
    volume.0[extent + 24] = 9;

    // Free the base instead: the extension is left pointing at nothing.
    volume.0[in_use(SPARE)] = 0;
    let orphaned = open(&volume);
    assert!(
        matches!(orphaned.diagnostics[..], [Diagnostic::OrphanExtension { record, base: SPARE }] if record == SPARE + 1),
        "{:?}",
        orphaned.diagnostics
    );
    assert_eq!(
        orphaned.hibernation,
        Hibernation::Unknown,
        "the extension may have held the name of hiberfil.sys"
    );
}

#[test]
fn mft_with_sequence_zero_claims_nothing_from_base_records() {
    let mut volume = fresh();
    let model = open(&volume);
    // A hibernated Windows, and a $MFT whose sequence number of 0 makes a reference to it read
    // like the zero that marks a base record. Its list sends for the name of hiberfil.sys, and
    // places the second extent of $DATA in record 0 itself.
    let hiberfil = [
        standard_information(),
        file_name(file_ref(ROOT, 5), "hiberfil.sys"),
        resident(0x80, b"HIBR\0\0\0\0"),
    ];
    write(
        &mut volume,
        record_offset(&model, SPARE),
        &file_record(SPARE, 0, &hiberfil),
    );
    let base = file_ref(0, 0);
    let list = [
        attribute_list_entry(0x10, 0, base, 0),
        attribute_list_entry(0x30, 0, base, 2),
        attribute_list_entry(0x30, 0, file_ref(SPARE, 1), 1),
        attribute_list_entry(0x80, 0, base, 3),
        attribute_list_entry(0x80, 5, base, 4),
        attribute_list_entry(0xB0, 0, base, 5),
    ]
    .concat();
    let sizes = [28_672, 27_648, 27_648];
    let attributes = [
        standard_information(),
        resident(0x20, &list),
        file_name(file_ref(ROOT, 5), "$MFT"),
        non_resident(0x80, false, 0..5, &[0x11, 0x05, 0x04], sizes),
        non_resident(0x80, false, 5..7, &[0x11, 0x02, 0x09], [0; 3]),
        mft_bitmap(),
    ];
    let mut record = file_record(0, 0, &attributes);
    put(&mut record, 16, 0u16.to_le_bytes());
    replace_mft_record(&mut volume, &model, &record);

    let model = open(&volume);
    assert!(
        matches!(
            model.diagnostics[..],
            [Diagnostic::UnmatchedListEntry {
                record: 0,
                ty: AttrType::FILE_NAME,
                vcn: 0,
                holder: SPARE
            }]
        ),
        "{:?}",
        model.diagnostics
    );
    assert_eq!(model.hibernation, Hibernation::Hibernated);
    let data = model.file(0).unwrap().stream(AttrType::DATA, "").unwrap();
    let Content::NonResident(mapping) = &data.content else {
        panic!("resident")
    };
    let run = |vcn, lcn, clusters| Run {
        vcn,
        lcn: Some(lcn),
        clusters,
    };
    assert_eq!(mapping.runs, [run(0, 4, 5), run(5, 9, 2)]);
}

#[test]
fn loses_only_the_mft_run_that_leaves_the_volume() {
    let mut volume = fresh();
    let model = open(&volume);
    // The fifth of $MFT's seven clusters, home of the unused records 16 to 19, mapped to LCN
    // 0x10000, far past the volume's 4095.
    let pairs = [
        0x11, 0x04, 0x04, // 4 clusters at 4
        0x31, 0x01, 0xFC, 0xFF, 0x00, // 1 cluster at 0x10000
        0x31, 0x02, 0x09, 0x00, 0xFF, // 2 clusters at 9
    ];
    let attributes = [
        standard_information(),
        file_name(file_ref(ROOT, 5), "$MFT"),
        non_resident(0x80, false, 0..7, &pairs, [28_672, 27_648, 27_648]),
        mft_bitmap(),
    ];
    replace_mft_record(&mut volume, &model, &file_record(0, 0, &attributes));

    let damaged = open(&volume);
    assert!(
        matches!(
            damaged.diagnostics[..],
            [
                Diagnostic::UnreadableStream {
                    record: 0,
                    ty: AttrType::DATA,
                    error: Error::OutOfVolume { lcn: 0x10000 }
                },
                Diagnostic::RunOutOfVolume {
                    record: 0,
                    ty: AttrType::DATA,
                    lcn: 0x10000
                }
            ]
        ),
        "{:?}",
        damaged.diagnostics
    );
    assert_eq!(
        damaged.files.len(),
        model.files.len(),
        "the records on either side of the run survive"
    );
    assert_eq!(damaged.hibernation, Hibernation::Unknown);
}

#[test]
fn holds_records_against_the_mft_bitmap_both_ways() {
    let model = open(&fresh());
    let upcase = find(&model, "$UpCase").record;

    // A live record that the bitmap calls free is kept, and reported.
    let mut volume = fresh();
    let bitmap = stream_offset(&model, 0, AttrType::BITMAP, "");
    volume.0[bitmap + upcase as usize / 8] &= !(1 << (upcase % 8));
    let cleared = open(&volume);
    assert!(
        matches!(cleared.diagnostics[..], [Diagnostic::UnallocatedRecord { record }] if record == upcase),
        "{:?}",
        cleared.diagnostics
    );
    assert!(cleared.file(upcase).is_some());

    // $MFT's valid data ends ahead of its last record, $Reparse, which the bitmap still counts.
    let mut volume = fresh();
    for record in [
        record_offset(&model, 0),
        model.boot.mft_mirr_lcn as usize * CLUSTER,
    ] {
        let data = attribute_offset(&volume, record, 0x80);
        put(&mut volume.0, data + 56, (26 * RECORD as u64).to_le_bytes());
    }
    let cut = open(&volume);
    assert!(
        matches!(
            cut.diagnostics[..],
            [Diagnostic::MissingRecord { record: 26 }]
        ),
        "{:?}",
        cut.diagnostics
    );
    assert_eq!(cut.files.len(), model.files.len() - 1);
    assert_eq!(cut.hibernation, Hibernation::Unknown);
}

#[test]
fn holds_records_against_no_more_of_the_mft_bitmap_than_is_stored() {
    let mut volume = fresh();
    let model = open(&volume);
    let upcase = find(&model, "$UpCase").record;
    // $MFT's valid data ends after 24 records and its bitmap's after the three bytes that
    // cover them. The byte behind reads as zeroes, which would pass the three records that
    // $MFT still holds off as free.
    for record in [
        record_offset(&model, 0),
        model.boot.mft_mirr_lcn as usize * CLUSTER,
    ] {
        let data = attribute_offset(&volume, record, 0x80);
        put(&mut volume.0, data + 56, (24 * RECORD as u64).to_le_bytes());
        let bitmap = attribute_offset(&volume, record, 0xB0);
        put(&mut volume.0, bitmap + 56, 3u64.to_le_bytes());
    }
    // What the bitmap does store still counts.
    let bits = stream_offset(&model, 0, AttrType::BITMAP, "");
    volume.0[bits + upcase as usize / 8] &= !(1 << (upcase % 8));

    let cut = open(&volume);
    assert!(
        matches!(
            cut.diagnostics[..],
            [
                Diagnostic::MalformedAttribute {
                    record: 0,
                    ty: AttrType::BITMAP
                },
                Diagnostic::UnallocatedRecord { record }
            ] if record == upcase
        ),
        "{:?}",
        cut.diagnostics
    );
    assert_eq!(cut.files.len(), model.files.len() - 3);
    assert_eq!(
        cut.hibernation,
        Hibernation::Unknown,
        "one of the records may have been hiberfil.sys"
    );
}

#[test]
fn falls_back_on_the_mirror_for_an_unusable_record_0() {
    let clean = open(&fresh());
    let record = record_offset(&clean, 0);
    let rescued = |model: &VolumeModel| {
        assert_eq!(model.files.len(), clean.files.len());
        let mft = model.file(0).unwrap();
        assert!(mft.stream(AttrType::DATA, "").is_some());
        assert!(model.bitmap.is_some());
    };

    // Torn: the scan and the mirror check each report what they find of it, too.
    let mut volume = fresh();
    volume.0[record + 510] ^= 0xFF;
    let torn = open(&volume);
    assert!(
        matches!(
            torn.diagnostics[..],
            [
                Diagnostic::MftFromMirror {
                    record: 0,
                    error: Some(Error::MftBootstrap(_))
                },
                Diagnostic::DamagedRecord { record: 0, .. },
                Diagnostic::MftMirrorMismatch { record: 0 }
            ]
        ),
        "{:?}",
        torn.diagnostics
    );
    rescued(&torn);

    // With the copy torn as well, nothing locates $MFT.
    volume.0[clean.boot.mft_mirr_lcn as usize * CLUSTER + 510] ^= 0xFF;
    let lost = VolumeModel::open(&volume).unwrap_err();
    assert!(matches!(lost, Error::MftBootstrap(_)), "{lost:?}");

    let bad = record as u64..record as u64 + 512;
    let volume = fresh();
    let unreadable = open(&BadSectors { volume, bad });
    assert!(
        matches!(
            unreadable.diagnostics[..],
            [
                Diagnostic::MftFromMirror {
                    record: 0,
                    error: Some(Error::Io { .. })
                },
                Diagnostic::UnreadableRecord { record: 0, .. },
                Diagnostic::MftMirrorUnreadable { record: 0, .. }
            ]
        ),
        "{:?}",
        unreadable.diagnostics
    );
    rescued(&unreadable);

    // Sound but for a $DATA flagged sparse, which no $MFT is: the record stays as the volume
    // holds it, and the copy only locates the others.
    let mut volume = fresh();
    let data = attribute_offset(&volume, record, 0x80);
    volume.0[data + 13] |= 0x80;
    let misleading = open(&volume);
    assert!(
        matches!(
            misleading.diagnostics[..],
            [
                Diagnostic::MftFromMirror {
                    record: 0,
                    error: Some(Error::MftBootstrap(_))
                },
                Diagnostic::MftMirrorMismatch { record: 0 }
            ]
        ),
        "{:?}",
        misleading.diagnostics
    );
    rescued(&misleading);
    let mft = misleading.file(0).unwrap();
    assert!(mft.stream(AttrType::DATA, "").unwrap().sparse);
}

#[test]
fn restores_a_lost_system_record_from_the_mirror() {
    let mut volume = fresh();
    let clean = open(&volume);
    // $Volume, torn.
    volume.0[record_offset(&clean, 3) + 510] ^= 0xFF;
    let restored = open(&volume);
    assert!(
        matches!(
            restored.diagnostics[..],
            [
                Diagnostic::DamagedRecord { record: 3, .. },
                Diagnostic::MftFromMirror {
                    record: 3,
                    error: None
                },
                Diagnostic::MftMirrorMismatch { record: 3 }
            ]
        ),
        "{:?}",
        restored.diagnostics
    );
    assert_eq!(restored.files.len(), clean.files.len());
    assert_eq!(restored.volume_info, clean.volume_info);
    assert_eq!(restored.volume_name.unwrap().to_string(), LABEL);

    // Blank, as a sector that was written over is: the scan takes it for a slot that was never
    // put to use, as this one always is.
    let mut blank = fresh();
    let record = record_offset(&clean, 3);
    blank.0[record..record + RECORD].fill(0);
    let restored = open(&blank);
    assert!(
        matches!(
            restored.diagnostics[..],
            [
                Diagnostic::MftFromMirror {
                    record: 3,
                    error: None
                },
                Diagnostic::MftMirrorMismatch { record: 3 }
            ]
        ),
        "{:?}",
        restored.diagnostics
    );
    assert_eq!(restored.volume_info, clean.volume_info);

    // A copy that is torn as well stands in for nothing.
    volume.0[clean.boot.mft_mirr_lcn as usize * CLUSTER + 3 * RECORD + 510] ^= 0xFF;
    assert!(open(&volume).file(3).is_none());
}

#[test]
fn reports_mirror_too_short_for_its_four_records() {
    let mut volume = fresh();
    let model = open(&volume);
    // $MFTMirr cut to two records, in its own record and in the mirror copy of that.
    for mft in [
        record_offset(&model, 0),
        model.boot.mft_mirr_lcn as usize * CLUSTER,
    ] {
        let data = attribute_offset(&volume, mft + RECORD, 0x80);
        for size in [48, 56] {
            put(
                &mut volume.0,
                data + size,
                (2 * RECORD as u64).to_le_bytes(),
            );
        }
    }
    let diagnostics = open(&volume).diagnostics;
    assert!(
        matches!(
            diagnostics[..],
            [Diagnostic::MftMirrorTruncated { records: 2 }]
        ),
        "{diagnostics:?}"
    );
}

#[test]
fn reports_attributes_in_forms_that_ntfs_never_writes() {
    let model = open(&fresh());
    let with_file = |attributes: &[Vec<u8>]| {
        let mut volume = fresh();
        write(
            &mut volume,
            record_offset(&model, SPARE),
            &file_record(SPARE, 0, attributes),
        );
        open(&volume)
    };

    // A name moved out of its record, where no one looks for names: whatever file it names,
    // hiberfil.sys included, has gone missing.
    let unnamed = with_file(&[
        standard_information(),
        non_resident(0x30, false, 0..1, &[0x21, 0x01, 0xB8, 0x0B], [4096; 3]),
        resident(0x80, b"HIBR\0\0\0\0"),
    ]);
    assert!(
        matches!(
            unnamed.diagnostics[..],
            [Diagnostic::MalformedAttribute {
                record: SPARE,
                ty: AttrType::FILE_NAME
            }]
        ),
        "{:?}",
        unnamed.diagnostics
    );
    assert_eq!(unnamed.hibernation, Hibernation::Unknown);

    // Two resident streams answering to one name: the first is kept.
    let twice = with_file(&[
        standard_information(),
        file_name(file_ref(ROOT, 5), "twice"),
        resident(0x80, b"first"),
        resident(0x80, b"second"),
    ]);
    assert!(
        matches!(
            twice.diagnostics[..],
            [Diagnostic::DuplicateStream {
                record: SPARE,
                ty: AttrType::DATA
            }]
        ),
        "{:?}",
        twice.diagnostics
    );
    let file = find(&twice, "twice");
    assert_eq!(file.streams.len(), 1);
    assert!(matches!(&file.streams[0].content, Content::Resident(data) if **data == *b"first"));
}

#[test]
fn reports_streams_that_the_volume_cannot_hold() {
    let mut volume = fresh();
    let model = open(&volume);
    // One cluster at LCN 0x10000, far past the volume's 4095, in an attribute that is there
    // twice over.
    let data = || {
        non_resident(
            0x80,
            false,
            0..1,
            &[0x31, 0x01, 0x00, 0x00, 0x01],
            [4096; 3],
        )
    };
    let attributes = [
        standard_information(),
        file_name(file_ref(ROOT, 5), "stray"),
        data(),
        data(),
    ];
    write(
        &mut volume,
        record_offset(&model, SPARE),
        &file_record(SPARE, 0, &attributes),
    );

    // Both are known as soon as the volume is opened, before anything reads the stream.
    let diagnostics = open(&volume).diagnostics;
    assert!(
        matches!(
            diagnostics[..],
            [
                Diagnostic::DuplicateStream {
                    record: SPARE,
                    ty: AttrType::DATA
                },
                Diagnostic::RunOutOfVolume {
                    record: SPARE,
                    ty: AttrType::DATA,
                    lcn: 0x10000
                }
            ]
        ),
        "{diagnostics:?}"
    );
}

#[test]
fn refuses_runs_that_are_out_of_order() {
    let volume = fresh();
    let model = open(&volume);
    // A second run that starts over at VCN 0, as no decoded runlist does but a caller's might.
    let run = |clusters| Run {
        vcn: 0,
        lcn: Some(3000),
        clusters,
    };
    let stream = Stream {
        content: Content::NonResident(NonResident {
            runs: vec![run(2), run(1)],
            allocated_size: 3 * CLUSTER as u64,
            data_size: 3 * CLUSTER as u64,
            initialized_size: 3 * CLUSTER as u64,
            compression_unit: 0,
        }),
        ..model.file(0).unwrap().streams[0].clone()
    };
    let read = read_stream(&volume, &model.boot, &stream);
    assert!(matches!(read, Err(Error::Unmapped { vcn: 2 })), "{read:?}");
}

#[test]
fn reads_compressed_stream() {
    /// "abab…" as one long overlapping match, then "bab" copied from 3999 bytes back.
    const COMPRESSED_CHUNK: [u8; 9] = [0x06, 0xB0, 0x0C, b'a', b'b', 0x9B, 0x1F, 0xE0, 0xF9];
    /// The header of a chunk stored as 4096 literal bytes.
    const STORED_CHUNK: [u8; 2] = [0xFF, 0x3F];
    const UNIT: usize = 16 * CLUSTER;
    let mut plain_chunk = b"ab".repeat(2000);
    plain_chunk.extend(b"bab");
    plain_chunk.resize(4096, 0);
    let (literal, incompressible) = (pattern(7, 4096), pattern(8, UNIT));

    let mut volume = fresh();
    let model = open(&volume);
    let mut expected = Vec::new();
    // Unit 0: a compressed and a stored chunk in two clusters, the other fourteen a hole.
    write(
        &mut volume,
        3000 * CLUSTER,
        &[&COMPRESSED_CHUNK[..], &STORED_CHUNK, &literal].concat(),
    );
    expected.extend([&plain_chunk[..], &literal].concat());
    expected.resize(UNIT, 0);
    // Unit 1: sixteen clusters of incompressible data, stored as is.
    write(&mut volume, 3100 * CLUSTER, &incompressible);
    expected.extend(&incompressible);
    // Unit 2: nothing but a hole.
    expected.resize(3 * UNIT, 0);
    // Unit 3: the file ends 5000 bytes in, partway through its second chunk.
    write(
        &mut volume,
        3200 * CLUSTER,
        &[&STORED_CHUNK[..], &literal, &COMPRESSED_CHUNK].concat(),
    );
    expected.extend([&literal[..], &plain_chunk].concat());
    expected.truncate(3 * UNIT + 5000);

    let pairs = [
        0x21, 0x02, 0xB8, 0x0B, 0x01, 0x0E, // 2 clusters at 3000, 14 sparse
        0x11, 0x10, 0x64, // 16 clusters at 3100
        0x01, 0x10, // 16 sparse
        0x11, 0x02, 0x64, 0x01, 0x0E, // 2 clusters at 3200, 14 sparse
    ];
    let sizes = [
        4 * UNIT as u64,
        expected.len() as u64,
        expected.len() as u64,
    ];
    let attributes = [
        standard_information(),
        file_name(file_ref(ROOT, 5), "compressed"),
        non_resident(0x80, true, 0..64, &pairs, sizes),
    ];
    write(
        &mut volume,
        record_offset(&model, SPARE),
        &file_record(SPARE, 0, &attributes),
    );
    // A unit that NTFS never writes: its two stored clusters come after the hole.
    let attributes = [
        standard_information(),
        file_name(file_ref(ROOT, 5), "inverted"),
        non_resident(
            0x80,
            true,
            0..16,
            &[0x01, 0x0E, 0x21, 0x02, 0xB8, 0x0B],
            [UNIT as u64; 3],
        ),
    ];
    write(
        &mut volume,
        record_offset(&model, SPARE + 1),
        &file_record(SPARE + 1, 0, &attributes),
    );

    let model = open(&volume);
    assert!(model.diagnostics.is_empty(), "{:?}", model.diagnostics);
    let data = find(&model, "compressed")
        .stream(AttrType::DATA, "")
        .unwrap();
    assert!(data.compressed);
    assert_eq!(read_stream(&volume, &model.boot, data).unwrap(), expected);
    // From the middle of unit 0, through unit 1, into the hole of unit 2.
    let mut window = vec![0xAA; 80_000];
    read_stream_range(&volume, &model.boot, data, 60_000, &mut window).unwrap();
    assert_eq!(window, expected[60_000..140_000]);

    let inverted = find(&model, "inverted").stream(AttrType::DATA, "").unwrap();
    let misplaced = read_stream(&volume, &model.boot, inverted);
    assert!(
        matches!(misplaced, Err(Error::CompressionLayout { vcn: 0 })),
        "{misplaced:?}"
    );

    // Unit 0 without the hole behind its two clusters, as runs that were cut short leave it:
    // nothing tells LZNT1 from data stored as it is any more, so that it reads as neither.
    let Content::NonResident(mapping) = &data.content else {
        panic!("resident")
    };
    let cut = |size: u64| Stream {
        content: Content::NonResident(NonResident {
            runs: mapping.runs[..1].to_vec(),
            data_size: size,
            initialized_size: size,
            ..mapping.clone()
        }),
        ..data.clone()
    };
    let truncated = read_stream_range(&volume, &model.boot, &cut(UNIT as u64), 0, &mut [0; 512]);
    assert!(
        matches!(truncated, Err(Error::Unmapped { vcn: 2 })),
        "{truncated:?}"
    );
    // Clusters that the data ends in are all there is to its last unit, stored as it is.
    let stored = read_stream(&volume, &model.boot, &cut(5000)).unwrap();
    assert!(stored == volume.0[3000 * CLUSTER..][..5000]);

    // A back-reference reaching before the start of its chunk is an error, not garbage.
    volume.0[3000 * CLUSTER + 6] = 0x2F;
    let corrupt = read_stream(&volume, &model.boot, data);
    assert!(
        matches!(corrupt, Err(Error::Lznt1(Lznt1Error::BadReference))),
        "{corrupt:?}"
    );
}

#[test]
fn decodes_reparse_point_and_wsl_metadata() {
    let mut volume = fresh();
    let model = open(&volume);
    // A WSL symlink: tag, data length, reserved, then a version word and the target.
    let reparse = [&[0x1D, 0, 0, 0xA0, 10, 0, 0, 0, 2, 0, 0, 0][..], b"../lib"].concat();
    // $EA entries: offset to next, flags, name length, value length, name, NUL, value.
    let ea = |name: &[u8], value: u32, last: bool| {
        let mut entry = vec![
            if last { 0 } else { 20 },
            0,
            0,
            0,
            0,
            name.len() as u8,
            4,
            0,
        ];
        entry.extend([name, &[0], &value.to_le_bytes()].concat());
        entry.resize(20, 0);
        entry
    };
    let ea = [ea(b"$LXUID", 1000, false), ea(b"$LXMOD", 0o120777, true)].concat();
    // Kept non-resident, as a large $EA is.
    write(&mut volume, 3000 * CLUSTER, &ea);
    let size = ea.len() as u64;
    let attributes = [
        standard_information(),
        file_name(file_ref(ROOT, 5), "link"),
        resident(0xC0, &reparse),
        non_resident(
            0xE0,
            false,
            0..1,
            &[0x21, 0x01, 0xB8, 0x0B],
            [CLUSTER as u64, size, size],
        ),
    ];
    write(
        &mut volume,
        record_offset(&model, SPARE),
        &file_record(SPARE, 0, &attributes),
    );

    let model = open(&volume);
    assert!(model.diagnostics.is_empty(), "{:?}", model.diagnostics);
    let link = find(&model, "link");
    let reparse = link.reparse.as_ref().unwrap();
    assert_eq!(reparse.tag, 0xA000_001D);
    assert_eq!(
        reparse.kind,
        ReparseKind::WslSymlink {
            target: (*b"../lib").into()
        }
    );
    assert_eq!(
        link.wsl,
        WslMetadata {
            uid: Some(1000),
            gid: None,
            mode: Some(0o120777)
        }
    );

    // A reparse buffer shorter than it claims is reported, not half-decoded.
    let reparse_attribute = 0x38 + attributes[0].len() + attributes[1].len();
    volume.0[record_offset(&model, SPARE) + reparse_attribute + 0x18 + 4] = 200;
    let model = open(&volume);
    assert!(
        matches!(
            model.diagnostics[..],
            [Diagnostic::MalformedAttribute {
                record: SPARE,
                ty: AttrType::REPARSE_POINT
            }]
        ),
        "{:?}",
        model.diagnostics
    );
    assert_eq!(find(&model, "link").reparse, None);
}
