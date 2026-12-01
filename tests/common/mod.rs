//! Test fixtures: volumes that `mkntfs` formats and `ntfscp` populates, and builders for the
//! on-disk structures that neither tool can be made to write.
//!
//! The builders are written from the format documentation rather than by inverting the
//! parser.

use std::ops::Range;
use std::path::Path;
use std::process::Command;
use std::{fs, io};

use fswitch::ntfs_core::{AttrType, BlockReader, Content, File, MemReader, VolumeModel};

pub(crate) const IMAGE_SIZE: u64 = 16 << 20;
pub(crate) const CLUSTER: usize = 4096;
pub(crate) const RECORD: usize = 1024;
pub(crate) const ROOT: u64 = 5;
/// Records 16 to 23 are reserved but unused on a fresh volume, leaving room for hand-built
/// ones.
pub(crate) const SPARE: u64 = 16;
pub(crate) const LABEL: &str = "fswitch test";

/// Runs one of the ntfs-3g tools and returns its standard output.
pub(crate) fn tool(name: &str, args: &[&str]) -> Vec<u8> {
    let output = Command::new(name)
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("{name}: {e}"));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{name} {args:?} failed: {stderr}");
    output.stdout
}

/// Formats a volume in a new file at `image`. On one that compresses, ntfs-3g stores
/// every file it writes LZNT1-compressed.
pub(crate) fn mkntfs(image: &Path, cluster: usize, compress: bool) {
    format(image, IMAGE_SIZE, cluster, compress);
}

/// [`mkntfs`] for a volume of `size` bytes, less the sector that the backup boot sector takes.
pub(crate) fn format(image: &Path, size: u64, cluster: usize, compress: bool) {
    fs::File::create(image).unwrap().set_len(size).unwrap();
    let (cluster, image) = (cluster.to_string(), image.to_str().unwrap());
    let mut args = vec![
        "-F", "-q", "-f", "-s", "512", "-p", "0", "-H", "0", "-S", "0", "-L", LABEL, "-c", &cluster,
    ];
    args.extend(compress.then_some("-C"));
    args.push(image);
    tool("mkntfs", &args);
}

/// Has ntfs-3g store `contents` as the file `name` in the root directory of `image`, or as
/// the named `stream` of that file.
pub(crate) fn ntfscp(image: &Path, name: &str, stream: Option<&str>, contents: &[u8]) {
    let source = image.with_extension("source");
    fs::write(&source, contents).unwrap();
    let mut args = vec!["-q"];
    args.extend(stream.into_iter().flat_map(|stream| ["-N", stream]));
    args.extend([image, &source].map(|path| path.to_str().unwrap()));
    args.push(name);
    tool("ntfscp", &args);
}

pub(crate) fn open(volume: &dyn BlockReader) -> VolumeModel {
    VolumeModel::open(volume).unwrap()
}

/// Bytes that are never zero, so that zeroes in a read can only come from the reader.
pub(crate) fn pattern(seed: u64, len: usize) -> Vec<u8> {
    (0..len as u64)
        .map(|i| ((seed + i).wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 56) as u8 | 1)
        .collect()
}

pub(crate) fn named<'a>(model: &'a VolumeModel, name: &str) -> &'a File {
    let matches = |file: &&File| file.names.iter().any(|link| link.name == *name);
    model
        .files
        .iter()
        .find(matches)
        .unwrap_or_else(|| panic!("no file named {name}"))
}

pub(crate) fn record_offset(model: &VolumeModel, record: u64) -> usize {
    (model.boot.mft_lcn * u64::from(model.boot.cluster_size)) as usize + record as usize * RECORD
}

/// The clusters that the first run of a non-resident stream lies in.
pub(crate) fn first_run(model: &VolumeModel, record: u64, ty: AttrType, name: &str) -> Range<u64> {
    let stream = model.file(record).unwrap().stream(ty, name).unwrap();
    let Content::NonResident(data) = &stream.content else {
        panic!("stream is resident")
    };
    let lcn = data.runs[0].lcn.unwrap();
    lcn..lcn + data.runs[0].clusters
}

/// Where on the volume the first cluster of a non-resident stream lives.
pub(crate) fn stream_offset(model: &VolumeModel, record: u64, ty: AttrType, name: &str) -> usize {
    first_run(model, record, ty, name).start as usize * CLUSTER
}

/// Where in the image the first attribute of type `ty` of the record at `record` starts.
pub(crate) fn attribute_offset(volume: &MemReader, record: usize, ty: u8) -> usize {
    let field = |at: usize| usize::from(u16::from_le_bytes([volume.0[at], volume.0[at + 1]]));
    let mut attribute = record + field(record + 20);
    while volume.0[attribute] != ty {
        attribute += field(attribute + 4);
    }
    attribute
}

pub(crate) fn write(volume: &mut MemReader, offset: usize, bytes: &[u8]) {
    volume.0[offset..offset + bytes.len()].copy_from_slice(bytes);
}

/// A volume with an unreadable byte range, like a disk with bad sectors.
#[derive(Debug)]
pub(crate) struct BadSectors {
    pub(crate) volume: MemReader,
    pub(crate) bad: Range<u64>,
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

pub(crate) fn put<const N: usize>(buf: &mut [u8], at: usize, value: [u8; N]) {
    buf[at..at + N].copy_from_slice(&value);
}

pub(crate) fn utf16(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

pub(crate) fn file_ref(record: u64, sequence: u16) -> u64 {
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

/// A resident attribute called `name`, which is empty for most.
pub(crate) fn resident(ty: u32, name: &str, value: &[u8]) -> Vec<u8> {
    let name = utf16(name);
    let value_at = (0x18 + name.len()).next_multiple_of(8);
    let len = (value_at + value.len()).next_multiple_of(8);
    let mut attribute = vec![0; len];
    put(&mut attribute, 0, ty.to_le_bytes());
    put(&mut attribute, 4, (len as u32).to_le_bytes());
    attribute[9] = (name.len() / 2) as u8;
    put(&mut attribute, 10, 0x18u16.to_le_bytes());
    put(&mut attribute, 16, (value.len() as u32).to_le_bytes());
    put(&mut attribute, 20, (value_at as u16).to_le_bytes());
    attribute[0x18..0x18 + name.len()].copy_from_slice(&name);
    attribute[value_at..value_at + value.len()].copy_from_slice(value);
    attribute
}

/// The fewest bytes that hold `value` as a signed integer, but no fewer than `least`.
fn signed(value: i64, least: usize) -> Vec<u8> {
    let spare = (value ^ value >> 63).leading_zeros() as usize - 1;
    value.to_le_bytes()[..(8 - spare / 8).max(least)].to_vec()
}

/// A non-resident, unnamed attribute of `size` bytes, of which the first `valid` were ever
/// written. Each of `runs` is where its clusters start, `None` for a hole, and how many
/// there are.
pub(crate) fn non_resident(ty: u32, runs: &[(Option<u64>, u64)], size: u64, valid: u64) -> Vec<u8> {
    let mut pairs = Vec::new();
    let mut previous = 0;
    for &(lcn, clusters) in runs {
        // ntfs-3g takes a length for signed, like the offset from where the last run started.
        let length = signed(clusters as i64, 1);
        let offset = lcn.map_or_else(Vec::new, |lcn| signed(lcn as i64 - previous, 2));
        pairs.push((offset.len() << 4 | length.len()) as u8);
        pairs.extend([length, offset].concat());
        previous = lcn.map_or(previous, |lcn| lcn as i64);
    }
    let clusters: u64 = runs.iter().map(|run| run.1).sum();
    // The terminator is the zero that the padding leaves behind the last pair.
    let len = (0x40 + pairs.len() + 1).next_multiple_of(8);
    let mut attribute = vec![0; len];
    put(&mut attribute, 0, ty.to_le_bytes());
    put(&mut attribute, 4, (len as u32).to_le_bytes());
    attribute[8] = 1;
    put(&mut attribute, 24, (clusters - 1).to_le_bytes());
    put(&mut attribute, 32, 0x40u16.to_le_bytes());
    put(
        &mut attribute,
        40,
        (clusters * CLUSTER as u64).to_le_bytes(),
    );
    put(&mut attribute, 48, size.to_le_bytes());
    put(&mut attribute, 56, valid.to_le_bytes());
    attribute[0x40..0x40 + pairs.len()].copy_from_slice(&pairs);
    attribute
}

/// Has a [`non_resident`] attribute be compressed in units of 16 clusters, which gives its
/// header one more field: the size that it takes up on the volume.
pub(crate) fn compressed(mut attribute: Vec<u8>) -> Vec<u8> {
    let allocated: [u8; 8] = attribute[40..48].try_into().unwrap();
    attribute.splice(0x40..0x40, allocated);
    let len = attribute.len() as u32;
    put(&mut attribute, 4, len.to_le_bytes());
    put(&mut attribute, 12, 1u16.to_le_bytes());
    put(&mut attribute, 32, 0x48u16.to_le_bytes());
    attribute[34] = 4;
    attribute
}

pub(crate) fn standard_information() -> Vec<u8> {
    resident(0x10, "", &[0; 48])
}

/// The value of a `$FILE_NAME` attribute, which is also what a directory index is keyed by.
fn file_name_value(parent: u64, name: &str) -> Vec<u8> {
    let mut value = vec![0; 0x42];
    put(&mut value, 0, parent.to_le_bytes());
    value[0x40] = name.encode_utf16().count() as u8;
    value[0x41] = 1; // Win32 namespace
    value.extend(utf16(name));
    value
}

pub(crate) fn file_name(parent: u64, name: &str) -> Vec<u8> {
    resident(0x30, "", &file_name_value(parent, name))
}

/// The `$INDEX_ROOT` of a directory that is small enough to do without index blocks. It
/// holds the file reference and name of each child.
pub(crate) fn index_root(directory: u64, children: &[(u64, &str)]) -> Vec<u8> {
    let mut children = children.to_vec();
    // Names collate without regard to case.
    children.sort_by_key(|(_, name)| name.to_uppercase());
    let mut entries = Vec::new();
    for (child, name) in children {
        let key = file_name_value(directory, name);
        let len = (16 + key.len()).next_multiple_of(8);
        let mut entry = vec![0; len];
        put(&mut entry, 0, child.to_le_bytes());
        put(&mut entry, 8, (len as u16).to_le_bytes());
        put(&mut entry, 10, (key.len() as u16).to_le_bytes());
        entry[16..16 + key.len()].copy_from_slice(&key);
        entries.extend(entry);
    }
    // The keyless entry that ends every node.
    entries.extend([0, 0, 0, 0, 0, 0, 0, 0, 16, 0, 0, 0, 2, 0, 0, 0]);

    let mut root = vec![0; 32];
    put(&mut root, 0, 0x30u32.to_le_bytes());
    put(&mut root, 4, 1u32.to_le_bytes()); // collated as file names
    put(&mut root, 8, (CLUSTER as u32).to_le_bytes());
    root[12] = 1;
    let end = (16 + entries.len() as u32).to_le_bytes();
    put(&mut root, 16, 16u32.to_le_bytes());
    put(&mut root, 20, end);
    put(&mut root, 24, end);
    root.extend(entries);
    resident(0x90, "$I30", &root)
}

/// An `$EA` attribute with a four-byte value under each name, which is how WSL and the
/// kernel's ntfs3 keep the owner and mode of a file.
pub(crate) fn ea(entries: &[(&str, u32)]) -> Vec<u8> {
    let mut value = Vec::new();
    for (at, (name, number)) in entries.iter().enumerate() {
        let mut entry = vec![0, 0, 0, 0, 0, name.len() as u8, 4, 0];
        entry.extend([name.as_bytes(), &[0], &number.to_le_bytes()].concat());
        entry.resize(entry.len().next_multiple_of(4), 0);
        // Each entry but the last says where the next one starts.
        if at + 1 != entries.len() {
            let len = entry.len() as u32;
            put(&mut entry, 0, len.to_le_bytes());
        }
        value.extend(entry);
    }
    resident(0xE0, "", &value)
}

/// The `$REPARSE_POINT` of a symbolic link to the absolute Windows path `target`.
pub(crate) fn symlink(target: &str) -> Vec<u8> {
    let target = utf16(target);
    let len = target.len() as u16;
    let mut value = vec![0; 20];
    put(&mut value, 0, 0xA000_000Cu32.to_le_bytes());
    put(&mut value, 4, (12 + 2 * len).to_le_bytes());
    // The substitute name, then the print name, which here is the same.
    put(&mut value, 10, len.to_le_bytes());
    put(&mut value, 12, len.to_le_bytes());
    put(&mut value, 14, len.to_le_bytes());
    value.extend([&target[..], &target].concat());
    resident(0xC0, "", &value)
}

/// The `$REPARSE_POINT` of a file that is nothing but its `tag`, as WSL leaves a socket, a
/// FIFO or a device node.
pub(crate) fn tagged(tag: u32) -> Vec<u8> {
    resident(0xC0, "", &[tag.to_le_bytes(), [0; 4]].concat())
}

/// The contents of the file that Interix keeps a symlink to `target` as, and ntfs-3g after it.
pub(crate) fn interix_link(target: &str) -> Vec<u8> {
    [&b"IntxLNK\x01"[..], &utf16(target)].concat()
}

/// Gives the file called `name` the system attribute, without which ntfs-3g takes no file
/// for anything that Interix made of one.
pub(crate) fn mark_system(volume: &mut MemReader, model: &VolumeModel, name: &str) {
    let record = record_offset(model, named(model, name).record);
    let info = attribute_offset(volume, record, 0x10) + 0x18;
    volume.0[info + 32] |= 0x04;
}

/// An in-use NTFS 3.1 file record with sequence number 1; `base` is zero for a base record.
/// Each attribute is identified by its position among `attributes`.
pub(crate) fn file_record(number: u64, base: u64, attributes: &[Vec<u8>]) -> Vec<u8> {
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

/// A [`file_record`] for the directory that the file reference `own` refers to, called `name`
/// in the directory `parent` and indexing `children`.
pub(crate) fn directory_record(
    own: u64,
    parent: u64,
    name: &str,
    children: &[(u64, &str)],
) -> Vec<u8> {
    let attributes = [
        standard_information(),
        file_name(parent, name),
        index_root(own, children),
    ];
    let mut record = file_record(own & 0xFFFF_FFFF_FFFF, 0, &attributes);
    // Neither field lies where the fixups do.
    put(&mut record, 16, ((own >> 48) as u16).to_le_bytes());
    record[22] |= 2;
    record
}

/// A [`file_record`] for a file called `name` in the directory `parent`, small enough for
/// the record to hold its `contents`.
pub(crate) fn small_file(number: u64, parent: u64, name: &str, contents: &[u8]) -> Vec<u8> {
    let attributes = [
        standard_information(),
        file_name(parent, name),
        resident(0x80, "", contents),
    ];
    file_record(number, 0, &attributes)
}

/// Stores `record` in the MFT slot that its header names.
pub(crate) fn install(volume: &mut MemReader, model: &VolumeModel, record: &[u8]) {
    let number = u32::from_le_bytes(record[44..48].try_into().unwrap());
    write(volume, record_offset(model, number.into()), record);
}

/// The raw attributes of the record at byte `record` of the volume, for a [`file_record`]
/// that takes its place with some of them changed.
pub(crate) fn attributes(volume: &MemReader, record: usize) -> Vec<Vec<u8>> {
    let mut record = volume.0[record..record + RECORD].to_vec();
    let field =
        |record: &[u8], at: usize| usize::from(u16::from_le_bytes([record[at], record[at + 1]]));
    // Undo the fixups: the last two bytes of each sector are kept in the array instead.
    let array = field(&record, 4);
    for end in (512..=RECORD).step_by(512) {
        record.copy_within(array + end / 256..array + end / 256 + 2, end - 2);
    }
    let mut attributes = Vec::new();
    let mut at = field(&record, 20);
    while record[at..at + 4] != [0xFF; 4] {
        let len = field(&record, at + 4);
        attributes.push(record[at..at + len].to_vec());
        at += len;
    }
    attributes
}

/// Rewrites the record of the file called `name` with its attributes as `change` leaves them.
pub(crate) fn rewrite(
    volume: &mut MemReader,
    model: &VolumeModel,
    name: &str,
    change: impl FnOnce(&mut Vec<Vec<u8>>),
) {
    let file = named(model, name);
    let at = record_offset(model, file.record);
    let mut attributes = attributes(volume, at);
    change(&mut attributes);
    let mut record = file_record(file.record, 0, &attributes);
    // The sequence number, the count of names and the flags stay what they were. None of
    // them lies where the fixups do.
    for kept in [16..20, 22..24] {
        record[kept.clone()].copy_from_slice(&volume.0[at..][kept]);
    }
    install(volume, model, &record);
}

/// Has `$Bitmap` say that `clusters` are allocated, or free.
pub(crate) fn mark(
    volume: &mut MemReader,
    model: &VolumeModel,
    clusters: Range<u64>,
    allocated: bool,
) {
    let bitmap = stream_offset(model, 6, AttrType::DATA, "");
    for cluster in clusters {
        let (byte, bit) = (bitmap + cluster as usize / 8, 1 << (cluster % 8));
        if allocated {
            volume.0[byte] |= bit;
        } else {
            volume.0[byte] &= !bit;
        }
    }
}

/// Rewrites `$BadClus` so that its `$Bad` stream lists the cluster `lcn` as bad.
pub(crate) fn mark_bad(volume: &mut MemReader, model: &VolumeModel, lcn: u64) {
    const BAD_CLUS: u64 = 8;
    let mut attributes = attributes(volume, record_offset(model, BAD_CLUS));
    // The stream is a single hole as long as the volume, which leaves 8 bytes for mapping
    // pairs behind its name. Split in three, the run in its middle is the bad cluster.
    let bad = attributes.last_mut().unwrap();
    let hole = |clusters: u64| [&[0x02][..], &(clusters as u16).to_le_bytes()].concat();
    let cluster = [&[0x21, 0x01][..], &(lcn as u16).to_le_bytes()].concat();
    let rest = model.boot.total_clusters() - lcn - 1;
    bad.truncate(0x48);
    bad.extend([hole(lcn), cluster, hole(rest)].concat());
    bad.resize(0x58, 0);
    bad[4] = 0x58;
    let mut record = file_record(BAD_CLUS, 0, &attributes);
    put(&mut record, 16, (BAD_CLUS as u16).to_le_bytes());
    install(volume, model, &record);
}

/// The `$REPARSE_POINT` of a Cloud Files placeholder, as OneDrive leaves one on every file
/// that it syncs, hydrated or not.
pub(crate) fn cloud() -> Vec<u8> {
    resident(0xC0, "", &[0x1A, 0x00, 0x00, 0x90, 0, 0, 0, 0])
}

/// A fresh volume with records 16 to 23 free for hand-built files, stored at `image` too.
pub(crate) fn fresh(image: &Path) -> MemReader {
    mkntfs(image, CLUSTER, false);
    spare(image)
}

/// Loads `image`, and has the reserved records count as allocated in `$MFT`'s bitmap, as
/// Windows keeps them and as whoever puts one to use must; mkntfs leaves them free.
fn spare(image: &Path) -> MemReader {
    let mut volume = MemReader(fs::read(image).unwrap());
    let bitmap = stream_offset(&open(&volume), 0, AttrType::BITMAP, "");
    volume.0[bitmap + SPARE as usize / 8] = 0xFF;
    fs::write(image, &volume.0).unwrap();
    volume
}

/// A volume with a small tree on it, and what a reader must find there.
#[derive(Debug)]
pub(crate) struct Populated {
    pub(crate) volume: MemReader,
    /// Every path that leads to a regular file, with the contents of that file.
    pub(crate) files: Vec<(&'static str, Vec<u8>)>,
}

/// Builds this tree in a new volume at `image`:
///
/// ```text
/// /big.bin            300,000 bytes in clusters, and 90 more in the stream `tag`
/// /small.txt          120 bytes in its record
/// /empty
/// /docs/link.bin      a second name of /big.bin, stream and all
/// /docs/note.txt      record 16
/// /docs/sub/deep.txt  records 17 and 18
/// ```
///
/// ntfs-3g writes the files in the root. It cannot make directories without mounting the
/// volume, so `docs` starts out as a file that it indexed in the root, which is then given
/// the record of a directory, and everything below is built by hand. Records 19 to 23 stay
/// free.
pub(crate) fn populated(image: &Path) -> Populated {
    let (big, tag, small) = (pattern(1, 300_000), pattern(2, 90), pattern(3, 120));
    let (note, deep) = (b"a note".to_vec(), b"deep down".to_vec());
    mkntfs(image, CLUSTER, false);
    ntfscp(image, "big.bin", None, &big);
    ntfscp(image, "big.bin", Some("tag"), &tag);
    ntfscp(image, "small.txt", None, &small);
    ntfscp(image, "empty", None, &[]);
    ntfscp(image, "docs", None, &[]);

    let mut volume = spare(image);
    let model = open(&volume);
    let root = file_ref(ROOT, 5);
    let (docs, linked) = (named(&model, "docs"), named(&model, "big.bin"));
    let docs_ref = file_ref(docs.record, docs.sequence);
    let (note_record, sub_record, deep_record) = (SPARE, SPARE + 1, SPARE + 2);
    let sub_ref = file_ref(sub_record, 1);

    let children = [
        (file_ref(linked.record, linked.sequence), "link.bin"),
        (file_ref(note_record, 1), "note.txt"),
        (sub_ref, "sub"),
    ];
    // The root's index refers to each record by the sequence number it already has.
    let directory = directory_record(docs_ref, root, "docs", &children);
    install(&mut volume, &model, &directory);

    let mut attributes = attributes(&volume, record_offset(&model, linked.record));
    let name = attributes.iter().position(|attribute| attribute[0] == 0x30);
    attributes.insert(name.unwrap() + 1, file_name(docs_ref, "link.bin"));
    let mut linked_record = file_record(linked.record, 0, &attributes);
    put(&mut linked_record, 16, linked.sequence.to_le_bytes());
    put(&mut linked_record, 18, 2u16.to_le_bytes());
    install(&mut volume, &model, &linked_record);

    install(
        &mut volume,
        &model,
        &small_file(note_record, docs_ref, "note.txt", &note),
    );
    let children = [(file_ref(deep_record, 1), "deep.txt")];
    install(
        &mut volume,
        &model,
        &directory_record(sub_ref, docs_ref, "sub", &children),
    );
    install(
        &mut volume,
        &model,
        &small_file(deep_record, sub_ref, "deep.txt", &deep),
    );
    fs::write(image, &volume.0).unwrap();

    let files = vec![
        ("/big.bin", big.clone()),
        ("/big.bin:tag", tag.clone()),
        ("/small.txt", small),
        ("/empty", Vec::new()),
        ("/docs/link.bin", big),
        ("/docs/link.bin:tag", tag),
        ("/docs/note.txt", note),
        ("/docs/sub/deep.txt", deep),
    ];
    Populated { volume, files }
}
