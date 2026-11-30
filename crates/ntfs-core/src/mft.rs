//! `$MFT`: bootstrap from record 0, bulk scan, and stitching of records into files.

use std::ops::Range;

use rayon::prelude::*;

use crate::attr::{
    AttrType, Content, FileName, FileRef, NonResident, NtfsName, ReparsePoint, StandardInformation,
    Stream, WslMetadata,
};
use crate::stream::{read_at_most, read_stream_range, zeroed};
use crate::{BlockReader, BootSector, Diagnostic, Error, File, RecordError, fixup, le, runlist};

/// Bytes of `$MFT` read per sequential request, then parsed in parallel.
const SCAN_CHUNK: usize = 4 << 20;
/// `$MFTMirr` duplicates the first four records at the very least.
const MIRRORED_RECORDS: u64 = 4;
/// Ceiling for metadata values loaded whole: NTFS caps attribute lists at 256 KiB, `$EA` at
/// 64 KiB and reparse data at 16 KiB.
const MAX_METADATA: u64 = 256 << 10;
/// Size of a record header before NTFS 3.1 appended the record's own number to it.
const HEADER: usize = 42;
/// Records that stay allocated in `$MFT`'s bitmap whether or not anything uses them: they are
/// set aside for the extension records of `$MFT` itself.
const RESERVED: Range<u64> = 16..24;

const IN_USE: u16 = 0x0001;
const DIRECTORY: u16 = 0x0002;
const END_OF_ATTRIBUTES: u32 = 0xFFFF_FFFF;
/// The base-record field of a record that is not an extension.
const NO_BASE: FileRef = FileRef {
    record: 0,
    sequence: 0,
};

/// One in-use MFT record: either a file's base record or an extension holding more of its
/// attributes.
struct Record {
    sequence: u16,
    hard_links: u16,
    is_directory: bool,
    base: FileRef,
    extents: Vec<Extent>,
}

/// An attribute as one record holds it; a non-resident stream may span several.
struct Extent {
    /// First VCN this extent maps; zero for resident attributes.
    lowest_vcn: u64,
    /// The attribute's identifier, unique within its record.
    instance: u16,
    stream: Stream,
}

impl Extent {
    /// Orders the extents of a file so that each stream's follow one another by VCN.
    fn key(&self) -> (AttrType, &NtfsName, u64) {
        (self.stream.ty, &self.stream.name, self.lowest_vcn)
    }
}

/// Reads the entire MFT and returns its files in record order.
pub(crate) fn load(
    reader: &dyn BlockReader,
    boot: &BootSector,
    diagnostics: &mut Vec<Diagnostic>,
) -> Result<Vec<File>, Error> {
    let (mft, bitmap) = bootstrap(reader, boot)?;
    let mut records = scan(reader, boot, &mft, bitmap.as_ref(), diagnostics);

    let mut files = Vec::new();
    for number in 0..records.len() {
        let Some(base) = records[number].take_if(|record| record.base == NO_BASE) else {
            continue;
        };
        let number = number as u64;
        let owner = FileRef {
            record: number,
            sequence: base.sequence,
        };
        let mut extents = base.extents;
        let mut streams = extents.iter().map(|extent| &extent.stream);
        let list = streams.find(|stream| stream.ty == AttrType::ATTRIBUTE_LIST);
        let list = decode(reader, boot, number, list, attribute_list, diagnostics);
        // Only what the list names is taken from an extension record, and only from one that
        // names this file as its base.
        let mut claimed = Vec::new();
        for entry in list.unwrap_or_default() {
            let found = if entry.file.record == number {
                entry.file == owner && extents.iter().any(|extent| entry.names(extent))
            } else {
                claim(&mut records, owner, &entry)
                    .map(|extent| claimed.push(extent))
                    .is_some()
            };
            if !found {
                let (ty, vcn, holder) = (entry.ty, entry.lowest_vcn, entry.file.record);
                let record = number;
                diagnostics.push(Diagnostic::UnmatchedListEntry {
                    record,
                    ty,
                    vcn,
                    holder,
                });
            }
        }
        extents.extend(claimed);
        let mut file = File {
            record: number,
            sequence: base.sequence,
            hard_links: base.hard_links,
            is_directory: base.is_directory,
            standard_info: None,
            names: Vec::new(),
            streams: Vec::new(),
            reparse: None,
            wsl: WslMetadata::default(),
        };
        assemble(&mut file, extents, diagnostics);
        validate(&file, boot, diagnostics);
        // Unlike names and timestamps these may be non-resident, so they are decoded only now.
        let reparse = file.stream(AttrType::REPARSE_POINT, "");
        file.reparse = decode(
            reader,
            boot,
            number,
            reparse,
            ReparsePoint::parse,
            diagnostics,
        );
        let ea = file.stream(AttrType::EA, "");
        let wsl = decode(reader, boot, number, ea, WslMetadata::parse, diagnostics);
        file.wsl = wsl.unwrap_or_default();
        files.push(file);
    }
    // Whatever is left extends a base record that never claimed it, or not all of it.
    for (number, record) in records.iter().enumerate() {
        if let Some(record) = record {
            let (record, base) = (number as u64, record.base.record);
            diagnostics.push(Diagnostic::OrphanExtension { record, base });
        }
    }
    verify_mirror(reader, boot, &mft, &files, diagnostics);
    Ok(files)
}

/// Assembles the complete `$MFT` data stream from record 0, following its attribute list into
/// extension records when the MFT is fragmented enough to need them. Also returns the head of
/// record 0's bitmap of records in use, if it has one.
fn bootstrap(
    reader: &dyn BlockReader,
    boot: &BootSector,
) -> Result<(Stream, Option<Stream>), Error> {
    let size = boot.mft_record_size as usize;
    let is_data = |extent: &Extent| {
        let stream = &extent.stream;
        let non_resident = matches!(stream.content, Content::NonResident(_));
        stream.ty == AttrType::DATA && stream.name.units().is_empty() && non_resident
    };
    let parse = |number, raw: &mut [u8], what| {
        let record = parse_record(number, raw, &mut Vec::new()).ok().flatten();
        record.ok_or(Error::MftBootstrap(what))
    };

    let offset = boot.mft_lcn * u64::from(boot.cluster_size);
    let mut raw = vec![0; size];
    reader
        .read_exact_at(offset, &mut raw)
        .map_err(Error::io(offset))?;
    let base = parse(0, &mut raw, "record 0 is damaged")?;
    let owner = FileRef {
        record: 0,
        sequence: base.sequence,
    };
    let mut extents = base.extents;
    let data = extents
        .iter()
        .position(|extent| is_data(extent) && extent.lowest_vcn == 0);
    let data = data.ok_or(Error::MftBootstrap("record 0 has no non-resident $DATA"))?;
    let mut mft = extents.swap_remove(data).stream;
    let is_bitmap = |extent: &Extent| {
        extent.stream.ty == AttrType::BITMAP && extent.stream.name.units().is_empty()
    };
    let bitmap = extents
        .iter()
        .position(is_bitmap)
        .map(|at| extents.swap_remove(at).stream);

    let list = extents
        .iter()
        .find(|extent| extent.stream.ty == AttrType::ATTRIBUTE_LIST);
    let list = match list {
        Some(list) => {
            let list = read_at_most(reader, boot, &list.stream, MAX_METADATA)?;
            attribute_list(&list).ok_or(Error::MftBootstrap("malformed $ATTRIBUTE_LIST"))?
        }
        None => Vec::new(),
    };
    // Entries are sorted by VCN, and each extension record lies in the part of the MFT that
    // the extents before it map, which is what makes the MFT self-describing.
    for entry in list {
        if entry.ty != AttrType::DATA || !entry.name.units().is_empty() || entry.lowest_vcn == 0 {
            continue;
        }
        let offset = entry.file.record.saturating_mul(size as u64);
        if read_stream_range(reader, boot, &mft, offset, &mut raw)? != size {
            return Err(Error::MftBootstrap("extension record lies outside $MFT"));
        }
        let record = parse(entry.file.record, &mut raw, "extension record is damaged")?;
        if record.base != owner || record.sequence != entry.file.sequence {
            return Err(Error::MftBootstrap(
                "extension record belongs to another file",
            ));
        }
        let extent = record
            .extents
            .into_iter()
            .find(|extent| entry.names(extent));
        if !extent.is_some_and(|extent| append(&mut mft, extent)) {
            return Err(Error::MftBootstrap("$DATA extents do not line up"));
        }
    }
    // Every record is read straight off the clusters these runs name.
    let holes = matches!(&mft.content, Content::NonResident(data)
        if data.runs.iter().any(|run| run.lcn.is_none()));
    if holes || mft.sparse || mft.compressed || mft.encrypted {
        return Err(Error::MftBootstrap(
            "$MFT is sparse, compressed or encrypted",
        ));
    }
    Ok((mft, bitmap))
}

/// Compares the first records of `$MFT` with their copies in `$MFTMirr`.
fn verify_mirror(
    reader: &dyn BlockReader,
    boot: &BootSector,
    mft: &Stream,
    files: &[File],
    diagnostics: &mut Vec<Diagnostic>,
) {
    /// The meaningful bytes of a record; whatever follows them is stale and may differ.
    fn used(raw: &mut [u8]) -> Option<&[u8]> {
        if !raw.starts_with(b"FILE") {
            return None;
        }
        fixup::apply(raw, HEADER).ok()?;
        let used = le::u32(raw, 24)? as usize;
        raw.get(..used).filter(|_| used >= HEADER)
    }

    let size = boot.mft_record_size as usize;
    let cluster = u64::from(boot.cluster_size);
    // The mirror fills its cluster when that holds more than four records, unless `$MFTMirr`
    // says that it is smaller.
    let mirror = files.iter().take(2).find(|file| file.record == 1);
    let mirror = mirror.and_then(|file| file.stream(AttrType::DATA, ""));
    let listed = mirror.map_or(u64::MAX, |mirror| mirror.size() / size as u64);
    let records = (cluster / size as u64).min(listed).max(MIRRORED_RECORDS);

    let volume = boot.total_clusters() * cluster;
    let (mut primary, mut copy) = (vec![0; size], vec![0; size]);
    for record in 0..records {
        let within = record * size as u64;
        let start = boot
            .mft_mirr_lcn
            .checked_mul(cluster)
            .and_then(|at| at.checked_add(within));
        let fits = |at: &u64| at.checked_add(size as u64).is_some_and(|end| end <= volume);
        let out_of_volume = Error::OutOfVolume {
            lcn: boot.mft_mirr_lcn,
        };
        let read = start.filter(fits).ok_or(out_of_volume).and_then(|offset| {
            reader
                .read_exact_at(offset, &mut copy)
                .map_err(Error::io(offset))?;
            read_stream_range(reader, boot, mft, within, &mut primary)
        });
        match read {
            Err(error) => diagnostics.push(Diagnostic::MftMirrorUnreadable { record, error }),
            Ok(read) => {
                // A short read leaves stale bytes in the buffer, which prove nothing.
                let primary = used(&mut primary).filter(|_| read == size);
                if primary.is_none() || primary != used(&mut copy) {
                    diagnostics.push(Diagnostic::MftMirrorMismatch { record });
                }
            }
        }
    }
}

/// Parses every record of the MFT, indexed by record number. Free, uninitialised, unreadable
/// and damaged records are `None`; all but a free record that `bitmap` agrees is free leave a
/// diagnostic.
fn scan(
    reader: &dyn BlockReader,
    boot: &BootSector,
    mft: &Stream,
    bitmap: Option<&Stream>,
    diagnostics: &mut Vec<Diagnostic>,
) -> Vec<Option<Record>> {
    let size = boot.mft_record_size as usize;
    let Content::NonResident(data) = &mft.content else {
        return Vec::new();
    };
    // Records past the valid data length were never written, and no MFT outgrows its runs or
    // its device, whatever sizes it states.
    let valid = data.data_size.min(data.initialized_size);
    let end = valid
        .min(mft.backed_size(boot.cluster_size))
        .min(reader.len());
    let end = end - end % size as u64;
    if end != valid {
        diagnostics.push(Diagnostic::TruncatedMft {
            records: end / size as u64,
        });
    }
    let in_use = record_bitmap(reader, boot, bitmap, end / size as u64, diagnostics);
    let allocated = |record: u64| {
        let bits = in_use.get((record / 8) as usize);
        bits.is_some_and(|bits| bits >> (record % 8) & 1 != 0) && !RESERVED.contains(&record)
    };

    let mut records = Vec::new();
    let mut buf = vec![0; end.min(SCAN_CHUNK as u64) as usize];
    for offset in (0..end).step_by(SCAN_CHUNK) {
        let chunk = &mut buf[..(end - offset).min(SCAN_CHUNK as u64) as usize];
        let first = offset / size as u64;
        let mut unreadable = Vec::new();
        match read_stream_range(reader, boot, mft, offset, chunk) {
            Ok(_) => {}
            // One bad sector must not cost four megabytes of records: retry one at a time.
            Err(Error::Io { .. }) => {
                for (record, raw) in (first..).zip(chunk.chunks_mut(size)) {
                    let offset = record * size as u64;
                    if let Err(error) = read_stream_range(reader, boot, mft, offset, raw) {
                        unreadable.push(record);
                        diagnostics.push(Diagnostic::UnreadableRecord { record, error });
                    }
                }
            }
            // A corrupt mapping would fail every one of those retries the same way.
            Err(error) => {
                let (record, ty) = (0, AttrType::DATA);
                diagnostics.push(Diagnostic::UnreadableStream { record, ty, error });
                records.extend(chunk.chunks(size).map(|_| None));
                continue;
            }
        }
        let (parsed, found): (Vec<_>, Vec<_>) = chunk
            .par_chunks_mut(size)
            .enumerate()
            .map(|(index, raw)| {
                let record = first + index as u64;
                let mut found = Vec::new();
                if unreadable.binary_search(&record).is_ok() {
                    return (None, found);
                }
                let parsed = match parse_record(record, raw, &mut found) {
                    // Dropping the slot in silence would also drop its claim on clusters.
                    Ok(None) if allocated(record) => {
                        found.push(Diagnostic::MissingRecord { record });
                        None
                    }
                    Ok(parsed) => parsed,
                    Err(error) => {
                        found.push(Diagnostic::DamagedRecord { record, error });
                        None
                    }
                };
                (parsed, found)
            })
            .unzip();
        records.extend(parsed);
        diagnostics.extend(found.into_iter().flatten());
    }
    records
}

/// Reads the bits of `$MFT`'s bitmap that cover its first `records` records, as far as the
/// extent held in record 0 reaches; records beyond that simply go unchecked.
fn record_bitmap(
    reader: &dyn BlockReader,
    boot: &BootSector,
    bitmap: Option<&Stream>,
    records: u64,
    diagnostics: &mut Vec<Diagnostic>,
) -> Vec<u8> {
    let Some(bitmap) = bitmap else {
        return Vec::new();
    };
    let len = bitmap
        .backed_size(boot.cluster_size)
        .min(records.div_ceil(8));
    let read = zeroed(len).and_then(|mut bits| {
        read_stream_range(reader, boot, bitmap, 0, &mut bits)?;
        Ok(bits)
    });
    read.unwrap_or_else(|error| {
        let (record, ty) = (0, AttrType::BITMAP);
        diagnostics.push(Diagnostic::UnreadableStream { record, ty, error });
        Vec::new()
    })
}

/// Parses the record in `raw`, undoing its fixups in place. `Ok(None)` means the slot holds no
/// live record. Attributes that fail to parse are reported and skipped.
fn parse_record(
    number: u64,
    raw: &mut [u8],
    diagnostics: &mut Vec<Diagnostic>,
) -> Result<Option<Record>, RecordError> {
    match raw.first_chunk() {
        Some(b"FILE") => {}
        // Space the MFT has grown into but never formatted.
        Some([0, 0, 0, 0]) => return Ok(None),
        _ => return Err(RecordError::BadMagic),
    }
    let flags = le::u16(raw, 22).ok_or(RecordError::Malformed)?;
    if flags & IN_USE == 0 {
        return Ok(None);
    }
    fixup::apply(raw, HEADER)?;
    let raw = &*raw;
    // NTFS 3.1 moved the update sequence array back to make room for the record's own number.
    if le::u16(raw, 4) >= Some(48) && le::u32(raw, 44) != Some(number as u32) {
        return Err(RecordError::WrongNumber);
    }

    let layout = || {
        let used = raw.get(..le::u32(raw, 24)? as usize)?;
        let record = Record {
            sequence: le::u16(raw, 16)?,
            hard_links: le::u16(raw, 18)?,
            is_directory: flags & DIRECTORY != 0,
            base: FileRef::from_raw(le::u64(raw, 32)?),
            extents: Vec::new(),
        };
        Some((record, used.get(usize::from(le::u16(raw, 20)?)..)?))
    };
    let (mut record, mut attributes) = layout().ok_or(RecordError::Malformed)?;
    loop {
        let ty = le::u32(attributes, 0).ok_or(RecordError::Malformed)?;
        if ty == END_OF_ATTRIBUTES {
            return Ok(Some(record));
        }
        let len = le::u32(attributes, 4).filter(|&len| len >= 16);
        let split = len.and_then(|len| attributes.split_at_checked(len as usize));
        let (attribute, rest) = split.ok_or(RecordError::Malformed)?;
        match parse_attribute(AttrType(ty), attribute) {
            Some(extent) => record.extents.push(extent),
            None => {
                let ty = AttrType(ty);
                diagnostics.push(Diagnostic::MalformedAttribute { record: number, ty });
            }
        }
        attributes = rest;
    }
}

fn parse_attribute(ty: AttrType, attribute: &[u8]) -> Option<Extent> {
    let name = attribute.get(usize::from(le::u16(attribute, 10)?)..)?;
    let name = NtfsName::from_le_bytes(name.get(..2 * usize::from(*attribute.get(9)?))?);
    let flags = le::u16(attribute, 12)?;
    let instance = le::u16(attribute, 14)?;
    let (lowest_vcn, content) = if *attribute.get(8)? == 0 {
        let value = attribute.get(usize::from(le::u16(attribute, 20)?)..)?;
        (
            0,
            Content::Resident(value.get(..le::u32(attribute, 16)? as usize)?.into()),
        )
    } else {
        let lowest_vcn = le::u64(attribute, 16)?;
        let highest_vcn = le::u64(attribute, 24)?;
        let pairs = attribute.get(usize::from(le::u16(attribute, 32)?)..)?;
        let runs = runlist::decode(pairs, lowest_vcn)?;
        let end = runs.last().map_or(lowest_vcn, |run| run.vcn + run.clusters);
        // An extent states its last VCN, so an empty one states the VCN before its first.
        // Like ntfs-3g, also accept the zero that some writers leave in an empty stream.
        if highest_vcn.wrapping_add(1) != end && (highest_vcn, end) != (0, 0) {
            return None;
        }
        // Only the extent that opens a stream carries its sizes; the header of any other may
        // end before them.
        let size = |at| {
            if lowest_vcn == 0 {
                le::u64(attribute, at)
            } else {
                Some(0)
            }
        };
        let data = NonResident {
            runs,
            compression_unit: le::u16(attribute, 34)?,
            allocated_size: size(40)?,
            data_size: size(48)?,
            initialized_size: size(56)?,
        };
        (lowest_vcn, Content::NonResident(data))
    };
    let stream = Stream {
        ty,
        name,
        compressed: flags & 0x0001 != 0,
        encrypted: flags & 0x4000 != 0,
        sparse: flags & 0x8000 != 0,
        content,
    };
    Some(Extent {
        lowest_vcn,
        instance,
        stream,
    })
}

/// One `$ATTRIBUTE_LIST` entry: which record holds which extent of which attribute.
struct ListEntry {
    ty: AttrType,
    name: NtfsName,
    lowest_vcn: u64,
    file: FileRef,
    instance: u16,
}

impl ListEntry {
    /// Whether `extent` is the one this entry describes.
    fn names(&self, extent: &Extent) -> bool {
        let stream = &extent.stream;
        (self.ty, &self.name, self.lowest_vcn, self.instance)
            == (stream.ty, &stream.name, extent.lowest_vcn, extent.instance)
    }
}

/// Parses an `$ATTRIBUTE_LIST` value.
fn attribute_list(mut list: &[u8]) -> Option<Vec<ListEntry>> {
    let mut entries = Vec::new();
    while !list.is_empty() {
        let (entry, rest) = list.split_at_checked(usize::from(le::u16(list, 4)?))?;
        // 26 bytes of fixed fields, then the name wherever the entry says it is.
        let instance = le::u16(entry, 24)?;
        let name = entry
            .get(usize::from(entry[7])..)?
            .get(..2 * usize::from(entry[6]))?;
        entries.push(ListEntry {
            ty: AttrType(le::u32(entry, 0)?),
            name: NtfsName::from_le_bytes(name),
            lowest_vcn: le::u64(entry, 8)?,
            file: FileRef::from_raw(le::u64(entry, 16)?),
            instance,
        });
        list = rest;
    }
    Some(entries)
}

/// Takes the extent that `entry` describes out of the extension record it names, provided
/// that record extends `owner`.
fn claim(records: &mut [Option<Record>], owner: FileRef, entry: &ListEntry) -> Option<Extent> {
    let slot = records.get_mut(usize::try_from(entry.file.record).ok()?)?;
    let record = slot
        .as_mut()
        .filter(|record| record.base == owner && record.sequence == entry.file.sequence)?;
    let at = record
        .extents
        .iter()
        .position(|extent| entry.names(extent))?;
    let extent = record.extents.swap_remove(at);
    // An extension record is spent once it is empty; anything that no entry claims keeps it
    // around to be reported as orphaned.
    if record.extents.is_empty() {
        *slot = None;
    }
    Some(extent)
}

/// Sorts a file's extents into its decoded names and timestamps and its stitched streams.
fn assemble(file: &mut File, mut extents: Vec<Extent>, diagnostics: &mut Vec<Diagnostic>) {
    let record = file.record;
    // Stable, so hard links keep the order they have on disk.
    extents.sort_by(|a, b| a.key().cmp(&b.key()));
    for extent in extents {
        let ty = extent.stream.ty;
        let decoded = match &extent.stream.content {
            Content::Resident(value) if ty == AttrType::STANDARD_INFORMATION => {
                StandardInformation::parse(value).map(|info| file.standard_info = Some(info))
            }
            Content::Resident(value) if ty == AttrType::FILE_NAME => {
                FileName::parse(value).map(|name| file.names.push(name))
            }
            Content::NonResident(_) => {
                let vcn = extent.lowest_vcn;
                let same = |head: &&mut Stream| head.ty == ty && head.name == extent.stream.name;
                let gap = Diagnostic::ExtentGap { record, ty, vcn };
                match file.streams.last_mut().filter(same) {
                    // A second head would leave two streams answering to one name.
                    Some(_) if vcn == 0 => {
                        diagnostics.push(Diagnostic::DuplicateStream { record, ty });
                    }
                    Some(head) => {
                        if !append(head, extent) {
                            diagnostics.push(gap);
                        }
                    }
                    None if vcn == 0 => file.streams.push(extent.stream),
                    None => diagnostics.push(gap),
                }
                Some(())
            }
            Content::Resident(_) => {
                file.streams.push(extent.stream);
                Some(())
            }
        };
        if decoded.is_none() {
            diagnostics.push(Diagnostic::MalformedAttribute { record, ty });
        }
    }
}

/// Reports every non-resident stream of `file` whose sizes contradict one another or its
/// runs, or whose runs leave the volume, so that the damage is known before anything reads it.
fn validate(file: &File, boot: &BootSector, diagnostics: &mut Vec<Diagnostic>) {
    let record = file.record;
    for stream in &file.streams {
        let Content::NonResident(data) = &stream.content else {
            continue;
        };
        let ty = stream.ty;
        let mapped = data.clusters().checked_mul(boot.cluster_size.into());
        let ordered = data.initialized_size <= data.data_size
            && data.data_size <= data.allocated_size
            && mapped == Some(data.allocated_size);
        if !ordered {
            diagnostics.push(Diagnostic::InconsistentSizes { record, ty });
        }
        let leaves = |&(lcn, clusters): &(u64, u64)| {
            lcn.checked_add(clusters)
                .is_none_or(|end| end > boot.total_clusters())
        };
        let mut real = data
            .runs
            .iter()
            .filter_map(|run| Some((run.lcn?, run.clusters)));
        if let Some((lcn, _)) = real.find(leaves) {
            diagnostics.push(Diagnostic::RunOutOfVolume { record, ty, lcn });
        }
    }
}

/// Appends a continuation extent to `stream` if it starts exactly where the stream ends.
fn append(stream: &mut Stream, extent: Extent) -> bool {
    match (&mut stream.content, extent.stream.content) {
        (Content::NonResident(head), Content::NonResident(tail))
            if head.clusters() == extent.lowest_vcn =>
        {
            head.runs.extend(tail.runs);
            true
        }
        _ => false,
    }
}

/// Loads `stream` whole and decodes it; a stream that cannot be read or decoded is reported
/// and treated like an absent one.
fn decode<T>(
    reader: &dyn BlockReader,
    boot: &BootSector,
    record: u64,
    stream: Option<&Stream>,
    parse: impl FnOnce(&[u8]) -> Option<T>,
    diagnostics: &mut Vec<Diagnostic>,
) -> Option<T> {
    let stream = stream?;
    let ty = stream.ty;
    let decoded = match read_at_most(reader, boot, stream, MAX_METADATA) {
        Ok(value) => parse(&value).ok_or(Diagnostic::MalformedAttribute { record, ty }),
        Err(error) => Err(Diagnostic::UnreadableStream { record, ty, error }),
    };
    decoded
        .map_err(|diagnostic| diagnostics.push(diagnostic))
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Run;

    #[test]
    fn parses_continuation_extent_without_sizes() {
        // Extent of 3 clusters from VCN 7 whose mapping pairs start right behind the 40-byte
        // header that every non-resident extent has; only a first extent goes on to 64 bytes.
        let mut attribute = vec![0; 48];
        attribute[8] = 1;
        attribute[14] = 5;
        attribute[16] = 7;
        attribute[24] = 9;
        attribute[32] = 40;
        attribute[40..44].copy_from_slice(&[0x11, 0x03, 0x64, 0x00]);
        let extent = parse_attribute(AttrType::DATA, &attribute).unwrap();
        assert_eq!((extent.lowest_vcn, extent.instance), (7, 5));
        let Content::NonResident(data) = extent.stream.content else {
            panic!("resident")
        };
        assert_eq!(
            data.runs,
            [Run {
                vcn: 7,
                lcn: Some(100),
                clusters: 3
            }]
        );

        // The extent that opens a stream is nothing without them.
        (attribute[16], attribute[24]) = (0, 2);
        assert!(parse_attribute(AttrType::DATA, &attribute).is_none());
    }
}
