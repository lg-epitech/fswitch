//! `$MFT`: bootstrap from record 0, bulk scan, and stitching of records into files.

use rayon::prelude::*;

use crate::attr::{
    AttrType, Content, FileName, FileRef, NonResident, NtfsName, ReparsePoint, StandardInformation,
    Stream, WslMetadata,
};
use crate::stream::{read_at_most, read_stream_range};
use crate::{BlockReader, BootSector, Diagnostic, Error, File, RecordError, fixup, le, runlist};

/// Bytes of `$MFT` read per sequential request, then parsed in parallel.
const SCAN_CHUNK: usize = 4 << 20;
/// `$MFTMirr` duplicates the first four records.
const MIRRORED_RECORDS: u64 = 4;
/// Ceiling for metadata values loaded whole: NTFS caps attribute lists at 256 KiB, `$EA` at
/// 64 KiB and reparse data at 16 KiB.
const MAX_METADATA: u64 = 256 << 10;

const IN_USE: u16 = 0x0001;
const DIRECTORY: u16 = 0x0002;
const END_OF_ATTRIBUTES: u32 = 0xFFFF_FFFF;
/// The base-record field of a record that is not an extension.
const NO_BASE: FileRef = FileRef { record: 0, sequence: 0 };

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
    let mft = bootstrap(reader, boot)?;
    verify_mirror(reader, boot, &mft, diagnostics);
    let mut records = scan(reader, boot, &mft, diagnostics);

    let mut files = Vec::new();
    for number in 0..records.len() {
        let Some(base) = records[number].take_if(|record| record.base == NO_BASE) else {
            continue;
        };
        let number = number as u64;
        let owner = FileRef { record: number, sequence: base.sequence };
        let mut extents = base.extents;
        for extension in extension_records(reader, boot, number, &extents, diagnostics) {
            let slot = usize::try_from(extension).ok().and_then(|slot| records.get_mut(slot));
            match slot.and_then(|slot| slot.take_if(|record| record.base == owner)) {
                Some(record) => extents.extend(record.extents),
                None => {
                    diagnostics.push(Diagnostic::MissingExtension { record: number, extension })
                }
            }
        }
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
        // Unlike names and timestamps these may be non-resident, so they are decoded only now.
        let reparse = file.stream(AttrType::REPARSE_POINT, "");
        file.reparse = decode(reader, boot, number, reparse, ReparsePoint::parse, diagnostics);
        let ea = file.stream(AttrType::EA, "");
        let wsl = decode(reader, boot, number, ea, WslMetadata::parse, diagnostics);
        file.wsl = wsl.unwrap_or_default();
        files.push(file);
    }
    // Whatever is left extends a base record that never claimed it.
    for (number, record) in records.iter().enumerate() {
        if let Some(record) = record {
            let (record, base) = (number as u64, record.base.record);
            diagnostics.push(Diagnostic::OrphanExtension { record, base });
        }
    }
    Ok(files)
}

/// Assembles the complete `$MFT` data stream from record 0, following its attribute list into
/// extension records when the MFT is fragmented enough to need them.
fn bootstrap(reader: &dyn BlockReader, boot: &BootSector) -> Result<Stream, Error> {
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
    reader.read_exact_at(offset, &mut raw).map_err(Error::io(offset))?;
    let mut extents = parse(0, &mut raw, "record 0 is damaged")?.extents;
    let data = extents.iter().position(|extent| is_data(extent) && extent.lowest_vcn == 0);
    let data = data.ok_or(Error::MftBootstrap("record 0 has no non-resident $DATA"))?;
    let mut mft = extents.swap_remove(data).stream;

    let Some(list) = extents.iter().find(|extent| extent.stream.ty == AttrType::ATTRIBUTE_LIST)
    else {
        return Ok(mft);
    };
    let list = read_at_most(reader, boot, &list.stream, MAX_METADATA)?;
    let list = attribute_list(&list).ok_or(Error::MftBootstrap("malformed $ATTRIBUTE_LIST"))?;
    // Entries are sorted by VCN, and each extension record lies in the part of the MFT that
    // the extents before it map, which is what makes the MFT self-describing.
    for entry in list {
        if entry.ty != AttrType::DATA || entry.named || entry.lowest_vcn == 0 {
            continue;
        }
        let offset = entry.file.record.saturating_mul(size as u64);
        if read_stream_range(reader, boot, &mft, offset, &mut raw)? != size {
            return Err(Error::MftBootstrap("extension record lies outside $MFT"));
        }
        let record = parse(entry.file.record, &mut raw, "extension record is damaged")?;
        let mut continuations = record.extents.into_iter();
        let extent = continuations.find(|e| is_data(e) && e.lowest_vcn == entry.lowest_vcn);
        if !extent.is_some_and(|extent| append(&mut mft, extent)) {
            return Err(Error::MftBootstrap("$DATA extents do not line up"));
        }
    }
    Ok(mft)
}

/// Compares the first records of `$MFT` with their copies in `$MFTMirr`.
fn verify_mirror(
    reader: &dyn BlockReader,
    boot: &BootSector,
    mft: &Stream,
    diagnostics: &mut Vec<Diagnostic>,
) {
    /// The meaningful bytes of a record; whatever follows them is stale and may differ.
    fn used(raw: &mut [u8]) -> Option<&[u8]> {
        fixup::apply(raw).ok()?;
        raw.get(..le::u32(raw, 24)? as usize)
    }

    let size = boot.mft_record_size as usize;
    let (mut primary, mut mirror) = (vec![0; size], vec![0; size]);
    for record in 0..MIRRORED_RECORDS {
        let within = record * size as u64;
        let offset = boot.mft_mirr_lcn * u64::from(boot.cluster_size) + within;
        let read = reader
            .read_exact_at(offset, &mut mirror)
            .map_err(Error::io(offset))
            .and_then(|()| read_stream_range(reader, boot, mft, within, &mut primary));
        match read {
            Err(error) => diagnostics.push(Diagnostic::MftMirrorUnreadable { record, error }),
            Ok(_) => {
                let (primary, mirror) = (used(&mut primary), used(&mut mirror));
                if primary.is_none() || primary != mirror {
                    diagnostics.push(Diagnostic::MftMirrorMismatch { record });
                }
            }
        }
    }
}

/// Parses every record of the MFT, indexed by record number. Free, uninitialised, unreadable
/// and damaged records are `None`; the latter two leave a diagnostic.
fn scan(
    reader: &dyn BlockReader,
    boot: &BootSector,
    mft: &Stream,
    diagnostics: &mut Vec<Diagnostic>,
) -> Vec<Option<Record>> {
    let size = boot.mft_record_size as usize;
    // Records past the valid data length were never written, and no MFT outgrows its device.
    let end = match &mft.content {
        Content::NonResident(data) => data.data_size.min(data.initialized_size).min(reader.len()),
        Content::Resident(_) => 0,
    };
    let end = end - end % size as u64;

    let mut records = Vec::new();
    let mut buf = vec![0; SCAN_CHUNK.min(end as usize)];
    for offset in (0..end).step_by(SCAN_CHUNK) {
        let chunk = &mut buf[..SCAN_CHUNK.min((end - offset) as usize)];
        let first = offset / size as u64;
        if read_stream_range(reader, boot, mft, offset, chunk).is_err() {
            // One bad sector must not cost four megabytes of records: retry one at a time.
            for (record, raw) in (first..).zip(chunk.chunks_mut(size)) {
                let offset = record * size as u64;
                if let Err(error) = read_stream_range(reader, boot, mft, offset, raw) {
                    raw.fill(0);
                    diagnostics.push(Diagnostic::UnreadableRecord { record, error });
                }
            }
        }
        let (parsed, found): (Vec<_>, Vec<_>) = chunk
            .par_chunks_mut(size)
            .enumerate()
            .map(|(index, raw)| {
                let record = first + index as u64;
                let mut found = Vec::new();
                let parsed = parse_record(record, raw, &mut found).unwrap_or_else(|error| {
                    found.push(Diagnostic::DamagedRecord { record, error });
                    None
                });
                (parsed, found)
            })
            .unzip();
        records.extend(parsed);
        diagnostics.extend(found.into_iter().flatten());
    }
    records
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
    fixup::apply(raw)?;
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
    let (lowest_vcn, content) = if *attribute.get(8)? == 0 {
        let value = attribute.get(usize::from(le::u16(attribute, 20)?)..)?;
        (0, Content::Resident(value.get(..le::u32(attribute, 16)? as usize)?.into()))
    } else {
        let lowest_vcn = le::u64(attribute, 16)?;
        let highest_vcn = le::u64(attribute, 24)?;
        let pairs = attribute.get(usize::from(le::u16(attribute, 32)?)..)?;
        let runs = runlist::decode(pairs, lowest_vcn)?;
        let end = runs.last().map_or(lowest_vcn, |run| run.vcn + run.clusters);
        // Like ntfs-3g, accept the zero some writers leave here instead of the last VCN; an
        // empty extent stores -1.
        if highest_vcn != 0 && highest_vcn.wrapping_add(1) != end {
            return None;
        }
        let data = NonResident {
            runs,
            compression_unit: *attribute.get(34)?,
            allocated_size: le::u64(attribute, 40)?,
            data_size: le::u64(attribute, 48)?,
            initialized_size: le::u64(attribute, 56)?,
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
    Some(Extent { lowest_vcn, stream })
}

struct ListEntry {
    ty: AttrType,
    named: bool,
    lowest_vcn: u64,
    file: FileRef,
}

/// Parses an `$ATTRIBUTE_LIST` value.
fn attribute_list(mut list: &[u8]) -> Option<Vec<ListEntry>> {
    let mut entries = Vec::new();
    while !list.is_empty() {
        let (entry, rest) = list.split_at_checked(usize::from(le::u16(list, 4)?))?;
        entries.push(ListEntry {
            ty: AttrType(le::u32(entry, 0)?),
            named: *entry.get(6)? != 0,
            lowest_vcn: le::u64(entry, 8)?,
            file: FileRef::from_raw(le::u64(entry, 16)?),
        });
        list = rest;
    }
    Some(entries)
}

/// Numbers of the extension records that the attribute list of base record `number` names.
fn extension_records(
    reader: &dyn BlockReader,
    boot: &BootSector,
    number: u64,
    extents: &[Extent],
    diagnostics: &mut Vec<Diagnostic>,
) -> Vec<u64> {
    let mut streams = extents.iter().map(|extent| &extent.stream);
    let list = streams.find(|stream| stream.ty == AttrType::ATTRIBUTE_LIST);
    let entries = decode(reader, boot, number, list, attribute_list, diagnostics);
    let extensions = entries.iter().flatten().map(|entry| entry.file.record);
    let mut extensions: Vec<u64> = extensions.filter(|&record| record != number).collect();
    extensions.sort_unstable();
    extensions.dedup();
    extensions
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
            Content::NonResident(_) if extent.lowest_vcn != 0 => {
                let vcn = extent.lowest_vcn;
                let same = |head: &&mut Stream| head.ty == ty && head.name == extent.stream.name;
                let head = file.streams.last_mut().filter(same);
                if !head.is_some_and(|head| append(head, extent)) {
                    diagnostics.push(Diagnostic::ExtentGap { record, ty, vcn });
                }
                Some(())
            }
            _ => {
                file.streams.push(extent.stream);
                Some(())
            }
        };
        if decoded.is_none() {
            diagnostics.push(Diagnostic::MalformedAttribute { record, ty });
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
    decoded.map_err(|diagnostic| diagnostics.push(diagnostic)).ok()
}
