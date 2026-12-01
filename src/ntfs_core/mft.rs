//! `$MFT`: bootstrap from record 0, bulk scan, and stitching of records into files.

use std::mem;
use std::ops::{Range, RangeInclusive};

use rayon::prelude::*;

use crate::ntfs_core::attr::{
    AttrType, Content, FileName, FileRef, InterixKind, NonResident, NtfsName, ReparsePoint,
    StandardInformation, Stream, WslMetadata,
};
use crate::ntfs_core::bitmap::stored_len;
use crate::ntfs_core::stream::{read_at_most, read_stream_range, zeroed};
use crate::ntfs_core::{
    BlockReader, BootSector, Diagnostic, Error, File, RecordError, Run, fixup, le, runlist,
};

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
/// `FILE_ATTRIBUTE_SYSTEM`, which Interix sets on what is no regular file.
const SYSTEM: u32 = 0x0004;
/// The sizes that an Interix symlink or device node can have: the magic and a UTF-16 code
/// unit at the least, and at the most the magic and a path of as many units as ntfs-3g
/// writes, which is `PATH_MAX`.
const INTERIX_SIZES: RangeInclusive<u64> = 10..=8200;

/// One in-use MFT record: either a file's base record or an extension holding more of its
/// attributes.
#[derive(Clone)]
struct Record {
    sequence: u16,
    hard_links: u16,
    is_directory: bool,
    /// The file that an extension record belongs to; `None` in a base record, whose field is
    /// zero.
    base: Option<FileRef>,
    extents: Vec<Extent>,
}

/// What the scan made of one slot of the MFT.
enum Slot {
    /// An in-use record holding attributes that no file has taken yet.
    Live(Record),
    /// An in-use record whose attributes have all gone to its file.
    Spent,
    /// A record marked free, or space that was never formatted.
    Free,
    /// A record that could not be read or parsed, as already reported.
    Lost,
}

/// An attribute as one record holds it; a non-resident stream may span several.
#[derive(Clone)]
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
    let (mft, mirrored) = bootstrap(reader, boot, diagnostics)?;
    let mut slots = scan(reader, boot, &mft, diagnostics);
    // A record 0 that the scan found no more usable than the bootstrap did, and has said so,
    // gives way to the copy that stood in there. So does one that has `$MFT` lie elsewhere
    // than the copy found it: the clusters that the records are in would pass for leaked, and
    // its size for their number. One that parses and agrees stays, as what the volume holds,
    // however unfit it was to locate `$MFT`.
    if let (Some(slot), Some((record, found))) = (slots.first_mut(), mirrored)
        && !matches!(slot, Slot::Live(primary)
            if primary.base.is_none() && opening_data(primary) == opening_data(&record))
    {
        *slot = Slot::Live(record);
        diagnostics.extend(found);
    }
    restore(reader, boot, &mut slots, diagnostics);

    let mut files = Vec::new();
    for number in 0..slots.len() {
        let slot = &mut slots[number];
        if !matches!(slot, Slot::Live(record) if record.base.is_none()) {
            continue;
        }
        let Slot::Live(base) = mem::replace(slot, Slot::Spent) else {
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
                claim(&mut slots, owner, &entry)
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
            interix: None,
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
        file.interix = interix(reader, boot, &file, diagnostics);
        files.push(file);
    }
    // Whatever is left extends a base record that never claimed it, or not all of it.
    for (record, slot) in (0..).zip(&slots) {
        if let Slot::Live(Record {
            base: Some(base), ..
        }) = slot
        {
            let base = base.record;
            diagnostics.push(Diagnostic::OrphanExtension { record, base });
        }
    }
    verify_bitmap(reader, boot, &mft, &files, &slots, diagnostics);
    verify_mirror(reader, boot, &mft, &files, diagnostics);
    Ok(files)
}

/// Record 0 as `$MFTMirr` holds it, with whatever was found wrong with its attributes.
type Mirrored = (Record, Vec<Diagnostic>);

/// Locates `$MFT` through record 0. One that cannot be used, or that locates only part of what
/// its copy in `$MFTMirr` locates in full, gives way to that copy, which is then returned as
/// well.
fn bootstrap(
    reader: &dyn BlockReader,
    boot: &BootSector,
    diagnostics: &mut Vec<Diagnostic>,
) -> Result<(Stream, Option<Mirrored>), Error> {
    // The scan parses the primary again, and reports whatever is wrong with its attributes.
    let (partial, error) = match locate(reader, boot, boot.mft_lcn, &mut Vec::new()) {
        Ok((mft, _)) => match whole(boot, &mft) {
            Ok(()) => return Ok((mft, None)),
            Err(error) => (Some(mft), error),
        },
        Err(error) => (None, error),
    };
    let mut found = Vec::new();
    let copy = locate(reader, boot, boot.mft_mirr_lcn, &mut found).ok();
    // Part of `$MFT` is better than none of it, but no better in the copy than in the primary.
    let copy = copy.filter(|(mft, _)| partial.is_none() || whole(boot, mft).is_ok());
    match (copy, partial) {
        (Some((mft, copy)), _) => {
            let (record, error) = (0, Some(error));
            diagnostics.push(Diagnostic::MftFromMirror { record, error });
            Ok((mft, Some((copy, found))))
        }
        // The scan and the checks of every stream report what these runs lack.
        (None, Some(mft)) => Ok((mft, None)),
        // Whatever the copy lacks, the primary's failure is the one worth reporting.
        (None, None) => Err(error),
    }
}

/// Whether the runs of `mft` locate every record that it holds: none of them leaves the
/// volume, and they reach the end of its valid data.
fn whole(boot: &BootSector, mft: &Stream) -> Result<(), Error> {
    let Content::NonResident(data) = &mft.content else {
        return Ok(());
    };
    if let Some(lcn) = stray_run(boot, data) {
        return Err(Error::OutOfVolume { lcn });
    }
    let vcn = data.clusters();
    if vcn.saturating_mul(boot.cluster_size.into()) < data.data_size.min(data.initialized_size) {
        return Err(Error::Unmapped { vcn });
    }
    Ok(())
}

/// The unnamed, non-resident `$DATA` that `record` holds from its first cluster on, which in
/// record 0 is where `$MFT` lies.
fn opening_data(record: &Record) -> Option<&NonResident> {
    let mut extents = record.extents.iter().filter(|extent| {
        extent.lowest_vcn == 0
            && extent.stream.ty == AttrType::DATA
            && extent.stream.name.units().is_empty()
    });
    extents.find_map(|extent| match &extent.stream.content {
        Content::NonResident(data) => Some(data),
        Content::Resident(_) => None,
    })
}

/// Assembles the complete `$MFT` data stream from the copy of record 0 at `lcn`, following its
/// attribute list into extension records when the MFT is fragmented enough to need them. Also
/// returns the record itself.
fn locate(
    reader: &dyn BlockReader,
    boot: &BootSector,
    lcn: u64,
    diagnostics: &mut Vec<Diagnostic>,
) -> Result<(Stream, Record), Error> {
    let size = boot.mft_record_size as usize;
    let is_data = |extent: &Extent| {
        let stream = &extent.stream;
        let non_resident = matches!(stream.content, Content::NonResident(_));
        stream.ty == AttrType::DATA && stream.name.units().is_empty() && non_resident
    };
    let mut raw = vec![0; size];
    let offset = lcn * u64::from(boot.cluster_size);
    reader
        .read_exact_at(offset, &mut raw)
        .map_err(Error::io(offset))?;
    let base = parse_record(0, &mut raw, diagnostics).ok().flatten();
    let base = base.ok_or(Error::MftBootstrap("record 0 is damaged"))?;
    if base.base.is_some() {
        return Err(Error::MftBootstrap("record 0 is an extension record"));
    }
    let owner = FileRef {
        record: 0,
        sequence: base.sequence,
    };
    let mut extents = base.extents.clone();
    let data = extents
        .iter()
        .position(|extent| is_data(extent) && extent.lowest_vcn == 0);
    let data = data.ok_or(Error::MftBootstrap("record 0 has no non-resident $DATA"))?;
    let mut mft = extents.swap_remove(data).stream;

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
        // Record 0 may hold further extents itself, and is no extension record to be read back
        // as one.
        let extent = if entry.file == owner {
            let at = extents.iter().position(|extent| entry.names(extent));
            at.map(|at| extents.swap_remove(at))
        } else {
            let offset = entry.file.record.saturating_mul(size as u64);
            if read_stream_range(reader, boot, &mft, offset, &mut raw)? != size {
                return Err(Error::MftBootstrap("extension record lies outside $MFT"));
            }
            // The scan comes by this record too, and reports what its attributes lack.
            let record = parse_record(entry.file.record, &mut raw, &mut Vec::new());
            let record = record.ok().flatten();
            let record = record.ok_or(Error::MftBootstrap("extension record is damaged"))?;
            if record.base != Some(owner) || record.sequence != entry.file.sequence {
                return Err(Error::MftBootstrap(
                    "extension record belongs to another file",
                ));
            }
            let mut extents = record.extents.into_iter();
            extents.find(|extent| entry.names(extent))
        };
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
    Ok((mft, base))
}

/// Has the copies in `$MFTMirr` stand in for those of the records behind record 0 that the
/// scan lost, each of which it has reported, or found blank, as none of them ever is. A copy is
/// taken only if it lies within the volume and parses as a base record, which from NTFS 3.1 on
/// means that it carries the number of the one it replaces.
fn restore(
    reader: &dyn BlockReader,
    boot: &BootSector,
    slots: &mut [Slot],
    diagnostics: &mut Vec<Diagnostic>,
) {
    let size = u64::from(boot.mft_record_size);
    let cluster = u64::from(boot.cluster_size);
    let (mirror, volume) = (boot.mft_mirr_lcn * cluster, boot.total_clusters() * cluster);
    let mut raw = vec![0; size as usize];
    for (record, slot) in (0..MIRRORED_RECORDS).zip(slots).skip(1) {
        if !matches!(slot, Slot::Lost | Slot::Free) {
            continue;
        }
        let mut found = Vec::new();
        let offset = mirror + record * size;
        let read = offset + size <= volume && reader.read_exact_at(offset, &mut raw).is_ok();
        let copy = read
            .then(|| parse_record(record, &mut raw, &mut found).ok().flatten())
            .flatten();
        if let Some(copy) = copy.filter(|copy| copy.base.is_none()) {
            *slot = Slot::Live(copy);
            let error = None;
            diagnostics.push(Diagnostic::MftFromMirror { record, error });
            diagnostics.extend(found);
        }
    }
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
    if listed < MIRRORED_RECORDS {
        diagnostics.push(Diagnostic::MftMirrorTruncated { records: listed });
    }
    let records = (cluster / size as u64).max(MIRRORED_RECORDS).min(listed);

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

/// Parses every record of the MFT, indexed by record number. Unreadable and damaged records
/// leave a diagnostic.
fn scan(
    reader: &dyn BlockReader,
    boot: &BootSector,
    mft: &Stream,
    diagnostics: &mut Vec<Diagnostic>,
) -> Vec<Slot> {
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

    let mut slots = Vec::new();
    let mut buf = vec![0; end.min(SCAN_CHUNK as u64) as usize];
    for offset in (0..end).step_by(SCAN_CHUNK) {
        let chunk = &mut buf[..(end - offset).min(SCAN_CHUNK as u64) as usize];
        let first = offset / size as u64;
        let lost = read_records(reader, boot, mft, &data.runs, offset, chunk, diagnostics);
        let (parsed, found): (Vec<_>, Vec<_>) = chunk
            .par_chunks_mut(size)
            .enumerate()
            .map(|(index, raw)| {
                let record = first + index as u64;
                let mut found = Vec::new();
                if lost.binary_search(&record).is_ok() {
                    return (Slot::Lost, found);
                }
                let slot = match parse_record(record, raw, &mut found) {
                    Ok(Some(parsed)) => Slot::Live(parsed),
                    Ok(None) => Slot::Free,
                    Err(error) => {
                        found.push(Diagnostic::DamagedRecord { record, error });
                        Slot::Lost
                    }
                };
                (slot, found)
            })
            .unzip();
        slots.extend(parsed);
        diagnostics.extend(found.into_iter().flatten());
    }
    slots
}

/// Fills `chunk` with the records of `$MFT` from byte `offset` on. Returns the numbers of
/// those that could not be read, in ascending order; each is covered by a diagnostic.
fn read_records(
    reader: &dyn BlockReader,
    boot: &BootSector,
    mft: &Stream,
    runs: &[Run],
    offset: u64,
    chunk: &mut [u8],
    diagnostics: &mut Vec<Diagnostic>,
) -> Vec<u64> {
    let mut lost = Vec::new();
    if read_stream_range(reader, boot, mft, offset, chunk).is_ok() {
        return lost;
    }
    // Whatever failed, the runs around it must not share its fate: retry one run at a time.
    let size = u64::from(boot.mft_record_size);
    let cluster = u64::from(boot.cluster_size);
    let end = offset + chunk.len() as u64;
    let within = |range: Range<u64>| (range.start - offset) as usize..(range.end - offset) as usize;
    for run in runs {
        let start = run.vcn.saturating_mul(cluster).max(offset);
        let stop = (run.vcn + run.clusters).saturating_mul(cluster).min(end);
        if start >= stop {
            continue;
        }
        // On clusters smaller than a record, one may straddle two runs and count for both.
        let records = start / size..stop.div_ceil(size);
        match read_stream_range(reader, boot, mft, start, &mut chunk[within(start..stop)]) {
            Ok(_) => {}
            // One bad sector must not cost a whole run of records: retry one at a time.
            Err(Error::Io { .. }) => {
                for record in records {
                    let at = record * size;
                    let raw = &mut chunk[within(at..at + size)];
                    if let Err(error) = read_stream_range(reader, boot, mft, at, raw) {
                        lost.push(record);
                        diagnostics.push(Diagnostic::UnreadableRecord { record, error });
                    }
                }
            }
            // A corrupt mapping would fail every one of those retries the same way.
            Err(error) => {
                lost.extend(records);
                let (record, ty) = (0, AttrType::DATA);
                diagnostics.push(Diagnostic::UnreadableStream { record, ty, error });
            }
        }
    }
    lost
}

/// Holds what the scan found in every slot against `$MFT`'s bitmap of records in use. This
/// waits for record 0 to be stitched, as the bitmap may lie in one of its extension records.
fn verify_bitmap(
    reader: &dyn BlockReader,
    boot: &BootSector,
    mft: &Stream,
    files: &[File],
    slots: &[Slot],
    diagnostics: &mut Vec<Diagnostic>,
) {
    let (record, ty) = (0, AttrType::BITMAP);
    let file = files.first().filter(|file| file.record == 0);
    let Some(bitmap) = file.and_then(|file| file.stream(ty, "")) else {
        diagnostics.push(Diagnostic::MissingStream { record, ty });
        return;
    };
    // The scan stops at the valid data length. Records that `$MFT` holds beyond it were never
    // written, so none of them may be allocated either, as far as the bitmap goes on.
    let size = u64::from(boot.mft_record_size);
    let scanned = slots.len() as u64;
    let held = mft.backed_size(boot.cluster_size).min(reader.len()) / size;
    let stated = bitmap.size().min(held.div_ceil(8));
    // Zeroes read from a hole or from past the valid data would pass live records off as free,
    // so only what is stored is held against the scan. Anything short of every scanned record,
    // and of all that the bitmap states, leaves records unchecked.
    let len = stored_len(bitmap, boot.cluster_size.into()).min(stated);
    if len < stated.max(scanned.div_ceil(8)) {
        diagnostics.push(Diagnostic::MalformedAttribute { record, ty });
    }
    let read = zeroed(len).and_then(|mut bits| {
        read_stream_range(reader, boot, bitmap, 0, &mut bits)?;
        Ok(bits)
    });
    let bits = match read {
        Ok(bits) => bits,
        Err(error) => {
            diagnostics.push(Diagnostic::UnreadableStream { record, ty, error });
            return;
        }
    };
    for record in 0..held.min(len * 8) {
        let allocated = bits[(record / 8) as usize] >> (record % 8) & 1 != 0;
        match slots.get(record as usize) {
            Some(Slot::Live(_) | Slot::Spent) if !allocated => {
                diagnostics.push(Diagnostic::UnallocatedRecord { record });
            }
            // Dropping the slot in silence would also drop its claim on clusters.
            Some(Slot::Free) | None if allocated && !RESERVED.contains(&record) => {
                diagnostics.push(Diagnostic::MissingRecord { record });
            }
            _ => {}
        }
    }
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
        let base = le::u64(raw, 32)?;
        let record = Record {
            sequence: le::u16(raw, 16)?,
            hard_links: le::u16(raw, 18)?,
            is_directory: flags & DIRECTORY != 0,
            base: (base != 0).then(|| FileRef::from_raw(base)),
            extents: Vec::new(),
        };
        // The attributes lie within the bytes in use, behind the update sequence array, which
        // the fixups have shown to lie behind the header.
        let array_end = usize::from(le::u16(raw, 4)?) + 2 * usize::from(le::u16(raw, 6)?);
        let (first, used) = (usize::from(le::u16(raw, 20)?), le::u32(raw, 24)? as usize);
        let attributes = raw.get(first..used)?;
        (first >= array_end).then_some((record, attributes))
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
    let non_resident = match attribute.get(8)? {
        0 => false,
        1 => true,
        _ => return None,
    };
    let (lowest_vcn, content) = if !non_resident {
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
            compression_unit: *attribute.get(34)?,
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
fn claim(slots: &mut [Slot], owner: FileRef, entry: &ListEntry) -> Option<Extent> {
    let slot = slots.get_mut(usize::try_from(entry.file.record).ok()?)?;
    let Slot::Live(record) = slot else {
        return None;
    };
    if record.base != Some(owner) || record.sequence != entry.file.sequence {
        return None;
    }
    let at = record
        .extents
        .iter()
        .position(|extent| entry.names(extent))?;
    let extent = record.extents.swap_remove(at);
    // An extension record is spent once it is empty; anything that no entry claims keeps it
    // around to be reported as orphaned.
    if record.extents.is_empty() {
        *slot = Slot::Spent;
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
        // Extents come sorted, so the stream that one continues or repeats is the last, if any.
        let same = |head: &&mut Stream| head.ty == ty && head.name == extent.stream.name;
        let decoded = match (ty, &extent.stream.content) {
            (AttrType::STANDARD_INFORMATION, Content::Resident(value)) => {
                StandardInformation::parse(value).map(|info| file.standard_info = Some(info))
            }
            (AttrType::FILE_NAME, Content::Resident(value)) => {
                FileName::parse(value).map(|name| file.names.push(name))
            }
            // Neither ever leaves its record. Kept as a stream, a name moved out of it would go
            // missing without a word.
            (AttrType::STANDARD_INFORMATION | AttrType::FILE_NAME, Content::NonResident(_)) => None,
            (_, Content::NonResident(_)) => {
                let vcn = extent.lowest_vcn;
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
            (_, Content::Resident(_)) => {
                match file.streams.last_mut().filter(same) {
                    Some(_) => diagnostics.push(Diagnostic::DuplicateStream { record, ty }),
                    None => file.streams.push(extent.stream),
                }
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
        if let Some(lcn) = stray_run(boot, data) {
            diagnostics.push(Diagnostic::RunOutOfVolume { record, ty, lcn });
        }
    }
}

/// Where the first of the runs of `data` that leave the volume starts.
fn stray_run(boot: &BootSector, data: &NonResident) -> Option<u64> {
    let leaves = |&(lcn, clusters): &(u64, u64)| {
        lcn.checked_add(clusters)
            .is_none_or(|end| end > boot.total_clusters())
    };
    let mut real = data
        .runs
        .iter()
        .filter_map(|run| Some((run.lcn?, run.clusters)));
    real.find(leaves).map(|(lcn, _)| lcn)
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

/// Tells whether `file` is a symlink or a device node as Interix and ntfs-3g keep them: a
/// file with the system attribute, whose contents say which. Only such a file has anything
/// of its contents read, and unless they start as those of one do, no more than their first
/// eight bytes.
///
/// A FIFO and a socket are a file with the attribute and nothing or one byte in it, which is
/// what any number of files are that Windows keeps for itself. They stay files.
fn interix(
    reader: &dyn BlockReader,
    boot: &BootSector,
    file: &File,
    diagnostics: &mut Vec<Diagnostic>,
) -> Option<InterixKind> {
    let system = |info: StandardInformation| info.dos_attributes & SYSTEM != 0;
    // A reparse point is what its tag says, whether or not the tag could be read.
    let reparse = file.stream(AttrType::REPARSE_POINT, "").is_some();
    if file.is_directory || reparse || !file.standard_info.is_some_and(system) {
        return None;
    }
    let stream = file.stream(AttrType::DATA, "")?;
    if stream.compressed || stream.encrypted || !INTERIX_SIZES.contains(&stream.size()) {
        return None;
    }
    let contents = match &stream.content {
        Content::Resident(contents) => return InterixKind::parse(contents),
        Content::NonResident(_) => {
            let mut magic = [0; InterixKind::MAGIC_LEN];
            let read = read_stream_range(reader, boot, stream, 0, &mut magic);
            read.and_then(|read| {
                if InterixKind::is_magic(&magic[..read]) {
                    read_at_most(reader, boot, stream, *INTERIX_SIZES.end()).map(Some)
                } else {
                    Ok(None)
                }
            })
        }
    };
    match contents {
        Ok(contents) => InterixKind::parse(&contents?),
        // There is no telling what the file is, and it is not taken for a regular one.
        Err(error) => {
            let (record, ty) = (file.record, AttrType::DATA);
            diagnostics.push(Diagnostic::UnreadableStream { record, ty, error });
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ntfs_core::Run;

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

        // Resident or not is a flag with two values, not any non-zero byte.
        attribute[8] = 2;
        assert!(parse_attribute(AttrType::DATA, &attribute).is_none());
        // The extent that opens a stream is nothing without them.
        (attribute[8], attribute[16], attribute[24]) = (1, 0, 2);
        assert!(parse_attribute(AttrType::DATA, &attribute).is_none());
    }
}
