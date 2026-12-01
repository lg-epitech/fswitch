//! Reading stream contents: resident bytes, cluster runs, sparse holes, VDL and LZNT1.

use crate::ntfs_core::{BlockReader, BootSector, Content, Error, NonResident, Run, Stream, lznt1};

/// Windows only ever compresses in units of 2^4 clusters.
const COMPRESSION_UNIT: u8 = 4;

/// Reads a whole stream into memory.
pub fn read_stream(
    reader: &dyn BlockReader,
    boot: &BootSector,
    stream: &Stream,
) -> Result<Vec<u8>, Error> {
    read_at_most(reader, boot, stream, u64::MAX)
}

/// [`read_stream`] for metadata of bounded size, so that a corrupt length cannot exhaust memory.
pub(crate) fn read_at_most(
    reader: &dyn BlockReader,
    boot: &BootSector,
    stream: &Stream,
    limit: u64,
) -> Result<Vec<u8>, Error> {
    let size = stream.size();
    if size > limit {
        return Err(Error::TooLarge(size));
    }
    let mut data = zeroed(size)?;
    read_stream_range(reader, boot, stream, 0, &mut data)?;
    Ok(data)
}

/// Allocates a zeroed buffer whose length comes from the volume, failing rather than aborting
/// when a corrupt length asks for more memory than there is.
pub(crate) fn zeroed(len: u64) -> Result<Vec<u8>, Error> {
    let mut buf = Vec::new();
    let size = usize::try_from(len)
        .ok()
        .filter(|&size| buf.try_reserve_exact(size).is_ok());
    buf.resize(size.ok_or(Error::TooLarge(len))?, 0);
    Ok(buf)
}

/// Reads the part of `buf` that lies within the stream, starting at byte `offset`, and returns
/// its length.
///
/// Holes and everything past the valid data length read as zeroes. A failed device read is
/// always an error, never zeroes, and so is any attempt on an encrypted stream.
pub fn read_stream_range(
    reader: &dyn BlockReader,
    boot: &BootSector,
    stream: &Stream,
    offset: u64,
    buf: &mut [u8],
) -> Result<usize, Error> {
    if stream.encrypted {
        return Err(Error::Encrypted);
    }
    let capacity = buf.len() as u64;
    let within = |end: u64| end.saturating_sub(offset).min(capacity) as usize;
    let data = match &stream.content {
        Content::Resident(data) => {
            let len = within(data.len() as u64);
            buf[..len].copy_from_slice(&data[data.len().min(offset as usize)..][..len]);
            return Ok(len);
        }
        Content::NonResident(data) => data,
    };
    // Sizes are signed on disk. Refusing a negative one leaves every offset computed below
    // far from overflowing.
    if data.data_size > i64::MAX as u64 {
        return Err(Error::TooLarge(data.data_size));
    }
    let len = within(data.data_size);
    // Clusters past the valid data length are allocated but hold stale bytes.
    let (valid, tail) = buf[..len].split_at_mut(within(data.initialized_size).min(len));
    tail.fill(0);
    if valid.is_empty() {
        return Ok(len);
    }
    if stream.compressed {
        read_compressed(reader, boot, data, offset, valid)?;
    } else {
        read_plain(reader, boot, data, offset, valid)?;
    }
    Ok(len)
}

/// Fills `buf` from the runs as they are on disk, holes reading as zeroes.
fn read_plain(
    reader: &dyn BlockReader,
    boot: &BootSector,
    data: &NonResident,
    offset: u64,
    mut buf: &mut [u8],
) -> Result<(), Error> {
    let cluster = u64::from(boot.cluster_size);
    let mut pos = offset;
    let mut index = data
        .runs
        .partition_point(|run| run.vcn + run.clusters <= pos / cluster);
    while !buf.is_empty() {
        let vcn = pos / cluster;
        let unmapped = Error::Unmapped { vcn };
        let run = data
            .runs
            .get(index)
            .filter(|run| run.vcn <= vcn && vcn < run.vcn + run.clusters)
            .ok_or(unmapped)?;
        let skip = pos - run.vcn * cluster;
        let len = (run.clusters.saturating_mul(cluster) - skip).min(buf.len() as u64) as usize;
        let (head, rest) = buf.split_at_mut(len);
        match run.lcn {
            Some(lcn) => read_run(reader, boot, run, lcn, skip, head)?,
            None => head.fill(0),
        }
        pos += len as u64;
        buf = rest;
        index += 1;
    }
    Ok(())
}

/// Reads `buf` from `skip` bytes into the clusters of `run`, which start at `lcn`.
fn read_run(
    reader: &dyn BlockReader,
    boot: &BootSector,
    run: &Run,
    lcn: u64,
    skip: u64,
    buf: &mut [u8],
) -> Result<(), Error> {
    // A run that leaves the volume is corrupt; following it would read someone else's data.
    if lcn
        .checked_add(run.clusters)
        .is_none_or(|end| end > boot.total_clusters())
    {
        return Err(Error::OutOfVolume { lcn });
    }
    let offset = lcn * u64::from(boot.cluster_size) + skip;
    reader.read_exact_at(offset, buf).map_err(Error::io(offset))
}

/// Fills `buf` from a compressed stream, one compression unit at a time.
///
/// How a unit is stored shows in its runs: all holes means zeroes, no hole means the data was
/// incompressible and is stored as is, and clusters followed by holes are LZNT1. Only the unit
/// that the valid data ends in may be shorter than the others.
fn read_compressed(
    reader: &dyn BlockReader,
    boot: &BootSector,
    data: &NonResident,
    offset: u64,
    mut buf: &mut [u8],
) -> Result<(), Error> {
    if data.compression_unit != COMPRESSION_UNIT {
        return Err(Error::CompressionUnit(data.compression_unit));
    }
    // NTFS compresses nothing on larger clusters, which caps a unit at 64 KiB.
    if boot.cluster_size > 4096 {
        return Err(Error::CompressedClusterSize(boot.cluster_size));
    }
    let cluster = u64::from(boot.cluster_size);
    let unit_clusters = 1 << COMPRESSION_UNIT;
    let unit_len = unit_clusters * cluster;
    let valid = data.data_size.min(data.initialized_size);
    let (mut stored, mut unit) = (zeroed(unit_len)?, zeroed(unit_len)?);
    let mut pos = offset;
    while !buf.is_empty() {
        let start = pos - pos % unit_len;
        let first = start / cluster;
        let (mut mapped, mut real) = (0, 0);
        for run in &data.runs[data
            .runs
            .partition_point(|run| run.vcn + run.clusters <= first)..]
        {
            let end = (run.vcn + run.clusters).min(first + unit_clusters);
            let overlap = end.saturating_sub(run.vcn.max(first));
            if overlap == 0 {
                break;
            }
            if run.lcn.is_some() {
                // Stored clusters lead their unit: NTFS writes none behind a hole.
                if real != mapped {
                    return Err(Error::CompressionLayout { vcn: first });
                }
                real += overlap;
            }
            mapped += overlap;
        }

        let skip = (pos - start) as usize;
        let (head, rest) = buf.split_at_mut(buf.len().min(unit_len as usize - skip));
        // A unit cut short by missing runs must not pass for one padded with holes, nor for
        // one stored as it is: the clusters that are left of it may hold LZNT1.
        if mapped < unit_clusters && start + mapped * cluster < valid {
            return Err(Error::Unmapped {
                vcn: first + mapped,
            });
        }
        if real == 0 {
            head.fill(0);
        } else if real == mapped {
            // Stored as it is, so that nothing but what was asked for needs reading.
            read_plain(reader, boot, data, pos, head)?;
        } else {
            let stored = &mut stored[..(real * cluster) as usize];
            read_plain(reader, boot, data, start, stored)?;
            unit.fill(0);
            lznt1::decompress(stored, &mut unit)?;
            head.copy_from_slice(&unit[skip..skip + head.len()]);
        }
        pos += head.len() as u64;
        buf = rest;
    }
    Ok(())
}
