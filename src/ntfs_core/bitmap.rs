//! `$Bitmap`: the volume's cluster allocation map.

use std::ops::Range;

use crate::ntfs_core::stream::read_stream_range;
use crate::ntfs_core::{BlockReader, BootSector, Content, Error, Stream};

/// Bytes of `$Bitmap` read per request; a multiple of the eight that make a word.
const CHUNK: usize = 1 << 20;

/// One bit per cluster, set when the cluster is allocated.
#[derive(Clone, Debug)]
pub struct ClusterBitmap {
    words: Vec<u64>,
    clusters: u64,
}

impl ClusterBitmap {
    /// Loads the map from `$Bitmap`'s data stream; `None` if the stream does not store a bit
    /// for every cluster of the volume.
    pub(crate) fn load(
        reader: &dyn BlockReader,
        boot: &BootSector,
        stream: &Stream,
    ) -> Result<Option<Self>, Error> {
        let clusters = boot.total_clusters();
        let len = clusters.div_ceil(8);
        if !is_stored(stream, len, boot.cluster_size.into()) {
            return Ok(None);
        }
        let mut words = Vec::new();
        let count = usize::try_from(len.div_ceil(8)).ok();
        let count = count.filter(|&count| words.try_reserve_exact(count).is_ok());
        count.ok_or(Error::TooLarge(len))?;
        // Streamed, so that a large map is never held as bytes and as words at once.
        let mut chunk = vec![0; len.min(CHUNK as u64) as usize];
        for offset in (0..len).step_by(CHUNK) {
            let chunk = &mut chunk[..(len - offset).min(CHUNK as u64) as usize];
            read_stream_range(reader, boot, stream, offset, chunk)?;
            words.extend(chunk.chunks(8).map(|bytes| {
                let mut word = [0; 8];
                word[..bytes.len()].copy_from_slice(bytes);
                u64::from_le_bytes(word)
            }));
        }
        // Formatters set the padding bits past the last cluster; clear them so they count as
        // neither allocated nor free.
        if let Some(last) = words.last_mut().filter(|_| !clusters.is_multiple_of(64)) {
            *last &= (1 << (clusters % 64)) - 1;
        }
        Ok(Some(Self { words, clusters }))
    }

    /// Number of clusters on the volume.
    pub fn clusters(&self) -> u64 {
        self.clusters
    }

    /// Whether `lcn` is allocated; clusters outside the volume never are.
    pub fn is_allocated(&self, lcn: u64) -> bool {
        lcn < self.clusters && self.words[(lcn / 64) as usize] >> (lcn % 64) & 1 == 1
    }

    pub fn allocated(&self) -> u64 {
        self.words
            .iter()
            .map(|word| u64::from(word.count_ones()))
            .sum()
    }

    /// Maximal runs of free clusters, in ascending order.
    pub fn free_extents(&self) -> impl Iterator<Item = Range<u64>> + '_ {
        let mut pos = 0;
        std::iter::from_fn(move || {
            let start = self.next(pos, false)?;
            pos = self.next(start, true).unwrap_or(self.clusters);
            Some(start..pos)
        })
    }

    /// First cluster at or after `from` whose allocation state is `allocated`.
    fn next(&self, from: u64, allocated: bool) -> Option<u64> {
        let flip = if allocated { 0 } else { u64::MAX };
        let mut index = (from / 64) as usize;
        let mut word = (self.words.get(index)? ^ flip) & (u64::MAX << (from % 64));
        while word == 0 {
            index += 1;
            word = self.words.get(index)? ^ flip;
        }
        let lcn = index as u64 * 64 + u64::from(word.trailing_zeros());
        // Cleared padding bits look free; anything found there means nothing was found.
        (lcn < self.clusters).then_some(lcn)
    }
}

/// Whether the first `len` bytes of `stream` are all stored on the volume as they read.
pub(crate) fn is_stored(stream: &Stream, len: u64, cluster: u64) -> bool {
    stored_len(stream, cluster) >= len
}

/// How many leading bytes of `stream` are stored on the volume as they read.
///
/// Holes and bytes past the valid data length read as zeroes, which in a bitmap would pass
/// whatever it tracks off as free.
pub(crate) fn stored_len(stream: &Stream, cluster: u64) -> u64 {
    if stream.compressed || stream.encrypted || stream.sparse {
        return 0;
    }
    match &stream.content {
        Content::Resident(data) => data.len() as u64,
        Content::NonResident(data) => {
            let leading = data.runs.iter().take_while(|run| run.lcn.is_some());
            let clusters = leading.fold(0u64, |sum, run| sum.saturating_add(run.clusters));
            data.data_size
                .min(data.initialized_size)
                .min(clusters.saturating_mul(cluster))
        }
    }
}
