//! `$Bitmap`: the volume's cluster allocation map.

use std::ops::Range;

/// One bit per cluster, set when the cluster is allocated.
#[derive(Clone, Debug)]
pub struct ClusterBitmap {
    words: Vec<u64>,
    clusters: u64,
}

impl ClusterBitmap {
    /// Builds the map from raw `$Bitmap` contents; `None` if they cover fewer than `clusters`
    /// clusters.
    pub fn from_bytes(bytes: &[u8], clusters: u64) -> Option<Self> {
        if (bytes.len() as u64).saturating_mul(8) < clusters {
            return None;
        }
        let mut words: Vec<u64> = bytes[..clusters.div_ceil(8) as usize]
            .chunks(8)
            .map(|chunk| {
                let mut word = [0; 8];
                word[..chunk.len()].copy_from_slice(chunk);
                u64::from_le_bytes(word)
            })
            .collect();
        // Formatters set the padding bits past the last cluster; clear them so they count as
        // neither allocated nor free.
        if let Some(last) = words.last_mut().filter(|_| !clusters.is_multiple_of(64)) {
            *last &= (1 << (clusters % 64)) - 1;
        }
        Some(Self { words, clusters })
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
        self.words.iter().map(|word| u64::from(word.count_ones())).sum()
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
