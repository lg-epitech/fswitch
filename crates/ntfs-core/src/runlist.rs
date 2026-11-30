//! Mapping pairs ("runlist") decoding.

/// A contiguous extent of a non-resident stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Run {
    /// First virtual cluster of the stream this run covers.
    pub vcn: u64,
    /// First cluster on the volume, or `None` for a sparse hole.
    pub lcn: Option<u64>,
    pub clusters: u64,
}

/// Decodes the mapping pairs of one attribute extent starting at `vcn`. `None` means the array
/// is malformed: unterminated, truncated, or describing an empty or out-of-range run.
pub(crate) fn decode(mut pairs: &[u8], mut vcn: u64) -> Option<Vec<Run>> {
    let mut runs = Vec::new();
    let mut lcn = 0i64;
    loop {
        let (&header, rest) = pairs.split_first()?;
        if header == 0 {
            return Some(runs);
        }
        let (length, rest) = rest.split_at_checked(usize::from(header & 0x0F))?;
        let (delta, rest) = rest.split_at_checked(usize::from(header >> 4))?;
        // Unlike the LCN delta, the length is unsigned: a top bit of 1 is just a long run.
        let clusters = u64::from_le_bytes(widen(length, 0)?);
        if clusters == 0 {
            return None;
        }
        // Each LCN is a signed delta from the previous run's; holes carry no delta at all.
        let start = if delta.is_empty() {
            None
        } else {
            lcn = lcn.checked_add(signed(delta)?)?;
            // NT4 wrote compressed holes as an explicit LCN of -1.
            if lcn == -1 {
                None
            } else {
                Some(u64::try_from(lcn).ok()?)
            }
        };
        if start.is_some_and(|lcn| lcn.checked_add(clusters).is_none()) {
            return None;
        }
        runs.push(Run {
            vcn,
            lcn: start,
            clusters,
        });
        vcn = vcn.checked_add(clusters)?;
        pairs = rest;
    }
}

/// Sign-extends a little-endian integer of one to eight bytes.
fn signed(bytes: &[u8]) -> Option<i64> {
    let fill = if bytes.last()? & 0x80 != 0 { 0xFF } else { 0 };
    Some(i64::from_le_bytes(widen(bytes, fill)?))
}

/// Pads a little-endian integer of at most eight bytes to full width with `fill`.
fn widen(bytes: &[u8], fill: u8) -> Option<[u8; 8]> {
    let mut wide = [fill; 8];
    wide.get_mut(..bytes.len())?.copy_from_slice(bytes);
    Some(wide)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_signed_deltas_and_holes() {
        let pairs = [
            0x31, 0x10, 0x00, 0x00, 0x01, // 16 clusters at LCN 0x10000
            0x21, 0x08, 0x00, 0xFF, // 8 clusters, delta -0x100
            0x01, 0x04, // 4-cluster hole
            0x32, 0x00, 0x01, 0x80, 0x7F, 0xFF, // 256 clusters, three-byte delta -0x8080
            0x11, 0x01, 0x7F, // deltas keep accumulating across the hole
            0x11, 0x80, 0x01, // a length is unsigned: 128 clusters, not -128
            0x00, 0xAA, // terminator; whatever follows is slack
        ];
        let run = |vcn, lcn, clusters| Run { vcn, lcn, clusters };
        assert_eq!(
            decode(&pairs, 7).unwrap(),
            [
                run(7, Some(0x10000), 16),
                run(23, Some(0xFF00), 8),
                run(31, None, 4),
                run(35, Some(0x7E80), 256),
                run(291, Some(0x7EFF), 1),
                run(292, Some(0x7F00), 128),
            ]
        );
    }

    #[test]
    fn rejects_malformed_pairs() {
        assert_eq!(decode(&[0x11, 0x04, 0x10], 0), None, "missing terminator");
        assert_eq!(decode(&[0x21, 0x04, 0x10], 0), None, "truncated delta");
        assert_eq!(decode(&[0x11, 0x00, 0x10, 0x00], 0), None, "empty run");
        assert_eq!(decode(&[0x11, 0x04, 0xF0, 0x00], 0), None, "negative LCN");
        assert_eq!(
            decode(&[0x19, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0x10, 0], 0),
            None,
            "nine-byte length"
        );
        assert_eq!(
            decode(&[0x11, 0x04, 0x10, 0x00], u64::MAX - 2),
            None,
            "VCN overflow"
        );
        let endless = [
            0x18, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01, 0x00,
        ];
        assert_eq!(decode(&endless, 0), None, "LCN overflow");
    }
}
