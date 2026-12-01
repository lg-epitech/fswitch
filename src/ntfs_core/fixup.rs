//! Update sequence array ("fixup") protection shared by `FILE`, `INDX` and `RSTR` records.

use crate::ntfs_core::le;

/// Fixups guard the last two bytes of every 512-byte stride, whatever the sector size.
const STRIDE: usize = 512;

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum FixupError {
    #[error("update sequence array does not match the record size")]
    BadArray,
    #[error("sector {sector} ends with {found:#06x}, not update sequence number {expected:#06x}")]
    Mismatch {
        sector: usize,
        expected: u16,
        found: u16,
    },
}

/// Verifies every sector of `record` against its update sequence number, then restores the
/// bytes the numbers displaced. A record that fails verification is left untouched.
///
/// `header` is the size of the record type's fixed header, which the array must not overlap.
pub(crate) fn apply(record: &mut [u8], header: usize) -> Result<(), FixupError> {
    let sectors = record.len() / STRIDE;
    let array = le::u16(record, 4)
        .zip(le::u16(record, 6))
        .and_then(|(offset, count)| {
            let (offset, count) = (usize::from(offset), usize::from(count));
            // Word-aligned, and holding one sequence number plus a saved word per sector, all
            // between the header and the first fixup.
            let placed = offset >= header && offset % 2 == 0 && offset + 2 * count <= STRIDE - 2;
            let sized = record.len().is_multiple_of(STRIDE) && count == sectors + 1;
            (placed && sized).then_some(offset)
        });
    let array = array.ok_or(FixupError::BadArray)?;

    let expected = [record[array], record[array + 1]];
    for sector in 0..sectors {
        let end = (sector + 1) * STRIDE;
        if record[end - 2..end] != expected {
            return Err(FixupError::Mismatch {
                sector,
                expected: u16::from_le_bytes(expected),
                found: u16::from_le_bytes([record[end - 2], record[end - 1]]),
            });
        }
    }
    for sector in 0..sectors {
        let saved = array + 2 + 2 * sector;
        record.copy_within(saved..saved + 2, (sector + 1) * STRIDE - 2);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_array_that_is_unaligned_or_overlaps_header() {
        // An all-zero record passes verification wherever a well-placed array sits.
        let apply_at = |offset: u8| {
            let mut record = [0; 2 * STRIDE];
            (record[4], record[6]) = (offset, 3);
            apply(&mut record, 42)
        };
        assert_eq!(apply_at(42), Ok(()));
        assert_eq!(apply_at(40), Err(FixupError::BadArray), "inside the header");
        assert_eq!(apply_at(43), Err(FixupError::BadArray), "odd offset");
    }
}
