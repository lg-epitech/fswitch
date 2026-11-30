//! Update sequence array ("fixup") protection shared by `FILE`, `INDX` and `RSTR` records.

use crate::le;

/// Fixups guard the last two bytes of every 512-byte stride, whatever the sector size.
const STRIDE: usize = 512;

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum FixupError {
    #[error("update sequence array does not match the record size")]
    BadArray,
    #[error("sector {sector} ends with {found:#06x}, not update sequence number {expected:#06x}")]
    Mismatch { sector: usize, expected: u16, found: u16 },
}

/// Verifies every sector of `record` against its update sequence number, then restores the
/// bytes the numbers displaced. A record that fails verification is left untouched.
pub(crate) fn apply(record: &mut [u8]) -> Result<(), FixupError> {
    let sectors = record.len() / STRIDE;
    let array = le::u16(record, 4).zip(le::u16(record, 6)).and_then(|(offset, count)| {
        let (offset, count) = (usize::from(offset), usize::from(count));
        // One sequence number plus a saved word per sector, all ahead of the first fixup.
        let fits = record.len().is_multiple_of(STRIDE) && offset + 2 * count <= STRIDE - 2;
        (fits && count == sectors + 1).then_some(offset)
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
