//! LZNT1, the compression format of NTFS compressed streams.

/// Every chunk decompresses to at most this many bytes.
const CHUNK: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Lznt1Error {
    #[error("LZNT1 data is truncated")]
    Truncated,
    #[error("LZNT1 chunk header lacks its signature")]
    BadSignature,
    #[error("LZNT1 back-reference points before the start of its chunk")]
    BadReference,
    #[error("LZNT1 data expands past its 4096-byte slot or the end of the output")]
    Overflow,
}

/// Decompresses `src` into `dst` and returns the offset just past the last byte written.
///
/// Chunk `n` decompresses into `dst[n * 4096..]`. A chunk that yields fewer than 4096 bytes
/// leaves the rest of its slot untouched, so a zeroed `dst` gives NTFS semantics. Decompression
/// stops at a zero chunk header or at the end of `src`; chunks that `dst` has no slot left for
/// are an error.
pub(crate) fn decompress(mut src: &[u8], dst: &mut [u8]) -> Result<usize, Lznt1Error> {
    let mut end = 0;
    let mut slots = dst.chunks_mut(CHUNK).enumerate();
    loop {
        let header = match *src {
            // A lone zero is slack: compressed data may end a byte short of its last cluster.
            [] | [0] => break,
            [_] => return Err(Lznt1Error::Truncated),
            [low, high, ..] => u16::from_le_bytes([low, high]),
        };
        if header == 0 {
            break;
        }
        if header & 0x7000 != 0x3000 {
            return Err(Lznt1Error::BadSignature);
        }
        let (slot, out) = slots.next().ok_or(Lznt1Error::Overflow)?;
        let size = usize::from(header & 0x0FFF) + 1;
        let (chunk, rest) = src[2..]
            .split_at_checked(size)
            .ok_or(Lznt1Error::Truncated)?;
        let written = if header & 0x8000 == 0 {
            out.get_mut(..size)
                .ok_or(Lznt1Error::Overflow)?
                .copy_from_slice(chunk);
            size
        } else {
            decompress_chunk(chunk, out)?
        };
        end = slot * CHUNK + written;
        src = rest;
    }
    Ok(end)
}

fn decompress_chunk(chunk: &[u8], out: &mut [u8]) -> Result<usize, Lznt1Error> {
    let mut tokens = chunk.iter().copied();
    let mut pos = 0;
    // A flag byte announces eight tokens: a clear bit is a literal, a set bit a back-reference.
    while let Some(flags) = tokens.next() {
        for bit in 0..8 {
            let Some(low) = tokens.next() else { break };
            if flags >> bit & 1 == 0 {
                *out.get_mut(pos).ok_or(Lznt1Error::Overflow)? = low;
                pos += 1;
                continue;
            }
            let high = tokens.next().ok_or(Lznt1Error::Truncated)?;
            let token = usize::from(u16::from_le_bytes([low, high]));
            // The further into the chunk, the more of the token's bits address the distance
            // and the fewer the length: 4/12 for the first 16 bytes, 12/4 for the last 2048.
            let distance_bits = (usize::BITS - pos.saturating_sub(1).leading_zeros()).max(4);
            let distance = (token >> (16 - distance_bits)) + 1;
            let length = (token & (0xFFFF >> distance_bits)) + 3;
            if distance > pos {
                return Err(Lznt1Error::BadReference);
            }
            if length > out.len() - pos {
                return Err(Lznt1Error::Overflow);
            }
            // Source and destination overlap whenever length exceeds distance, which is how
            // runs are encoded, so the copy must go byte by byte.
            for at in pos..pos + length {
                out[at] = out[at - distance];
            }
            pos += length;
        }
    }
    Ok(pos)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The worked example from MS-XCA: a NUL-terminated string in one compressed chunk whose
    /// back-references span several distance/length splits.
    const TUNE: &[u8] = b"F# F# G A A G F# E D D E F# F# E E F# F# G A A G F# E D D E F# E D D \
        E E F# D E F# G F# D E F# G F# E D E A F# F# G A A G F# E D D E F# E D D\0";
    const TUNE_COMPRESSED: [u8; 59] = [
        0x38, 0xb0, 0x88, 0x46, 0x23, 0x20, 0x00, 0x20, 0x47, 0x20, 0x41, 0x00, 0x10, 0xa2, 0x47,
        0x01, 0xa0, 0x45, 0x20, 0x44, 0x00, 0x08, 0x45, 0x01, 0x50, 0x79, 0x00, 0xc0, 0x45, 0x20,
        0x05, 0x24, 0x13, 0x88, 0x05, 0xb4, 0x02, 0x4a, 0x44, 0xef, 0x03, 0x58, 0x02, 0x8c, 0x09,
        0x16, 0x01, 0x48, 0x45, 0x00, 0xbe, 0x00, 0x9e, 0x00, 0x04, 0x01, 0x18, 0x90, 0x00,
    ];

    #[test]
    fn decompresses_reference_vector() {
        let mut out = [0; CHUNK];
        assert_eq!(decompress(&TUNE_COMPRESSED, &mut out), Ok(TUNE.len()));
        assert_eq!(&out[..TUNE.len()], TUNE);
    }

    #[test]
    fn places_each_chunk_in_its_own_slot() {
        // "abab…" as one long overlapping match while distances take 4 bits, then "bab" fetched
        // from 3999 bytes back once they take 12.
        let alternating = [0x06, 0xB0, 0x0C, b'a', b'b', 0x9B, 0x1F, 0xE0, 0xF9];
        let mut expected = b"ab".repeat(2000);
        expected.extend(b"bab");

        let mut src = TUNE_COMPRESSED.to_vec();
        src.extend([0x03, 0x30]); // stored chunk of four bytes
        src.extend(b"raw!");
        src.extend(alternating);
        src.extend([0, 0, 0xEE, 0xEE]); // terminator, then slack that must be ignored

        let mut out = vec![0; 4 * CHUNK];
        assert_eq!(decompress(&src, &mut out), Ok(2 * CHUNK + expected.len()));
        assert_eq!(&out[..TUNE.len()], TUNE);
        assert_eq!(&out[CHUNK..CHUNK + 4], b"raw!");
        assert_eq!(out[2 * CHUNK..][..expected.len()], expected);
        let written = TUNE.len() - 1 + 4 + expected.len(); // the tune ends in a NUL
        assert_eq!(
            out.iter().filter(|&&byte| byte != 0).count(),
            written,
            "slots stay padded"
        );
    }

    #[test]
    fn rejects_corrupt_input() {
        let mut out = [0; CHUNK];
        let cut = &TUNE_COMPRESSED[..40];
        assert_eq!(
            decompress(cut, &mut out),
            Err(Lznt1Error::Truncated),
            "chunk cut short"
        );
        // Header promises three bytes: a flag byte, then a back-reference missing its half.
        let half = [0x02, 0xB0, 0x02, b'a', 0x00];
        assert_eq!(decompress(&half, &mut out), Err(Lznt1Error::Truncated));
        // A back-reference as the very first token has nothing to copy from.
        let dangling = [0x02, 0xB0, 0x01, 0x00, 0x00];
        assert_eq!(
            decompress(&dangling, &mut out),
            Err(Lznt1Error::BadReference)
        );
        // Reaching two bytes back after a single literal.
        let far = [0x03, 0xB0, 0x02, b'a', 0x00, 0x10];
        assert_eq!(decompress(&far, &mut out), Err(Lznt1Error::BadReference));
        // A valid chunk that does not fit the output it is given.
        assert_eq!(
            decompress(&TUNE_COMPRESSED, &mut out[..100]),
            Err(Lznt1Error::Overflow)
        );
        // Nor does a second chunk when the output ends with the first one's slot.
        let two = [&TUNE_COMPRESSED[..], &TUNE_COMPRESSED].concat();
        assert_eq!(decompress(&two, &mut out), Err(Lznt1Error::Overflow));

        // Bits 12 to 14 of every chunk header read 0b011.
        let unsigned = [0x02, 0x80, 0x00, b'a', b'b'];
        assert_eq!(
            decompress(&unsigned, &mut out),
            Err(Lznt1Error::BadSignature)
        );
        // Half a header after the last chunk, unless it is the zero of ordinary slack.
        let tail = |byte| [&TUNE_COMPRESSED[..], &[byte]].concat();
        assert_eq!(
            decompress(&tail(0x38), &mut out),
            Err(Lznt1Error::Truncated)
        );
        assert_eq!(decompress(&tail(0), &mut out), Ok(TUNE.len()));
    }
}
