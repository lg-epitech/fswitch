//! CRC32C, the checksum of everything that `metadata_csum` covers.

/// One step of the Castagnoli polynomial, reflected, for each value of a byte.
const TABLE: [u32; 256] = {
    let mut table = [0; 256];
    let mut byte = 0;
    while byte < 256 {
        let mut crc = byte as u32;
        let mut bit = 0;
        while bit < 8 {
            crc = if crc & 1 == 0 {
                crc >> 1
            } else {
                crc >> 1 ^ 0x82F6_3B78
            };
            bit += 1;
        }
        table[byte] = crc;
        byte += 1;
    }
    table
};

/// Carries the CRC32C `crc` on over `data`, the way ext4 chains its checksums: nothing is
/// inverted on the way in or out, and a checksum starts from `!0`.
pub fn crc32c(crc: u32, data: &[u8]) -> u32 {
    let step = |crc: u32, &byte: &u8| TABLE[usize::from(crc as u8 ^ byte)] ^ crc >> 8;
    data.iter().fold(crc, step)
}

#[cfg(test)]
mod tests {
    use super::crc32c;

    #[test]
    fn matches_the_check_value_of_the_standard() {
        // RFC 3720 inverts on the way in and out; ext4 leaves both to its callers.
        assert_eq!(!crc32c(!0, b"123456789"), 0xE306_9283);
        assert_eq!(crc32c(crc32c(!0, b"1234"), b"56789"), !0xE306_9283);
    }
}
