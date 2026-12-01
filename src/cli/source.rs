//! Telling which filesystem a device holds.

use std::{fmt, io};

use fswitch::ntfs_core::BlockReader;

/// A filesystem that `fswitch` reads from. Every command dispatches on it, so that one more source
/// is one more variant here and one more arm there.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub(crate) enum SourceFs {
    Ntfs,
}

#[derive(Debug)]
pub(crate) enum DetectError {
    Io(io::Error),
    BitLocker,
    /// A filesystem that was recognised, but that nothing here reads.
    Unsupported(&'static str),
    /// The signatures of more than one filesystem.
    Ambiguous,
    Unknown,
}

impl fmt::Display for DetectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "cannot read the device: {error}"),
            Self::BitLocker => f.write_str(
                "the volume is BitLocker-encrypted; unlock it, with cryptsetup or dislocker, \
                 and pass the decrypted device",
            ),
            Self::Unsupported(found) => {
                write!(
                    f,
                    "found {found}, which is not a filesystem fswitch reads (ntfs)"
                )
            }
            Self::Ambiguous => f.write_str(
                "found the signatures of both ntfs and ext2, ext3 or ext4, as formatting an NTFS \
                 volume as ext4 leaves them; --from ntfs has it read as NTFS all the same",
            ),
            Self::Unknown => f.write_str(
                "found no filesystem that fswitch reads (ntfs); --from overrides the detection",
            ),
        }
    }
}

impl std::error::Error for DetectError {}

impl SourceFs {
    /// Tells the filesystem by its signature. NTFS and BitLocker keep theirs in the boot
    /// sector's OEM field, and NTFS is held to the signature that ends the sector as well;
    /// ext2, ext3 and ext4 share a magic number in the superblock that lies 1024 bytes in.
    ///
    /// mkfs.ext4 leaves the first 1024 bytes alone, and with them the boot sector of an NTFS
    /// volume that it formats over, so that one signature does not rule out the other.
    pub(crate) fn detect(reader: &dyn BlockReader) -> Result<Self, DetectError> {
        let mut head = vec![0; reader.len().min(2048) as usize];
        reader
            .read_exact_at(0, &mut head)
            .map_err(DetectError::Io)?;
        let oem = head.get(3..11);
        let ntfs =
            matches!(oem, Some(b"NTFS    ")) && matches!(head.get(510..512), Some([0x55, 0xAA]));
        let ext = matches!(head.get(1080..1082), Some([0x53, 0xEF]));
        match (ntfs, ext) {
            (true, false) => Ok(Self::Ntfs),
            (true, true) => Err(DetectError::Ambiguous),
            (false, _) if matches!(oem, Some(b"-FVE-FS-")) => Err(DetectError::BitLocker),
            (false, true) => Err(DetectError::Unsupported("ext2, ext3 or ext4")),
            (false, false) => Err(DetectError::Unknown),
        }
    }
}
