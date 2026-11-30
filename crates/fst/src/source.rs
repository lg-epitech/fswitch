//! Telling which filesystem a device holds.

use std::{fmt, io};

use ntfs_core::BlockReader;

/// A filesystem that `fst` reads from. Every command dispatches on it, so that one more source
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
                    "found {found}, which is not a filesystem fst reads (ntfs)"
                )
            }
            Self::Unknown => f.write_str(
                "found no filesystem that fst reads (ntfs); --from overrides the detection",
            ),
        }
    }
}

impl std::error::Error for DetectError {}

impl SourceFs {
    /// Tells the filesystem by its signature. NTFS and BitLocker keep theirs in the boot
    /// sector's OEM field; ext2, ext3 and ext4 share a magic number in the superblock that
    /// lies 1024 bytes in.
    pub(crate) fn detect(reader: &dyn BlockReader) -> Result<Self, DetectError> {
        let mut head = vec![0; reader.len().min(2048) as usize];
        reader
            .read_exact_at(0, &mut head)
            .map_err(DetectError::Io)?;
        match (head.get(3..11), head.get(1080..1082)) {
            (Some(b"NTFS    "), _) => Ok(Self::Ntfs),
            (Some(b"-FVE-FS-"), _) => Err(DetectError::BitLocker),
            (_, Some([0x53, 0xEF])) => Err(DetectError::Unsupported("ext2, ext3 or ext4")),
            _ => Err(DetectError::Unknown),
        }
    }
}
