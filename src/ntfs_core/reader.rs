//! Positioned read access to a volume.

use std::fs::File;
use std::io::{self, Seek, SeekFrom};
use std::os::unix::fs::FileExt;
use std::path::Path;

/// Thread-safe positioned reads from a block device or volume image.
#[expect(
    clippy::len_without_is_empty,
    reason = "an empty device is not a useful notion"
)]
pub trait BlockReader: Send + Sync {
    /// Reads up to `buf.len()` bytes at `offset`; `Ok(0)` means end of device.
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize>;

    /// Device length in bytes.
    fn len(&self) -> u64;

    /// Fills `buf` from `offset`, failing with `UnexpectedEof` past the end of the device.
    fn read_exact_at(&self, mut offset: u64, mut buf: &mut [u8]) -> io::Result<()> {
        while !buf.is_empty() {
            match self.read_at(offset, buf) {
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(n) => {
                    buf = &mut buf[n..];
                    offset += n as u64;
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }
}

/// A block device or image file, read with `pread`.
#[derive(Debug)]
pub struct FileReader {
    file: File,
    len: u64,
}

impl FileReader {
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        let mut file = File::open(path)?;
        // Block devices report a zero metadata length; seeking to the end works for both.
        let len = file.seek(SeekFrom::End(0))?;
        Ok(Self { file, len })
    }
}

impl BlockReader for FileReader {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.file.read_at(buf, offset)
    }

    fn len(&self) -> u64 {
        self.len
    }
}

/// An in-memory volume image.
#[derive(Debug)]
pub struct MemReader(pub Vec<u8>);

impl BlockReader for MemReader {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let available = usize::try_from(offset)
            .ok()
            .and_then(|start| self.0.get(start..));
        let available = available.unwrap_or_default();
        let n = buf.len().min(available.len());
        buf[..n].copy_from_slice(&available[..n]);
        Ok(n)
    }

    fn len(&self) -> u64 {
        self.0.len() as u64
    }
}
