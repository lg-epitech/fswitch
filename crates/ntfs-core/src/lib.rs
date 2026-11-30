//! Tolerant, streaming, read-only NTFS engine.
//!
//! Everything is parsed through a [`BlockReader`], so the same code runs against block devices,
//! image files and in-memory buffers. Only an unusable boot sector or `$MFT` is fatal: any other
//! damage is reported as a [`Diagnostic`] while parsing continues.
#![forbid(unsafe_code)]

mod attr;
mod bitmap;
mod boot;
mod error;
mod fixup;
mod index;
mod logfile;
mod lznt1;
mod mft;
mod model;
mod reader;
mod runlist;
mod stream;

pub use attr::{
    AttrType, Content, FileName, FileRef, NameError, Namespace, NonResident, NtfsName, ReparseKind,
    ReparsePoint, StandardInformation, Stream, VolumeInformation, WslMetadata,
};
pub use bitmap::ClusterBitmap;
pub use boot::{BootError, BootSector};
pub use error::{Diagnostic, Error, IndexError, RecordError};
pub use fixup::FixupError;
pub use index::{IndexEntry, read_directory};
pub use logfile::{Hibernation, LogFileState};
pub use lznt1::Lznt1Error;
pub use model::{File, VolumeModel};
pub use reader::{BlockReader, FileReader, MemReader};
pub use runlist::Run;
pub use stream::{read_stream, read_stream_range};

/// Bounds-checked little-endian field access; `None` means the structure is truncated.
mod le {
    pub(crate) fn u16(bytes: &[u8], at: usize) -> Option<u16> {
        Some(u16::from_le_bytes(*bytes.get(at..)?.first_chunk()?))
    }

    pub(crate) fn u32(bytes: &[u8], at: usize) -> Option<u32> {
        Some(u32::from_le_bytes(*bytes.get(at..)?.first_chunk()?))
    }

    pub(crate) fn u64(bytes: &[u8], at: usize) -> Option<u64> {
        Some(u64::from_le_bytes(*bytes.get(at..)?.first_chunk()?))
    }
}
