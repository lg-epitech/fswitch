//! Shutdown state: `$LogFile` restart areas and the `hiberfil.sys` header.

use crate::stream::read_stream_range;
use crate::{BlockReader, BootSector, Error, Stream, fixup, le};

/// Windows writes restart pages of this size on every architecture it still supports.
const PAGE: usize = 4096;
/// The two restart pages that open `$LogFile`.
pub(crate) const RESTART_AREA: u64 = 2 * PAGE as u64;

const NO_CLIENT: u16 = 0xFFFF;
const VOLUME_IS_CLEAN: u16 = 0x0002;

/// What `$LogFile` says about how the volume was last shut down.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogFileState {
    /// The journal was closed cleanly; nothing needs replaying.
    Clean,
    /// The journal was reset to 0xFF bytes, as `mkntfs` and ntfs-3g leave it.
    Empty,
    /// The journal holds transactions that were never replayed.
    Dirty,
    /// Neither restart page is usable.
    Corrupt,
}

/// What `hiberfil.sys` says about a suspended Windows session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hibernation {
    /// No `hiberfil.sys`, or one that holds no session.
    Inactive,
    /// Windows hibernated or shut down with Fast Startup; its memory image expects the
    /// volume exactly as it left it.
    Hibernated,
    /// Windows was interrupted while resuming from the image.
    Resuming,
}

/// Inspects the restart pages of `$LogFile`'s data stream.
pub(crate) fn state(
    reader: &dyn BlockReader,
    boot: &BootSector,
    logfile: &Stream,
) -> Result<LogFileState, Error> {
    let mut pages = [0; 2 * PAGE];
    if read_stream_range(reader, boot, logfile, 0, &mut pages)? != pages.len() {
        return Ok(LogFileState::Corrupt);
    }
    let (first, second) = pages.split_at_mut(PAGE);
    if first[..4] == [0xFF; 4] && second[..4] == [0xFF; 4] {
        return Ok(LogFileState::Empty);
    }
    // The two pages are written alternately so that a torn write can only ever cost the
    // newer one; the survivor with the highest LSN is authoritative.
    let newest = [first, second].into_iter().filter_map(restart_area).max_by_key(|area| area.0);
    Ok(match newest {
        None => LogFileState::Corrupt,
        // A client still attached and no clean flag: the same test Windows and ntfs-3g apply.
        Some((_, client, flags)) if client != NO_CLIENT && flags & VOLUME_IS_CLEAN == 0 => {
            LogFileState::Dirty
        }
        Some(_) => LogFileState::Clean,
    })
}

/// Validates one restart page and returns its restart area's current LSN, in-use client list
/// head and flags.
fn restart_area(page: &mut [u8]) -> Option<(u64, u16, u16)> {
    if page[..4] != *b"RSTR" || le::u32(page, 16)? as usize != PAGE {
        return None;
    }
    fixup::apply(page).ok()?;
    let area = page.get(usize::from(le::u16(page, 24)?)..)?;
    Some((le::u64(area, 0)?, le::u16(area, 12)?, le::u16(area, 14)?))
}

/// Inspects the signature at the start of `hiberfil.sys`'s data stream.
pub(crate) fn hibernation(
    reader: &dyn BlockReader,
    boot: &BootSector,
    hiberfil: &Stream,
) -> Result<Hibernation, Error> {
    let mut signature = [0; 4];
    read_stream_range(reader, boot, hiberfil, 0, &mut signature)?;
    signature.make_ascii_lowercase();
    Ok(match &signature {
        b"hibr" => Hibernation::Hibernated,
        b"wake" => Hibernation::Resuming,
        _ => Hibernation::Inactive,
    })
}
