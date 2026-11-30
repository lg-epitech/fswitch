//! Shutdown state: `$LogFile` restart areas and the `hiberfil.sys` header.

use crate::stream::{read_stream_range, zeroed};
use crate::{BlockReader, BootSector, Error, Stream, fixup, le};

/// The page size of every architecture Windows still supports, assumed until a restart page
/// states its own.
const DEFAULT_PAGE: u32 = 4096;
/// The largest page size there is.
const MAX_PAGE: u32 = 65536;
/// Bytes that the two restart pages opening `$LogFile` span at that size.
pub(crate) const DEFAULT_RESTART_LEN: u64 = 2 * DEFAULT_PAGE as u64;
/// Size of a restart page's header, which its update sequence array follows.
const PAGE_HEADER: usize = 30;
/// Size of a restart area's fixed fields, which its client records follow.
const AREA_HEADER: usize = 48;
const CLIENT_RECORD: usize = 160;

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
    /// A restart page is torn or invalid. Even if the other one is intact, the journal cannot
    /// be trusted without the replay that this engine does not perform.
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
    /// `hiberfil.sys` is unreadable or cut short, or damage to the MFT may be hiding it;
    /// the diagnostics say which.
    Unknown,
}

/// Inspects the restart pages of `$LogFile`'s data stream, and also returns how many bytes
/// the two of them span, or could span in a journal that holds none.
pub(crate) fn state(
    reader: &dyn BlockReader,
    boot: &BootSector,
    logfile: &Stream,
) -> Result<(LogFileState, u64), Error> {
    // The second restart page lies one system page after the first, so both are within reach
    // of this whatever that size is.
    let mut head = zeroed(logfile.size().min(2 * u64::from(MAX_PAGE)))?;
    read_stream_range(reader, boot, logfile, 0, &mut head)?;
    // Only a journal erased that far is empty. Erased bytes where pages of the default size
    // would lie may be the lost first page of a larger size, whose second page survives.
    let len = head.len() as u64;
    if len >= DEFAULT_RESTART_LEN && head.iter().all(|&byte| byte == 0xFF) {
        return Ok((LogFileState::Empty, len));
    }
    // The first page states the size; if it is lost, so is the journal's state.
    let stated = le::u32(&head, 16).filter(|_| head.starts_with(b"RSTR"));
    let page = stated
        .filter(|&size| is_page_size(size))
        .unwrap_or(DEFAULT_PAGE) as usize;
    let len = 2 * page as u64;
    let Some((first, second)) = head
        .get_mut(..2 * page)
        .map(|pages| pages.split_at_mut(page))
    else {
        return Ok((LogFileState::Corrupt, len));
    };
    // The two pages are written alternately so that a torn write can only ever cost the newer
    // one. To a driver about to replay the journal the survivor is enough; here, what the lost
    // page said cannot be made up for.
    let state = match (restart_area(first), restart_area(second)) {
        (Some(first), Some(second)) => {
            let newest = first.lsn.max(second.lsn);
            // Pages with equal LSNs are equally current: either can declare the volume dirty.
            let dirty = [first, second]
                .iter()
                .any(|area| area.lsn == newest && area.dirty);
            if dirty {
                LogFileState::Dirty
            } else {
                LogFileState::Clean
            }
        }
        _ => LogFileState::Corrupt,
    };
    Ok((state, len))
}

fn is_page_size(size: u32) -> bool {
    size.is_power_of_two() && (512..=MAX_PAGE).contains(&size)
}

struct RestartArea {
    /// The LSN current when the page was written.
    lsn: u64,
    dirty: bool,
}

/// Validates one restart page, undoing its fixups in place, and returns what its restart area
/// says.
fn restart_area(page: &mut [u8]) -> Option<RestartArea> {
    let version = (le::u16(page, 28)?, le::u16(page, 26)?);
    let sized = le::u32(page, 16)? as usize == page.len() && is_page_size(le::u32(page, 20)?);
    if !page.starts_with(b"RSTR") || !sized || !matches!(version, (1, 1) | (2, 0)) {
        return None;
    }
    fixup::apply(page, PAGE_HEADER).ok()?;
    let array_end = usize::from(le::u16(page, 4)?) + 2 * usize::from(le::u16(page, 6)?);
    let offset = usize::from(le::u16(page, 24)?);
    let area = page
        .get(offset..)
        .filter(|_| offset >= array_end && offset % 8 == 0)?;

    let (clients, flags) = (le::u16(area, 8)?, le::u16(area, 14)?);
    let (free, in_use) = (le::u16(area, 10)?, le::u16(area, 12)?);
    let (len, client_array) = (
        usize::from(le::u16(area, 20)?),
        usize::from(le::u16(area, 22)?),
    );
    // The area holds its fixed fields and every client record, and ends within the page.
    let clients_end = client_array + CLIENT_RECORD * usize::from(clients);
    let fits = client_array >= AREA_HEADER && clients_end <= len && len <= area.len();
    let listed = |client: u16| client == NO_CLIENT || client < clients;
    // An LSN is a sequence number above an offset into the journal in 8-byte units: 67 bits
    // less those of the journal's size, which need not be a power of two. ntfs-3g and Linux
    // hold a restart area to the same rule.
    let (sequence_bits, file_size) = (le::u32(area, 16)?, le::u64(area, 24)?);
    let consistent = (2 * page.len() as u64..=i64::MAX as u64).contains(&file_size)
        && sequence_bits == 67 - (u64::BITS - file_size.leading_zeros());
    if !fits || !listed(free) || !listed(in_use) || !consistent {
        return None;
    }
    // A client still attached and no clean flag: the same test Windows and ntfs-3g apply.
    let dirty = in_use != NO_CLIENT && flags & VOLUME_IS_CLEAN == 0;
    Some(RestartArea {
        lsn: le::u64(area, 0)?,
        dirty,
    })
}

/// Inspects the signature at the start of `hiberfil.sys`'s data stream; `None` if the stream
/// is too short to hold one.
pub(crate) fn hibernation(
    reader: &dyn BlockReader,
    boot: &BootSector,
    hiberfil: &Stream,
) -> Result<Option<Hibernation>, Error> {
    let mut signature = [0; 4];
    if read_stream_range(reader, boot, hiberfil, 0, &mut signature)? != signature.len() {
        return Ok(None);
    }
    signature.make_ascii_lowercase();
    Ok(Some(match &signature {
        b"hibr" => Hibernation::Hibernated,
        b"wake" => Hibernation::Resuming,
        _ => Hibernation::Inactive,
    }))
}
