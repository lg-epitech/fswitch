//! The system calls that std has no safe wrapper for. Every `unsafe` of the crate is in here.

use std::ffi::CString;
use std::fs::File;
use std::io;
use std::marker::PhantomData;
use std::mem::MaybeUninit;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::ptr;

/// The user that the process acts as.
pub(crate) fn euid() -> u32 {
    // SAFETY: `geteuid` reads the credentials of the process, and cannot fail.
    unsafe { libc::geteuid() }
}

/// What ends a process from outside, short of the signals that nothing can block.
const SIGNALS: [libc::c_int; 5] = [
    libc::SIGINT,
    libc::SIGTERM,
    libc::SIGHUP,
    libc::SIGQUIT,
    libc::SIGPIPE,
];

/// The signal mask that a thread had before [`block_signals`], which it gets back on drop.
/// A mask is one thread's own, so this never leaves the thread that it was taken on.
pub(crate) struct SignalMask(libc::sigset_t, PhantomData<*const ()>);

/// Has the calling thread, and every thread that it starts from here on, leave [`SIGNALS`]
/// pending rather than be ended by them.
pub(crate) fn block_signals() -> io::Result<SignalMask> {
    // Zeroes, which are a set like any other: no byte is read later that nothing wrote,
    // whatever part of the 128 that glibc has for a set the calls below fill in.
    let mut blocked = MaybeUninit::<libc::sigset_t>::zeroed();
    let mut before = MaybeUninit::<libc::sigset_t>::zeroed();
    // SAFETY: both sets are initialized, the signal numbers are valid, and
    // `pthread_sigmask` reads the one set and writes the other, which both outlive it.
    unsafe {
        libc::sigemptyset(blocked.as_mut_ptr());
        for signal in SIGNALS {
            libc::sigaddset(blocked.as_mut_ptr(), signal);
        }
        match libc::pthread_sigmask(libc::SIG_BLOCK, blocked.as_ptr(), before.as_mut_ptr()) {
            0 => Ok(SignalMask(before.assume_init(), PhantomData)),
            error => Err(io::Error::from_raw_os_error(error)),
        }
    }
}

impl Drop for SignalMask {
    fn drop(&mut self) {
        // SAFETY: the mask is one that `pthread_sigmask` filled in, and nothing is written.
        unsafe { libc::pthread_sigmask(libc::SIG_SETMASK, &self.0, ptr::null_mut()) };
    }
}

/// Claims `file` for whoever has it open here until it is closed. If someone else has
/// claimed it, this waits for them to be done if it is to `wait`, and fails at once with
/// `WouldBlock` if not.
pub(crate) fn lock(file: &File, wait: bool) -> io::Result<()> {
    let how = libc::LOCK_EX | if wait { 0 } else { libc::LOCK_NB };
    loop {
        // SAFETY: the descriptor is open for as long as `file` is borrowed.
        if unsafe { libc::flock(file.as_raw_fd(), how) } == 0 {
            return Ok(());
        }
        // A signal that came while waiting is no reason not to wait on.
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

/// `TMPFS_MAGIC`, `RAMFS_MAGIC` and `OVERLAYFS_SUPER_MAGIC` of `linux/magic.h`.
const IN_MEMORY: [u32; 2] = [0x0102_1994, 0x8584_58F6];
const OVERLAY: u32 = 0x794C_7630;

/// What a filesystem keeps its files in, as far as it tells whether they outlast a reboot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Backing {
    /// Memory: tmpfs or ramfs.
    Memory,
    /// Another filesystem, with the changes to it in one that is memory on a live system.
    Overlay,
    Other,
}

/// What the filesystem that holds `path` keeps its files in.
pub(crate) fn backing(path: &Path) -> io::Result<Backing> {
    let path = CString::new(path.as_os_str().as_bytes())?;
    let mut found = MaybeUninit::<libc::statfs>::zeroed();
    // SAFETY: `path` ends in the NUL that `CString` gave it, and `statfs` writes nothing
    // but the one structure, which is integers that the zeroes have initialized already.
    let kind = unsafe {
        if libc::statfs(path.as_ptr(), found.as_mut_ptr()) != 0 {
            return Err(io::Error::last_os_error());
        }
        found.assume_init().f_type as u32
    };
    Ok(match kind {
        kind if IN_MEMORY.contains(&kind) => Backing::Memory,
        OVERLAY => Backing::Overlay,
        _ => Backing::Other,
    })
}

/// The flags of the inode behind `file`, as `FS_IOC_GETFLAGS` reports them.
pub(crate) fn inode_flags(file: &File) -> io::Result<u32> {
    // The request is defined for a long, and the kernel writes an int: there is room for
    // the one, and the other is what is read.
    let mut flags: [libc::c_int; 2] = [0; 2];
    // SAFETY: the descriptor is open for as long as `file` is borrowed, and the kernel
    // writes no more than a long, which two ints hold.
    let failed =
        unsafe { libc::ioctl(file.as_raw_fd(), libc::FS_IOC_GETFLAGS as _, &raw mut flags) } != 0;
    if failed {
        return Err(io::Error::last_os_error());
    }
    Ok(flags[0] as u32)
}

/// Has the `len` bytes of `file` from `offset` on read into the page cache, without waiting
/// for them: `POSIX_FADV_WILLNEED`. It is advice, which the kernel is free not to take, so
/// nothing is made of whether it did.
pub(crate) fn will_need(file: &File, offset: u64, len: u64) {
    let (Ok(offset), Ok(len)) = (offset.try_into(), len.try_into()) else {
        return;
    };
    // SAFETY: the descriptor is open for as long as `file` is borrowed, and the call reads
    // and writes no memory of the process.
    unsafe { libc::posix_fadvise(file.as_raw_fd(), offset, len, libc::POSIX_FADV_WILLNEED) };
}

/// Asks for the pages of `buf` to stay in memory, and says whether they will.
pub(crate) fn mlock(buf: &[u8]) -> bool {
    // SAFETY: the range is one that `buf` borrows, and locking a page changes nothing in it.
    unsafe { libc::mlock(buf.as_ptr().cast(), buf.len()) == 0 }
}

/// Takes back an [`mlock`].
pub(crate) fn munlock(buf: &[u8]) {
    // SAFETY: as for `mlock`.
    unsafe { libc::munlock(buf.as_ptr().cast(), buf.len()) };
}

/// `FS_IOC_FIEMAP`: `_IOWR('f', 11, struct fiemap)`, for a header of 32 bytes.
const FS_IOC_FIEMAP: u32 = 0xC020_660B;
/// Write out what is still to be allocated before mapping it.
const FIEMAP_FLAG_SYNC: u32 = 0x1;
/// Set on the last extent of a file.
const FIEMAP_EXTENT_LAST: u32 = 0x1;
/// How many extents one call asks for.
const BATCH: usize = 256;

/// `struct fiemap_extent` of `linux/fiemap.h`.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct RawExtent {
    logical: u64,
    physical: u64,
    length: u64,
    reserved64: [u64; 2],
    flags: u32,
    reserved: [u32; 3],
}

/// `struct fiemap` of `linux/fiemap.h`, with room for the extents of one call behind it.
#[repr(C)]
struct Request {
    start: u64,
    length: u64,
    flags: u32,
    mapped_extents: u32,
    extent_count: u32,
    reserved: u32,
    extents: [RawExtent; BATCH],
}

/// Bytes of a file and where its filesystem keeps them, as `FS_IOC_FIEMAP` reports them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FileExtent {
    pub(crate) logical: u64,
    pub(crate) physical: u64,
    pub(crate) length: u64,
    /// The `FIEMAP_EXTENT_*` flags, without [`FIEMAP_EXTENT_LAST`].
    pub(crate) flags: u32,
}

/// Every extent of `file`, in the order of the bytes that they hold.
pub(crate) fn fiemap(file: &File) -> io::Result<Vec<FileExtent>> {
    let mut extents = Vec::new();
    let mut start = 0;
    loop {
        let mut request = Request {
            start,
            length: u64::MAX - start,
            flags: FIEMAP_FLAG_SYNC,
            mapped_extents: 0,
            extent_count: BATCH as u32,
            reserved: 0,
            extents: [RawExtent::default(); BATCH],
        };
        // SAFETY: the descriptor is open for as long as `file` is borrowed, and the kernel
        // writes no more than the header and the `extent_count` extents that `request` holds.
        let failed =
            unsafe { libc::ioctl(file.as_raw_fd(), FS_IOC_FIEMAP as _, &raw mut request) } != 0;
        if failed {
            return Err(io::Error::last_os_error());
        }
        let mapped = &request.extents[..(request.mapped_extents as usize).min(BATCH)];
        extents.extend(mapped.iter().map(|extent| FileExtent {
            logical: extent.logical,
            physical: extent.physical,
            length: extent.length,
            flags: extent.flags & !FIEMAP_EXTENT_LAST,
        }));
        match mapped.last() {
            Some(last) if last.flags & FIEMAP_EXTENT_LAST == 0 => {
                start = last.logical + last.length;
            }
            _ => return Ok(extents),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs::{self, File};
    use std::io::ErrorKind;
    use std::os::unix::fs::FileExt;

    use super::{FileExtent, fiemap};

    #[test]
    fn fiemap_reports_the_extents_on_either_side_of_a_hole() {
        // Next to the test itself, which is on a filesystem that keeps its files in blocks:
        // the temporary directory may well be in memory, which has no extents to report.
        let path = std::env::current_exe().unwrap().with_extension("fiemap");
        let mut file = File::options();
        let file = file.read(true).write(true).create(true).truncate(true);
        let file = file.open(&path).unwrap();
        file.write_all_at(&[1; 8192], 0).unwrap();
        file.write_all_at(&[2; 4096], 1 << 20).unwrap();
        let extents = fiemap(&file);
        fs::remove_file(&path).unwrap();
        let extents = match extents {
            Err(error) if error.kind() == ErrorKind::Unsupported => {
                eprintln!("skipped: the filesystem of {path:?} has no FIEMAP");
                return;
            }
            extents => extents.unwrap(),
        };
        // How many of the bytes from `from` to `to` the extents hold.
        let mapped = |from: u64, to: u64| {
            let within = |extent: &FileExtent| {
                let end = (extent.logical + extent.length).min(to);
                end.saturating_sub(extent.logical.max(from))
            };
            extents.iter().map(within).sum::<u64>()
        };
        assert_eq!(mapped(0, 8192), 8192, "{extents:?}");
        assert_eq!(mapped(8192, 1 << 20), 0, "{extents:?}");
        assert_eq!(mapped(1 << 20, (1 << 20) + 4096), 4096, "{extents:?}");
        let placed = extents.iter().all(|extent| extent.physical != 0);
        assert!(placed, "{extents:?}");
    }
}
