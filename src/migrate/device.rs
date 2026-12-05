//! The volume as a conversion opens it: for writing, to itself, and only if that is safe.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, Seek, SeekFrom};
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::{FileExt, FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::{fmt, str, thread};

use crate::ntfs_core::BlockReader;

use crate::migrate::sys::{self, Backing};
use crate::migrate::{MigrateError, on_host};

/// A volume that can be written as well as read. Writes go through `&self`, as reads do:
/// staging reads what it copies from the device that it writes to.
pub trait BlockDevice: BlockReader {
    /// Writes all of `buf` at `offset`.
    fn write_all_at(&self, offset: u64, buf: &[u8]) -> io::Result<()>;

    /// Returns once everything written so far is on stable storage.
    fn sync_data(&self) -> io::Result<()>;

    /// Says that the `len` bytes at `offset` are about to be read or written in part, for a
    /// device that can fetch them ahead of that, many at a time and in the order that suits
    /// it. It is a hint: nothing has to come of it, and nothing does by default.
    fn will_need(&self, _offset: u64, _len: u64) {}

    /// Whether this is a block device rather than an image of one, which is what has a
    /// partition table entry, can be mounted, and takes the device-mapper to preview.
    fn is_block_device(&self) -> bool;

    /// Whether `path` names this volume, for the tools that are given the volume by its
    /// name to be given the one that is open here. A volume that has no name is not asked.
    fn same_file(&self, _path: &Path) -> io::Result<bool> {
        Ok(true)
    }
}

/// Major and minor number of a device.
pub(crate) type DevNo = (u32, u32);

/// Splits a `dev_t` the way glibc and the kernel encode one.
pub(crate) fn devno(dev: u64) -> DevNo {
    let major = (dev >> 32 & 0xFFFF_F000) | (dev >> 8 & 0xFFF);
    let minor = (dev >> 12 & 0xFFFF_FF00) | (dev & 0xFF);
    (major as u32, minor as u32)
}

/// One line of `/proc/self/mountinfo`.
#[derive(Debug, PartialEq, Eq)]
struct Mount {
    device: DevNo,
    point: PathBuf,
    /// What was mounted: for most filesystems, the path of a device.
    source: PathBuf,
}

/// Parses `/proc/self/mountinfo`. A line reads `36 35 98:0 /root /mnt rw shared:1 - ext4
/// /dev/sda1 rw`, with any number of fields before the dash, and has whitespace within a
/// field escaped in octal.
fn mounts(mountinfo: &str) -> Vec<Mount> {
    let unescape = |field: &str| {
        let mut bytes = Vec::with_capacity(field.len());
        let mut rest = field.as_bytes();
        while let Some((&byte, tail)) = rest.split_first() {
            let octal = tail.get(..3).filter(|_| byte == b'\\');
            let octal = octal.and_then(|digits| str::from_utf8(digits).ok());
            let escaped = octal.and_then(|digits| u8::from_str_radix(digits, 8).ok());
            bytes.push(escaped.unwrap_or(byte));
            rest = &tail[escaped.map_or(0, |_| 3)..];
        }
        PathBuf::from(OsString::from_vec(bytes))
    };
    let mount = |line: &str| {
        let (mount, filesystem) = line.split_once(" - ")?;
        let mut fields = mount.split(' ').skip(2);
        let (major, minor) = fields.next()?.split_once(':')?;
        let point = fields.nth(1)?;
        Some(Mount {
            device: (major.parse().ok()?, minor.parse().ok()?),
            point: unescape(point),
            source: unescape(filesystem.split(' ').nth(1)?),
        })
    };
    mountinfo.lines().filter_map(mount).collect()
}

fn mounted() -> io::Result<Vec<Mount>> {
    Ok(mounts(&fs::read_to_string("/proc/self/mountinfo")?))
}

/// The block device that `path` names, if it names one.
fn block_device(path: &Path) -> Option<DevNo> {
    let metadata = fs::metadata(path).ok()?;
    let block = metadata.file_type().is_block_device();
    block.then(|| devno(metadata.rdev()))
}

/// Refuses the block device at `path` if it is mounted, as whatever.
pub(crate) fn unmounted(path: &Path) -> Result<(), MigrateError> {
    let Some(device) = block_device(path) else {
        return Ok(());
    };
    let holds =
        |mount: &Mount| mount.device == device || block_device(&mount.source) == Some(device);
    match mounted()?.into_iter().find(holds) {
        Some(mount) => Err(MigrateError::Mounted {
            system: mount.point == Path::new("/") || mount.point.starts_with("/boot"),
            point: mount.point,
        }),
        None => Ok(()),
    }
}

/// The directory that `file` is in, which for a bare name is the current one.
pub(crate) fn directory(file: &Path) -> &Path {
    let named = file.parent().filter(|dir| *dir != Path::new(""));
    named.unwrap_or(Path::new("."))
}

/// Refuses `file` as the place of an undo file on the host if what is there is none that
/// could be one: a symbolic link, anything but a regular file, or the volume at `volume`
/// itself by another name. Returns whether anything is there.
pub(crate) fn undo_file(file: &Path, volume: &Path) -> Result<bool, MigrateError> {
    let found = match fs::symlink_metadata(file) {
        Ok(found) => found,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(on_host(file)(error)),
    };
    let same = |volume: fs::Metadata| (volume.dev(), volume.ino()) == (found.dev(), found.ino());
    let why = if found.file_type().is_symlink() {
        "is a symbolic link, and an undo file is written where it is named and nowhere else"
    } else if !found.is_file() {
        "is no regular file"
    } else if fs::metadata(volume).is_ok_and(same) {
        "is the volume itself"
    } else {
        return Ok(true);
    };
    let file = file.display();
    Err(MigrateError::Refused(format!(
        "{file} {why}; --undo-file names a file of its own"
    )))
}

/// A partition, as sysfs describes it.
#[derive(Debug)]
pub(crate) struct Partition {
    /// The device node of the disk that the partition is on.
    pub(crate) disk: PathBuf,
    /// Which partition of the disk it is, counted from 1.
    pub(crate) number: u32,
    /// Where on the disk it starts, in bytes.
    pub(crate) start: u64,
    /// Bytes in a sector as the disk numbers them, which is what a GPT counts in.
    pub(crate) sector_size: u64,
}

fn sysfs(device: DevNo) -> PathBuf {
    PathBuf::from(format!("/sys/dev/block/{}:{}", device.0, device.1))
}

/// The partition that the block device at `path` is, unless it is something else: a whole
/// disk, a loop device, a logical volume, or no block device at all.
///
/// A block device that sysfs does not say that of is an error, and not taken for a device
/// that is no partition: its partition table may give it a type all the same, which then
/// nothing has looked at.
pub(crate) fn partition(path: &Path) -> io::Result<Option<Partition>> {
    match block_device(path) {
        Some(device) => partition_at(&sysfs(device)),
        None => Ok(None),
    }
}

/// The partition that the block device is whose directory in sysfs `link` leads to, unless
/// it is something else: only the directory of a partition has a file `partition`. Whatever
/// else is asked of sysfs is there for every partition, and an error if it is not.
fn partition_at(link: &Path) -> io::Result<Option<Partition>> {
    fn unsaid(file: &Path, why: impl fmt::Display) -> io::Error {
        let file = file.display();
        io::Error::other(format!(
            "sysfs does not say what the volume is: {file}: {why}"
        ))
    }
    let node = fs::canonicalize(link).map_err(|error| unsaid(link, error))?;
    let number = |file: &Path| {
        let read = fs::read_to_string(file).map_err(|error| unsaid(file, error))?;
        let number = read.trim().parse::<u64>();
        number.map_err(|error| unsaid(file, error))
    };
    let partition = node.join("partition");
    match fs::metadata(&partition) {
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(unsaid(&partition, error)),
    }
    let disk = node
        .parent()
        .and_then(|disk| Some((disk, disk.file_name()?.to_str()?)));
    let (disk, name) = disk.ok_or_else(|| unsaid(&node, "it is in the directory of no disk"))?;
    let index = u32::try_from(number(&partition)?).map_err(|error| unsaid(&partition, error))?;
    // Counted in units of 512 bytes, whatever the size of a sector.
    let start = node.join("start");
    let sectors = number(&start)?;
    let start = sectors
        .checked_mul(512)
        .ok_or_else(|| unsaid(&start, "no place on a disk"))?;
    Ok(Some(Partition {
        // sysfs has `!` where the name of a device has a slash.
        disk: Path::new("/dev").join(name.replace('!', "/")),
        number: index,
        start,
        sector_size: number(&disk.join("queue/logical_block_size"))?,
    }))
}

/// Adds the names of the whole disks that the device at the sysfs directory `node` lies on,
/// through any partition and whatever the device-mapper or md stacks on top of them.
fn disks(node: &Path, found: &mut BTreeSet<OsString>) {
    // The directory of a partition lies in that of its disk.
    let node = match node.parent() {
        Some(disk) if node.join("partition").exists() => disk,
        _ => node,
    };
    let below = fs::read_dir(node.join("slaves")).into_iter().flatten();
    let below: Vec<_> = below
        .filter_map(|entry| fs::canonicalize(entry.ok()?.path()).ok())
        .collect();
    for lower in &below {
        disks(lower, found);
    }
    if below.is_empty() {
        found.extend(node.file_name().map(OsString::from));
    }
}

/// The disks under the filesystem that holds `path`.
fn disks_under(path: &Path, mounts: &[Mount]) -> BTreeSet<OsString> {
    let mut found = BTreeSet::new();
    let Ok(metadata) = fs::metadata(path) else {
        return found;
    };
    let device = devno(metadata.dev());
    // Btrfs and the like number their filesystems themselves: what they are mounted from
    // leads to a device that sysfs knows.
    let mount = mounts.iter().find(|mount| mount.device == device);
    let device = mount
        .and_then(|mount| block_device(&mount.source))
        .unwrap_or(device);
    if let Ok(node) = fs::canonicalize(sysfs(device)) {
        disks(&node, &mut found);
    }
    found
}

/// What there is to warn of before a volume is converted: an undo file that the next
/// reboot takes along and, for a block device, sharing a disk with the running system, or
/// with the undo file that is the way back. Refuses an undo file that would lie on the
/// volume itself.
pub(crate) fn guardrails(
    path: &Path,
    undo_dir: Option<&Path>,
) -> Result<Vec<String>, MigrateError> {
    let mut warnings = Vec::new();
    if let Some(undo_dir) = undo_dir {
        let kept = match sys::backing(undo_dir).map_err(on_host(undo_dir))? {
            Backing::Memory => Some("is kept in memory: it is gone with the next reboot"),
            Backing::Overlay => Some(
                "is an overlayfs, which may be volatile if it is backed by tmpfs, as that of a \
                 live system is: it may be gone with the next reboot",
            ),
            Backing::Other => None,
        };
        if let Some(kept) = kept {
            warnings.push(format!(
                "the undo file in {} is on a filesystem that {kept}, and the way back with it \
                 unless the volume still holds its own copy; --undo-file on a disk keeps it",
                undo_dir.display()
            ));
        }
    }
    let Some(device) = block_device(path) else {
        return Ok(warnings);
    };
    let mounts = mounted()?;
    let mut target = BTreeSet::new();
    if let Ok(node) = fs::canonicalize(sysfs(device)) {
        disks(&node, &mut target);
    }
    let shares = |with: &Path| !target.is_disjoint(&disks_under(with, &mounts));
    if shares(Path::new("/")) {
        warnings.push(format!(
            "{} is on the disk that this system runs from: a conversion can be taken back, but \
             one that goes wrong here leaves no system to take it back with; a live USB is the \
             safer place to run it from",
            path.display()
        ));
    }
    if let Some(undo_dir) = undo_dir {
        if fs::metadata(undo_dir).is_ok_and(|metadata| devno(metadata.dev()) == device) {
            return Err(MigrateError::Refused(format!(
                "the undo file would lie on {} itself, which is the volume that it is there to \
                 restore; --undo-file names another place",
                path.display()
            )));
        }
        if shares(undo_dir) {
            warnings.push(format!(
                "the undo file in {} is on the same disk as {}: if the disk fails, both go; \
                 --undo-file on an external drive or a USB stick keeps them apart",
                undo_dir.display(),
                path.display()
            ));
        }
    }
    Ok(warnings)
}

/// A block device or an image file, opened for a conversion.
#[derive(Debug)]
pub struct OsDevice {
    file: File,
    len: u64,
    block: bool,
}

impl OsDevice {
    /// Opens the volume at `path` for reading and writing.
    ///
    /// A block device takes root, must be mounted nowhere, and is opened exclusively, so
    /// that nothing can mount it for as long as it stays open. An image file is opened by
    /// whoever may write to it, and locked, so that no two conversions have it at once.
    pub fn open(path: &Path) -> Result<Self, MigrateError> {
        let mut options = File::options();
        options.read(true).write(true);
        if block_device(path).is_none() {
            let file = options.open(path)?;
            return match sys::lock(&file, false) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => Err(MigrateError::Busy),
                locked => Ok(locked.and_then(|()| Self::from(file, false))?),
            };
        }
        if sys::euid() != 0 {
            return Err(MigrateError::NotRoot);
        }
        unmounted(path)?;
        // On a block device, this is what keeps everyone else from opening it likewise,
        // and mounting it is opening it likewise.
        let file = options.custom_flags(libc::O_EXCL).open(path);
        let file = file.map_err(|error| match error.raw_os_error() {
            Some(libc::EBUSY) => MigrateError::Busy,
            _ => error.into(),
        })?;
        Ok(Self::from(file, true)?)
    }

    /// Opens a whole disk for the sake of its partition table. It is not claimed: the other
    /// partitions on it may well be mounted. It is locked, though, as whoever changes a
    /// partition table locks its disk, for as long as it stays open: the conversion of
    /// another partition of the disk waits its turn to read the table and to write it.
    pub(crate) fn open_disk(path: &Path) -> io::Result<Self> {
        let file = File::options().read(true).write(true).open(path)?;
        sys::lock(&file, true)?;
        Self::from(file, true)
    }

    fn from(mut file: File, block: bool) -> io::Result<Self> {
        // The metadata of a block device says that it is empty; where it ends does not.
        let len = file.seek(SeekFrom::End(0))?;
        Ok(Self { file, len, block })
    }
}

impl BlockReader for OsDevice {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.file.read_at(buf, offset)
    }

    fn len(&self) -> u64 {
        self.len
    }
}

impl BlockDevice for OsDevice {
    fn write_all_at(&self, offset: u64, buf: &[u8]) -> io::Result<()> {
        self.file.write_all_at(buf, offset)
    }

    fn sync_data(&self) -> io::Result<()> {
        self.file.sync_data()
    }

    fn will_need(&self, offset: u64, len: u64) {
        sys::will_need(&self.file, offset, len);
    }

    fn is_block_device(&self) -> bool {
        self.block
    }

    fn same_file(&self, path: &Path) -> io::Result<bool> {
        let (open, named) = (self.file.metadata()?, fs::metadata(path)?);
        Ok((open.dev(), open.ino()) == (named.dev(), named.ino()))
    }
}

/// A volume as it would read with `patches` written to it: bytes, each at its offset.
pub(crate) struct Overlay<'a> {
    volume: &'a dyn BlockReader,
    patches: Vec<(u64, &'a [u8])>,
}

impl<'a> Overlay<'a> {
    pub(crate) fn new(volume: &'a dyn BlockReader, patches: Vec<(u64, &'a [u8])>) -> Self {
        Self { volume, patches }
    }
}

impl BlockReader for Overlay<'_> {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let read = self.volume.read_at(offset, buf)?;
        let end = offset + read as u64;
        for &(at, bytes) in &self.patches {
            let (from, to) = (at.max(offset), (at + bytes.len() as u64).min(end));
            if from < to {
                let patch = &bytes[(from - at) as usize..(to - at) as usize];
                buf[(from - offset) as usize..(to - offset) as usize].copy_from_slice(patch);
            }
        }
        Ok(read)
    }

    fn len(&self) -> u64 {
        self.volume.len()
    }
}

/// Keeps the process from being ended while it rewrites the start of a volume: between the
/// first write and the last, the volume is neither NTFS nor ext4.
///
/// For as long as the shield is held, the signals that would end the process stay pending
/// for the thread that holds it; they are delivered once it is dropped. That shields the
/// process only if every other thread blocks them too, which the threads that this crate
/// has volumes parsed on do: [`migrate_run`](crate::migrate::migrate_run) and its like start them
/// that way before anything else does. The buffers that the writes come from are locked
/// into memory, as far as the system allows, so that none has to be read back from swap
/// that may lie on the very disk.
///
/// A signal mask is one thread's own, so the shield stays on the thread that raised it.
pub struct CommitShield<'a> {
    locked: Vec<&'a [u8]>,
    _mask: sys::SignalMask,
}

impl<'a> CommitShield<'a> {
    pub fn new(buffers: &[&'a [u8]]) -> io::Result<Self> {
        let _mask = sys::block_signals()?;
        let buffers = buffers.iter().copied();
        let locked = buffers.filter(|buffer| sys::mlock(buffer)).collect();
        Ok(Self { locked, _mask })
    }

    /// Starts the threads that volumes are parsed on, if they are not running yet, with the
    /// signals blocked for good. A mask is one thread's own: a signal that the committing
    /// thread has blocked would otherwise end the process through any thread that has not.
    pub(crate) fn start_workers() {
        if let Ok(_mask) = sys::block_signals() {
            // A pool that is running already stays as it is.
            let _ = rayon::ThreadPoolBuilder::new().build_global();
        }
    }

    /// Starts a thread for `work` that leaves the signals pending for good, as the threads
    /// that volumes are parsed on do. Whatever is to run beside a commit is started so: a
    /// thread that was not is one that a signal ends the process through, shield or none.
    pub fn spawn(work: impl FnOnce() + Send + 'static) -> io::Result<()> {
        let _mask = sys::block_signals()?;
        thread::Builder::new().spawn(work).map(drop)
    }
}

impl Drop for CommitShield<'_> {
    fn drop(&mut self) {
        for buffer in &self.locked {
            sys::munlock(buffer);
        }
    }
}

impl fmt::Debug for CommitShield<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let locked = self.locked.len();
        f.debug_struct("CommitShield")
            .field("locked", &locked)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::path::{Path, PathBuf};

    use super::{CommitShield, Mount, devno, mounts, partition_at};

    /// The signals that the calling thread leaves pending, as the kernel has them: a bit
    /// for each, the lowest for signal 1.
    fn blocked() -> u64 {
        let status = fs::read_to_string("/proc/thread-self/status").unwrap();
        let mask = status.lines().find_map(|line| line.strip_prefix("SigBlk:"));
        u64::from_str_radix(mask.unwrap().trim(), 16).unwrap()
    }

    #[test]
    fn thread_beside_a_commit_leaves_the_signals_pending_and_its_starter_does_not() {
        // SIGHUP, SIGINT, SIGQUIT, SIGPIPE and SIGTERM.
        let ending = 1 << 0 | 1 << 1 | 1 << 2 | 1 << 12 | 1 << 14;
        let before = blocked();
        let (told, heard) = std::sync::mpsc::channel();
        CommitShield::spawn(move || told.send(blocked()).unwrap()).unwrap();
        assert_eq!(heard.recv().unwrap() & ending, ending);
        assert_eq!(blocked(), before);
    }

    #[test]
    fn partition_is_what_sysfs_says_in_full_or_an_error() {
        // What sysfs has of a disk with one partition, and of a disk whose name has a slash.
        let sys = std::env::current_exe().unwrap().with_extension("sysfs");
        let _ = fs::remove_dir_all(&sys);
        let (disk, other) = (sys.join("block/sda"), sys.join("block/cciss!c0d0"));
        for (disk, partition) in [(&disk, "sda2"), (&other, "cciss!c0d0p1")] {
            fs::create_dir_all(disk.join("queue")).unwrap();
            fs::create_dir_all(disk.join(partition)).unwrap();
            fs::write(disk.join("queue/logical_block_size"), "4096\n").unwrap();
            fs::write(disk.join(partition).join("partition"), "2\n").unwrap();
            fs::write(disk.join(partition).join("start"), "2048\n").unwrap();
        }
        fs::create_dir(sys.join("dev")).unwrap();
        let link = |device: &str, node: &str| {
            let link = sys.join("dev").join(device);
            symlink(Path::new("../block").join(node), &link).unwrap();
            link
        };
        let whole = link("8:0", "sda");
        let part = link("8:2", "sda/sda2");
        let slashed = link("104:1", "cciss!c0d0/cciss!c0d0p1");
        let gone = link("8:9", "sda/sda9");

        // A whole disk is no partition, and that is no error.
        assert!(partition_at(&whole).unwrap().is_none());
        let found = partition_at(&part).unwrap().unwrap();
        assert_eq!(found.disk, Path::new("/dev/sda"));
        let numbers = (found.number, found.start, found.sector_size);
        assert_eq!(numbers, (2, 2048 * 512, 4096));
        let found = partition_at(&slashed).unwrap().unwrap();
        assert_eq!(found.disk, Path::new("/dev/cciss/c0d0"));

        // A device that sysfs has nothing of is not known to be no partition, and neither
        // is a partition one to go on with whose place or disk sysfs does not say.
        assert!(partition_at(&gone).is_err());
        let files = [
            disk.join("sda2/start"),
            disk.join("sda2/partition"),
            disk.join("queue/logical_block_size"),
        ];
        for file in files {
            let said = fs::read(&file).unwrap();
            for unsaid in ["", "soon\n", "-1\n"] {
                fs::write(&file, unsaid).unwrap();
                let refused = partition_at(&part).unwrap_err().to_string();
                assert!(refused.contains(file.to_str().unwrap()), "{refused}");
            }
            // Only the file that says that it is a partition may be missing, and says by
            // that that it is none.
            fs::remove_file(&file).unwrap();
            let missing = partition_at(&part);
            match file.ends_with("partition") {
                true => assert!(missing.unwrap().is_none()),
                false => assert!(missing.is_err(), "{}", file.display()),
            }
            fs::write(&file, said).unwrap();
        }
        assert!(partition_at(&part).unwrap().is_some());
        fs::remove_dir_all(&sys).unwrap();
    }

    #[test]
    fn mountinfo_gives_up_devices_mount_points_and_sources() {
        // Optional fields come and go before the dash, and a space in a path is `\040`.
        let mountinfo = "\
            26 1 259:5 / / rw,relatime shared:1 - ext4 /dev/nvme0n1p5 rw\n\
            97 26 8:17 / /media/My\\040Disk rw,nosuid shared:52 master:3 - fuseblk /dev/sdb1 rw\n\
            41 26 0:36 /@home /home rw - btrfs /dev/mapper/vg-home rw,subvol=/@home\n\
            a line that is none\n";
        let mount = |device, point: &str, source: &str| Mount {
            device,
            point: PathBuf::from(point),
            source: PathBuf::from(source),
        };
        let expected = [
            mount((259, 5), "/", "/dev/nvme0n1p5"),
            mount((8, 17), "/media/My Disk", "/dev/sdb1"),
            mount((0, 36), "/home", "/dev/mapper/vg-home"),
        ];
        assert_eq!(mounts(mountinfo), expected);
        // A minor number past eight bits has its upper bits above the major number.
        assert_eq!(devno(0x0011_0305), (259, 261));
    }
}
