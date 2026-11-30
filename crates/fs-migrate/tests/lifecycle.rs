//! Whole conversions of NTFS volumes that `mkntfs` formats: there, back, on to the end, and
//! through every point at which the power can fail on the way.
//!
//! What a conversion leaves is judged by tools that share no code with it: `e2fsck`,
//! `dumpe2fs`, `debugfs` and `tune2fs` from e2fsprogs, `blkid` and `wipefs` from util-linux,
//! and for the way back the NTFS engine that the conversion read the volume with.

use std::fs;
use std::io::{self, Write};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;

use ext4_plan::{BLOCK_SIZE, PlanOptions};
use ext4_synth::BlockSink;
use fs_migrate::{
    BlockDevice, Direction, MigrateError, OsDevice, Outcome, RunOptions, StagingGuard, UndoRecord,
    UndoSource, UndoState, migrate_finalize, migrate_recover, migrate_rollback, migrate_run,
};
use ntfs_core::{AttrType, BlockReader, FileReader, MemReader};
use ntfs_ops::{PathIndex, audit};
use testkit::{
    CLUSTER, attribute_offset, first_run, format, named, non_resident, ntfscp, open, pattern,
    populated, record_offset, resident, rewrite, symlink, tool, write,
};

const BLOCK: usize = BLOCK_SIZE as usize;
const SECTOR: usize = 512;

fn scratch(name: &str) -> PathBuf {
    Path::new(env!("CARGO_TARGET_TMPDIR")).join(name)
}

/// Where a test keeps its volume and the undo file of it, of which none is left from an
/// earlier run: `mkntfs` draws the serial number of a volume from the time of day, and a
/// record of a volume with the same boot sector is one that a conversion will not replace.
fn places(name: &str) -> (PathBuf, PathBuf) {
    let places = ["img", "undo"].map(|kind| scratch(&format!("lifecycle-{name}.{kind}")));
    let _ = fs::remove_file(&places[1]);
    places.into()
}

/// Builds what [`populated`] builds in a new volume at `image`, and in its root directory
/// what that lacks: a file of which only the start was ever written, one with a hole, one
/// that is nothing but a hole, and two symlinks, one of them too long for an inode to hold.
/// Returns every path that leads to a regular file, with what the file reads as.
fn fixture(image: &Path) -> Vec<(&'static str, Vec<u8>)> {
    let mut files = populated(image).files;
    // The stream that `big.bin` has besides its contents is left out of every conversion.
    files.retain(|(path, _)| !path.contains(':'));
    let (valid, stale, sparse) = (
        pattern(4, 2 * CLUSTER + 1000),
        pattern(5, 5 * CLUSTER + 123),
        pattern(6, 4 * CLUSTER),
    );
    let long_target = "docs/sub/../".repeat(8) + "note.txt";
    ntfscp(
        image,
        "vdl.bin",
        None,
        &[&valid[..], &stale[valid.len()..]].concat(),
    );
    ntfscp(image, "sparse.bin", None, &sparse);
    ntfscp(image, "hollow.bin", None, b"");
    ntfscp(image, "relative", None, b"");
    ntfscp(image, "long", None, b"");
    let mut volume = MemReader(fs::read(image).unwrap());
    let model = open(&volume);

    let record = record_offset(&model, named(&model, "vdl.bin").record);
    let data = attribute_offset(&volume, record, 0x80);
    write(&mut volume, data + 56, &(valid.len() as u64).to_le_bytes());
    // The hole takes the place of no cluster: the four that the file has lie around it.
    let lcn = first_run(
        &model,
        named(&model, "sparse.bin").record,
        AttrType::DATA,
        "",
    )
    .start;
    let size = 7 * CLUSTER as u64;
    rewrite(&mut volume, &model, "sparse.bin", |attributes| {
        let runs = [(Some(lcn), 2), (None, 3), (Some(lcn + 2), 2)];
        *attributes.last_mut().unwrap() = non_resident(0x80, &runs, size, size);
    });
    rewrite(&mut volume, &model, "hollow.bin", |attributes| {
        let size = 3 * CLUSTER as u64;
        *attributes.last_mut().unwrap() = non_resident(0x80, &[(None, 3)], size, size);
    });
    rewrite(&mut volume, &model, "relative", |attributes| {
        let mut link = symlink("docs\\note.txt");
        link[0x18 + 16] = 1;
        attributes.push(link);
    });
    rewrite(&mut volume, &model, "long", |attributes| {
        let len = (4 + long_target.len() as u16).to_le_bytes();
        let value = [
            &0xA000_001Du32.to_le_bytes()[..],
            &len,
            &[0, 0, 2, 0, 0, 0],
            long_target.as_bytes(),
        ];
        attributes.push(resident(0xC0, "", &value.concat()));
    });
    fs::write(image, &volume.0).unwrap();

    files.push((
        "/vdl.bin",
        [&valid[..], &vec![0; stale.len() - valid.len()]].concat(),
    ));
    files.push(("/hollow.bin", vec![0; 3 * CLUSTER]));
    files.push((
        "/sparse.bin",
        [
            &sparse[..2 * CLUSTER],
            &vec![0; 3 * CLUSTER],
            &sparse[2 * CLUSTER..],
        ]
        .concat(),
    ));
    files
}

fn options(undo: &Path) -> RunOptions {
    RunOptions {
        plan: PlanOptions {
            drop_ads: true,
            ..PlanOptions::default()
        },
        undo_file: Some(undo.to_owned()),
        // Every file is small enough to read back in full, every time.
        verify_full: true,
        ..RunOptions::default()
    }
}

/// The bytes `bytes` of `volume`.
fn read(volume: &dyn BlockReader, bytes: &Range<u64>) -> Vec<u8> {
    let mut read = vec![0; (bytes.end - bytes.start) as usize];
    volume.read_exact_at(bytes.start, &mut read).unwrap();
    read
}

/// What of a volume is NTFS's.
struct Ntfs {
    /// The bytes of the header that a commit overwrites, and of the backup boot sector that
    /// it wipes.
    header: Range<u64>,
    backup_vbr: Range<u64>,
    /// The blocks that NTFS has allocated, and the bytes of those of them past the header.
    allocated: Vec<Range<u64>>,
    kept: Vec<Range<u64>>,
}

impl Ntfs {
    fn of(volume: &dyn BlockReader) -> Self {
        let model = open(volume);
        let boot = &model.boot;
        let backup_vbr = boot.total_sectors * u64::from(boot.bytes_per_sector);
        let groups = (backup_vbr / BLOCK_SIZE).div_ceil(32768);
        let header = 0..BLOCK_SIZE * (1 + (groups * 64).div_ceil(BLOCK_SIZE));
        let allocated = ext4_plan::ntfs_allocated(&model).unwrap();
        let kept = |blocks: &Range<u64>| {
            (blocks.start * BLOCK_SIZE).max(header.end)..blocks.end * BLOCK_SIZE
        };
        let kept = allocated.iter().map(kept);
        Self {
            backup_vbr: backup_vbr..backup_vbr + u64::from(boot.bytes_per_sector),
            kept: kept.filter(|bytes| bytes.start < bytes.end).collect(),
            header,
            allocated,
        }
    }

    /// Asserts that every block that NTFS has allocated past the header is in `volume` what
    /// it is in `original`.
    fn assert_kept(&self, volume: &dyn BlockReader, original: &dyn BlockReader) {
        for bytes in &self.kept {
            let same = read(volume, bytes) == read(original, bytes);
            assert!(same, "bytes {bytes:?} differ");
        }
    }

    /// Asserts that `volume` is the volume that `original` is, in every byte that NTFS
    /// reads: the header, the backup boot sector, and every block that it has allocated.
    fn assert_restored(&self, volume: &dyn BlockReader, original: &dyn BlockReader) {
        for bytes in [&self.header, &self.backup_vbr] {
            let same = read(volume, bytes) == read(original, bytes);
            assert!(same, "bytes {bytes:?} differ");
        }
        self.assert_kept(volume, original);
    }
}

/// Asserts that the NTFS volume `volume` has nothing wrong with it.
fn assert_sound(volume: &dyn BlockReader) {
    let model = open(volume);
    let report = audit(volume, &model, &PathIndex::build(&model));
    let summary = report.summary;
    let faults = (summary.corruptions, summary.leaked_clusters);
    assert_eq!(faults, (0, 0), "{:?}", report.findings);
}

/// Asserts that the volume at `image` is ext4 to every tool that looks at it, and nothing
/// else, and sound.
fn assert_ext4(image: &Path) {
    let path = image.to_str().unwrap();
    let check = Command::new("e2fsck").args(["-fn", path]).output().unwrap();
    let report = String::from_utf8_lossy(&check.stdout);
    assert_eq!(check.status.code(), Some(0), "{report}");
    let probe = ["-p", "-o", "value", "-s", "TYPE", path];
    assert_eq!(tool("blkid", &probe), b"ext4\n");
    let signatures = ["--noheadings", "--output", "TYPE", path];
    assert_eq!(tool("wipefs", &signatures), b"ext4\n");
}

/// The blocks that `dumpe2fs` lists as free in the filesystem at `image`.
fn free_blocks(image: &Path) -> Vec<Range<u64>> {
    let groups = String::from_utf8(tool("dumpe2fs", &[image.to_str().unwrap()])).unwrap();
    let free = groups.lines();
    let free = free.filter_map(|line| line.strip_prefix("  Free blocks: "));
    let free = free.flat_map(|ranges| ranges.split(", "));
    let range = |range: &str| {
        let (start, end) = range.split_once('-').unwrap_or((range, range));
        start.parse().unwrap()..end.parse::<u64>().unwrap() + 1
    };
    free.filter(|range| !range.is_empty()).map(range).collect()
}

/// Runs one request of `debugfs` on `image` and returns what it prints.
fn debugfs(image: &Path, request: &str) -> Vec<u8> {
    let mut run = Command::new("debugfs");
    let run = run.args(["-R", request]).arg(image);
    run.output().unwrap().stdout
}

fn assert_reads(image: &Path, files: &[(&str, Vec<u8>)]) {
    for (path, contents) in files {
        assert!(
            debugfs(image, &format!("cat {path}")) == *contents,
            "{path}"
        );
    }
}

#[test]
fn conversion_and_rollback_return_the_volume_bit_for_bit() {
    let (image, undo) = places("roundtrip");
    let files = fixture(&image);
    let original = MemReader(fs::read(&image).unwrap());
    let ntfs = Ntfs::of(&original);

    let device = OsDevice::open(&image).unwrap();
    let report = migrate_run(&device, &image, &options(&undo)).unwrap();
    assert_eq!(report.undo_file.as_ref(), Some(&undo));
    assert_eq!(report.partition, None);
    assert_ext4(&image);
    assert_reads(&image, &files);
    // Invariant P: nothing that NTFS has allocated is free to ext4, and none of it has
    // changed but the header.
    let converted = MemReader(fs::read(&image).unwrap());
    for free in free_blocks(&image) {
        let overlaps = |taken: &&Range<u64>| taken.start < free.end && free.start < taken.end;
        assert_eq!(ntfs.allocated.iter().find(overlaps), None, "{free:?}");
    }
    ntfs.assert_kept(&converted, &original);
    let wiped = read(&converted, &ntfs.backup_vbr);
    assert!(wiped.iter().all(|&byte| byte == 0));
    let record = UndoRecord::parse(&fs::read(&undo).unwrap()).unwrap();
    assert_eq!(record.state, UndoState::Committed);
    assert!(record.old_header == read(&original, &ntfs.header));

    let rolled = migrate_rollback(&device, &image, Some(&undo)).unwrap();
    assert_eq!(rolled.outcome, Outcome::RolledBack);
    assert_eq!(rolled.undo, Some(UndoSource::File(undo.clone())));
    let restored = MemReader(fs::read(&image).unwrap());
    assert_sound(&restored);
    ntfs.assert_restored(&restored, &original);
    let probe = ["-p", "-o", "value", "-s", "TYPE", image.to_str().unwrap()];
    assert_eq!(tool("blkid", &probe), b"ntfs\n");
    // The record is spent: the volume will change, and it must never be applied again.
    assert!(!undo.exists());
    let again = migrate_rollback(&device, &image, None);
    assert!(matches!(again, Err(MigrateError::NoUndo)), "{again:?}");
}

#[test]
fn staging_guard_lets_nothing_through_that_is_not_free_space() {
    let (image, _) = places("guard");
    fixture(&image);
    let original = fs::read(&image).unwrap();
    let volume = MemReader(original.clone());
    let model = open(&volume);
    let index = PathIndex::build(&model);
    let options = options(Path::new("")).plan;
    let plan = ext4_plan::plan(&model, &audit(&volume, &model, &index), &index, &options);
    let plan = plan.unwrap();
    let device = MemDevice::new(original.clone());
    let mut guard = StagingGuard::new(&plan, &device);

    let geometry = &plan.geometry;
    let taken = plan.ntfs_allocated.iter().find(|taken| taken.start >= 2);
    let refused = [
        0,
        geometry.header_blocks() - 1,
        taken.unwrap().start,
        taken.unwrap().end - 1,
        geometry.total_blocks,
    ];
    for block in refused {
        let written = guard.write_block(block, &[0xAA; BLOCK]);
        assert!(written.is_err(), "block {block} was written");
    }
    assert!(device.into_inner() == original);
    // What staging does write is let through.
    let device = MemDevice::new(original);
    let staged = plan.staged[0].block;
    StagingGuard::new(&plan, &device)
        .write_block(staged, &[0xAA; BLOCK])
        .unwrap();
    let at = staged as usize * BLOCK;
    assert!(device.into_inner()[at..at + BLOCK] == [0xAA; BLOCK]);
}

#[test]
fn rollback_is_refused_once_the_seal_is_broken() {
    let (image, undo) = places("seal");
    fixture(&image);
    let ntfs = Ntfs::of(&MemReader(fs::read(&image).unwrap()));
    let device = OsDevice::open(&image).unwrap();
    migrate_run(&device, &image, &options(&undo)).unwrap();
    let converted = fs::read(&image).unwrap();
    let record = fs::read(&undo).unwrap();

    // A file that anyone could have written to since; one that was changed and sealed
    // again; one that lost a block from the middle of what it maps; and a block of NTFS's
    // that ext4 is free to give away.
    let kept = ntfs.allocated.last().unwrap().start;
    let breaks = [
        ("set_inode_field /big.bin flags 0x80000", "immutable"),
        (
            "set_inode_field /docs/note.txt ctime 20300101000000",
            "changed after the commit",
        ),
        (
            "punch /vdl.bin 1 1",
            "another size, time of change or place",
        ),
        (&format!("freeb {kept}")[..], "NTFS's, and ext4 has it free"),
    ];
    for (request, why) in breaks {
        let run = Command::new("debugfs")
            .args(["-w", "-R", request])
            .arg(&image)
            .output();
        assert!(run.unwrap().status.success());
        let broken = fs::read(&image).unwrap();
        assert!(broken != converted, "{request} changed nothing");
        for refused in [
            migrate_rollback(&device, &image, Some(&undo)),
            migrate_recover(&device, &image, Some(&undo), Direction::Rollback),
        ] {
            let Err(MigrateError::SealBroken(seal)) = refused else {
                panic!("{request}: {refused:?}")
            };
            assert!(seal.contains(why), "{request}: {seal}");
        }
        // Not a byte was written, to the volume or to the record.
        assert!(fs::read(&image).unwrap() == broken, "{request}");
        assert!(fs::read(&undo).unwrap() == record, "{request}");
        fs::write(&image, &converted).unwrap();
    }

    // The record is the way back for as long as the probation lasts, and not for the
    // conversion of another volume to write its own over.
    let (other, _) = places("seal-other");
    fixture(&other);
    let untouched = fs::read(&other).unwrap();
    let refused = migrate_run(&OsDevice::open(&other).unwrap(), &other, &options(&undo));
    let Err(MigrateError::Refused(why)) = refused else {
        panic!("{refused:?}")
    };
    assert!(why.contains("holds the undo record of"), "{why}");
    assert!(fs::read(&undo).unwrap() == record && fs::read(&other).unwrap() == untouched);

    // The record of another volume is not one to restore this one from.
    let mut other = UndoRecord::parse(&record).unwrap();
    other.ext4_uuid = [0xAA; 16];
    other.old_header.fill(0xAA);
    other.new_header.fill(0xAA);
    let foreign = scratch("lifecycle-seal.foreign-undo");
    fs::write(&foreign, other.to_bytes()).unwrap();
    let refused = migrate_rollback(&device, &image, Some(&foreign));
    assert!(
        matches!(refused, Err(MigrateError::WrongVolume)),
        "{refused:?}"
    );
    assert!(fs::read(&image).unwrap() == converted);
}

#[test]
fn finalize_zeroes_what_ntfs_left_past_the_end_of_files_and_frees_what_it_held() {
    let (image, undo) = places("finalize");
    let files = fixture(&image);
    // The last block of `big.bin` holds 992 bytes of it. NTFS reads no further, whatever
    // the rest of the cluster holds.
    let mut volume = MemReader(fs::read(&image).unwrap());
    let model = open(&volume);
    let big = named(&model, "big.bin");
    let size = big.stream(AttrType::DATA, "").unwrap().size() as usize;
    let slack = first_run(&model, big.record, AttrType::DATA, "").start as usize * CLUSTER + size;
    let slack = slack..slack.next_multiple_of(BLOCK);
    assert_eq!(slack.len(), BLOCK - 992);
    volume.0[slack.clone()].fill(0xDE);
    fs::write(&image, &volume.0).unwrap();
    let mft = model.boot.mft_lcn;

    let device = OsDevice::open(&image).unwrap();
    let report = migrate_run(&device, &image, &options(&undo)).unwrap();
    let pinned = report.budget.bytes_anchor_pinned / BLOCK_SIZE;
    // The block is mapped where NTFS has it, stale bytes and all, and the anchor holds on
    // to what no file does.
    let converted = fs::read(&image).unwrap();
    assert!(converted[slack.clone()].iter().all(|&byte| byte == 0xDE));
    let held = free_blocks(&image).iter().any(|free| free.contains(&mft));
    assert!(!held, "the anchor does not hold $MFT");
    let before: u64 = free_blocks(&image)
        .iter()
        .map(|free| free.end - free.start)
        .sum();

    let report = migrate_finalize(device, Some(&undo), true).unwrap();
    let finalized = fs::read(&image).unwrap();
    assert!(finalized[slack.clone()].iter().all(|&byte| byte == 0));
    assert!(finalized[slack.start - 992..slack.start] == converted[slack.start - 992..slack.start]);
    // Four files end within a block that holds data: this one, and three that NTFS kept
    // in their records.
    assert_eq!(report.tails_zeroed, 4, "{report:?}");
    assert_ext4(&image);
    assert_reads(&image, &files);
    // No file is sealed any longer, `/.fst` is gone, and what the anchor held is free,
    // but for what the journal took of it.
    let stat = String::from_utf8(debugfs(&image, "stat /big.bin")).unwrap();
    assert!(stat.contains("Flags: 0x80000\n"), "{stat}");
    let root = String::from_utf8(debugfs(&image, "ls -p /")).unwrap();
    assert!(
        root.contains("/lost+found/") && !root.contains("/.fst/"),
        "{root}"
    );
    let anchor = String::from_utf8(debugfs(&image, "testi <13>")).unwrap();
    assert_eq!(anchor, "Inode 13 is not in use\n");
    let summary = tool("dumpe2fs", &["-h", image.to_str().unwrap()]);
    let summary = String::from_utf8(summary).unwrap();
    let journal = summary
        .lines()
        .find_map(|line| line.strip_prefix("Total journal blocks:"));
    let journal: u64 = journal.unwrap().trim().parse().unwrap();
    let after: u64 = free_blocks(&image)
        .iter()
        .map(|free| free.end - free.start)
        .sum();
    assert!(
        after + journal >= before + pinned,
        "{before} + {pinned} - {journal} > {after}"
    );
    let features = summary
        .lines()
        .find(|line| line.starts_with("Filesystem features:"));
    let features = features.unwrap();
    assert!(
        features.contains("has_journal") && features.contains("dir_index"),
        "{features}"
    );
    let uuid = summary
        .lines()
        .find_map(|line| line.strip_prefix("Filesystem UUID:"));
    let fstab = format!(
        "UUID={} /mnt/fst_test ext4 defaults,noatime 0 2",
        uuid.unwrap().trim()
    );
    assert_eq!(report.fstab, fstab);

    // There is no way back, and nothing left that would claim to lead there.
    assert!(!undo.exists());
    let device = OsDevice::open(&image).unwrap();
    let rolled = migrate_rollback(&device, &image, None);
    assert!(matches!(rolled, Err(MigrateError::NoUndo)), "{rolled:?}");
    let again = migrate_finalize(device, None, false);
    assert!(
        matches!(again, Err(MigrateError::NotInProbation(_))),
        "{again:?}"
    );
}

/// A volume in memory.
struct MemDevice(Mutex<Vec<u8>>);

impl MemDevice {
    fn new(image: Vec<u8>) -> Self {
        Self(Mutex::new(image))
    }

    fn into_inner(self) -> Vec<u8> {
        self.0.into_inner().unwrap()
    }
}

impl BlockReader for MemDevice {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let image = self.0.lock().unwrap();
        let rest = image.get(offset as usize..).unwrap_or_default();
        let len = buf.len().min(rest.len());
        buf[..len].copy_from_slice(&rest[..len]);
        Ok(len)
    }

    fn len(&self) -> u64 {
        self.0.lock().unwrap().len() as u64
    }
}

impl BlockDevice for MemDevice {
    fn write_all_at(&self, offset: u64, buf: &[u8]) -> io::Result<()> {
        let mut image = self.0.lock().unwrap();
        image[offset as usize..][..buf.len()].copy_from_slice(buf);
        Ok(())
    }

    fn sync_data(&self) -> io::Result<()> {
        Ok(())
    }

    fn is_block_device(&self) -> bool {
        false
    }
}

/// A write to a volume, or `None` for a point at which everything written was made durable,
/// and what the undo file on the host held when it came.
struct Logged {
    write: Option<(u64, Vec<u8>)>,
    undo: Option<Vec<u8>>,
}

impl Logged {
    /// Whether this is the one write that turns the volume into another filesystem.
    fn is_block_0(&self) -> bool {
        matches!(&self.write, Some((0, bytes)) if bytes.len() == BLOCK)
    }
}

/// A volume that keeps a log of what is done to it, as `dm-log-writes` does, and of what
/// the undo file holds meanwhile.
struct LogDevice<D> {
    device: D,
    undo: PathBuf,
    log: Mutex<Vec<Logged>>,
}

impl<D> LogDevice<D> {
    fn new(device: D, undo: &Path) -> Self {
        let (undo, log) = (undo.to_owned(), Mutex::new(Vec::new()));
        Self { device, undo, log }
    }

    fn record(&self, write: Option<(u64, Vec<u8>)>) {
        let undo = fs::read(&self.undo).ok();
        self.log.lock().unwrap().push(Logged { write, undo });
    }
}

impl<D: BlockDevice> BlockReader for LogDevice<D> {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.device.read_at(offset, buf)
    }

    fn len(&self) -> u64 {
        self.device.len()
    }
}

impl<D: BlockDevice> BlockDevice for LogDevice<D> {
    fn write_all_at(&self, offset: u64, buf: &[u8]) -> io::Result<()> {
        self.record(Some((offset, buf.to_vec())));
        self.device.write_all_at(offset, buf)
    }

    fn sync_data(&self) -> io::Result<()> {
        self.record(None);
        self.device.sync_data()
    }

    fn is_block_device(&self) -> bool {
        false
    }
}

/// A point at which the power fails: after the first `done` entries of a log, with no more
/// than the sectors `torn` of the write that comes next having reached the disk.
struct Cut<'a> {
    done: usize,
    torn: &'a [usize],
}

/// Every cut of `log` from entry `from` on that a disk with sectors of 512 bytes can leave:
/// before each entry, and in a write after each of its sectors but the last, which leaves
/// what the cut before the next entry does.
///
/// A write of block 0 is cut out of order too, as a disk may well write it. Its first sector
/// is the boot sector and its third and fourth hold the superblock, so these and the second
/// make it or not in every combination, with all of the last four or none of them: they
/// hold nothing that the second does not.
fn cuts(log: &[Logged], from: usize, each: &mut dyn FnMut(Cut<'_>)) {
    for (done, logged) in log.iter().enumerate().skip(from) {
        each(Cut { done, torn: &[] });
        let Some((offset, bytes)) = &logged.write else {
            continue;
        };
        let sectors: Vec<usize> = (0..bytes.len() / SECTOR).collect();
        for reached in 1..sectors.len() {
            let torn = &sectors[..reached];
            each(Cut { done, torn });
        }
        for some in (1..31).filter(|_| *offset == 0) {
            let first = (0..4).filter(|sector| some >> sector & 1 != 0);
            let last = (4..8).filter(|_| some >> 4 != 0);
            let torn: Vec<usize> = first.chain(last).collect();
            each(Cut { done, torn: &torn });
        }
    }
    let (done, torn) = (log.len(), &[][..]);
    each(Cut { done, torn });
}

/// The volume `image` as `cut` of `log` leaves it.
fn replayed(mut image: Vec<u8>, log: &[Logged], cut: &Cut<'_>) -> Vec<u8> {
    fn write(logged: &Logged) -> Option<&(u64, Vec<u8>)> {
        logged.write.as_ref()
    }
    for (offset, bytes) in log[..cut.done].iter().filter_map(write) {
        image[*offset as usize..][..bytes.len()].copy_from_slice(bytes);
    }
    if let Some((offset, bytes)) = log.get(cut.done).and_then(write) {
        for sector in cut.torn {
            let (at, sector) = (
                *offset as usize + sector * SECTOR,
                &bytes[sector * SECTOR..][..SECTOR],
            );
            image[at..at + SECTOR].copy_from_slice(sector);
        }
    }
    image
}

#[test]
fn recovery_converges_from_wherever_the_power_fails() {
    let (image, undo) = places("crash");
    let lost = scratch("lifecycle-crash.lost-undo");
    let files = fixture(&image);
    let original = fs::read(&image).unwrap();
    let pristine = MemReader(original.clone());
    let ntfs = Ntfs::of(&pristine);

    let device = LogDevice::new(OsDevice::open(&image).unwrap(), &undo);
    migrate_run(&device, &image, &options(&undo)).unwrap();
    let log = device.log.into_inner().unwrap();
    assert_ext4(&image);
    assert_reads(&image, &files);
    let converted = fs::read(&image).unwrap();
    let committed = fs::read(&undo).unwrap();

    // Staging ends with the first point at which everything is durable, and nothing of
    // NTFS's is written before the undo file is whole. What turns the volume into ext4 is
    // the write of block 0, of which the superblock is the third and fourth sector.
    let staged = log.iter().position(|logged| logged.write.is_none());
    let staged = staged.unwrap();
    assert!(log[..=staged].iter().all(|logged| logged.undo.is_none()));
    let switch = log.iter().position(Logged::is_block_0).unwrap();
    let whole = UndoRecord::parse(log[staged + 1].undo.as_ref().unwrap()).unwrap();
    assert_eq!(whole.state, UndoState::Armed);
    // The copy of the record on the volume is whole from the next such point on.
    let durable = |logged: &Logged| logged.write.is_none();
    let saved = staged + 1 + log[staged + 1..].iter().position(durable).unwrap();

    // The power fails, and the volume is recovered: with the undo file as it was by then,
    // and without it, as from a live USB that never had it. Either way the volume ends up
    // as one of the two that it can be, to the byte. Where the power fails between two
    // writes, a file that is torn must do no worse than none, and the NTFS volume is
    // audited: one that is the same in every byte that NTFS reads can do no worse than it.
    let (mut back, mut forward) = (0, 0);
    let mut recover = |cut: Cut<'_>| {
        let superblock = [2, 3].iter().all(|sector| cut.torn.contains(sector));
        let ext4 = cut.done > switch || (cut.done == switch && superblock);
        let entry = log.get(cut.done);
        let kept = entry.map_or(Some(&committed), |logged| logged.undo.as_ref());
        let kept = kept.map(|kept| &kept[..]);
        let torn = kept.filter(|_| cut.torn.is_empty());
        let torn = torn.map(|kept| &kept[..kept.len() / 2]);
        let files = [(kept, true), (None, false), (torn, false)];
        for (file, whole) in files.into_iter().take(2 + usize::from(torn.is_some())) {
            let named = file.map(|file| {
                fs::write(&lost, file).unwrap();
                lost.as_path()
            });
            let device = MemDevice::new(replayed(original.clone(), &log, &cut));
            let report = migrate_recover(&device, &image, named, Direction::Auto);
            // A record that ends in zeroes is whole before the last of it is written.
            let unsaved = cut.done < saved;
            let cut = format!("after {} entries and sectors {:?}", cut.done, cut.torn);
            let report = report.unwrap_or_else(|error| panic!("{cut}: {error}"));
            // A file that is of no use is worth a warning, and the record is then found
            // where it is without one: through the superblock once block 0 holds it, and
            // by reading the volume until then, if it is there yet.
            assert_eq!(report.warnings.len(), usize::from(file.is_some() && !whole));
            match (file.filter(|_| whole), ext4) {
                (Some(_), _) => assert_eq!(report.undo, Some(UndoSource::File(lost.clone()))),
                (None, true) => assert_eq!(report.undo, Some(UndoSource::Superblock { group: 0 })),
                (None, false) => {
                    let scanned = report.undo == Some(UndoSource::Scan);
                    assert!(scanned || (unsaved && report.undo.is_none()), "{cut}");
                }
            }
            let recovered = device.into_inner();
            if ext4 {
                assert_eq!(report.outcome, Outcome::RolledForward, "{cut}");
                assert!(recovered == converted, "{cut}");
                forward += 1;
            } else {
                assert_ne!(report.outcome, Outcome::RolledForward, "{cut}");
                let recovered = MemReader(recovered);
                if torn.is_some() {
                    assert_sound(&recovered);
                }
                ntfs.assert_restored(&recovered, &pristine);
                back += 1;
            }
        }
    };
    cuts(&log, staged, &mut recover);
    // During staging, a cut at one write in ten will do.
    for done in (0..staged).step_by(10) {
        recover(Cut { done, torn: &[] });
    }
    assert!(back > 100 && forward > 30, "{back} back, {forward} forward");

    // A rollback is cut likewise. It converges to NTFS as soon as the record that is found
    // says that it has begun, and to the ext4 volume that was until then.
    fs::write(&undo, &committed).unwrap();
    let device = LogDevice::new(MemDevice::new(converted.clone()), &undo);
    migrate_rollback(&device, &image, Some(&undo)).unwrap();
    let log = device.log.into_inner().unwrap();
    let marked = log.iter().position(|logged| logged.write.is_some());
    let rolling = |file: &[u8]| {
        let record = UndoRecord::parse(file);
        record.is_ok_and(|record| record.state == UndoState::RollingBack)
    };
    cuts(&log, 0, &mut |cut| {
        let kept = log.get(cut.done).and_then(|logged| logged.undo.as_deref());
        for file in [kept, None] {
            let named = file.map(|file| {
                fs::write(&lost, file).unwrap();
                lost.as_path()
            });
            let begun = Some(cut.done) > marked || file.is_some_and(rolling);
            let device = MemDevice::new(replayed(converted.clone(), &log, &cut));
            let report = migrate_recover(&device, &image, named, Direction::Auto);
            let cut = format!("after {} entries and sectors {:?}", cut.done, cut.torn);
            let report = report.unwrap_or_else(|error| panic!("{cut}: {error}"));
            let recovered = device.into_inner();
            if begun {
                assert_ne!(report.outcome, Outcome::RolledForward, "{cut}");
                ntfs.assert_restored(&MemReader(recovered), &pristine);
            } else {
                assert_eq!(report.outcome, Outcome::RolledForward, "{cut}");
                assert!(recovered == converted, "{cut}");
            }
        }
    });
}

#[test]
fn volume_of_many_groups_is_recovered_through_its_backup_superblock() {
    // 72 block groups, whose descriptors take two blocks, on 9 GiB that are all but empty.
    let (image, undo) = places("groups");
    let [pristine, crashed] = ["pristine", "crashed"].map(|copy| places(copy).0);
    format(&image, 9 << 30, CLUSTER, false);
    let contents = pattern(1, 5 * CLUSTER + 100);
    ntfscp(&image, "kept.bin", None, &contents);
    for copy in [&pristine, &crashed] {
        let paths = [&image, copy].map(|path| path.to_str().unwrap());
        tool("cp", &["--sparse=always", paths[0], paths[1]]);
    }

    let device = LogDevice::new(OsDevice::open(&image).unwrap(), &undo);
    let report = migrate_run(&device, &image, &options(&undo)).unwrap();
    let budget = &report.budget;
    assert_eq!((budget.block_groups, budget.backup_group), (72, Some(1)));
    assert_ext4(&image);
    assert_reads(&image, &[("/kept.bin", contents)]);
    let record = UndoRecord::parse(&fs::read(&undo).unwrap()).unwrap();
    assert_eq!(record.header_blocks, 3);

    // The power fails once the group descriptors are written and before block 0 is, and
    // the undo file is lost with the machine. Block 0 leads nowhere yet, so that it takes
    // the backup of the superblock, which staging wrote, to find the record on the volume.
    let log = device.log.into_inner().unwrap();
    let switch = log.iter().position(Logged::is_block_0).unwrap();
    let volume = OsDevice::open(&crashed).unwrap();
    for (offset, bytes) in log[..switch]
        .iter()
        .filter_map(|logged| logged.write.as_ref())
    {
        volume.write_all_at(*offset, bytes).unwrap();
    }
    let pristine = FileReader::open(&pristine).unwrap();
    let ntfs = Ntfs::of(&pristine);
    let descriptors = BLOCK_SIZE..ntfs.header.end;
    assert!(read(&volume, &descriptors) != read(&pristine, &descriptors));
    let report = migrate_recover(&volume, &crashed, None, Direction::Auto).unwrap();
    assert_eq!(report.outcome, Outcome::RolledBack);
    assert_eq!(report.undo, Some(UndoSource::Superblock { group: 1 }));
    assert_sound(&volume);
    ntfs.assert_restored(&volume, &pristine);
}

/// Detaches a loop device however the test that attached it ends.
struct Attached(String);

impl Drop for Attached {
    fn drop(&mut self) {
        let _ = Command::new("losetup").args(["--detach", &self.0]).output();
    }
}

#[test]
#[ignore = "takes root: it attaches a loop device, maps a preview of it and mounts that"]
fn partition_is_previewed_by_the_kernel_and_survives_being_mounted() {
    const WINDOWS: &str = "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7";
    const LINUX: &str = "0FC63DAF-8483-4772-8E79-3D69D8477DE4";
    let (image, undo) = places("loop");
    let files = fixture(&image);
    let original = MemReader(fs::read(&image).unwrap());
    let ntfs = Ntfs::of(&original);
    // The volume is the one partition of a disk with a GPT, which says that Windows keeps
    // its data there.
    let disk = scratch("lifecycle-loop.disk");
    let (start, sectors) = (2048 * SECTOR, original.0.len() / SECTOR);
    let table = format!("label: gpt\nstart=2048, size={sectors}, type={WINDOWS}\n");
    let around = vec![0; start];
    fs::write(&disk, [&around[..], &original.0, &around].concat()).unwrap();
    let mut sfdisk = Command::new("sfdisk");
    let sfdisk = sfdisk.arg("--quiet").arg(&disk).stdin(Stdio::piped());
    let mut sfdisk = sfdisk.stderr(Stdio::null()).spawn().unwrap();
    let script = sfdisk.stdin.take().unwrap();
    { script }.write_all(table.as_bytes()).unwrap();
    assert!(sfdisk.wait().unwrap().success());
    let partitioned = fs::read(&disk).unwrap();
    let volume = start..start + original.0.len();
    let attach = ["--find", "--show", "--partscan", disk.to_str().unwrap()];
    let attached = String::from_utf8(tool("losetup", &attach)).unwrap();
    let attached = Attached(attached.trim().to_string());
    tool("udevadm", &["settle"]);
    let partition = format!("{}p1", attached.0);
    let path = Path::new(&partition);
    let kind = || String::from_utf8(tool("sfdisk", &["--part-type", &attached.0, "1"])).unwrap();

    // The gate that a block device passes: the device-mapper shows the volume with its
    // header on, and the kernel mounts that and reports where every file lies. The commit
    // has the partition table say what the partition holds now.
    let device = OsDevice::open(path).unwrap();
    assert!(device.is_block_device());
    let report = migrate_run(&device, path, &options(&undo)).unwrap();
    let retyped = report.partition.unwrap();
    let types = [retyped.old, retyped.new].map(|kind| kind.to_string());
    assert_eq!(types, [WINDOWS, LINUX]);
    assert_eq!((retyped.disk, retyped.index), (attached.0.clone(), 1));
    assert_eq!(kind().trim(), LINUX);
    assert_ext4(path);
    assert_reads(path, &files);
    let preview = format!("fst-preview-{}", std::process::id());
    assert!(!Path::new("/dev/mapper").join(&preview).exists());
    assert!(!Path::new("/run").join(&preview).exists());
    drop(device);

    // On probation, the volume is one to mount and to write to, but for what it took over
    // from NTFS. One that is mounted is not one to convert, restore or finalize.
    let root = scratch("lifecycle-loop.mnt");
    fs::create_dir_all(&root).unwrap();
    let mounted = [partition.as_str(), root.to_str().unwrap()];
    tool("mount", &["-t", "ext4", mounted[0], mounted[1]]);
    let refused = OsDevice::open(path);
    let sealed = fs::write(root.join("big.bin"), b"overwritten");
    let added = fs::write(root.join("added.bin"), pattern(9, 3 * CLUSTER));
    tool("umount", &[mounted[1]]);
    let refused = refused.unwrap_err();
    assert!(matches!(refused, MigrateError::Mounted { .. }), "{refused}");
    assert_eq!(sealed.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    added.unwrap();
    assert_ext4(path);

    // What was added is lost with the filesystem that it was added to. NTFS is back, and
    // so is the disk around it, to the last byte of its partition table.
    let device = OsDevice::open(path).unwrap();
    let rolled = migrate_rollback(&device, path, Some(&undo)).unwrap();
    assert_eq!(rolled.outcome, Outcome::RolledBack);
    assert_eq!(rolled.partition.unwrap().new.to_string(), WINDOWS);
    drop(device);
    tool("sync", &[]);
    let restored = fs::read(&disk).unwrap();
    assert!(restored[..start] == partitioned[..start]);
    assert!(restored[volume.end..] == partitioned[volume.end..]);
    let restored = MemReader(restored[volume].to_vec());
    assert_sound(&restored);
    ntfs.assert_restored(&restored, &original);
}
