//! Whole conversions of NTFS volumes that `mkntfs` formats: there, back, on to the end, and
//! through every point at which the power can fail on the way.
//!
//! What a conversion leaves is judged by tools that share no code with it: `e2fsck`,
//! `dumpe2fs`, `debugfs` and `tune2fs` from e2fsprogs, `blkid` and `wipefs` from util-linux,
//! and for the way back the NTFS engine that the conversion read the volume with.

#[allow(dead_code)]
mod common;

use std::fs;
use std::io::{self, Write};
use std::ops::Range;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use fswitch::ext4_plan::{ANCHOR_INO, BLOCK_SIZE, PlanOptions, UNDO_INO};
use fswitch::ext4_synth::BlockSink;
use fswitch::migrate::{
    BlockDevice, Direction, FinalizeOptions, MigrateError, OsDevice, Outcome, Progress, RunOptions,
    Stage, StagingGuard, UndoHost, UndoRecord, UndoSource, UndoState, migrate_finalize,
    migrate_recover, migrate_rollback, migrate_run, retype,
};
use fswitch::ntfs_core::{AttrType, BlockReader, FileReader, InterixKind, MemReader};
use fswitch::ntfs_ops::{PathIndex, audit};

use crate::common::{
    CLUSTER, first_run, format, interix_link, mark, mark_system, named, non_resident, ntfscp, open,
    pattern, populated, resident, rewrite, symlink, tool,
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

/// Where the undo file of a volume is looked for: in `file`, or else in a directory that
/// holds none, as on a machine that the volume was not converted on. Nothing here looks
/// where the files of the machine that the tests run on are.
fn host(file: Option<&Path>) -> UndoHost<'_> {
    let nowhere = concat!(env!("CARGO_TARGET_TMPDIR"), "/lifecycle-no-undo-files");
    file.map_or(UndoHost::Dir(Path::new(nowhere)), UndoHost::File)
}

/// Where each of the symlinks that [`fixture`] makes leads: one as Windows writes them and
/// one as WSL does, too long for an inode to hold, and three as ntfs-3g does, in files that
/// Interix would have read as it does. Of those, one has a target that an inode holds,
/// which no shell would take as it stands, and that of the last takes more room than its
/// record has, so that NTFS keeps it in a cluster.
fn links() -> [(&'static str, String); 5] {
    let long = "docs/sub/../".repeat(8);
    [
        ("/relative", "docs/note.txt".into()),
        ("/long", long.clone() + "note.txt"),
        ("/interix", "docs/\"a b\"\n'c' \\ né.txt".into()),
        ("/interix-block", long + "\"a note\"\n.txt"),
        ("/interix-far", "docs/sub/../".repeat(40) + "note.txt"),
    ]
}

/// Asserts that every symlink of [`fixture`] is one in the ext4 filesystem at `image`, and
/// leads where it did, by what `debugfs` prints of the inode or reads of its block.
fn assert_leads(image: &Path) {
    for (path, target) in links() {
        let stat = debugfs(image, &format!("stat {path}"));
        let within = |all: &[u8], part: &[u8]| all.windows(part.len()).any(|at| at == part);
        assert!(within(&stat, b"Type: symlink "), "{path}");
        let size = format!("Size: {}\n", target.len());
        assert!(within(&stat, size.as_bytes()), "{path}");
        let found = if target.len() < 60 {
            within(&stat, format!("Fast link dest: \"{target}\"\n").as_bytes())
        } else {
            debugfs(image, &format!("cat {path}")) == target.as_bytes()
        };
        assert!(found, "{path}");
    }
}

/// The inode that the block `block` belongs to in the filesystem at `image`, as `debugfs`
/// finds it: `None` for one that no inode has.
fn owner(image: &Path, block: u64) -> Option<u32> {
    let found = String::from_utf8(debugfs(image, &format!("icheck {block}"))).unwrap();
    let row = found.lines().nth(1).unwrap_or_else(|| panic!("{found}"));
    let (asked, owner) = row.split_once('\t').unwrap_or_else(|| panic!("{found}"));
    assert_eq!(asked.parse(), Ok(block), "{found}");
    owner.trim().parse().ok()
}

/// The block that NTFS keeps the longest of the Interix links of [`fixture`] in.
fn far_link(volume: &dyn BlockReader) -> u64 {
    let model = open(volume);
    let far = named(&model, "interix-far");
    let Some(InterixKind::Symlink { target }) = &far.interix else {
        panic!("{:?}", far.interix)
    };
    assert_eq!(target.to_string(), links()[4].1);
    let clusters = first_run(&model, far.record, AttrType::DATA, "");
    assert_eq!(clusters.end - clusters.start, 1);
    clusters.start
}

/// Builds what [`populated`] builds in a new volume at `image`, and in its root directory
/// what that lacks: a file of which only the start was ever written, and whose clusters past
/// that start are a run of their own; one with a hole; one that is nothing but a hole; and
/// the symlinks of [`links`].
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
    let interix = &links()[2..];
    for (path, target) in interix {
        ntfscp(image, &path[1..], None, &interix_link(target));
    }
    let mut volume = MemReader(fs::read(image).unwrap());
    let model = open(&volume);
    for (path, _) in interix {
        mark_system(&mut volume, &model, &path[1..]);
    }

    // The six clusters of the file lie as they did, and are told as four and two: the two
    // hold nothing that was ever written.
    let lcn = first_run(&model, named(&model, "vdl.bin").record, AttrType::DATA, "").start;
    rewrite(&mut volume, &model, "vdl.bin", |attributes| {
        let runs = [(Some(lcn), 4), (Some(lcn + 4), 2)];
        let (size, valid) = (stale.len() as u64, valid.len() as u64);
        *attributes.last_mut().unwrap() = non_resident(0x80, &runs, size, valid);
    });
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

/// What a finalization is free to decide: whether the directories get hash trees.
fn finalizing(htree: bool) -> FinalizeOptions {
    FinalizeOptions {
        htree,
        ..FinalizeOptions::default()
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
        let allocated = fswitch::ext4_plan::ntfs_allocated(&model).unwrap();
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

/// Has `debugfs` carry out one request on `image` that changes it.
fn debugfs_write(image: &Path, request: &str) {
    let mut run = Command::new("debugfs");
    let run = run.args(["-w", "-R", request]).arg(image);
    assert!(run.output().unwrap().status.success(), "{request}");
}

/// The inodes up to number `last` that are immutable in the filesystem at `image`, as
/// `debugfs` reads their flags.
fn immutable(image: &Path, last: u32) -> Vec<u32> {
    let flagged = |ino: &u32| {
        let stat = String::from_utf8(debugfs(image, &format!("stat <{ino}>"))).unwrap();
        let flags = stat.split("Flags: 0x").nth(1);
        let flags = flags.and_then(|flags| flags.split_whitespace().next());
        u32::from_str_radix(flags.unwrap(), 16).unwrap() & 0x10 != 0
    };
    (1..=last).filter(flagged).collect()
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
    // An image is one conversion's at a time.
    let twice = OsDevice::open(&image);
    assert!(matches!(twice, Err(MigrateError::Busy)), "{twice:?}");
    let report = migrate_run(&device, &image, &options(&undo)).unwrap();
    assert_eq!(report.undo_file.as_ref(), Some(&undo));
    assert_eq!(report.partition, None);
    assert_ext4(&image);
    assert_reads(&image, &files);
    assert_leads(&image);
    let noted = "Interix symlinks from ntfs-3g that become ext4 symlinks: 3";
    let warnings = &report.budget.warnings;
    assert!(
        warnings.iter().any(|warning| warning == noted),
        "{warnings:?}"
    );
    // The cluster that NTFS keeps a link in is none of the symlink's, which has a block of
    // its own: the anchor holds it, as it holds whatever only NTFS reads.
    let kept = far_link(&original);
    assert_eq!(owner(&image, kept), Some(ANCHOR_INO));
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

    let rolled = migrate_rollback(&device, &image, host(Some(&undo))).unwrap();
    assert_eq!(rolled.outcome, Outcome::RolledBack);
    assert_eq!(rolled.undo, Some(UndoSource::File(undo.clone())));
    let restored = MemReader(fs::read(&image).unwrap());
    assert_sound(&restored);
    ntfs.assert_restored(&restored, &original);
    // The link is the file that it was, where it was, to the last byte of its cluster.
    assert_eq!(far_link(&restored), kept);
    let cluster = kept * BLOCK_SIZE..(kept + 1) * BLOCK_SIZE;
    let link = read(&restored, &cluster);
    assert!(link == read(&original, &cluster));
    assert!(link.starts_with(&interix_link(&links()[4].1)));
    let probe = ["-p", "-o", "value", "-s", "TYPE", image.to_str().unwrap()];
    assert_eq!(tool("blkid", &probe), b"ntfs\n");
    // The record is spent: the volume will change, and it must never be applied again.
    assert!(!undo.exists());
    let again = migrate_rollback(&device, &image, host(None));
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
    let plan = fswitch::ext4_plan::plan(&model, &audit(&volume, &model, &index), &index, &options);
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
        debugfs_write(&image, request);
        let broken = fs::read(&image).unwrap();
        assert!(broken != converted, "{request} changed nothing");
        for refused in [
            migrate_rollback(&device, &image, host(Some(&undo))),
            migrate_recover(&device, &image, host(Some(&undo)), Direction::Rollback),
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
    let refused = migrate_rollback(&device, &image, host(Some(&foreign)));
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
    let link = far_link(&volume);

    let device = OsDevice::open(&image).unwrap();
    let report = migrate_run(&device, &image, &options(&undo)).unwrap();
    assert_eq!(owner(&image, link), Some(ANCHOR_INO));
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

    let committed = UndoRecord::parse(&fs::read(&undo).unwrap()).unwrap();
    let sealed = immutable(&image, committed.seal.inodes_used);
    assert!(sealed.contains(&ANCHOR_INO) && sealed.contains(&UNDO_INO));
    let report = migrate_finalize(device, &image, host(Some(&undo)), &finalizing(true)).unwrap();
    // The two files of `/.fswitch` are removed, and no file that anyone gets to write to.
    assert_eq!(report.files_unsealed, sealed.len() as u64 - 2, "{report:?}");
    assert!(!report.resumed, "{report:?}");
    // The two inodes are free, and keep the flags that they had.
    let left = immutable(&image, committed.seal.inodes_used);
    assert_eq!(left, [ANCHOR_INO, UNDO_INO]);
    let finalized = fs::read(&image).unwrap();
    assert!(finalized[slack.clone()].iter().all(|&byte| byte == 0));
    assert!(finalized[slack.start - 992..slack.start] == converted[slack.start - 992..slack.start]);
    // Four files end within a block that holds data: this one, and three that NTFS kept
    // in their records.
    assert_eq!(report.tails_zeroed, 4, "{report:?}");
    assert_ext4(&image);
    assert_reads(&image, &files);
    // The symlinks lead where they did, and the cluster that NTFS kept one of them in went
    // with the anchor: no file has it, unless the journal took it since.
    assert_leads(&image);
    const JOURNAL_INO: u32 = 8;
    let holder = owner(&image, link);
    assert!(holder.is_none_or(|ino| ino == JOURNAL_INO), "{holder:?}");
    // No file is sealed any longer, `/.fswitch` is gone, and what the anchor held is free,
    // but for what the journal took of it.
    let stat = String::from_utf8(debugfs(&image, "stat /big.bin")).unwrap();
    assert!(stat.contains("Flags: 0x80000\n"), "{stat}");
    let root = String::from_utf8(debugfs(&image, "ls -p /")).unwrap();
    assert!(
        root.contains("/lost+found/") && !root.contains("/.fswitch/"),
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
        "UUID={} /mnt/fswitch_test ext4 defaults,noatime 0 2",
        uuid.unwrap().trim()
    );
    assert_eq!(report.fstab, fstab);

    // There is no way back, and nothing left that would claim to lead there.
    assert!(!undo.exists());
    let device = OsDevice::open(&image).unwrap();
    let rolled = migrate_rollback(&device, &image, host(None));
    assert!(matches!(rolled, Err(MigrateError::NoUndo)), "{rolled:?}");
    let again = migrate_finalize(device, &image, host(None), &finalizing(false));
    assert!(
        matches!(again, Err(MigrateError::NotInProbation(_))),
        "{again:?}"
    );

    // Nor does anything lead there that anyone could write: a file whose contents are the
    // undo record of this very filesystem, whole and saying of itself where it lies. It is
    // the contents of a file, and nothing that a filesystem that mounts is taken back by.
    // The file is made of as many blocks as the record takes, none of which is a hole, and
    // is given its contents where it lies.
    //
    // It is the third file to be made since, and so has the very inode that `/.fswitch/undo`
    // had, as the one before it has that of the anchor: finalizing freed them. Both are
    // immutable, as the two were, and neither is what the two were for that.
    let forged = scratch("lifecycle-finalize.forged");
    fs::write(&forged, vec![0xAA; committed.to_bytes().len()]).unwrap();
    for (name, ino) in [
        ("first", None),
        ("second", Some(ANCHOR_INO)),
        ("forged", Some(UNDO_INO)),
    ] {
        debugfs_write(&image, &format!("write {} {name}", forged.display()));
        let Some(ino) = ino else { continue };
        let stat = String::from_utf8(debugfs(&image, &format!("stat /{name}"))).unwrap();
        assert!(stat.starts_with(&format!("Inode: {ino} ")), "{stat}");
        debugfs_write(&image, &format!("set_inode_field <{ino}> flags 0x80010"));
    }
    let first = String::from_utf8(debugfs(&image, "bmap /forged 0")).unwrap();
    let first: u64 = first.trim().parse().unwrap();
    let blocks = 2 + 2 * committed.header_blocks;
    let record = UndoRecord {
        location: std::iter::once(first..first + blocks).collect(),
        ..committed
    };
    let device = OsDevice::open(&image).unwrap();
    device
        .write_all_at(first * BLOCK_SIZE, &record.to_bytes())
        .unwrap();
    assert!(debugfs(&image, "cat /forged") == record.to_bytes());
    let forged = fs::read(&image).unwrap();
    let ways = [Direction::Auto, Direction::Rollback, Direction::RollForward];
    for direction in ways {
        let refused = migrate_recover(&device, &image, host(None), direction);
        let finalized = matches!(refused, Err(MigrateError::NotInProbation(_)));
        assert!(finalized, "{refused:?}");
    }
    // A filesystem that has lost its journal again is no more of one to look through.
    drop(device);
    tool("tune2fs", &["-O", "^has_journal", image.to_str().unwrap()]);
    let stripped = fs::read(&image).unwrap();
    let device = OsDevice::open(&image).unwrap();
    for direction in ways {
        let refused = migrate_recover(&device, &image, host(None), direction);
        assert!(matches!(refused, Err(MigrateError::NoUndo)), "{refused:?}");
    }
    let rolled = migrate_rollback(&device, &image, host(None));
    assert!(matches!(rolled, Err(MigrateError::NoUndo)), "{rolled:?}");
    assert!(stripped != forged && fs::read(&image).unwrap() == stripped);
}

/// A volume that takes as many writes as it has left, and fails every one after them, as a
/// disk does that is pulled.
struct Dying<D> {
    device: D,
    left: AtomicUsize,
}

impl<D: BlockDevice> BlockReader for Dying<D> {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.device.read_at(offset, buf)
    }

    fn len(&self) -> u64 {
        self.device.len()
    }
}

impl<D: BlockDevice> BlockDevice for Dying<D> {
    fn write_all_at(&self, offset: u64, buf: &[u8]) -> io::Result<()> {
        let left = self.left.load(Ordering::Relaxed).checked_sub(1);
        let left = left.ok_or_else(|| io::Error::other("the disk is gone"))?;
        self.left.store(left, Ordering::Relaxed);
        self.device.write_all_at(offset, buf)
    }

    fn sync_data(&self) -> io::Result<()> {
        self.device.sync_data()
    }

    fn is_block_device(&self) -> bool {
        false
    }
}

#[test]
fn finalize_takes_a_volume_on_probation_and_nothing_else_and_ends_what_it_began() {
    let (image, undo) = places("finalize-guard");
    let files = fixture(&image);
    let device = OsDevice::open(&image).unwrap();
    migrate_run(&device, &image, &options(&undo)).unwrap();
    drop(device);
    let converted = fs::read(&image).unwrap();
    let committed = fs::read(&undo).unwrap();
    let finalize = |host| {
        migrate_finalize(
            OsDevice::open(&image).unwrap(),
            &image,
            host,
            &finalizing(false),
        )
    };
    // Both copies of the record in `state`: the file, and the sector on the volume that
    // says which state the record is in.
    let mark = |state: UndoState| {
        let record = UndoRecord::parse(&committed).unwrap();
        let on_volume = record.location[0].start * BLOCK_SIZE;
        let record = UndoRecord { state, ..record }.to_bytes();
        fs::write(&undo, &record).unwrap();
        let volume = fs::File::options().write(true).open(&image).unwrap();
        volume.write_all_at(&record[..SECTOR], on_volume).unwrap();
    };

    // A rollback that has begun is completed, and a commit that never got its record
    // marked is settled first. Neither volume is written to, and neither file.
    for (state, way) in [
        (
            UndoState::RollingBack,
            "a rollback of the volume is under way",
        ),
        (UndoState::Armed, "its commit was interrupted"),
    ] {
        mark(state);
        let (marked, record) = (fs::read(&image).unwrap(), fs::read(&undo).unwrap());
        let refused = finalize(host(Some(&undo))).unwrap_err();
        assert!(refused.to_string().contains(way), "{refused}");
        // One copy that is further along than the other is the one that counts.
        if state == UndoState::RollingBack {
            fs::write(&image, &converted).unwrap();
            let refused = finalize(host(Some(&undo))).unwrap_err();
            assert!(refused.to_string().contains(way), "{refused}");
            fs::write(&image, &marked).unwrap();
        }
        assert!(fs::read(&image).unwrap() == marked && fs::read(&undo).unwrap() == record);
    }
    fs::write(&image, &converted).unwrap();
    fs::write(&undo, &committed).unwrap();

    // A filesystem that mke2fs made is none of the conversion's, though it has the shape
    // of one and no journal either.
    let plain = scratch("lifecycle-finalize-guard.ext4");
    let _ = fs::remove_file(&plain);
    let made = ["-q", "-t", "ext4", "-O", "^has_journal", "-b", "4096"];
    tool(
        "mke2fs",
        &[&made[..], &[plain.to_str().unwrap(), "64M"]].concat(),
    );
    let untouched = fs::read(&plain).unwrap();
    let device = OsDevice::open(&plain).unwrap();
    let refused = migrate_finalize(device, &plain, host(None), &finalizing(false));
    let Err(MigrateError::NotInProbation(why)) = refused else {
        panic!("{refused:?}")
    };
    assert!(why.contains("no undo record of it was found"), "{why}");
    assert!(fs::read(&plain).unwrap() == untouched);

    // The disk goes while the ends of files are zeroed: the record is marked, one of the
    // four blocks is done, and the next write fails. From its first write on, the volume
    // is no longer what the old header is the header of, and there is no way but on.
    let dying = Dying {
        device: OsDevice::open(&image).unwrap(),
        left: AtomicUsize::new(2),
    };
    let failed = migrate_finalize(dying, &image, host(Some(&undo)), &finalizing(false));
    // That is no refusal: the volume was written to, and finalizing is what goes on.
    let interrupted = matches!(
        failed,
        Err(MigrateError::Interrupted {
            resume: "finalize",
            ..
        })
    );
    assert!(interrupted, "{failed:?}");
    let begun = fs::read(&image).unwrap();
    assert!(begun != converted);
    let record = fs::read(&undo).unwrap();
    let state = UndoRecord::parse(&record).unwrap().state;
    assert_eq!(state, UndoState::Finalizing);
    let device = OsDevice::open(&image).unwrap();
    // The file may be gone, and the volume says so alone.
    for file in [Some(undo.as_path()), None] {
        let rolled = migrate_rollback(&device, &image, host(file));
        assert!(
            matches!(rolled, Err(MigrateError::NotInProbation(_))),
            "{rolled:?}"
        );
        for direction in [Direction::Auto, Direction::Rollback, Direction::RollForward] {
            let refused = migrate_recover(&device, &image, host(file), direction);
            let Err(MigrateError::Refused(why)) = refused else {
                panic!("{refused:?}")
            };
            assert!(why.contains("being finalized"), "{why}");
        }
    }
    assert!(fs::read(&image).unwrap() == begun && fs::read(&undo).unwrap() == record);

    // Nothing that the first attempt did was past doing again: every file is still sealed,
    // and the four blocks are zeroed once more, by an attempt that says that it is no first.
    let sealed = immutable(&image, UndoRecord::parse(&record).unwrap().seal.inodes_used);
    let report = migrate_finalize(device, &image, host(Some(&undo)), &finalizing(false)).unwrap();
    assert_eq!(report.tails_zeroed, 4, "{report:?}");
    assert_eq!(report.files_unsealed, sealed.len() as u64 - 2, "{report:?}");
    assert!(report.resumed, "{report:?}");
    assert_ext4(&image);
    assert_reads(&image, &files);
    let root = String::from_utf8(debugfs(&image, "ls -p /")).unwrap();
    assert!(!root.contains("/.fswitch/") && !undo.exists(), "{root}");
}

/// What was asked of a volume, in the order that it was asked in.
#[derive(Debug, PartialEq, Eq)]
enum Asked {
    /// The bytes that are about to be read.
    Ahead(Range<u64>),
    Write(Range<u64>),
    Sync,
}

/// A volume that keeps count of what is asked of it, and does it.
struct Watched<D> {
    device: D,
    asked: Arc<Mutex<Vec<Asked>>>,
}

impl<D: BlockDevice> BlockReader for Watched<D> {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.device.read_at(offset, buf)
    }

    fn len(&self) -> u64 {
        self.device.len()
    }
}

impl<D: BlockDevice> BlockDevice for Watched<D> {
    fn write_all_at(&self, offset: u64, buf: &[u8]) -> io::Result<()> {
        let written = offset..offset + buf.len() as u64;
        self.asked.lock().unwrap().push(Asked::Write(written));
        self.device.write_all_at(offset, buf)
    }

    fn sync_data(&self) -> io::Result<()> {
        self.asked.lock().unwrap().push(Asked::Sync);
        self.device.sync_data()
    }

    fn will_need(&self, offset: u64, len: u64) {
        self.asked
            .lock()
            .unwrap()
            .push(Asked::Ahead(offset..offset + len));
        self.device.will_need(offset, len);
    }

    fn is_block_device(&self) -> bool {
        false
    }
}

#[test]
fn finalize_zeroes_the_ends_of_files_in_the_order_that_they_lie_in_and_reads_ahead() {
    let (image, undo) = places("finalize-order");
    fixture(&image);
    let device = OsDevice::open(&image).unwrap();
    migrate_run(&device, &image, &options(&undo)).unwrap();
    let asked = Arc::new(Mutex::new(Vec::new()));
    let watched = Watched {
        device,
        asked: asked.clone(),
    };
    let report = migrate_finalize(watched, &image, host(Some(&undo)), &finalizing(false)).unwrap();
    let asked = asked.lock().unwrap();
    // The record is marked first, in the sector that it begins with, and made durable
    // before anything of NTFS's is written over.
    let [Asked::Write(mark), Asked::Sync, zeroing @ ..] = &asked[..] else {
        panic!("{asked:?}")
    };
    assert_eq!((mark.start % BLOCK_SIZE, mark.end - mark.start), (0, 512));
    // Then the device is told of every block that a file ends in, before the first of them
    // is written to: a block that is written in part is read first, and the device reads
    // many at once where it would be waited for one at a time.
    let ahead = zeroing
        .iter()
        .take_while(|asked| matches!(asked, Asked::Ahead(_)));
    let ahead: Vec<_> = ahead.collect();
    let within = |written: &Range<u64>| {
        let covers = |asked: &&Asked| {
            let Asked::Ahead(ahead) = asked else {
                unreachable!()
            };
            let whole = ahead.start % BLOCK_SIZE == 0 && ahead.end % BLOCK_SIZE == 0;
            whole && ahead.start <= written.start && written.end <= ahead.end
        };
        ahead.iter().any(covers)
    };
    // Each file gets what is past its end zeroed up to the end of its block, in the order
    // that the blocks lie in, which is not the order of the files: no disk has to seek
    // back for the next of them. All of it is durable before the files are unsealed.
    let [zeroed @ .., Asked::Sync] = &zeroing[ahead.len()..] else {
        panic!("{asked:?}")
    };
    let ends: Vec<_> = zeroed.iter().collect();
    assert_eq!(ends.len() as u64, report.tails_zeroed, "{asked:?}");
    let mut last = 0;
    for end in ends {
        let Asked::Write(written) = end else {
            panic!("{asked:?}")
        };
        assert!(written.start % BLOCK_SIZE != 0 && written.end % BLOCK_SIZE == 0);
        assert!(
            written.end - written.start < BLOCK_SIZE && within(written),
            "{asked:?}"
        );
        assert!(written.start > last, "{asked:?}");
        last = written.start;
    }
    assert_ext4(&image);
}

static TOLD: Mutex<Vec<Progress>> = Mutex::new(Vec::new());

/// Keeps what a step tells of how far along it is, for the one test that asks.
fn told(progress: &Progress) {
    TOLD.lock().unwrap().push(*progress);
}

/// Asserts that `told` is of the stages `order`, each in its turn and numbered by it, and
/// that none of them ever went back or past its end. Returns the last that each had to tell.
fn assert_told(told: &[Progress], order: &[Stage]) -> Vec<Progress> {
    let mut last: Vec<Progress> = Vec::new();
    for progress in told {
        let at = order.iter().position(|&stage| stage == progress.stage);
        let at = at.unwrap_or_else(|| panic!("{progress:?}"));
        let numbered = (progress.step as usize, progress.steps as usize);
        assert_eq!(numbered, (at + 1, order.len()), "{progress:?}");
        assert!(progress.done <= progress.total, "{progress:?}");
        match last.last_mut() {
            Some(before) if before.stage == progress.stage => {
                // A stage may only come to know how much there is to it once it is in it.
                let total = before.total == 0 || progress.total == before.total;
                let on = progress.done >= before.done && total;
                assert!(on, "{before:?} {progress:?}");
                *before = *progress;
            }
            _ => last.push(*progress),
        }
    }
    let stages: Vec<Stage> = last.iter().map(|progress| progress.stage).collect();
    assert_eq!(stages, order);
    last
}

#[test]
fn conversion_and_finalization_tell_how_far_along_they_are_stage_by_stage() {
    let (image, undo) = places("progress");
    fixture(&image);
    let device = OsDevice::open(&image).unwrap();
    let run = RunOptions {
        progress: Some(told),
        ..options(&undo)
    };
    migrate_run(&device, &image, &run).unwrap();
    let ran = std::mem::take(&mut *TOLD.lock().unwrap());
    let order = [
        Stage::Planning,
        Stage::Staging,
        Stage::Verifying,
        Stage::Committing,
    ];
    let last = assert_told(&ran, &order);
    // Staging counts the blocks that it writes, and verifying the files that it judges.
    assert!(last[1].total > 0 && last[2].total > 0, "{last:?}");

    let finalize = FinalizeOptions {
        htree: true,
        progress: Some(told),
    };
    let report = migrate_finalize(device, &image, host(Some(&undo)), &finalize).unwrap();
    let finalized = std::mem::take(&mut *TOLD.lock().unwrap());
    let order = [
        Stage::Inodes,
        Stage::Tails,
        Stage::Freeing,
        Stage::Journal,
        Stage::Record,
        Stage::Htree,
        Stage::Check,
    ];
    let last = assert_told(&finalized, &order);
    // The ends of files are counted one by one, and every stage that can tell how far
    // along it is gets to its end. Adding the journal and removing the record cannot.
    let ended = |stage: &Progress| (stage.done, stage.total);
    assert_eq!(ended(&last[1]), (report.tails_zeroed, report.tails_zeroed));
    assert_eq!(ended(&last[3]), (0, 0));
    assert_eq!(ended(&last[4]), (0, 0));
    for stage in [&last[2], &last[5], &last[6]] {
        assert!(stage.total > 0 && stage.done == stage.total, "{stage:?}");
    }

    // Nothing is told of what an earlier attempt got through. Here that is all of it.
    let again = OsDevice::open(&image).unwrap();
    let refused = migrate_finalize(again, &image, host(None), &finalize);
    assert!(matches!(refused, Err(MigrateError::NotInProbation(_))));
    assert_eq!(*TOLD.lock().unwrap(), []);
}

#[test]
fn record_on_a_volume_that_ntfs_has_changed_since_is_not_written_to() {
    let (image, undo) = places("reallocated");
    fixture(&image);
    let original = MemReader(fs::read(&image).unwrap());
    let ntfs = Ntfs::of(&original);
    let device = OsDevice::open(&image).unwrap();
    migrate_run(&device, &image, &options(&undo)).unwrap();
    drop(device);
    let first = UndoRecord::parse(&fs::read(&undo).unwrap()).unwrap();
    let first = first.location[0].start;
    let holds_record = |volume: &[u8]| volume[first as usize * BLOCK..].starts_with(b"FSWUNDO1");

    // The disk goes as a rollback has put the old header back, with the record still to
    // retire: the volume is NTFS again, and both copies of the record say that a rollback
    // is under way.
    let dying = Dying {
        device: OsDevice::open(&image).unwrap(),
        left: AtomicUsize::new(4),
    };
    let stopped = migrate_rollback(&dying, &image, host(Some(&undo)));
    let retiring = matches!(
        stopped,
        Err(MigrateError::Interrupted {
            step: "retiring the undo record",
            ..
        })
    );
    assert!(retiring, "{stopped:?}");
    drop(dying);
    let restored = MemReader(fs::read(&image).unwrap());
    ntfs.assert_restored(&restored, &original);
    let stale = fs::read(&undo).unwrap();
    let state = UndoRecord::parse(&stale).unwrap().state;
    assert_eq!(state, UndoState::RollingBack);
    assert!(holds_record(&restored.0));

    // Nothing kept the volume from being mounted, and NTFS has given the block that the
    // record begins in to a file since, which has yet to write to it. The file on the host
    // is as stale as the record is, and neither is a reason to write zeroes into a block
    // that is NTFS's.
    let mut taken = MemReader(restored.0.clone());
    mark(&mut taken, &open(&restored), first..first + 1, true);
    fs::write(&image, &taken.0).unwrap();
    let device = OsDevice::open(&image).unwrap();
    for direction in [Direction::Auto, Direction::Rollback] {
        let refused = migrate_recover(&device, &image, host(Some(&undo)), direction);
        let Err(MigrateError::Refused(why)) = refused else {
            panic!("{refused:?}")
        };
        assert!(why.contains("nothing is written"), "{why}");
        assert!(fs::read(&image).unwrap() == taken.0);
        assert!(fs::read(&undo).unwrap() == stale);
    }

    // On the volume that the rollback left, the record is retired, and the file with it.
    fs::write(&image, &restored.0).unwrap();
    let report = migrate_recover(&device, &image, host(Some(&undo)), Direction::Auto).unwrap();
    assert_eq!(report.outcome, Outcome::RolledBack);
    let settled = MemReader(fs::read(&image).unwrap());
    ntfs.assert_restored(&settled, &original);
    assert!(!holds_record(&settled.0) && !undo.exists());
}

#[test]
fn undo_file_is_one_that_the_conversion_makes_and_nothing_that_is_there_already() {
    let (image, undo) = places("undo-file");
    fixture(&image);
    let original = fs::read(&image).unwrap();
    let device = OsDevice::open(&image).unwrap();
    let refused = |why: &str| {
        let refused = migrate_run(&device, &image, &options(&undo));
        let Err(MigrateError::Refused(refusal)) = refused else {
            panic!("{refused:?}")
        };
        assert!(refusal.contains(why), "{refusal}");
        // Nothing was staged, let alone committed.
        assert!(fs::read(&image).unwrap() == original, "{why}");
    };

    // A file that is no undo record is someone's, and stays what it is.
    fs::write(&undo, b"not to be lost").unwrap();
    refused("nothing is written over it");
    assert_eq!(fs::read(&undo).unwrap(), b"not to be lost");
    fs::remove_file(&undo).unwrap();

    // A link leads wherever whoever made it wants a file written, or written over.
    let elsewhere = scratch("lifecycle-undo-file.elsewhere");
    let _ = fs::remove_file(&elsewhere);
    std::os::unix::fs::symlink(&elsewhere, &undo).unwrap();
    refused("is a symbolic link");
    assert!(!elsewhere.exists());
    fs::remove_file(&undo).unwrap();

    // And the volume by another name is the volume.
    fs::hard_link(&image, &undo).unwrap();
    refused("is the volume itself");
    fs::remove_file(&undo).unwrap();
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
            let report = migrate_recover(&device, &image, host(named), Direction::Auto);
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

    // A rollback is cut likewise. It converges to NTFS as soon as a copy of the record
    // that is found says that it has begun, and to the ext4 volume that was until then.
    //
    // The copies need not agree. A rollback from another machine leaves the file here
    // saying that the commit went through, long after the volume says that it is being
    // taken back: with its group descriptors gone, and the superblock still in block 0.
    // That file is no reason to commit again what is on its way out.
    //
    // The volume was mounted meanwhile, which wrote its superblock anew: it is no longer
    // the one that the commit left, and a write of block 0 that is cut short leaves
    // sectors of it between those of the old header that are neither header's.
    let mounted = scratch("lifecycle-crash.mounted");
    fs::write(&mounted, &converted).unwrap();
    debugfs_write(&mounted, "ssv mnt_count 1");
    let converted = fs::read(&mounted).unwrap();
    for sector in [2, 3].map(|sector| sector * SECTOR..(sector + 1) * SECTOR) {
        assert!(converted[sector.clone()] != whole.new_header[sector]);
    }
    fs::write(&undo, &committed).unwrap();
    let device = LogDevice::new(MemDevice::new(converted.clone()), &undo);
    migrate_rollback(&device, &image, host(Some(&undo))).unwrap();
    let log = device.log.into_inner().unwrap();
    let marked = log.iter().position(|logged| logged.write.is_some());
    let rolling = |file: &[u8]| {
        let record = UndoRecord::parse(file);
        record.is_ok_and(|record| record.state == UndoState::RollingBack)
    };
    // The record on the volume goes with the last write, and from its first sector on.
    let retired = log.iter().rposition(|logged| logged.write.is_some());
    let mut diverged = 0;
    cuts(&log, 0, &mut |cut| {
        let kept = log.get(cut.done).and_then(|logged| logged.undo.as_deref());
        let gone = Some(cut.done) > retired || (Some(cut.done) == retired && !cut.torn.is_empty());
        for (file, stale) in [(kept, false), (None, false), (Some(&committed[..]), true)] {
            let named = file.map(|file| {
                fs::write(&lost, file).unwrap();
                lost.as_path()
            });
            let begun = Some(cut.done) > marked || file.is_some_and(rolling);
            let device = MemDevice::new(replayed(converted.clone(), &log, &cut));
            let report = migrate_recover(&device, &image, host(named), Direction::Auto);
            let cut = format!("after {} entries and sectors {:?}", cut.done, cut.torn);
            let recovered = device.into_inner();
            // With the record on the volume retired, the file is all that speaks, and it
            // speaks of a commit that block 0 knows nothing of: which way to go is asked.
            if stale && gone {
                assert!(matches!(report, Err(MigrateError::Refused(_))), "{cut}");
                ntfs.assert_restored(&MemReader(recovered), &pristine);
                continue;
            }
            let report = report.unwrap_or_else(|error| panic!("{cut}: {error}"));
            if begun {
                assert_ne!(report.outcome, Outcome::RolledForward, "{cut}");
                ntfs.assert_restored(&MemReader(recovered), &pristine);
                // The file is spent with the record that it was a copy of.
                assert!(!stale || !lost.exists(), "{cut}");
                diverged += usize::from(stale);
            } else {
                assert_eq!(report.outcome, Outcome::RolledForward, "{cut}");
                assert!(recovered == converted, "{cut}");
            }
        }
    });
    assert!(diverged > 30, "{diverged} diverged");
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
    let report = migrate_recover(&volume, &crashed, host(None), Direction::Auto).unwrap();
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

/// The type of a partition that Windows keeps its data on.
const WINDOWS: &str = "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7";
/// Where the one partition of a disk that [`partitioned`] makes starts, in bytes.
const PARTITION_START: usize = 2048 * SECTOR;

/// Makes the file at `disk` a disk with a GPT whose one partition holds `volume`, and says
/// that Windows keeps its data there, and attaches it as a loop device with its partition.
fn partitioned(disk: &Path, volume: &[u8]) -> Attached {
    let sectors = volume.len() / SECTOR;
    let table = format!("label: gpt\nstart=2048, size={sectors}, type={WINDOWS}\n");
    let around = vec![0; PARTITION_START];
    fs::write(disk, [&around[..], volume, &around].concat()).unwrap();
    let mut sfdisk = Command::new("sfdisk");
    let sfdisk = sfdisk.arg("--quiet").arg(disk).stdin(Stdio::piped());
    let mut sfdisk = sfdisk.stderr(Stdio::null()).spawn().unwrap();
    let script = sfdisk.stdin.take().unwrap();
    { script }.write_all(table.as_bytes()).unwrap();
    assert!(sfdisk.wait().unwrap().success());
    let attach = ["--find", "--show", "--partscan", disk.to_str().unwrap()];
    let attached = String::from_utf8(tool("losetup", &attach)).unwrap();
    let attached = Attached(attached.trim().to_string());
    tool("udevadm", &["settle"]);
    attached
}

#[test]
#[ignore = "takes root: it attaches a loop device, maps a preview of it and mounts that"]
fn partition_is_previewed_by_the_kernel_and_survives_being_mounted() {
    const LINUX: &str = "0FC63DAF-8483-4772-8E79-3D69D8477DE4";
    const RECOVERY: &str = "DE94BBA4-06D1-4D40-A16A-BFD50179D6AC";
    let (image, undo) = places("loop");
    let files = fixture(&image);
    let original = MemReader(fs::read(&image).unwrap());
    let ntfs = Ntfs::of(&original);
    // The volume is the one partition of a disk with a GPT, which says that Windows keeps
    // its data there.
    let disk = scratch("lifecycle-loop.disk");
    let start = PARTITION_START;
    let attached = partitioned(&disk, &original.0);
    let volume = start..start + original.0.len();
    let partition = format!("{}p1", attached.0);
    let path = Path::new(&partition);
    let kind = || String::from_utf8(tool("sfdisk", &["--part-type", &attached.0, "1"])).unwrap();

    // A partition that Windows recovers itself from is none to convert, whatever it holds
    // and whatever is to become of its type: not a byte of it is staged.
    tool("sfdisk", &["--part-type", &attached.0, "1", RECOVERY]);
    tool("udevadm", &["settle"]);
    let device = OsDevice::open(path).unwrap();
    let kept = RunOptions {
        no_part_type: true,
        ..options(&undo)
    };
    for options in [options(&undo), kept] {
        let refused = migrate_run(&device, path, &options);
        let Err(MigrateError::Refused(why)) = refused else {
            panic!("{refused:?}")
        };
        assert!(why.contains("a Windows recovery partition"), "{why}");
    }
    drop(device);
    tool("sync", &[]);
    assert!(fs::read(&disk).unwrap()[volume.clone()] == original.0 && !undo.exists());
    tool("sfdisk", &["--part-type", &attached.0, "1", WINDOWS]);
    tool("udevadm", &["settle"]);
    tool("sync", &[]);
    let partitioned = fs::read(&disk).unwrap();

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
    assert_leads(path);
    let preview = format!("fswitch-preview-{}-", std::process::id());
    for dir in ["/dev/mapper", "/run"] {
        let names = fs::read_dir(dir).unwrap().flatten();
        let mut names = names.map(|entry| entry.file_name().to_string_lossy().into_owned());
        assert_eq!(names.find(|name| name.starts_with(&preview)), None);
    }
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
    let led = links().map(|(link, _)| fs::read_link(root.join(&link[1..])));
    tool("umount", &[mounted[1]]);
    // Every symlink is one to the kernel, and leads where it did.
    for ((link, target), led) in links().into_iter().zip(led) {
        assert_eq!(led.unwrap().to_str(), Some(&target[..]), "{link}");
    }
    let refused = refused.unwrap_err();
    assert!(matches!(refused, MigrateError::Mounted { .. }), "{refused}");
    assert_eq!(sealed.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    added.unwrap();
    assert_ext4(path);

    // The power fails as a rollback gives the partition its type back: the backup copy
    // of the table has it, and the primary copy still says Linux.
    let table = FileReader::open(&attached.0).unwrap();
    let split = retype(&table, 512, 1, start as u64, None, |_| retyped.old).unwrap();
    let whole = fs::File::options().write(true).open(&attached.0).unwrap();
    for patch in &split.steps[0] {
        whole.write_all_at(&patch.bytes, patch.offset).unwrap();
    }
    whole.sync_all().unwrap();
    drop((table, whole));
    assert_eq!(kind().trim(), LINUX);

    // What was added is lost with the filesystem that it was added to. NTFS is back, and
    // so is the disk around it, to the last byte of both copies of its partition table.
    let device = OsDevice::open(path).unwrap();
    let rolled = migrate_rollback(&device, path, host(Some(&undo))).unwrap();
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

/// A volume that stays open for as long as anyone holds on to it: whoever is handed it and
/// lets go of it has given up no claim to it.
struct Held(Arc<OsDevice>);

impl BlockReader for Held {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read_at(offset, buf)
    }

    fn len(&self) -> u64 {
        self.0.len()
    }
}

impl BlockDevice for Held {
    fn write_all_at(&self, offset: u64, buf: &[u8]) -> io::Result<()> {
        self.0.write_all_at(offset, buf)
    }

    fn sync_data(&self) -> io::Result<()> {
        self.0.sync_data()
    }

    fn is_block_device(&self) -> bool {
        self.0.is_block_device()
    }

    fn same_file(&self, path: &Path) -> io::Result<bool> {
        self.0.same_file(path)
    }
}

/// Asserts that the partition at `path` holds a filesystem that was finalized with hash
/// trees, and that the kernel has it be what any other ext4 filesystem is: one that holds
/// `files`, each of which can be written to, and none of which is immutable any longer.
fn assert_finalized(path: &Path, root: &Path, files: &[(&str, Vec<u8>)], inodes: u32) {
    assert_ext4(path);
    let summary = String::from_utf8(tool("dumpe2fs", &["-h", path.to_str().unwrap()])).unwrap();
    let features = summary
        .lines()
        .find(|line| line.starts_with("Filesystem features:"));
    let features = features.unwrap();
    assert!(
        features.contains("has_journal") && features.contains("dir_index"),
        "{features}"
    );
    let listed = String::from_utf8(debugfs(path, "ls -p /")).unwrap();
    assert!(
        listed.contains("/lost+found/") && !listed.contains("/.fswitch/"),
        "{listed}"
    );
    // The two inodes of `/.fswitch` are free, and keep the flags that they had.
    assert_eq!(immutable(path, inodes), [ANCHOR_INO, UNDO_INO]);
    assert_reads(path, files);
    assert_leads(path);

    fs::create_dir_all(root).unwrap();
    tool(
        "mount",
        &["-t", "ext4", path.to_str().unwrap(), root.to_str().unwrap()],
    );
    let within = |file: &str| root.join(file.trim_start_matches('/'));
    let hidden = fs::symlink_metadata(root.join(".fswitch"));
    let read: Vec<_> = files
        .iter()
        .map(|(file, _)| fs::read(within(file)))
        .collect();
    // Every file that the conversion had sealed is one to write to now, which the kernel
    // lets nobody open an immutable file for: with more at its end, and with other
    // contents altogether, under each of its names.
    let opened: Vec<_> = files
        .iter()
        .map(|(file, _)| fs::File::options().write(true).open(within(file)))
        .collect();
    let opened: Vec<_> = opened.into_iter().map(|opened| opened.map(drop)).collect();
    let grown = fs::File::options()
        .append(true)
        .open(within("/small.txt"))
        .and_then(|mut small| small.write_all(b"written after the probation"));
    let regrown = fs::read(within("/small.txt"));
    let replaced = fs::write(within("/big.bin"), b"overwritten");
    let replacement = fs::read(within("/docs/link.bin"));
    let added = fs::write(root.join("added.bin"), pattern(9, 3 * CLUSTER));
    let led = links().map(|(link, _)| fs::read_link(within(link)));
    tool("umount", &[root.to_str().unwrap()]);
    assert_eq!(hidden.unwrap_err().kind(), io::ErrorKind::NotFound);
    for ((link, target), led) in links().into_iter().zip(led) {
        assert_eq!(led.unwrap().to_str(), Some(&target[..]), "{link}");
    }
    for (((file, contents), read), opened) in files.iter().zip(read).zip(opened) {
        assert!(read.unwrap() == *contents, "{file}");
        opened.unwrap_or_else(|error| panic!("{file}: {error}"));
    }
    grown.unwrap();
    let small = files.iter().find(|(file, _)| *file == "/small.txt");
    let longer = [&small.unwrap().1[..], b"written after the probation"].concat();
    assert!(regrown.unwrap() == longer);
    replaced.unwrap();
    assert_eq!(replacement.unwrap(), b"overwritten");
    added.unwrap();
    assert_ext4(path);
}

#[test]
#[ignore = "takes root: it attaches loop devices and mounts what it finalized on them"]
fn partition_is_finalized_though_e2fsprogs_claims_it_for_itself() {
    let finalized = |name: &str, stuck: bool| {
        let (image, undo) = places(name);
        let files = fixture(&image);
        let disk = scratch(&format!("lifecycle-{name}.disk"));
        let attached = partitioned(&disk, &fs::read(&image).unwrap());
        let partition = format!("{}p1", attached.0);
        let path = Path::new(&partition);
        let root = scratch(&format!("lifecycle-{name}.mnt"));

        let device = Arc::new(OsDevice::open(path).unwrap());
        assert!(device.is_block_device());
        migrate_run(&*device, path, &options(&undo)).unwrap();
        let record = UndoRecord::parse(&fs::read(&undo).unwrap()).unwrap();
        let inodes = record.seal.inodes_used;
        let sealed = immutable(path, inodes);
        assert!(sealed.len() > 2 && sealed.contains(&ANCHOR_INO) && sealed.contains(&UNDO_INO));
        let features = || {
            let summary = tool("dumpe2fs", &["-h", &partition]);
            let summary = String::from_utf8(summary).unwrap();
            let features = summary
                .lines()
                .find(|line| line.starts_with("Filesystem features:"));
            features.unwrap().to_string()
        };

        if stuck {
            // A finalization that keeps its claim to the partition while `tune2fs` runs,
            // as every one did that went by releases of fswitch before this one: `tune2fs`
            // takes no block device that another has claimed, and the finalization stops
            // there, with the files unsealed, the anchor gone and no journal.
            let held = Held(Arc::clone(&device));
            let failed = migrate_finalize(held, path, host(Some(&undo)), &finalizing(true));
            let Err(MigrateError::Interrupted {
                step: "adding the journal",
                resume: "finalize",
                source,
            }) = failed
            else {
                panic!("{failed:?}")
            };
            assert!(source.to_string().contains("busy"), "{source}");
            assert!(!features().contains("has_journal"), "{}", features());
            assert_eq!(immutable(path, inodes), [ANCHOR_INO, UNDO_INO]);
            let kept = String::from_utf8(debugfs(path, "ls -p /.fswitch")).unwrap();
            assert!(
                kept.contains("/undo/") && !kept.contains("/ntfs-anchor/"),
                "{kept}"
            );
            let anchor = String::from_utf8(debugfs(path, "testi <13>")).unwrap();
            assert_eq!(anchor, "Inode 13 is not in use\n");
            let state = |record: &[u8]| UndoRecord::parse(record).unwrap().state;
            assert_eq!(state(&fs::read(&undo).unwrap()), UndoState::Finalizing);
            let on_volume = debugfs(path, "cat /.fswitch/undo");
            assert_eq!(state(&on_volume), UndoState::Finalizing);
        }

        // Doing it, or doing it once more, is all that it takes: on the first attempt for
        // a partition that nothing was begun on.
        let device = Arc::try_unwrap(device).unwrap();
        let report = migrate_finalize(device, path, host(Some(&undo)), &finalizing(true)).unwrap();
        let (unsealed, zeroed) = match stuck {
            true => (0, 0),
            false => (sealed.len() as u64 - 2, 4),
        };
        assert_eq!(report.resumed, stuck, "{report:?}");
        assert_eq!(report.files_unsealed, unsealed, "{report:?}");
        assert_eq!(report.tails_zeroed, zeroed, "{report:?}");
        assert!(report.warnings.is_empty() && !undo.exists(), "{report:?}");
        assert_finalized(path, &root, &files, inodes);
        // There is nothing left to finalize, and nothing that would lead back.
        let device = OsDevice::open(path).unwrap();
        let rolled = migrate_rollback(&device, path, host(None));
        assert!(matches!(rolled, Err(MigrateError::NoUndo)), "{rolled:?}");
        let again = migrate_finalize(device, path, host(None), &finalizing(true));
        assert!(
            matches!(again, Err(MigrateError::NotInProbation(_))),
            "{again:?}"
        );
        drop(attached);
    };
    finalized("loop-finalize", false);
    finalized("loop-stuck", true);
}
