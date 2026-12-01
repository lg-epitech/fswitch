//! Conversions of real NTFS volumes, judged by tools that share no code with the planner or
//! the synthesizer: `e2fsck`, `dumpe2fs` and `debugfs` from e2fsprogs, `blkid` and `wipefs`
//! from util-linux.
//!
//! Each volume is staged into a copy of its image, which must leave everything that NTFS
//! reads as it was, and only then given its ext4 header.

#[allow(dead_code)]
mod common;

use std::fs::{self, File};
use std::io;
use std::ops::Range;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::process::{self, Command};
use std::sync::atomic::{AtomicU32, Ordering};

use fswitch::ext4_plan::{BLOCK_SIZE, Ext4Plan, PlanOptions, Refusal, plan};
use fswitch::ext4_synth::{Block, BlockSink, synthesize_header, synthesize_staging};
use fswitch::ntfs_core::{AttrType, BlockReader, Content, FileReader, MemReader, VolumeModel};
use fswitch::ntfs_ops::{PathIndex, audit};

use crate::common::{
    CLUSTER, RECORD, attribute_offset, attributes, ea, file_record, first_run, format, fresh,
    interix_link, mark, mark_bad, mark_system, named, non_resident, ntfscp, open, pattern,
    populated, put, record_offset, resident, rewrite, symlink, tool, write,
};

fn scratch(name: &str) -> PathBuf {
    Path::new(env!("CARGO_TARGET_TMPDIR")).join(name)
}

/// A directory that one test of one run has to itself, and that goes with everything in it
/// however the test ends: the better part of a GiB is not for a test to leave behind.
struct Roomy(PathBuf);

impl Drop for Roomy {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Where to keep an image of `size` bytes: with the others or, if that is on a filesystem
/// that has no file so large, as ext4 has none past 16 TiB, wherever the system keeps
/// temporary files. `None` if neither holds one.
fn roomy(size: u64) -> Option<Roomy> {
    static RUNS: AtomicU32 = AtomicU32::new(0);
    let run = RUNS.fetch_add(1, Ordering::Relaxed);
    let name = format!("oracle-huge-{}-{run}", process::id());
    let places = [scratch(&name), std::env::temp_dir().join(&name)];
    places.into_iter().find_map(|place| {
        fs::create_dir_all(&place).ok()?;
        // A place that does not hold the image is cleared away again as this returns.
        let place = Roomy(place);
        let probe = File::create(place.0.join("probe"));
        probe.and_then(|probe| probe.set_len(size)).ok()?;
        Some(place)
    })
}

/// An image file that records which blocks were written to it.
struct ImageSink {
    image: File,
    written: Vec<u64>,
}

impl BlockSink for ImageSink {
    fn write_block(&mut self, block: u64, data: &Block) -> io::Result<()> {
        self.written.push(block);
        let offset = block * BLOCK_SIZE;
        // Zeroes are not written where the image reads as zeroes anyway. A volume of many
        // TiB is a file with holes, and staging is not to fill them.
        if *data == [0; 4096] {
            let mut there = [0; 4096];
            self.image.read_exact_at(&mut there, offset)?;
            if there == *data {
                return Ok(());
            }
        }
        self.image.write_all_at(data, offset)
    }
}

fn planned<'m>(
    model: &'m VolumeModel,
    volume: &dyn BlockReader,
    options: &PlanOptions,
) -> Result<Ext4Plan<'m>, Vec<Refusal>> {
    let index = PathIndex::build(model);
    plan(model, &audit(volume, model, &index), &index, options)
}

/// The blocks that `$Bitmap` has allocated. The planner's own account of what is NTFS's is
/// not what its plans are held to.
fn allocated(model: &VolumeModel) -> Vec<Range<u64>> {
    let ratio = u64::from(model.boot.cluster_size) / BLOCK_SIZE;
    let bitmap = model.bitmap.as_ref().unwrap();
    let (mut allocated, mut start) = (Vec::new(), 0);
    for free in bitmap.free_extents() {
        allocated.push(start * ratio..free.start * ratio);
        start = free.end;
    }
    allocated.push(start * ratio..bitmap.clusters() * ratio);
    allocated.retain(|blocks| !blocks.is_empty());
    allocated
}

/// The first of `taken` that `blocks` overlap, if they overlap any.
fn overlap<'a>(taken: &'a [Range<u64>], blocks: &Range<u64>) -> Option<&'a Range<u64>> {
    let overlaps = |taken: &&Range<u64>| taken.start < blocks.end && blocks.start < taken.end;
    taken.iter().find(overlaps)
}

/// Stages `plan` into a copy of the NTFS volume at `ntfs`, which `model` is of, and returns
/// the copy, which is in a file of its own next to the volume.
///
/// Staging must write nothing that NTFS has allocated, and nothing twice.
fn stage(ntfs: &Path, model: &VolumeModel, plan: &Ext4Plan<'_>) -> File {
    // A copy that has the holes of the original, which may be far larger than what holds it.
    let ext4 = ntfs.with_extension("ext4.img");
    let paths = [ntfs, &ext4].map(|path| path.to_str().unwrap());
    tool("cp", &["--sparse=always", paths[0], paths[1]]);
    let image = File::options().read(true).write(true).open(&ext4).unwrap();
    let written = Vec::new();
    let mut sink = ImageSink { image, written };
    let volume = FileReader::open(ntfs).unwrap();
    synthesize_staging(plan, &volume, &mut sink).unwrap();

    let taken = allocated(model);
    let header = plan.geometry.header_blocks();
    for &block in &sink.written {
        assert!(block >= header, "staging wrote block {block} of the header");
        assert_eq!(
            overlap(&taken, &(block..block + 1)),
            None,
            "staging wrote block {block}"
        );
    }
    // Each block is written once, and the budget has counted every one of them.
    sink.written.sort_unstable();
    let twice = sink.written.windows(2).find(|pair| pair[0] == pair[1]);
    assert_eq!(twice, None, "staging wrote a block twice");
    let staged = sink.written.len() as u64 * BLOCK_SIZE;
    assert_eq!(staged, plan.budget.bytes_staged);
    sink.image
}

/// Gives the staged copy `image` of the NTFS volume at `ntfs` its ext4 header, and returns
/// where the copy is.
///
/// With the header on, every tool must find ext4 there and nothing but, without a fault, and
/// with every block that NTFS had allocated still allocated.
fn commit(ntfs: &Path, image: File, model: &VolumeModel, plan: &Ext4Plan<'_>) -> PathBuf {
    // The header goes over the start of the volume, and the backup boot sector goes.
    for (block, data) in (0..).zip(synthesize_header(plan)) {
        image.write_all_at(&data, block * BLOCK_SIZE).unwrap();
    }
    let sector = vec![0; plan.geometry.sector_size as usize];
    let offset = plan.geometry.backup_vbr_offset;
    image.write_all_at(&sector, offset).unwrap();
    drop(image);

    let ext4 = ntfs.with_extension("ext4.img");
    let taken = allocated(model);
    let path = ext4.to_str().unwrap();
    let check = Command::new("e2fsck").args(["-fn", path]).output().unwrap();
    let report = String::from_utf8_lossy(&check.stdout);
    assert_eq!(check.status.code(), Some(0), "{report}");
    let probe = ["-p", "-o", "value", "-s", "TYPE", path];
    assert_eq!(tool("blkid", &probe), b"ext4\n");
    let signatures = ["--noheadings", "--output", "TYPE", path];
    assert_eq!(tool("wipefs", &signatures), b"ext4\n");

    // Invariant P, as dumpe2fs sees it: no block that it lists as free is one of NTFS's.
    let groups = String::from_utf8(tool("dumpe2fs", &[path])).unwrap();
    let free = groups.lines();
    let free = free.filter_map(|line| line.strip_prefix("  Free blocks: "));
    let free = free.flat_map(|ranges| ranges.split(", "));
    let mut free_blocks = 0;
    for range in free.filter(|range| !range.is_empty()) {
        let (start, end) = range.split_once('-').unwrap_or((range, range));
        let (start, end): (u64, u64) = (start.parse().unwrap(), end.parse().unwrap());
        assert_eq!(
            overlap(&taken, &(start..end + 1)),
            None,
            "ext4 has {range} free"
        );
        free_blocks += end - start + 1;
    }
    let left = plan.budget.bytes_free_after_staging;
    assert_eq!(free_blocks * BLOCK_SIZE, left);
    ext4
}

/// Carries `plan` out on a copy of the NTFS volume at `ntfs`, which `model` is of, and
/// returns where the copy is. Staging must have left everything that NTFS reads as it was.
fn convert(ntfs: &Path, model: &VolumeModel, plan: &Ext4Plan<'_>) -> PathBuf {
    let image = stage(ntfs, model, plan);
    let read = |image: &File, blocks: &Range<u64>| {
        let mut bytes = vec![0; ((blocks.end - blocks.start) * BLOCK_SIZE) as usize];
        let offset = blocks.start * BLOCK_SIZE;
        image.read_exact_at(&mut bytes, offset).unwrap();
        bytes
    };
    let source = File::open(ntfs).unwrap();
    for blocks in &allocated(model) {
        let same = read(&source, blocks) == read(&image, blocks);
        assert!(same, "staging changed blocks {blocks:?}");
    }
    commit(ntfs, image, model, plan)
}

/// Runs one request of `debugfs` on `image` and returns what it prints, which is nothing but
/// its name and version if the request fails.
fn debugfs(image: &Path, request: &str) -> Vec<u8> {
    let run = Command::new("debugfs")
        .env("TZ", "UTC")
        .args(["-R", request])
        .arg(image)
        .output()
        .unwrap();
    let complaints = String::from_utf8_lossy(&run.stderr);
    assert_eq!(
        complaints.lines().count(),
        1,
        "debugfs {request}: {complaints}"
    );
    run.stdout
}

fn stat(image: &Path, path: &str) -> String {
    String::from_utf8(debugfs(image, &format!("stat {path}"))).unwrap()
}

/// Blocks of a file from `logical` on, which lie from `physical` on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Mapped {
    logical: u64,
    physical: u64,
    len: u64,
    unwritten: bool,
}

/// The depth of the extent tree of `path` and its extents, as `debugfs` reads them.
fn extents(image: &Path, path: &str) -> (u64, Vec<Mapped>) {
    let table = String::from_utf8(debugfs(image, &format!("ex {path}"))).unwrap();
    let (mut depth, mut leaves) = (0, Vec::new());
    for row in table.lines().skip(1) {
        let numbers = row
            .split(|c: char| !c.is_ascii_digit())
            .filter(|number| !number.is_empty());
        let numbers: Vec<u64> = numbers.map(|number| number.parse().unwrap()).collect();
        depth = numbers[1];
        // Level and depth, entry and entries, then the blocks: a leaf maps a range of them
        // to a range, a node above the leaves to the block of the node below.
        if let [_, _, _, _, logical, _, physical, _, len] = numbers[..] {
            let unwritten = row.ends_with("Uninit");
            leaves.push(Mapped {
                logical,
                physical,
                len,
                unwritten,
            });
        }
    }
    (depth, leaves)
}

/// Joins what goes on where the last one ends, so that mappings compare however they were cut.
fn joined(mapped: impl IntoIterator<Item = Mapped>) -> Vec<Mapped> {
    let mut joined: Vec<Mapped> = Vec::new();
    for next in mapped {
        let continues = |last: &&mut Mapped| {
            (
                last.logical + last.len,
                last.physical + last.len,
                last.unwritten,
            ) == (next.logical, next.physical, next.unwritten)
        };
        match joined.last_mut().filter(continues) {
            Some(last) => last.len += next.len,
            None => joined.push(next),
        }
    }
    joined
}

/// The clusters of the contents of the file called `name`, as NTFS maps them.
fn runs(model: &VolumeModel, name: &str) -> Vec<Mapped> {
    let Content::NonResident(data) = &named(model, name)
        .stream(AttrType::DATA, "")
        .unwrap()
        .content
    else {
        panic!("{name} is resident")
    };
    let mapped = data.runs.iter().filter_map(|run| {
        Some(Mapped {
            logical: run.vcn,
            physical: run.lcn?,
            len: run.clusters,
            unwritten: false,
        })
    });
    joined(mapped)
}

/// Gives the unnamed attribute of type `ty` of the file called `name` the clusters `runs`, in
/// place of whatever it had.
fn remap(
    volume: &mut MemReader,
    model: &VolumeModel,
    (name, ty): (&str, u8),
    runs: &[(Option<u64>, u64)],
    (size, valid): (u64, u64),
) {
    rewrite(volume, model, name, |attributes| {
        let old = attributes.iter().position(|attribute| attribute[0] == ty);
        attributes[old.unwrap()] = non_resident(ty.into(), runs, size, valid);
    });
    for &(lcn, clusters) in runs {
        if let Some(lcn) = lcn {
            mark(volume, model, lcn..lcn + clusters, true);
        }
    }
}

/// A FILETIME for so many seconds from 1970, and ticks of 100 ns on top.
fn filetime(unix: i64, ticks: u64) -> u64 {
    (unix + 11_644_473_600) as u64 * 10_000_000 + ticks
}

/// How `debugfs` prints a timestamp: the low 32 bits of the seconds, then the nanoseconds
/// above the two bits that the seconds overflow into.
fn stamp(label: &str, unix: i64, ticks: u64) -> String {
    let epoch = (unix - i64::from(unix as i32)) >> 32;
    format!(
        "{label}: {:#010x}:{:08x} --",
        unix as u32,
        (ticks * 100) << 2 | epoch as u64
    )
}

#[test]
fn every_kind_of_file_arrives_as_ntfs_had_it() {
    // What `common` builds, and in the root directory, which only ntfs-3g can index: a file
    // for each thing that the tree lacks, most of them to be reshaped below.
    let image = scratch("oracle-populated.img");
    let fixture = populated(&image);
    let (valid, garbage, sparse) = (
        pattern(4, 2 * CLUSTER + 1000),
        pattern(5, 5 * CLUSTER + 123),
        pattern(6, 4 * CLUSTER),
    );
    let owned = pattern(7, 2 * CLUSTER + 7);
    let long_target = "docs/sub/../".repeat(8) + "note.txt";
    ntfscp(
        &image,
        "vdl.bin",
        None,
        &[&valid[..], &garbage[valid.len()..]].concat(),
    );
    ntfscp(&image, "sparse.bin", None, &sparse);
    ntfscp(&image, "owned.bin", None, &owned);
    ntfscp(&image, "pagefile.sys", None, &pattern(8, 3 * CLUSTER));
    for link in ["relative", "absolute", "long"] {
        ntfscp(&image, link, None, b"");
    }
    // Symlinks as ntfs-3g makes them, which are files to Windows: one whose target an inode
    // holds, one whose target takes a block, and one that NTFS itself has no room for in
    // the record, and keeps in a cluster.
    let interix = [
        ("interix", "docs/a \"b\" 'c'/né.txt".to_string()),
        ("interix-block", "docs/sub/../".repeat(8) + "\"a note\".txt"),
        ("interix-far", "docs/sub/../".repeat(40) + "note.txt"),
    ];
    for (name, target) in &interix {
        ntfscp(&image, name, None, &interix_link(target));
    }
    let mut volume = MemReader(fs::read(&image).unwrap());
    let model = open(&volume);
    for (name, _) in &interix {
        mark_system(&mut volume, &model, name);
    }

    // Only the start of vdl.bin was ever written: the rest of it reads as zeroes, whatever
    // its clusters hold.
    let record = |name| record_offset(&model, named(&model, name).record);
    let data = attribute_offset(&volume, record("vdl.bin"), 0x80);
    write(&mut volume, data + 56, &(valid.len() as u64).to_le_bytes());
    // sparse.bin gets a hole of three clusters in its middle.
    let lcn = runs(&model, "sparse.bin")[0].physical;
    let holed = [(Some(lcn), 2), (None, 3), (Some(lcn + 2), 2)];
    let size = 7 * CLUSTER as u64;
    remap(
        &mut volume,
        &model,
        ("sparse.bin", 0x80),
        &holed,
        (size, size),
    );
    // owned.bin has an owner and a mode from WSL, and dates that 32 bits of seconds since
    // 1970 cannot tell: in 1965 and in 2150, and neither on a whole second.
    let (born, changed) = ((-157_766_400, 1_234_567), (5_680_281_600, 7_654_321));
    let times = [filetime(born.0, born.1), filetime(changed.0, changed.1)];
    let info = attribute_offset(&volume, record("owned.bin"), 0x10) + 0x18;
    write(&mut volume, info, &times[0].to_le_bytes());
    write(&mut volume, info + 8, &times[1].to_le_bytes());
    rewrite(&mut volume, &model, "owned.bin", |attributes| {
        attributes.push(ea(&[
            ("$LXUID", 1000),
            ("$LXGID", 1001),
            ("$LXMOD", 0o100_600),
        ]));
    });
    // A symlink as Windows makes them, relative and absolute, and one as WSL does, with a
    // target too long for an inode to hold.
    rewrite(&mut volume, &model, "relative", |attributes| {
        let mut link = symlink("docs\\note.txt");
        link[0x18 + 16] = 1;
        attributes.push(link);
    });
    rewrite(&mut volume, &model, "absolute", |attributes| {
        attributes.push(symlink("\\??\\C:\\Users"))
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
    fs::write(&image, &volume.0).unwrap();

    let model = open(&volume);
    let options = PlanOptions {
        uid: 501,
        gid: 502,
        umask: 0o027,
        drop_ads: true,
        ..PlanOptions::default()
    };
    let plan = planned(&model, &volume, &options).unwrap();
    // Copied: the three files that NTFS keeps in their records, and the block that the
    // valid data of vdl.bin ends in.
    assert_eq!(plan.budget.bytes_relocated, 4 * BLOCK_SIZE);
    let [excluded, absolute, carried, dropped, _] = &plan.budget.warnings[..] else {
        panic!("{:?}", plan.budget.warnings)
    };
    assert_eq!(
        carried,
        "Interix symlinks from ntfs-3g that become ext4 symlinks: 3"
    );
    assert!(
        excluded.starts_with("Windows system files") && excluded.ends_with(": 1"),
        "{excluded}"
    );
    assert!(
        absolute.starts_with("junctions and absolute symlinks") && absolute.ends_with(": 1"),
        "{absolute}"
    );
    assert_eq!(
        dropped,
        "alternate data streams that are left out: 1: /big.bin:tag"
    );
    let ext4 = convert(&image, &model, &plan);

    // Every file reads as it did, zeroes included.
    let mut files = fixture.files.clone();
    files.retain(|(path, _)| !path.contains(':'));
    files.push((
        "/vdl.bin",
        [&valid[..], &vec![0; garbage.len() - valid.len()]].concat(),
    ));
    files.push((
        "/sparse.bin",
        [
            &sparse[..2 * CLUSTER],
            &vec![0; 3 * CLUSTER],
            &sparse[2 * CLUSTER..],
        ]
        .concat(),
    ));
    files.push(("/owned.bin", owned));
    files.push(("/long", long_target.clone().into_bytes()));
    // `debugfs` reads the target of a symlink that takes a block as it reads a file.
    files.push(("/interix-block", interix[1].1.clone().into_bytes()));
    files.push(("/interix-far", interix[2].1.clone().into_bytes()));
    for (path, contents) in &files {
        assert!(
            debugfs(&ext4, &format!("cat {path}")) == *contents,
            "{path}"
        );
    }

    // What ext4 can map where NTFS has it has not moved, and is sealed.
    for (path, name, links) in [
        ("/big.bin", "big.bin", 2),
        ("/docs/link.bin", "big.bin", 2),
        ("/sparse.bin", "sparse.bin", 1),
    ] {
        assert_eq!(joined(extents(&ext4, path).1), runs(&model, name), "{path}");
        let stat = stat(&ext4, path);
        assert!(
            stat.contains("Type: regular    Mode:  0640   Flags: 0x80010\n"),
            "{stat}"
        );
        assert!(stat.contains("User:   501   Group:   502 "), "{stat}");
        assert!(stat.contains(&format!("Links: {links} ")), "{stat}");
    }
    // The valid data of vdl.bin ends in its third block, which is a copy that ends in
    // zeroes. What follows is where it was, and marked as never written.
    let lcn = runs(&model, "vdl.bin")[0].physical;
    let [start, copy, rest] = extents(&ext4, "/vdl.bin").1[..] else {
        panic!("{:?}", extents(&ext4, "/vdl.bin"))
    };
    let map = |logical, physical, len, unwritten| Mapped {
        logical,
        physical,
        len,
        unwritten,
    };
    assert_eq!(
        (start, rest),
        (map(0, lcn, 2, false), map(3, lcn + 3, 3, true))
    );
    assert_eq!((copy.logical, copy.len, copy.unwritten), (2, 1, false));
    assert!(
        !plan
            .ntfs_allocated
            .iter()
            .any(|taken| taken.contains(&copy.physical))
    );

    let stat_of = |path| stat(&ext4, path);
    let owned = stat_of("/owned.bin");
    assert!(
        owned.contains("Type: regular    Mode:  0600   Flags: 0x80010\n"),
        "{owned}"
    );
    assert!(owned.contains("User:  1000   Group:  1001 "), "{owned}");
    // debugfs encodes both dates to the very same fields, but reads seconds before 1970
    // back as unsigned, so only the later date is held to what it makes of them.
    assert!(owned.contains(&stamp("crtime", born.0, born.1)), "{owned}");
    assert!(
        owned.contains(&(stamp(" mtime", changed.0, changed.1) + " Thu Jan  1 00:00:00 2150\n")),
        "{owned}"
    );
    // A file of 120 bytes that NTFS kept in its record: one block, and none of NTFS's.
    let small = stat_of("/small.txt");
    assert!(
        small.contains("Mode:  0640   Flags: 0x80010\n") && small.contains("Blockcount: 8\n"),
        "{small}"
    );
    let docs = stat_of("/docs");
    assert!(
        docs.contains("Type: directory    Mode:  0750   Flags: 0x80000\n"),
        "{docs}"
    );
    assert!(docs.contains("Links: 3 "), "{docs}");

    let relative = stat_of("/relative");
    assert!(
        relative.contains("Type: symlink    Mode:  0777   Flags: 0x0\n"),
        "{relative}"
    );
    assert!(
        relative.contains("Fast link dest: \"docs/note.txt\"\n"),
        "{relative}"
    );
    assert!(stat_of("/absolute").contains("Fast link dest: \"\\??\\C:\\Users\"\n"));
    assert!(stat_of("/long").contains("Type: symlink    Mode:  0777   Flags: 0x80000\n"));
    // What ntfs-3g read as a symlink is one, with the target as it stood: nothing in it is
    // a separator to turn, and nothing of the file that held it is left to read.
    let fast = stat_of("/interix");
    assert!(
        fast.contains("Type: symlink    Mode:  0777   Flags: 0x0\n")
            && fast.contains(&format!("Size: {}\n", interix[0].1.len())),
        "{fast}"
    );
    assert!(
        fast.contains(&format!("Fast link dest: \"{}\"\n", interix[0].1)),
        "{fast}"
    );
    for (name, target) in &interix[1..] {
        let slow = stat(&ext4, &format!("/{name}"));
        assert!(
            slow.contains("Type: symlink    Mode:  0777   Flags: 0x80000\n")
                && slow.contains(&format!("Size: {}\n", target.len()))
                && slow.contains("Blockcount: 8\n"),
            "{slow}"
        );
    }

    // The page file is not carried over, and yet none of its clusters is free to take:
    // the anchor holds them, along with everything else that only NTFS knows of.
    let root = String::from_utf8(debugfs(&ext4, "ls -p /")).unwrap();
    let names: Vec<_> = root
        .lines()
        .filter_map(|entry| entry.split('/').nth(5))
        .collect();
    assert_eq!(
        names,
        [
            ".",
            "..",
            "lost+found",
            ".fswitch",
            "big.bin",
            "small.txt",
            "empty",
            "docs",
            "vdl.bin",
            "sparse.bin",
            "owned.bin",
            "relative",
            "absolute",
            "long",
            "interix",
            "interix-block",
            "interix-far",
        ]
    );
    let anchor = extents(&ext4, "/.fswitch/ntfs-anchor").1;
    let page = runs(&model, "pagefile.sys")[0];
    let holds = |held: &Mapped| {
        held.physical <= page.physical && page.physical + page.len <= held.physical + held.len
    };
    assert!(anchor.iter().any(holds), "{anchor:?} lacks {page:?}");
    // So does it hold the cluster that NTFS keeps the longest of the Interix links in: the
    // symlink has a block of its own, and NTFS still has its file where it was.
    let far = runs(&model, "interix-far")[0];
    let holds = |held: &Mapped| {
        held.physical <= far.physical && far.physical + far.len <= held.physical + held.len
    };
    assert!(anchor.iter().any(holds), "{anchor:?} lacks {far:?}");
    let [block] = extents(&ext4, "/interix-far").1[..] else {
        panic!("{:?}", extents(&ext4, "/interix-far"))
    };
    assert_eq!((block.logical, block.len, block.unwritten), (0, 1, false));
    assert_eq!(
        overlap(&plan.ntfs_allocated, &(block.physical..block.physical + 1)),
        None
    );
    let anchor = stat_of("/.fswitch/ntfs-anchor");
    assert!(
        anchor.contains("Mode:  0400   Flags: 0x80010\n"),
        "{anchor}"
    );
    assert!(
        anchor.contains(&format!("Size: {}\n", plan.budget.bytes_anchor_pinned)),
        "{anchor}"
    );
}

#[test]
fn backup_superblock_goes_to_the_first_group_whose_head_is_free() {
    // Five groups, the last of them one block short.
    let image = scratch("oracle-groups.img");
    format(&image, 640 << 20, CLUSTER, false);
    ntfscp(&image, "long.bin", None, b"");
    ntfscp(&image, "tail.bin", None, b"");
    let mut volume = MemReader(fs::read(&image).unwrap());
    let model = open(&volume);
    // One run longer than an extent can be, which takes the head of the second group, and
    // one of which only ten clusters and a few bytes were ever written.
    let (long, tail) = (24_000..64_000, 99_000..132_000);
    let free: Vec<_> = model.bitmap.as_ref().unwrap().free_extents().collect();
    for run in [&long, &tail] {
        let holds = |free: &Range<u64>| free.start <= run.start && run.end <= free.end;
        assert!(free.iter().any(holds), "{run:?} is not free: {free:?}");
    }
    let bytes = |clusters: &Range<u64>| (clusters.end - clusters.start) * CLUSTER as u64;
    let valid = 10 * CLUSTER + 100;
    let run = [(Some(long.start), long.end - long.start)];
    remap(
        &mut volume,
        &model,
        ("long.bin", 0x80),
        &run,
        (bytes(&long), bytes(&long)),
    );
    let run = [(Some(tail.start), tail.end - tail.start)];
    remap(
        &mut volume,
        &model,
        ("tail.bin", 0x80),
        &run,
        (bytes(&tail), valid as u64),
    );
    let written = pattern(1, 11 * CLUSTER);
    write(&mut volume, tail.start as usize * CLUSTER, &written);
    fs::write(&image, &volume.0).unwrap();

    let model = open(&volume);
    let plan = planned(&model, &volume, &PlanOptions::default()).unwrap();
    let geometry = &plan.geometry;
    assert_eq!((geometry.groups, geometry.backup_group), (5, Some(2)));
    assert_eq!(plan.budget.warnings, [""; 0]);
    let ext4 = convert(&image, &model, &plan);

    let groups = String::from_utf8(tool("dumpe2fs", &[ext4.to_str().unwrap()])).unwrap();
    let features = "Filesystem features:      sparse_super2 filetype extent 64bit flex_bg ";
    assert!(groups.contains(features), "{groups}");
    let backup = |line: &&str| line.contains("Backup superblock");
    let backups: Vec<_> = groups.lines().filter(backup).collect();
    let expected = "  Backup superblock at 65536, Group descriptors at 65537-65537";
    assert_eq!(backups, [expected]);
    let last = "Group 4: (Blocks 131072-163838) csum";
    assert!(groups.contains(last), "{groups}");
    // The backup is one that e2fsck can check the whole filesystem from.
    let mut check = Command::new("e2fsck");
    let check = check.args(["-fn", "-b", "65536", "-B", "4096"]).arg(&ext4);
    let check = check.output().unwrap();
    let report = String::from_utf8_lossy(&check.stdout);
    assert_eq!(check.status.code(), Some(0), "{report}");

    let map = |logical, physical, len, unwritten| Mapped {
        logical,
        physical,
        len,
        unwritten,
    };
    let cut = [
        map(0, 24_000, 32_768, false),
        map(32_768, 56_768, 7_232, false),
    ];
    assert_eq!(extents(&ext4, "/long.bin").1, cut);
    let [start, copy, first, second] = extents(&ext4, "/tail.bin").1[..] else {
        panic!("{:?}", extents(&ext4, "/tail.bin"))
    };
    assert_eq!(start, map(0, 99_000, 10, false));
    let cut = [
        map(11, 99_011, 32_767, true),
        map(32_778, 131_778, 222, true),
    ];
    assert_eq!([first, second], cut);
    // The block that the valid data ends in, with zeroes where the cluster holds more.
    let mut block = vec![0; CLUSTER];
    let image = File::open(&ext4).unwrap();
    let offset = copy.physical * BLOCK_SIZE;
    image.read_exact_at(&mut block, offset).unwrap();
    let expected = [&written[10 * CLUSTER..valid], &vec![0; CLUSTER - 100]].concat();
    assert!(block == expected);
}

#[test]
fn volume_without_a_free_group_head_does_without_a_backup() {
    // Two groups, and $LogFile where the second one starts.
    let image = scratch("oracle-no-backup.img");
    format(&image, 256 << 20, CLUSTER, false);
    let volume = FileReader::open(&image).unwrap();
    let model = open(&volume);
    let plan = planned(&model, &volume, &PlanOptions::default()).unwrap();
    assert_eq!(
        (plan.geometry.groups, plan.geometry.backup_group),
        (2, None)
    );
    let [warning] = &plan.budget.warnings[..] else {
        panic!("{:?}", plan.budget.warnings)
    };
    assert!(
        warning.ends_with("the superblock gets no backup"),
        "{warning}"
    );
    // Were a backup expected in the second group all the same, e2fsck would find the
    // journal of NTFS in its place.
    let ext4 = convert(&image, &model, &plan);
    let groups = String::from_utf8(tool("dumpe2fs", &[ext4.to_str().unwrap()])).unwrap();
    assert!(!groups.contains("Backup superblock"), "{groups}");
}

#[test]
fn data_under_the_header_is_copied_out_of_its_way() {
    // On a volume this small the header is blocks 0 and 1. A file is given blocks 1 to 3,
    // which $Boot and the bitmap of $MFT have to make room for.
    let image = scratch("oracle-collision.img");
    fresh(&image);
    let contents = pattern(1, 3 * CLUSTER);
    ntfscp(&image, "low.bin", None, &contents);
    let mut volume = MemReader(fs::read(&image).unwrap());
    let model = open(&volume);
    let bitmap = model.bitmap.as_ref().unwrap();
    let spare = bitmap.free_extents().last().unwrap().start;
    let records = named(&model, "$MFT").stream(AttrType::BITMAP, "").unwrap();
    let (cluster, size) = (CLUSTER as u64, records.size());
    assert_eq!(first_run(&model, 0, AttrType::BITMAP, ""), 2..3);
    assert!(!bitmap.is_allocated(3));
    volume
        .0
        .copy_within(2 * CLUSTER..3 * CLUSTER, spare as usize * CLUSTER);
    remap(
        &mut volume,
        &model,
        ("$MFT", 0xB0),
        &[(Some(spare), 1)],
        (size, size),
    );
    // $MFTMirr holds a copy of the record that has just changed.
    let (record, mirror) = (
        record_offset(&model, 0),
        model.boot.mft_mirr_lcn as usize * CLUSTER,
    );
    volume.0.copy_within(record..record + 1024, mirror);
    remap(
        &mut volume,
        &model,
        ("$Boot", 0x80),
        &[(Some(0), 1)],
        (cluster, cluster),
    );
    let before = runs(&model, "low.bin")[0];
    mark(
        &mut volume,
        &model,
        before.physical..before.physical + before.len,
        false,
    );
    remap(
        &mut volume,
        &model,
        ("low.bin", 0x80),
        &[(Some(1), 3)],
        (3 * cluster, 3 * cluster),
    );
    write(&mut volume, CLUSTER, &contents);
    fs::write(&image, &volume.0).unwrap();

    let model = open(&volume);
    let plan = planned(&model, &volume, &PlanOptions::default()).unwrap();
    assert_eq!(plan.geometry.header_blocks(), 2);
    assert_eq!(plan.budget.bytes_relocated, BLOCK_SIZE);
    // Both blocks of the header are NTFS's, and so is its backup boot sector.
    assert_eq!(plan.budget.bytes_source_overwritten, 2 * BLOCK_SIZE + 512);
    let ext4 = convert(&image, &model, &plan);

    assert!(debugfs(&ext4, "cat /low.bin") == contents);
    let [copy, rest] = extents(&ext4, "/low.bin").1[..] else {
        panic!("{:?}", extents(&ext4, "/low.bin"))
    };
    assert_eq!((copy.logical, copy.len), (0, 1));
    let taken = |taken: &Range<u64>| taken.contains(&copy.physical);
    assert!(!plan.ntfs_allocated.iter().any(taken), "{copy:?}");
    let kept = Mapped {
        logical: 1,
        physical: 2,
        len: 2,
        unwritten: false,
    };
    assert_eq!(rest, kept);
}

#[test]
fn fragmented_volume_gets_smaller_inode_tables_and_deeper_trees() {
    let image = scratch("oracle-fragmented.img");
    fresh(&image);
    ntfscp(&image, "frag.bin", None, b"");
    let pads: Vec<_> = (0..11).map(|pad| format!("pad{pad}")).collect();
    for pad in &pads {
        ntfscp(&image, pad, None, b"");
    }
    let mut volume = MemReader(fs::read(&image).unwrap());
    let model = open(&volume);
    let roomy = planned(&model, &volume, &PlanOptions::default()).unwrap();

    // Every other cluster of the first 3,000 that are free is taken: by a file of a hundred
    // runs, then by files that hold nothing in theirs, which leaves them to the anchor. Past
    // them, no more than eight in a row stay free.
    let free = model.bitmap.as_ref().unwrap().free_extents().flatten();
    let free: Vec<u64> = free.collect();
    let (scattered, rest) = free.split_at(3_000);
    let scattered: Vec<u64> = scattered.iter().copied().step_by(2).collect();
    let (file, padded) = scattered.split_at(100);
    let contents = pattern(1, 100 * CLUSTER);
    for (&lcn, cluster) in file.iter().zip(contents.chunks(CLUSTER)) {
        write(&mut volume, lcn as usize * CLUSTER, cluster);
    }
    let runs_of_one: Vec<_> = file.iter().map(|&lcn| (Some(lcn), 1)).collect();
    let size = contents.len() as u64;
    remap(
        &mut volume,
        &model,
        ("frag.bin", 0x80),
        &runs_of_one,
        (size, size),
    );
    // A record holds no more than some 150 runs of one cluster.
    let padded = padded.iter().chain(rest.iter().step_by(9));
    let padded: Vec<_> = padded.map(|&lcn| (Some(lcn), 1)).collect();
    let shares = padded.chunks(padded.len().div_ceil(pads.len()));
    for (pad, share) in pads.iter().zip(shares) {
        remap(&mut volume, &model, (pad, 0x80), share, (0, 0));
    }
    fs::write(&image, &volume.0).unwrap();

    let model = open(&volume);
    let plan = planned(&model, &volume, &PlanOptions::default()).unwrap();
    let table = plan.geometry.inode_table_blocks();
    assert!(
        table <= 8 && table < roomy.geometry.inode_table_blocks(),
        "{table}"
    );
    let ext4 = convert(&image, &model, &plan);

    // More extents than an inode holds make a tree one level deep, and more than four
    // blocks of them one of two.
    let (depth, mapped) = extents(&ext4, "/frag.bin");
    assert_eq!((depth, mapped.len()), (1, 100));
    assert_eq!(mapped, runs(&model, "frag.bin"));
    assert!(debugfs(&ext4, "cat /frag.bin") == contents);
    let (depth, pinned) = extents(&ext4, "/.fswitch/ntfs-anchor");
    assert!(
        depth == 2 && pinned.len() > 4 * 340,
        "{depth} {}",
        pinned.len()
    );
}

#[test]
fn bad_clusters_are_refused_or_left_to_the_bad_blocks_inode() {
    let image = scratch("oracle-bad.img");
    let mut volume = fresh(&image);
    let model = open(&volume);
    let bad = model
        .bitmap
        .as_ref()
        .unwrap()
        .free_extents()
        .last()
        .unwrap()
        .start;
    mark_bad(&mut volume, &model, bad);
    mark(&mut volume, &model, bad..bad + 1, true);
    fs::write(&image, &volume.0).unwrap();

    let model = open(&volume);
    let refused = planned(&model, &volume, &PlanOptions::default()).unwrap_err();
    assert_eq!(
        refused,
        [Refusal::BadClusters {
            clusters: 1,
            under_header: false,
            past_bad_blocks_inode: false
        }]
    );
    let options = PlanOptions {
        map_bad_blocks: true,
        ..PlanOptions::default()
    };
    let ext4 = convert(&image, &model, &planned(&model, &volume, &options).unwrap());
    assert_eq!(
        tool("dumpe2fs", &["-b", ext4.to_str().unwrap()]),
        format!("{bad}\n").into_bytes()
    );
}

#[test]
fn larger_clusters_become_runs_of_blocks() {
    // Clusters of four blocks each, on a volume that ends three blocks past its last one.
    const WIDE: usize = 4 * CLUSTER;
    let image = scratch("oracle-clusters.img");
    format(&image, 32 << 20, WIDE, false);
    let contents = pattern(1, 5 * WIDE + 100);
    ntfscp(&image, "wide.bin", None, &contents);
    ntfscp(&image, "note.txt", None, b"kept in its record");
    let mut volume = MemReader(fs::read(&image).unwrap());
    let model = open(&volume);
    // The valid data ends in the second block of the second cluster.
    let valid = WIDE + CLUSTER + 1000;
    let record = record_offset(&model, named(&model, "wide.bin").record);
    let data = attribute_offset(&volume, record, 0x80);
    write(&mut volume, data + 56, &(valid as u64).to_le_bytes());
    fs::write(&image, &volume.0).unwrap();

    let model = open(&volume);
    let plan = planned(&model, &volume, &PlanOptions::default()).unwrap();
    assert_eq!(
        plan.geometry.total_blocks,
        4 * model.boot.total_clusters() + 3
    );
    let ext4 = convert(&image, &model, &plan);

    let zeroes = vec![0; contents.len() - valid];
    let expected = [&contents[..valid], &zeroes].concat();
    assert!(debugfs(&ext4, "cat /wide.bin") == expected);
    assert!(debugfs(&ext4, "cat /note.txt") == b"kept in its record");
    let first = 4 * runs(&model, "wide.bin")[0].physical;
    let [start, copy, rest] = extents(&ext4, "/wide.bin").1[..] else {
        panic!("{:?}", extents(&ext4, "/wide.bin"))
    };
    let map = |logical, physical, len, unwritten| Mapped {
        logical,
        physical,
        len,
        unwritten,
    };
    // Six clusters hold the file, which ends in the first block of the last one.
    assert_eq!(start, map(0, first, 5, false));
    assert_eq!((copy.logical, copy.len, copy.unwritten), (5, 1, false));
    assert_eq!(rest, map(6, first + 6, 15, true));
    // What the file leaves of its clusters is the anchor's: the block that was copied, and
    // the three past its end.
    let anchor = joined(extents(&ext4, "/.fswitch/ntfs-anchor").1);
    for left in [first + 5..first + 6, first + 21..first + 24] {
        let holds =
            |held: &Mapped| held.physical <= left.start && left.end <= held.physical + held.len;
        assert!(anchor.iter().any(holds), "{anchor:?} lacks {left:?}");
    }
}

#[test]
fn inodes_go_on_in_the_next_group_and_names_in_the_next_block() {
    // Two groups, and forty names of 250 bytes, which is more than one block of a directory
    // holds: fifteen fit the root's first, next to its own four entries.
    let image = scratch("oracle-spill.img");
    format(&image, 256 << 20, CLUSTER, false);
    let names: Vec<_> = (10..50)
        .map(|number| format!("{number}{}", "n".repeat(248)))
        .collect();
    for name in &names {
        ntfscp(&image, name, None, b"");
    }
    ntfscp(&image, "pagefile.sys", None, b"");
    let mut volume = MemReader(fs::read(&image).unwrap());
    let model = open(&volume);
    // The page file, which is not carried over, takes all that is free but sixty runs of
    // three clusters. With no more in a row, an inode table is two blocks at most: 32 inodes
    // to a group, for the 54 that are needed.
    let free: Vec<_> = model.bitmap.as_ref().unwrap().free_extents().collect();
    let roomiest = free
        .iter()
        .max_by_key(|free| free.end - free.start)
        .unwrap();
    let mut paged = Vec::new();
    for free in &free {
        let gaps = if free == roomiest { 60 } else { 0 };
        let pairs = (0..gaps).map(|gap| (Some(free.start + 5 * gap + 3), 2));
        paged.extend(pairs);
        let start = free.start + 5 * gaps;
        paged.push((Some(start), free.end - start));
    }
    let size = paged.iter().map(|run| run.1).sum::<u64>() * CLUSTER as u64;
    remap(
        &mut volume,
        &model,
        ("pagefile.sys", 0x80),
        &paged,
        (size, size),
    );
    fs::write(&image, &volume.0).unwrap();

    let model = open(&volume);
    // No part of what is left need stay free.
    let options = PlanOptions {
        min_reserve_blocks: Some(0),
        ..PlanOptions::default()
    };
    let plan = planned(&model, &volume, &options).unwrap();
    assert_eq!(
        (plan.geometry.inodes_per_group, plan.inodes_used()),
        (32, 54)
    );
    let ext4 = convert(&image, &model, &plan);

    let groups = String::from_utf8(tool("dumpe2fs", &[ext4.to_str().unwrap()])).unwrap();
    let inodes = |line: &&str| line.contains(" free inodes, ");
    let inodes: Vec<_> = groups.lines().filter(inodes).collect();
    let inodes = inodes.iter().map(|line| line.split_once(", ").unwrap().1);
    let expected = [
        "0 free inodes, 3 directories",
        "10 free inodes, 0 directories, 10 unused inodes",
    ];
    assert_eq!(inodes.collect::<Vec<_>>(), expected);
    let root = String::from_utf8(debugfs(&ext4, "ls -p /")).unwrap();
    let listed = root.lines().filter_map(|entry| entry.split('/').nth(5));
    let expected = [".", "..", "lost+found", ".fswitch"].into_iter();
    let expected = expected.chain(names.iter().map(String::as_str));
    assert_eq!(listed.collect::<Vec<_>>(), expected.collect::<Vec<_>>());
    assert!(stat(&ext4, "/").contains("Size: 12288\n"));
}

#[test]
fn volume_past_16_tib_keeps_a_file_past_32_bits_of_block_number() {
    // Clusters of 16 blocks each, on 17 TiB that are all but empty.
    const WIDE: u64 = 16 * CLUSTER as u64;
    const SIZE: u64 = 17 << 40;
    let Some(place) = roomy(SIZE) else {
        eprintln!("skipped: no filesystem here holds a file of {SIZE} bytes");
        return;
    };
    let path = place.0.join("oracle-huge.img");
    format(&path, SIZE, WIDE as usize, false);
    ntfscp(&path, "high.bin", None, b"");
    let volume = FileReader::open(&path).unwrap();
    let model = open(&volume);
    let image = File::options().read(true).write(true).open(&path).unwrap();

    // The file is given three clusters a million blocks past block 2^32: in its record, and
    // in $Bitmap, which lies in one run and has their bits at the start of a byte.
    let contents = pattern(1, 2 * WIDE as usize + 1000);
    let high = (1u64 << 28) + 65_536;
    let free = |lcn| !model.bitmap.as_ref().unwrap().is_allocated(lcn);
    assert!((high..high + 3).all(free));
    let offset = high * WIDE;
    image.write_all_at(&contents, offset).unwrap();
    let file = named(&model, "high.bin");
    let at = record_offset(&model, file.record) as u64;
    let mut record = MemReader(vec![0; RECORD]);
    image.read_exact_at(&mut record.0, at).unwrap();
    let mut attributes = attributes(&record, 0);
    let size = contents.len() as u64;
    let mut data = non_resident(0x80, &[(Some(high), 3)], size, size);
    put(&mut data, 40, (3 * WIDE).to_le_bytes());
    *attributes.last_mut().unwrap() = data;
    let mut record = file_record(file.record, 0, &attributes);
    put(&mut record, 16, file.sequence.to_le_bytes());
    image.write_all_at(&record, at).unwrap();
    let bits = first_run(&model, 6, AttrType::DATA, "").start * WIDE + high / 8;
    image.write_all_at(&[0b111], bits).unwrap();

    let model = open(&volume);
    let plan = planned(&model, &volume, &PlanOptions::default()).unwrap();
    let total = plan.geometry.total_blocks;
    assert_eq!((total, plan.geometry.groups), (SIZE / 4096 - 1, 139_264));
    // A hundred MiB of NTFS's, most of them $LogFile, are not read back: that staging wrote
    // to none of them is taken from what the image was asked to write.
    let ext4 = commit(&path, stage(&path, &model, &plan), &model, &plan);

    let summary = tool("dumpe2fs", &["-h", ext4.to_str().unwrap()]);
    let summary = String::from_utf8(summary).unwrap();
    let blocks = format!("Block count:              {total}\n");
    assert!(summary.contains(&blocks), "{summary}");
    // The file is where it was, and reads as it did.
    let kept = Mapped {
        logical: 0,
        physical: 16 * high,
        len: 33,
        unwritten: false,
    };
    assert_eq!(extents(&ext4, "/high.bin").1, [kept]);
    assert!(debugfs(&ext4, "cat /high.bin") == contents);
}
