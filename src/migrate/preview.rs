//! The gate that a staged filesystem must pass before anything of NTFS's is overwritten.
//!
//! The volume is shown with its ext4 header on without being given it: as a device-mapper
//! target that takes the header from a file and everything else from the volume, or, for an
//! image file, as a copy. What judges that preview shares no code with what made it:
//! `e2fsck`, `blkid`, `wipefs`, `dumpe2fs`, and then the kernel's own ext4 for a block
//! device, or `debugfs` for an image. Each file must be the size that NTFS has it, lie in
//! the blocks that NTFS has it in wherever it was not copied, and read the same; each symlink
//! must lead where NTFS has it lead.

use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::fs::{self, DirBuilder, File as HostFile};
use std::hash::{BuildHasher, RandomState};
use std::io::{self, BufRead, BufReader, Read};
use std::ops::Range;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, FileExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::process::{self, Command, Output, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::ext4_plan::{
    BLOCK_SIZE, Body, Ext4Plan, FIRST_INO, Inode, Kind, ROOT_INO, Timestamp, UNDO_INO,
};
use crate::ntfs_core::{
    AttrType, Content, File, InterixKind, ReparseKind, Stream, VolumeModel, read_stream_range,
};
use crate::ntfs_ops::PathIndex;

use crate::migrate::device::directory;
use crate::migrate::progress::{Stage, Stages};
use crate::migrate::seal::IMMUTABLE_FL;
use crate::migrate::{BlockDevice, MigrateError, sys};

/// How much of a file is read at a time.
const CHUNK: usize = 1 << 20;
/// What a hole reads as.
static ZEROES: [u8; CHUNK] = [0; CHUNK];
/// `FIEMAP_EXTENT_UNWRITTEN`: allocated, but reading as zeroes.
const FIEMAP_UNWRITTEN: u32 = 0x800;
/// What `debugfs` prints ahead of the target of a symlink that its inode holds.
const FAST_LINK: &[u8] = b"Fast link dest: \"";
/// The most bytes of a target that an inode holds: all that there is of `i_block`.
const FAST_LINK_MAX: u64 = 60;

/// Adapter for `map_err` that says which tool could not be started.
pub(crate) fn unrunnable(tool: &'static str) -> impl FnOnce(io::Error) -> MigrateError {
    move |error| MigrateError::Tool {
        tool,
        problem: format!("cannot be run: {error}"),
    }
}

/// Runs `tool` and waits for it. Its messages are not translated, as some are parsed.
pub(crate) fn run(tool: &'static str, args: &[&OsStr]) -> Result<Output, MigrateError> {
    let run = Command::new(tool).args(args).env("LC_ALL", "C").output();
    run.map_err(unrunnable(tool))
}

/// Runs a tool that must succeed, and returns what it prints.
pub(crate) fn output(tool: &'static str, args: &[&OsStr]) -> Result<String, MigrateError> {
    let output = run(tool, args)?;
    if !output.status.success() {
        let problem = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(MigrateError::Tool { tool, problem });
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Makes a directory in `parent` for this run alone, named after `name`, and returns where
/// it is. One that is there already is never taken over, whoever made it and whatever is in
/// it: the next name is tried. Nobody else gets to look into it, or to put anything there.
fn scratch(parent: &Path, name: &str) -> io::Result<PathBuf> {
    let mut attempt = 0u32;
    loop {
        let dir = parent.join(format!("{name}-{}-{attempt}", process::id()));
        match DirBuilder::new().mode(0o700).create(&dir) {
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => attempt += 1,
            made => return made.map(|()| dir),
        }
    }
}

/// Blocks of a file from `logical` on, which lie from `physical` on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Mapped {
    logical: u64,
    physical: u64,
    len: u64,
    unwritten: bool,
}

impl Mapped {
    fn end(&self) -> u64 {
        self.logical + self.len
    }
}

/// The volume with its ext4 header on, for as long as this lives.
struct Preview {
    /// What the tools are pointed at.
    path: PathBuf,
    /// The commands that take it down again, last first.
    teardown: Vec<Vec<OsString>>,
    /// The files and directories to remove afterwards, last first.
    scratch: Vec<PathBuf>,
}

impl Drop for Preview {
    fn drop(&mut self) {
        // Whatever fails to go is left behind: there is no one to tell at this point, and
        // nothing of it is on the volume.
        for command in self.teardown.iter().rev() {
            let _ = Command::new(&command[0]).args(&command[1..]).output();
        }
        for path in self.scratch.iter().rev() {
            let _ = fs::remove_file(path).or_else(|_| fs::remove_dir(path));
        }
    }
}

/// What `debugfs` says of one inode.
#[derive(Debug, Default, PartialEq)]
struct Probe {
    ino: u32,
    size: u64,
    flags: u32,
    mapped: Vec<Mapped>,
    /// The target of a symlink that the inode holds itself, byte for byte.
    link: Option<Vec<u8>>,
}

/// Where NTFS has the symlink `file` lead, in the bytes that Linux has for it: the target of
/// a link of Windows, of WSL or of Interix. `None` for what is no link, or one to nowhere
/// that Linux could write.
///
/// This reads the target off the record of the file, and nothing off the plan: what the
/// planner made of it is what this is there to judge.
fn link_target(file: &File) -> Option<Vec<u8>> {
    let utf8 = |units: &[u16]| String::from_utf16(units).ok();
    match (
        file.reparse.as_ref().map(|reparse| &reparse.kind),
        &file.interix,
    ) {
        // Only a path from the link's own directory has its separators turned.
        (
            Some(ReparseKind::Symlink {
                target,
                relative: true,
            }),
            _,
        ) => Some(utf8(target.units())?.replace('\\', "/").into_bytes()),
        (Some(ReparseKind::Symlink { target, .. } | ReparseKind::Junction { target }), _) => {
            Some(utf8(target.units())?.into_bytes())
        }
        (Some(ReparseKind::WslSymlink { target }), _) => Some(target.to_vec()),
        (None, Some(InterixKind::Symlink { target })) => Some(utf8(target.units())?.into_bytes()),
        _ => None,
    }
}

/// A staged filesystem, and all that it is held against.
pub(crate) struct Gate<'a> {
    pub(crate) device: &'a dyn BlockDevice,
    /// Where the device is, for the tools that open it themselves.
    pub(crate) path: &'a Path,
    pub(crate) plan: &'a Ext4Plan<'a>,
    pub(crate) model: &'a VolumeModel,
    pub(crate) index: &'a PathIndex,
    /// The header that the commit would write, block for block.
    pub(crate) header: &'a [u8],
    /// Whether to compare the contents of every file, rather than of those that were copied
    /// and one in a hundred of the others.
    pub(crate) full: bool,
    /// Told how many of the files have been judged.
    pub(crate) stages: &'a Stages,
}

impl Gate<'_> {
    /// Passes the staged filesystem, or says what is wrong with it. Either way the volume
    /// is left as it was.
    pub(crate) fn verify(&self) -> Result<(), MigrateError> {
        let sources = self.sources().map_err(MigrateError::Verification)?;
        let sample = RandomState::new();
        if self.device.is_block_device() {
            let mut preview = self.mapped()?;
            self.tools(&preview.path)?;
            let root = self.mount(&mut preview)?;
            let walked = self.walk(&root, &sources, &sample);
            walked.map_err(MigrateError::Verification)
        } else {
            let mut preview = self.copied()?;
            self.tools(&preview.path)?;
            self.probe(&mut preview, &sources, &sample)
        }
    }

    fn position(&self, ino: u32) -> Result<usize, String> {
        let inodes = &self.plan.inodes;
        let found = inodes.binary_search_by_key(&ino, |inode| inode.ino);
        found.map_err(|_| format!("a directory names inode {ino}, which the plan has not"))
    }

    /// The entries of a planned directory but for its own two, each with where its inode is
    /// in the plan.
    fn entries(&self, directory: usize) -> Result<Vec<(&str, usize, Kind)>, String> {
        let Body::Directory { blocks, .. } = &self.plan.inodes[directory].body else {
            return Err(format!(
                "inode {} is no directory",
                self.plan.inodes[directory].ino
            ));
        };
        // `.` and `..` lead the first block.
        let entries = blocks.iter().flatten().skip(2);
        let entries =
            entries.map(|entry| Ok((&entry.name[..], self.position(entry.ino)?, entry.kind)));
        entries.collect()
    }

    /// Pairs every inode with the file that it carries over, in the order of the plan's
    /// inodes, by walking the planned tree along that of NTFS: each name in the one must be
    /// a name in the other. What the conversion adds has no file.
    fn sources(&self) -> Result<Vec<Option<&File>>, String> {
        let nodes = self.index.nodes();
        let mut sources = vec![None; self.plan.inodes.len()];
        let file = |node: usize| nodes[node].file.map(|file| &self.model.files[file]);
        let root = self.position(ROOT_INO)?;
        sources[root] = file(0);
        let mut pending = vec![(root, 0)];
        while let Some((directory, node)) = pending.pop() {
            let named = |&child: &usize| {
                let (file, link) = (file(child)?, nodes[child].link?);
                Some((file.names[link].name.to_path_component().ok()?, child))
            };
            let names: HashMap<_, _> = self.index.children(node).iter().filter_map(named).collect();
            for (name, at, kind) in self.entries(directory)? {
                // The conversion's own: `lost+found`, and `.fswitch` with what is in it.
                if (FIRST_INO..=UNDO_INO).contains(&self.plan.inodes[at].ino) {
                    continue;
                }
                let child = *names.get(name).ok_or_else(|| {
                    format!("{name:?} is a name in ext4, but none in its directory on NTFS")
                })?;
                let source = file(child);
                let other = sources[at]
                    .zip(source)
                    .is_some_and(|(one, other)| !std::ptr::eq(one, other));
                if other {
                    return Err(format!("{name:?} leads to an inode that is another file's"));
                }
                sources[at] = source;
                if kind == Kind::Directory {
                    pending.push((at, child));
                }
            }
        }
        Ok(sources)
    }

    /// Copies the image to a file in a directory of its own next to it, and gives the copy
    /// the header and the wiped backup boot sector. Holes stay holes, and blocks are shared
    /// where the filesystem that holds the image can share them.
    fn copied(&self) -> Result<Preview, MigrateError> {
        let name = self.path.file_name().unwrap_or_default();
        let name = format!("{}.fswitch-preview", name.to_string_lossy());
        let dir = scratch(directory(self.path), &name)?;
        // Only what this has made itself is ever removed again.
        let path = dir.join("image");
        let preview = Preview {
            scratch: vec![dir, path.clone()],
            path,
            teardown: Vec::new(),
        };
        let args = ["--sparse=always", "--reflink=auto"].map(OsStr::new);
        output(
            "cp",
            &[args[0], args[1], self.path.as_ref(), preview.path.as_ref()],
        )?;
        let geometry = &self.plan.geometry;
        let copy = HostFile::options().write(true).open(&preview.path)?;
        copy.write_all_at(self.header, 0)?;
        let sector = vec![0; geometry.sector_size as usize];
        copy.write_all_at(&sector, geometry.backup_vbr_offset)?;
        copy.sync_data()?;
        Ok(preview)
    }

    /// Maps the volume read-only with the header and the wiped backup boot sector, both
    /// from a file, in place of its own.
    ///
    /// The volume is reached through a read-only loop device rather than by itself: the
    /// device-mapper claims what it maps, and the volume stays claimed by the conversion.
    fn mapped(&self) -> Result<Preview, MigrateError> {
        let dir = scratch(Path::new("/run"), "fswitch-preview")?;
        let name = dir.file_name().unwrap_or_default().to_owned();
        let mut preview = Preview {
            path: Path::new("/dev/mapper").join(&name),
            teardown: Vec::new(),
            scratch: vec![dir.clone()],
        };
        let command = |args: &[&OsStr]| args.iter().map(|&arg| arg.to_owned()).collect();

        // The header, and a block of the zeroes that the backup boot sector becomes.
        let (staged, table) = (dir.join("header"), dir.join("table"));
        preview.scratch.extend([staged.clone(), table.clone()]);
        fs::write(&staged, [self.header, &[0; BLOCK_SIZE as usize]].concat())?;
        let sector = output("blockdev", &["--getss".as_ref(), self.path.as_ref()])?;
        let mut attach = |file: &Path, sized: &[&OsStr]| {
            let fixed = ["--find", "--show", "--read-only"].map(OsStr::new);
            let attached = output("losetup", &[&fixed[..], sized, &[file.as_ref()]].concat())?;
            let attached = attached.trim().to_string();
            preview.teardown.push(command(&[
                "losetup".as_ref(),
                "--detach".as_ref(),
                attached.as_ref(),
            ]));
            Ok::<_, MigrateError>(attached)
        };
        let header = attach(&staged, &["--sector-size".as_ref(), sector.trim().as_ref()])?;
        let volume = attach(self.path, &[])?;

        // Counted in units of 512 bytes, whatever the size of a sector.
        let geometry = &self.plan.geometry;
        let head = self.header.len() as u64 / 512;
        let (wiped, sectors) = (
            geometry.backup_vbr_offset / 512,
            u64::from(geometry.sector_size) / 512,
        );
        let (rest, end) = (wiped + sectors, self.device.len() / 512);
        let mut lines = format!(
            "0 {head} linear {header} 0\n\
             {head} {} linear {volume} {head}\n\
             {wiped} {sectors} linear {header} {head}\n",
            wiped - head
        );
        if rest < end {
            lines += &format!("{rest} {} linear {volume} {rest}\n", end - rest);
        }
        fs::write(&table, lines)?;
        let create = [
            "create".as_ref(),
            name.as_ref(),
            "--readonly".as_ref(),
            table.as_ref(),
        ];
        output("dmsetup", &create)?;
        let remove = ["dmsetup", "remove", "--retry"].map(OsStr::new);
        preview
            .teardown
            .push(command(&[&remove[..], &[&name]].concat()));
        output("blockdev", &["--setro".as_ref(), preview.path.as_ref()])?;
        Ok(preview)
    }

    /// Has the kernel mount the preview, read-only and without a look at any journal, and
    /// returns where.
    fn mount(&self, preview: &mut Preview) -> Result<PathBuf, MigrateError> {
        let root = preview.scratch[0].join("root");
        fs::create_dir(&root)?;
        preview.scratch.push(root.clone());
        let options = ["-t", "ext4", "-o", "ro,noload"].map(OsStr::new);
        output(
            "mount",
            &[&options[..], &[preview.path.as_ref(), root.as_ref()]].concat(),
        )?;
        let unmount = ["umount".into(), root.clone().into_os_string()];
        preview.teardown.push(unmount.to_vec());
        Ok(root)
    }

    /// Has the tools that know nothing of NTFS judge the preview: it must be sound, be ext4
    /// and nothing else, and have no block free that NTFS has allocated.
    fn tools(&self, preview: &Path) -> Result<(), MigrateError> {
        let failed = |why: String| Err(MigrateError::Verification(why));
        let preview: &OsStr = preview.as_ref();
        let check = run("e2fsck", &["-fn".as_ref(), preview])?;
        if check.status.code() != Some(0) {
            let report = String::from_utf8_lossy(&check.stdout);
            return failed(format!("e2fsck finds fault with it:\n{}", report.trim()));
        }
        // Neither says anything of a volume that has two signatures to tell apart, and
        // neither is taken at its word if it fails.
        let probe = ["-p", "-o", "value", "-s", "TYPE"].map(OsStr::new);
        let probed = run("blkid", &[&probe[..], &[preview]].concat())?;
        let list = ["--no-act", "--noheadings", "--output", "TYPE"].map(OsStr::new);
        let listed = run("wipefs", &[&list[..], &[preview]].concat())?;
        for (tool, found) in [("blkid", probed), ("wipefs", listed)] {
            let kind = String::from_utf8_lossy(&found.stdout);
            if !found.status.success() || kind.trim() != "ext4" {
                let said = String::from_utf8_lossy(&found.stderr);
                let (kind, status) = (kind.trim(), found.status);
                let found = format!("{tool} finds {kind:?} in place of ext4 ({status}) {said}");
                return failed(found.trim_end().into());
            }
        }

        // Invariant P, as dumpe2fs sees it.
        let groups = output("dumpe2fs", &[preview])?;
        let free = groups
            .lines()
            .filter_map(|line| line.strip_prefix("  Free blocks: "));
        let free = free.flat_map(|ranges| ranges.split(", "));
        let taken = &self.plan.ntfs_allocated;
        let mut blocks = 0;
        for range in free.filter(|range| !range.is_empty()) {
            let (start, end) = range.split_once('-').unwrap_or((range, range));
            let (Ok(start), Ok(end)) = (start.parse::<u64>(), end.parse::<u64>()) else {
                return failed(format!("dumpe2fs lists {range:?} as free"));
            };
            let next = taken.partition_point(|taken| taken.end <= start);
            if taken.get(next).is_some_and(|taken| taken.start <= end) {
                return failed(format!("ext4 has blocks {range} free, which are NTFS's"));
            }
            blocks += end - start + 1;
        }
        let expected = self.plan.budget.bytes_free_after_staging / BLOCK_SIZE;
        if blocks != expected {
            return failed(format!(
                "ext4 has {blocks} blocks free, and was planned with {expected}"
            ));
        }
        Ok(())
    }

    /// Has `debugfs` say of every file that was carried over how long it is, whether it is
    /// immutable and where its blocks are, and judges each by that, reading its contents
    /// from the blocks that `debugfs` names. Of every symlink it says how long the target
    /// is, and either what it is or which block holds it.
    fn probe(
        &self,
        preview: &mut Preview,
        sources: &[Option<&File>],
        sample: &RandomState,
    ) -> Result<(), MigrateError> {
        let carried = |(inode, source): &(&Inode, &Option<&File>)| {
            inode.kind == Kind::Symlink || inode.kind == Kind::Regular && source.is_some()
        };
        let carried: Vec<_> = self
            .plan
            .inodes
            .iter()
            .zip(sources)
            .filter(carried)
            .collect();
        let requests = carried
            .iter()
            .map(|(inode, _)| format!("stat <{0}>\nex <{0}>\n", inode.ino));
        let script = preview.scratch[0].join("debugfs");
        preview.scratch.push(script.clone());
        fs::write(&script, requests.collect::<String>())?;
        let image = HostFile::open(&preview.path)?;

        let mut debugfs = Command::new("debugfs");
        let debugfs = debugfs.arg("-f").arg(&script).arg(&preview.path);
        let debugfs = debugfs.env("LC_ALL", "C").stdout(Stdio::piped());
        let debugfs = debugfs.stderr(Stdio::null()).spawn();
        let mut debugfs = debugfs.map_err(unrunnable("debugfs"))?;
        let printed = BufReader::new(debugfs.stdout.take().expect("stdout is piped"));

        let all = carried.len() as u64;
        let mut carried = carried.into_iter();
        let judged = answers(printed, |probe| {
            let done = all - carried.len() as u64;
            if done.is_multiple_of(256) {
                self.stages.at(Stage::Verifying, done, all);
            }
            let asked = carried.next().filter(|(inode, _)| inode.ino == probe.ino);
            let (inode, source) = asked.ok_or("debugfs answers out of turn")?;
            let stream = source.and_then(|file| file.stream(AttrType::DATA, ""));
            let contents = || mapped_hash(&image, probe.size, &probe.mapped);
            let judged = if inode.kind == Kind::Symlink {
                let target = || match &probe.link {
                    Some(target) => Ok(target.clone()),
                    None => mapped_target(&image, probe.size, &probe.mapped),
                };
                led(*source, probe.size, target)
            } else if probe.flags & IMMUTABLE_FL == 0 {
                Err("is not immutable".into())
            } else {
                self.judge(inode, stream, probe.size, &probe.mapped, contents, sample)
            };
            judged.map_err(|why| format!("inode {} {why}", inode.ino))
        });
        // Whatever debugfs still had to say is of no interest once a file has failed.
        let _ = debugfs.kill();
        let _ = debugfs.wait();
        let judged = judged.and_then(|()| match carried.count() {
            0 => Ok(()),
            left => Err(format!("debugfs says nothing of {left} files")),
        });
        judged.map_err(MigrateError::Verification)
    }

    /// Walks the tree that the kernel mounted at `root`: it must hold what was planned and
    /// nothing else, each entry of the type, size and number of links that it was planned
    /// with and dated as NTFS dates it, each file must pass [`judge`](Self::judge) by what
    /// the kernel reports and reads of it, and each symlink must lead, as the kernel reads
    /// it, where NTFS has it lead.
    fn walk(
        &self,
        root: &Path,
        sources: &[Option<&File>],
        sample: &RandomState,
    ) -> Result<(), String> {
        let mut pending = vec![(self.position(ROOT_INO)?, root.to_owned())];
        self.entry(&pending[0].1, pending[0].0, sources, sample)?;
        // How far along this is goes by the names that were held against the plan, of which
        // a file with more links than one has as many.
        let names = |inode: &Inode| match &inode.body {
            Body::Directory { blocks, .. } => blocks.iter().flatten().skip(2).count() as u64,
            _ => 0,
        };
        let (mut walked, all) = (0u64, self.plan.inodes.iter().map(names).sum::<u64>());
        while let Some((directory, path)) = pending.pop() {
            let mut expected: HashMap<_, _> = self
                .entries(directory)?
                .into_iter()
                .map(|(name, at, kind)| (OsString::from(name), (at, kind)))
                .collect();
            let listing =
                fs::read_dir(&path).map_err(|error| format!("{}: {error}", path.display()))?;
            for found in listing {
                let found = found
                    .map_err(|error| format!("{}: {error}", path.display()))?
                    .path();
                let name = found.file_name().unwrap_or_default();
                let Some((at, kind)) = expected.remove(name) else {
                    return Err(format!("{} was not planned", found.display()));
                };
                self.entry(&found, at, sources, sample)?;
                walked += 1;
                if walked.is_multiple_of(256) {
                    self.stages.at(Stage::Verifying, walked, all);
                }
                if kind == Kind::Directory {
                    pending.push((at, found));
                }
            }
            if let Some(missing) = expected.keys().next() {
                return Err(format!("{} lacks {missing:?}", path.display()));
            }
        }
        Ok(())
    }

    /// Holds one entry of the mounted tree against the inode that it was planned as.
    fn entry(
        &self,
        path: &Path,
        at: usize,
        sources: &[Option<&File>],
        sample: &RandomState,
    ) -> Result<(), String> {
        let (inode, source) = (&self.plan.inodes[at], sources[at]);
        let wrong = |what: &str| format!("{} has another {what} than planned", path.display());
        let failed = |error: io::Error| format!("{}: {error}", path.display());
        let metadata = fs::symlink_metadata(path).map_err(failed)?;
        let kind = metadata.file_type();
        let same_kind = match inode.kind {
            Kind::Regular => kind.is_file(),
            Kind::Directory => kind.is_dir(),
            Kind::Symlink => kind.is_symlink(),
            Kind::BadBlocks => false,
        };
        if !same_kind || metadata.ino() != u64::from(inode.ino) {
            return Err(wrong("inode or type"));
        }
        if metadata.nlink() != u64::from(inode.links) {
            return Err(wrong("number of links"));
        }
        // The times of what was carried over are NTFS's, not what the planner made of them.
        let stamp = Timestamp::from_filetime;
        let times = source.and_then(|file| file.standard_info).map_or(
            [
                inode.times.accessed,
                inode.times.modified,
                inode.times.changed,
                inode.times.created,
            ],
            |info| {
                [
                    stamp(info.accessed),
                    stamp(info.modified),
                    stamp(info.mft_modified),
                    stamp(info.created),
                ]
            },
        );
        let born = metadata.created().map_err(failed)?;
        let born = match born.duration_since(UNIX_EPOCH) {
            Ok(since) => (since.as_secs().cast_signed(), since.subsec_nanos()),
            Err(_) => {
                let before = UNIX_EPOCH.duration_since(born).unwrap_or_default();
                let whole = before.subsec_nanos() == 0;
                let seconds = -before.as_secs().cast_signed() - i64::from(!whole);
                (
                    seconds,
                    if whole {
                        0
                    } else {
                        1_000_000_000 - before.subsec_nanos()
                    },
                )
            }
        };
        let found = [
            (metadata.atime(), metadata.atime_nsec() as u32),
            (metadata.mtime(), metadata.mtime_nsec() as u32),
            (metadata.ctime(), metadata.ctime_nsec() as u32),
            born,
        ];
        // An inode tells no time before 1901 or past 2446, and has the nearest that it can.
        let told = |time: Timestamp| {
            (
                time.secs
                    .clamp(i64::from(i32::MIN), (1 << 34) - (1 << 31) - 1),
                time.nanos,
            )
        };
        if times.map(told) != found {
            return Err(wrong("set of times"));
        }
        if inode.kind == Kind::Symlink {
            let target = || Ok(fs::read_link(path)?.into_os_string().as_bytes().to_vec());
            let led = led(source, metadata.len(), target);
            led.map_err(|why| format!("{} {why}", path.display()))?;
        }
        if inode.kind != Kind::Regular || source.is_none() {
            return if metadata.len() == inode.size {
                Ok(())
            } else {
                Err(wrong("size"))
            };
        }

        let stream = source.and_then(|file| file.stream(AttrType::DATA, ""));
        let file = HostFile::open(path).map_err(failed)?;
        // What keeps the blocks that the file shares with NTFS as they are is the kernel
        // refusing every change to it.
        if sys::inode_flags(&file).map_err(failed)? & IMMUTABLE_FL == 0 {
            return Err(format!("{} is not immutable", path.display()));
        }
        let mut mapped = Vec::new();
        for extent in sys::fiemap(&file).map_err(failed)? {
            let blocks =
                [extent.logical, extent.physical, extent.length].map(|bytes| bytes / BLOCK_SIZE);
            let whole = [extent.logical, extent.physical, extent.length]
                .iter()
                .all(|bytes| bytes % BLOCK_SIZE == 0);
            if !whole || extent.flags & !FIEMAP_UNWRITTEN != 0 {
                return Err(format!(
                    "{} has an extent that the kernel reports as {extent:?}",
                    path.display()
                ));
            }
            mapped.push(Mapped {
                logical: blocks[0],
                physical: blocks[1],
                len: blocks[2],
                unwritten: extent.flags & FIEMAP_UNWRITTEN != 0,
            });
        }
        let contents = || {
            let mut hasher = blake3::Hasher::new();
            let mut buf = vec![0; CHUNK.min(metadata.len() as usize)];
            let mut file = &file;
            loop {
                match file.read(&mut buf)? {
                    0 => return Ok(hasher.finalize()),
                    read => hasher.update(&buf[..read]),
                };
            }
        };
        let judged = self.judge(inode, stream, metadata.len(), &mapped, contents, sample);
        judged.map_err(|why| format!("{} {why}", path.display()))
    }

    /// Holds what ext4 has of one regular file against what NTFS has of it: how long it is,
    /// where its blocks lie and, for a file that was copied in part or cut short, and for
    /// one in a hundred of the others unless all are asked for, what it reads as.
    fn judge(
        &self,
        inode: &Inode,
        stream: Option<&Stream>,
        size: u64,
        mapped: &[Mapped],
        contents: impl FnOnce() -> io::Result<blake3::Hash>,
        sample: &RandomState,
    ) -> Result<(), String> {
        let expected = stream.map_or(0, Stream::size);
        if size != expected {
            return Err(format!("is {size} bytes long, and {expected} on NTFS"));
        }
        let moved = self.placed(stream, mapped)?;
        if !(moved || self.full || sample.hash_one(inode.ino).is_multiple_of(100)) {
            return Ok(());
        }
        let mut hasher = blake3::Hasher::new();
        let mut buf = vec![0; CHUNK.min(size as usize)];
        let mut offset = 0;
        while let Some(stream) = stream.filter(|_| offset < size) {
            let chunk = &mut buf[..(size - offset).min(CHUNK as u64) as usize];
            let read = read_stream_range(self.device, &self.model.boot, stream, offset, chunk);
            read.map_err(|error| format!("does not read on NTFS: {error}"))?;
            hasher.update(chunk);
            offset += chunk.len() as u64;
        }
        match contents() {
            Ok(hash) if hash == hasher.finalize() => Ok(()),
            Ok(_) => Err("reads differently than on NTFS".into()),
            Err(error) => Err(format!("does not read: {error}")),
        }
    }

    /// Checks where ext4 maps the blocks of a file against the runs that NTFS has for it,
    /// however either of them cuts its extents, and returns whether any block of it holds a
    /// copy, or zeroes that NTFS only reads there.
    ///
    /// A block lies where NTFS has it, or in what NTFS has free. In place, it holds data
    /// only if all of it is valid data, and is unwritten only if none of it is. A block that
    /// NTFS has, ext4 has too, unless it holds no data and lies where the header goes; and
    /// ext4 has none that NTFS has not.
    fn placed(&self, stream: Option<&Stream>, mapped: &[Mapped]) -> Result<bool, String> {
        let geometry = &self.plan.geometry;
        let header = geometry.header_blocks();
        let taken = &self.plan.ntfs_allocated;
        let free = |blocks: Range<u64>| {
            let next = taken.partition_point(|taken| taken.end <= blocks.start);
            let within = header <= blocks.start && blocks.end <= geometry.total_blocks;
            within
                && taken
                    .get(next)
                    .is_none_or(|taken| blocks.end <= taken.start)
        };
        let size = stream.map_or(0, Stream::size);
        let blocks = size.div_ceil(BLOCK_SIZE);
        let Some(Content::NonResident(data)) = stream.map(|stream| &stream.content) else {
            // What NTFS keeps in the record has no blocks to stay in: all of it is a copy.
            let mut end = 0;
            for extent in mapped {
                let blocks = extent.physical..extent.physical + extent.len;
                if extent.unwritten || extent.logical != end || !free(blocks) {
                    return Err(format!("has a copy of its contents in {extent:?}"));
                }
                end = extent.end();
            }
            let whole = end == blocks;
            return whole
                .then_some(true)
                .ok_or(format!("maps {end} of its {blocks} blocks"));
        };
        // The runs of NTFS in blocks, as far as the file goes.
        let ratio = u64::from(self.model.boot.cluster_size) / BLOCK_SIZE;
        let run = |run: &crate::ntfs_core::Run| {
            let logical = run.vcn.saturating_mul(ratio).min(blocks);
            let end = run.vcn.saturating_add(run.clusters);
            Some(Mapped {
                logical,
                physical: run.lcn?.saturating_mul(ratio),
                len: end.saturating_mul(ratio).min(blocks) - logical,
                unwritten: false,
            })
        };
        let runs = data.runs.iter().filter_map(run);
        let runs: Vec<_> = runs.filter(|run| run.len != 0).collect();
        // Where the valid data ends: the blocks that hold nothing else, and the first that
        // holds none.
        let valid = data.initialized_size.min(size);
        let whole = if valid == size {
            blocks
        } else {
            valid / BLOCK_SIZE
        };
        let tail = valid.div_ceil(BLOCK_SIZE);
        let at = |block: u64| {
            let next = runs.partition_point(|run| run.end() <= block);
            runs.get(next).filter(|run| run.logical <= block)
        };
        // Blocks that ext4 does not map are no loss where NTFS maps none, or where they
        // hold no data and would have to lie under the header.
        let left_out = |from: u64, to: u64| {
            let lost = |run: &&Mapped| {
                let (start, end) = (run.logical.max(from), run.end().min(to));
                // A run that has no block here ends before it starts.
                if start >= end {
                    return false;
                }
                start < tail || run.physical + (end - run.logical) > header
            };
            let lost = runs.iter().find(lost);
            lost.map_or(Ok(()), |_| {
                Err(format!("maps none of its blocks {from} to {to}"))
            })
        };

        let mut moved = valid < size;
        let mut end = 0;
        for extent in mapped {
            if extent.logical < end || extent.end() > blocks {
                return Err(format!("maps {extent:?} out of turn or past its end"));
            }
            left_out(end, extent.logical)?;
            let mut block = extent.logical;
            while block < extent.end() {
                // The part of the extent that lies within one run, or within none.
                let run = at(block);
                let to = run.map_or(extent.end(), |run| run.end().min(extent.end()));
                let physical = extent.physical + (block - extent.logical);
                let in_place = |run: &Mapped| physical == run.physical + (block - run.logical);
                let fine = match (extent.unwritten, run.is_some_and(in_place)) {
                    (true, in_place) => in_place && block >= tail,
                    (false, true) => to <= whole,
                    (false, false) => {
                        moved = true;
                        run.is_some() && free(physical..physical + (to - block))
                    }
                };
                if !fine {
                    let blocks = format!("blocks {block} to {to}");
                    return Err(format!("has its {blocks} where they must not be"));
                }
                block = to;
            }
            end = extent.end();
        }
        left_out(end, blocks)?;
        Ok(moved)
    }
}

/// Holds what ext4 has of one symlink against what NTFS has of it: the target is `size`
/// bytes long by its inode, and `target` reads it. It must be the target that the record of
/// `source` has, byte for byte, which says nothing of what the plan made of that.
fn led(
    source: Option<&File>,
    size: u64,
    target: impl FnOnce() -> io::Result<Vec<u8>>,
) -> Result<(), String> {
    let expected = source.and_then(link_target);
    let expected = expected.ok_or("is a symlink, and nothing on NTFS that leads anywhere")?;
    if size != expected.len() as u64 {
        let expected = expected.len();
        return Err(format!(
            "has a target of {size} bytes, and of {expected} on NTFS"
        ));
    }
    let found = target().map_err(|error| format!("does not say where it leads: {error}"))?;
    if found != expected {
        let (found, expected) = (found.escape_ascii(), expected.escape_ascii());
        return Err(format!(
            "leads to \"{found}\", and to \"{expected}\" on NTFS"
        ));
    }
    Ok(())
}

/// Reads the target of a symlink that is too long for its inode from the one block of
/// `image` that `mapped` must have for it, which holds the target from its start.
fn mapped_target(image: &HostFile, size: u64, mapped: &[Mapped]) -> io::Result<Vec<u8>> {
    let invalid = |what: String| io::Error::new(io::ErrorKind::InvalidData, what);
    let [block] = mapped else {
        return Err(invalid(format!("it maps {} extents", mapped.len())));
    };
    let one = (block.logical, block.len, block.unwritten) == (0, 1, false);
    if !one || size >= BLOCK_SIZE {
        return Err(invalid(format!("it is {size} bytes in {block:?}")));
    }
    let mut target = vec![0; size as usize];
    image.read_exact_at(&mut target, block.physical * BLOCK_SIZE)?;
    Ok(target)
}

/// Reads what `debugfs` prints for a `stat` and an `ex` of one inode after another, and
/// hands what it says of each inode to `each`.
///
/// Each request is echoed before it is answered: `stat` with a line that has the flags and
/// one that has the size, among others, and `ex` with a table of one row for each extent.
/// Of a symlink that the inode holds, `stat` prints the target between quotes. Nothing in a
/// target is escaped, so it is taken by its length, which the size is: a quote in it does
/// not end it, and the end of a line in it does not end the line.
fn answers(
    printed: impl BufRead,
    mut each: impl FnMut(Probe) -> Result<(), String>,
) -> Result<(), String> {
    let unheard = |error: io::Error| format!("debugfs cannot be heard: {error}");
    let (mut probe, mut table) = (None::<Probe>, false);
    let mut lines = printed.split(b'\n');
    while let Some(line) = lines.next() {
        let line = line.map_err(unheard)?;
        let fast = probe
            .as_mut()
            .filter(|_| !table)
            .zip(line.strip_prefix(FAST_LINK));
        if let Some((probe, start)) = fast {
            // The target, the quote behind it, and nothing else. A size that an inode
            // cannot hold a target of is not one to go looking for the end of.
            let len = Some(probe.size).filter(|&size| size <= FAST_LINK_MAX);
            let len = len.map_or(0, |size| size as usize + 1);
            let mut target = start.to_vec();
            while target.len() < len {
                let Some(next) = lines.next() else { break };
                target.push(b'\n');
                target.extend(next.map_err(unheard)?);
            }
            let whole = target.len() == len && target.pop() == Some(b'"');
            probe.link = whole.then_some(target);
            continue;
        }
        let line = String::from_utf8_lossy(&line);
        let field = |name: &str| line.split_once(name)?.1.split_whitespace().next();
        if let Some(request) = line.strip_prefix("debugfs: ") {
            table = request.starts_with("ex ");
            let ino = request.strip_prefix("stat <");
            let ino = ino.and_then(|ino| ino.trim_end_matches('>').parse().ok());
            if let Some(ino) = ino {
                let next = Probe {
                    ino,
                    ..Probe::default()
                };
                probe.replace(next).map_or(Ok(()), &mut each)?;
            }
        } else if let Some(probe) = probe.as_mut() {
            if table {
                let numbers = line.split(|c: char| !c.is_ascii_digit());
                let numbers: Vec<u64> = numbers.filter_map(|number| number.parse().ok()).collect();
                // A row of a leaf: level and depth, entry and entries, then two ranges of
                // blocks and how long they are. A node above the leaves has no second range.
                if let [_, _, _, _, logical, _, physical, _, len] = numbers[..] {
                    probe.mapped.push(Mapped {
                        logical,
                        physical,
                        len,
                        unwritten: line.trim_end().ends_with("Uninit"),
                    });
                }
            } else if line.starts_with("Inode: ") {
                let flags = field("Flags: 0x").map(|flags| u32::from_str_radix(flags, 16));
                probe.flags = flags.and_then(Result::ok).unwrap_or(0);
            } else if line.starts_with("User: ") {
                // A size that cannot be read is no size that any file has.
                let size = field("Size: ").and_then(|size| size.parse().ok());
                probe.size = size.unwrap_or(u64::MAX);
            }
        }
    }
    probe.map_or(Ok(()), each)
}

/// Hashes the first `size` bytes of a file whose blocks `mapped` are read from `image`:
/// zeroes wherever it maps nothing, or what was never written.
fn mapped_hash(image: &HostFile, size: u64, mapped: &[Mapped]) -> io::Result<blake3::Hash> {
    let mut hasher = blake3::Hasher::new();
    let zeroes = |hasher: &mut blake3::Hasher, mut len: u64| {
        while len != 0 {
            let chunk = len.min(CHUNK as u64);
            hasher.update(&ZEROES[..chunk as usize]);
            len -= chunk;
        }
    };
    let mut buf = vec![0; CHUNK.min(size as usize)];
    let mut hashed = 0;
    for extent in mapped {
        let start = (extent.logical * BLOCK_SIZE).min(size);
        let end = (extent.end() * BLOCK_SIZE).min(size);
        zeroes(&mut hasher, start.saturating_sub(hashed));
        if extent.unwritten {
            zeroes(&mut hasher, end - start);
        }
        let mut at = if extent.unwritten { end } else { start };
        while at < end {
            let chunk = &mut buf[..(end - at).min(CHUNK as u64) as usize];
            image.read_exact_at(chunk, extent.physical * BLOCK_SIZE + (at - start))?;
            hasher.update(chunk);
            at += chunk.len() as u64;
        }
        hashed = end;
    }
    zeroes(&mut hasher, size.saturating_sub(hashed));
    Ok(hasher.finalize())
}

/// The clock, for what needs a time that no plan may read.
pub(crate) fn now() -> u64 {
    let since = SystemTime::now().duration_since(UNIX_EPOCH);
    since.map_or(0, |since| since.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ntfs_core::{NtfsName, ReparsePoint, WslMetadata};

    /// What `debugfs` prints for a `stat` and an `ex` of the symlink `ino`, whose inode says
    /// that its target is `size` bytes long, with `rest` for the rest of what `stat` says.
    fn printed(ino: u32, size: u64, rest: &[u8]) -> Vec<u8> {
        let head = format!(
            "debugfs: stat <{ino}>\n\
             Inode: {ino}   Type: symlink    Mode:  0777   Flags: 0x0\n\
             Generation: 0    Version: 0x00000000:00000000\n\
             User:     0   Group:     0   Project:     0   Size: {size}\n\
             Links: 1   Blockcount: 0\n"
        );
        [
            head.as_bytes(),
            rest,
            format!("debugfs: ex <{ino}>\n").as_bytes(),
        ]
        .concat()
    }

    fn probes(printed: &[u8]) -> Vec<Probe> {
        let mut probes = Vec::new();
        answers(printed, |probe| {
            probes.push(probe);
            Ok(())
        })
        .unwrap();
        probes
    }

    #[test]
    fn fast_link_is_taken_by_its_length_whatever_it_holds() {
        let fast = |target: &[u8]| [FAST_LINK, target, b"\"\n"].concat();
        // Quotes, the ends of lines, and what reads as the next request and its answer.
        let forged = b"a\"\ndebugfs: stat <99>\nInode: 99   Flags: 0x10\n\"";
        let targets: [&[u8]; 4] = [b"plain.txt", b"a \"b\" 'c'", forged, &[0xFF, b'\n', 0xFE]];
        let mut all = Vec::new();
        for (ino, target) in (20..).zip(targets) {
            all.extend(printed(ino, target.len() as u64, &fast(target)));
        }
        let found = probes(&all);
        assert_eq!(found.len(), targets.len());
        for ((ino, target), found) in (20..).zip(targets).zip(found) {
            let expected = Probe {
                ino,
                size: target.len() as u64,
                link: Some(target.to_vec()),
                ..Probe::default()
            };
            assert_eq!(found, expected);
        }

        // A target that is not as long as the inode says, either way, is no target; nor is
        // one that an inode has no room for, or one without the quote behind it.
        let link = |size, rest: &[u8]| probes(&printed(20, size, rest)).swap_remove(0).link;
        assert_eq!(link(5, &fast(b"plain")), Some(b"plain".to_vec()));
        assert_eq!(link(4, &fast(b"plain")), None);
        assert_eq!(link(6, &fast(b"plain")), None);
        assert_eq!(link(5, b"Fast link dest: \"plain\n"), None);
        assert_eq!(link(61, &fast(&[b'a'; 61])), None);
        assert_eq!(link(60, &fast(&[b'a'; 60])), Some(vec![b'a'; 60]));
        assert_eq!(link(5, b""), None);

        // One that takes a block has the block named instead.
        let table = "Level Entries       Logical      Physical Length Flags\n \
                     0/ 0   1/  1     0 -     0  1234 -  1234      1 \n";
        let slow = [
            &printed(21, 104, b"EXTENTS:\n(0):1234\n")[..],
            table.as_bytes(),
        ]
        .concat();
        let mapped = Mapped {
            logical: 0,
            physical: 1234,
            len: 1,
            unwritten: false,
        };
        let expected = Probe {
            ino: 21,
            size: 104,
            mapped: vec![mapped],
            ..Probe::default()
        };
        assert_eq!(probes(&slow), [expected]);
    }

    fn file(reparse: Option<ReparseKind>, interix: Option<InterixKind>) -> File {
        File {
            record: 64,
            sequence: 1,
            hard_links: 1,
            is_directory: false,
            standard_info: None,
            names: Vec::new(),
            streams: Vec::new(),
            reparse: reparse.map(|kind| ReparsePoint { tag: 0, kind }),
            interix,
            wsl: WslMetadata::default(),
        }
    }

    /// `text` as NTFS holds a target, which there is no coming by but by reading one.
    fn name(text: &str) -> NtfsName {
        let units: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let contents = [&b"IntxLNK\x01"[..], &units].concat();
        match InterixKind::parse(&contents) {
            Some(InterixKind::Symlink { target }) => target,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn link_leads_where_its_record_says_and_nowhere_else() {
        let target = name("..\\a b\\c");
        let relative = true;
        let windows = |relative| ReparseKind::Symlink {
            target: target.clone(),
            relative,
        };
        let led_to =
            |file: &File| link_target(file).map(|target| target.escape_ascii().to_string());
        // Only a path from the link's own directory has its separators turned. Interix has
        // none to turn: a backslash there is a character of a name.
        let turned = Some("../a b/c".to_string());
        let kept = Some("..\\\\a b\\\\c".to_string());
        assert_eq!(led_to(&file(Some(windows(relative)), None)), turned);
        assert_eq!(led_to(&file(Some(windows(!relative)), None)), kept);
        let junction = ReparseKind::Junction {
            target: target.clone(),
        };
        assert_eq!(led_to(&file(Some(junction), None)), kept);
        let wsl = ReparseKind::WslSymlink {
            target: (*b"../\xFF").into(),
        };
        assert_eq!(led_to(&file(Some(wsl), None)), Some("../\\xff".into()));
        let interix = InterixKind::Symlink {
            target: target.clone(),
        };
        assert_eq!(led_to(&file(None, Some(interix.clone()))), kept);
        // Neither a device node nor a file leads anywhere, and a reparse point is what its
        // tag makes it.
        let device = InterixKind::CharDevice { major: 1, minor: 3 };
        assert_eq!(led_to(&file(None, Some(device))), None);
        assert_eq!(led_to(&file(None, None)), None);
        assert_eq!(
            led_to(&file(Some(ReparseKind::Cloud), Some(interix.clone()))),
            None
        );

        let source = file(None, Some(interix));
        let source = Some(&source);
        let reads = |target: &'static [u8]| move || Ok(target.to_vec());
        assert_eq!(led(source, 8, reads(b"..\\a b\\c")), Ok(()));
        let elsewhere = led(source, 8, reads(b"../a b/c")).unwrap_err();
        assert!(
            elsewhere.starts_with("leads to \"../a b/c\""),
            "{elsewhere}"
        );
        let short = led(source, 7, reads(b"..\\a b\\c")).unwrap_err();
        assert!(short.starts_with("has a target of 7 bytes"), "{short}");
        let unread = led(source, 8, || Err(io::Error::other("no block"))).unwrap_err();
        assert!(unread.contains("no block"), "{unread}");
        let none = led(Some(&file(None, None)), 8, reads(b"..\\a b\\c")).unwrap_err();
        assert!(
            none.starts_with("is a symlink, and nothing on NTFS"),
            "{none}"
        );
        assert!(led(None, 0, reads(b"")).is_err());
    }
}
