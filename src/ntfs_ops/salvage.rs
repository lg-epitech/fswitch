//! Tolerant, read-only extraction of a volume's files into a directory.

use std::collections::{HashMap, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::{self, ErrorKind};
use std::iter;
use std::mem;
use std::ops::Range;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};

use crate::ntfs_core::{
    AttrType, BlockReader, BootSector, Content, Error, File, NonResident, ReparseKind, Stream,
    VolumeModel, read_stream_range,
};
use serde::Serialize;

use crate::ntfs_ops::PathIndex;
use crate::ntfs_ops::path::display;
use crate::ntfs_ops::query::reparse_kind;

/// Bytes copied per read: the most of any file that is ever held in memory.
const CHUNK: usize = 1 << 20;
/// Clusters in a compression unit, the only size that NTFS has ever used.
const COMPRESSION_UNIT: u64 = 16;
/// The longest name that Linux filesystems take, in bytes.
const NAME_MAX: usize = 255;

#[derive(Clone, Debug)]
pub struct SalvageOptions {
    /// Where the files go. Created if missing, and refused unless empty.
    pub out_dir: PathBuf,
    /// Carry on past clusters that cannot be read, leaving zeroes in their place and a record
    /// in [`SalvageReport::bad_ranges`], rather than give up on the file. What no run of a
    /// file maps is left out and recorded like that in any case.
    pub skip_bad_sectors: bool,
    /// Also extract NTFS's own metadata files and what lies in `$Extend`.
    pub include_system: bool,
}

#[derive(Debug, Default, Serialize)]
pub struct SalvageReport {
    pub directories: u64,
    /// Files written, alternate data streams among them: each is a file called `name:stream`.
    pub files: u64,
    /// Further names of files already written, linked to them: one for each stream of each
    /// name.
    pub hard_links: u64,
    /// Logical size of everything written, holes and unreadable ranges included.
    pub bytes: u64,
    /// What was left out, and why.
    pub skipped: Vec<Skipped>,
    /// Reparse points that were extracted all the same, as the plain files and directories
    /// that the volume also holds them as.
    pub reparse_points: Vec<Reparsed>,
    /// Stretches of written files that could not be read, that no run maps, or that a cloud
    /// file does not hold on the volume, and that hold zeroes instead.
    pub bad_ranges: Vec<BadRange>,
}

impl SalvageReport {
    fn skip(&mut self, path: String, record: Option<u64>, reason: SkipReason, detail: String) {
        self.skipped.push(Skipped {
            path,
            record,
            reason,
            detail,
        });
    }
}

#[derive(Debug, Serialize)]
pub struct Skipped {
    pub path: String,
    /// `None` for a directory that was made up to hold lost files.
    pub record: Option<u64>,
    pub reason: SkipReason,
    pub detail: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SkipReason {
    /// EFS-encrypted: without the key, the clusters hold nothing of use.
    Encrypted,
    /// The contents, if any, are not in the file's own stream, or the directory's own index.
    /// An empty directory is still created.
    ReparsePoint,
    /// The volume would not give the contents up.
    Unreadable,
    /// The output directory would not take the name or the size.
    Unwritable,
}

/// A reparse point that was extracted as what the volume holds of it.
#[derive(Debug, Serialize)]
pub struct Reparsed {
    pub path: String,
    pub record: u64,
    /// The kind of reparse point, its tag and, for a link, the target that was not followed.
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BadRange {
    /// The written file, from the output directory on: not always under the name that it has
    /// on the volume, which may be one that the directory holds already or cannot take.
    pub path: String,
    /// Where in the file the unreadable stretch starts, in bytes.
    pub offset: u64,
    pub len: u64,
}

/// The byte ranges of a written file that could not be read, or why there is no file.
type Extracted = Result<Vec<Range<u64>>, (SkipReason, String)>;

/// One stream to copy out.
struct Job<'a> {
    /// The first cluster it lies in; `None` if the MFT holds it whole.
    lcn: Option<u64>,
    node: usize,
    record: u64,
    stream: &'a Stream,
    /// Index of the output directory it goes to.
    dir: usize,
    name: String,
    /// Whether its holes stand for what is not on the volume rather than for zeroes.
    offline: bool,
}

/// Extracts every file that `index` has a path for into `options.out_dir`.
///
/// Fails only on the output side: an output directory that is not empty, or one that stops
/// taking data. Whatever the volume refuses to give up is left out and listed in the report.
///
/// No name on the volume can make a path leave the output directory: every component is
/// stripped of separators, is never `.` or `..`, and is created anew in a directory that this
/// run created, so that none leads through a symlink either and nothing is ever written over.
/// Reparse points are never recreated as links.
pub fn salvage(
    reader: &dyn BlockReader,
    model: &VolumeModel,
    index: &PathIndex,
    options: &SalvageOptions,
) -> io::Result<SalvageReport> {
    let out = &options.out_dir;
    fs::create_dir_all(out)?;
    if fs::read_dir(out)?.next().is_some() {
        let message = format!("output directory {} is not empty", out.display());
        return Err(io::Error::new(ErrorKind::DirectoryNotEmpty, message));
    }

    let nodes = index.nodes();
    let mut report = SalvageReport::default();
    let mut dirs = vec![out.clone()];
    let mut jobs = Vec::new();
    // Files with several names: which of them the walk has come by, the job that writes each
    // of their streams, and the further names to link to what it wrote.
    let mut met = vec![false; model.files.len()];
    let mut written = HashMap::new();
    let mut links = Vec::new();
    let mut queue = VecDeque::from([(0, 0)]);
    while let Some((node, dir)) = queue.pop_front() {
        let mut taken = HashMap::new();
        for &child in index.children(node) {
            let entry = &nodes[child];
            if entry.system && !options.include_system {
                continue;
            }
            let name = unique(&mut taken, &entry.name);
            let file = entry.file.map(|file| (file, &model.files[file]));
            let record = file.map(|(_, file)| file.record);
            if entry.is_directory {
                let path = dirs[dir].join(&name);
                if let Err(error) = fs::create_dir(&path) {
                    let reason = SkipReason::Unwritable;
                    report.skip(index.path(child), record, reason, error.to_string());
                    continue;
                }
                report.directories += 1;
                dirs.push(path);
                queue.push_back((child, dirs.len() - 1));
            }
            // The directories made up under `lost+found` have nothing more to them.
            let Some((at, file)) = file else {
                continue;
            };
            if let Some(reparse) = &file.reparse {
                let (kind, target) = reparse_kind(&reparse.kind);
                let target = target.map(|target| format!(" to {target}"));
                let target = target.unwrap_or_default();
                let detail = format!("{kind} (tag {:#010x}){target}", reparse.tag);
                let path = index.path(child);
                // A directory is extracted as the plain one that it also is, which only leaves
                // something out if it comes out empty.
                let kept = if entry.is_directory {
                    !index.children(child).is_empty()
                } else {
                    holds_contents(file, &reparse.kind)
                };
                if kept {
                    let record = file.record;
                    report.reparse_points.push(Reparsed {
                        path,
                        record,
                        detail,
                    });
                } else {
                    report.skip(path, record, SkipReason::ReparsePoint, detail);
                    if !entry.is_directory {
                        continue;
                    }
                }
            }
            let again = mem::replace(&mut met[at], true);
            let linked = index.nodes_of(at).len() > 1;
            let mut contents = false;
            for (which, stream) in file.streams.iter().enumerate() {
                if stream.ty != AttrType::DATA {
                    continue;
                }
                let unnamed = stream.name.units().is_empty() && !entry.is_directory;
                contents |= unnamed;
                // After the name that the file itself goes by here, which a duplicate changed.
                let name = if unnamed {
                    name.clone()
                } else {
                    unique(&mut taken, &format!("{name}:{}", stream.name))
                };
                if again {
                    // A stream that was left out is on record under the file's first name.
                    if let Some(&job) = written.get(&(at, which)) {
                        links.push((job, child, dir, name));
                    }
                    continue;
                }
                if stream.encrypted {
                    let path = stream_path(index, child, stream);
                    report.skip(path, record, SkipReason::Encrypted, String::new());
                    continue;
                }
                if linked {
                    written.insert((at, which), jobs.len());
                }
                let lcn = match &stream.content {
                    Content::Resident(_) => None,
                    Content::NonResident(data) => data.runs.iter().find_map(|run| run.lcn),
                };
                jobs.push(Job {
                    lcn,
                    node: child,
                    record: file.record,
                    stream,
                    dir,
                    name,
                    // A reparse point that got this far holds its contents itself, as far as
                    // its provider has brought them down. Compressed, it has holes of its own.
                    offline: unnamed && file.reparse.is_some() && !stream.compressed,
                });
            }
            // NTFS keeps some of its own files as nothing but indexes or named streams.
            if !contents && !again && !entry.is_directory && !entry.system {
                let detail = "the record holds no $DATA stream".into();
                report.skip(index.path(child), record, SkipReason::Unreadable, detail);
            }
        }
    }

    // In the order of their first clusters a disk reads them in one sweep, which is the
    // fastest way across a spinning one and the gentlest across a failing one.
    let mut order: Vec<_> = (0..jobs.len()).collect();
    order.sort_by_key(|&job| jobs[job].lcn);
    let mut done = vec![false; jobs.len()];
    let mut buf = vec![0; CHUNK];
    for at in order {
        let job = &jobs[at];
        let dest = dirs[job.dir].join(&job.name);
        let source = Source {
            reader,
            boot: &model.boot,
            stream: job.stream,
            skip_bad: options.skip_bad_sectors,
            offline: job.offline,
        };
        match source.extract(&dest, &mut buf)? {
            Ok(bad) => {
                done[at] = true;
                report.files += 1;
                report.bytes = report.bytes.saturating_add(job.stream.size());
                let written = dest.strip_prefix(out).unwrap_or(&dest);
                let bad = bad.into_iter().map(|range| BadRange {
                    path: written.display().to_string(),
                    offset: range.start,
                    len: range.end - range.start,
                });
                report.bad_ranges.extend(bad);
            }
            Err((reason, detail)) => {
                let path = stream_path(index, job.node, job.stream);
                report.skip(path, Some(job.record), reason, detail);
            }
        }
    }
    for (job, node, dir, name) in links {
        // A file that was left out is on record under its first name.
        if !done[job] {
            continue;
        }
        let job = &jobs[job];
        let source = dirs[job.dir].join(&job.name);
        // One name that the output directory will not take costs no other.
        match link(&source, &dirs[dir].join(name)) {
            Ok(()) => report.hard_links += 1,
            Err(error) => {
                let path = stream_path(index, node, job.stream);
                let reason = SkipReason::Unwritable;
                report.skip(path, Some(job.record), reason, error.to_string());
            }
        }
    }
    Ok(report)
}

/// Whether a file that is a reparse point of `kind` has its contents in its own stream all the
/// same: a cloud file that is hydrated, or one under a tag that nothing here knows and that
/// need not replace them. A link holds none, and what a WOF-compressed or deduplicated file
/// keeps there is not what it reads as.
fn holds_contents(file: &File, kind: &ReparseKind) -> bool {
    let data = file.stream(AttrType::DATA, "").map(|data| &data.content);
    let stored = match data {
        Some(Content::Resident(data)) => !data.is_empty(),
        Some(Content::NonResident(data)) => data.runs.iter().any(|run| run.lcn.is_some()),
        None => false,
    };
    stored && matches!(kind, ReparseKind::Cloud | ReparseKind::Unknown)
}

/// The path of `node`, followed by the name of `stream` unless it is the unnamed one.
fn stream_path(index: &PathIndex, node: usize, stream: &Stream) -> String {
    let path = index.path(node);
    if stream.name.units().is_empty() {
        path
    } else {
        format!("{path}:{}", display(&stream.name))
    }
}

/// Gives the file at `source` the further name `dest`: a hard link, or a copy on a filesystem
/// that has no hard links or will not take this many. Whatever lies at `dest` already is left
/// alone, and is an error.
fn link(source: &Path, dest: &Path) -> io::Result<()> {
    let Err(error) = fs::hard_link(source, dest) else {
        return Ok(());
    };
    let kind = error.kind();
    if !matches!(
        kind,
        ErrorKind::Unsupported | ErrorKind::PermissionDenied | ErrorKind::TooManyLinks
    ) {
        return Err(error);
    }
    let mut from = fs::File::open(source)?;
    let mut to = OpenOptions::new().write(true).create_new(true).open(dest)?;
    io::copy(&mut from, &mut to)
        .map(drop)
        // Half a copy is not the file that the name stands for.
        .inspect_err(|_| drop(fs::remove_file(dest)))
}

/// One stream to copy out, and how.
struct Source<'a> {
    reader: &'a dyn BlockReader,
    boot: &'a BootSector,
    stream: &'a Stream,
    skip_bad: bool,
    offline: bool,
}

impl Source<'_> {
    /// Copies the stream into a new file at `dest` and returns the byte ranges that hold
    /// zeroes for want of anything to read: those that no run maps, with `offline` the holes,
    /// and with `skip_bad` those that the device would not give up.
    ///
    /// The inner error leaves no file behind and costs only this one; the outer one is the
    /// output directory's, and ends the run.
    fn extract(&self, dest: &Path, buf: &mut [u8]) -> io::Result<Extracted> {
        let out = match OpenOptions::new().write(true).create_new(true).open(dest) {
            Ok(out) => out,
            Err(error) => return Ok(Err((SkipReason::Unwritable, error.to_string()))),
        };
        let give_up = |reason, detail| {
            fs::remove_file(dest)?;
            Ok(Err((reason, detail)))
        };
        // Whatever is not written below, holes and unreadable clusters alike, reads back as
        // zeroes without taking up space.
        if let Err(error) = out.set_len(self.stream.size()) {
            return give_up(SkipReason::Unwritable, error.to_string());
        }
        let (stored, unmapped) = layout(self.stream, self.boot.cluster_size.into());
        let mut bad = Vec::new();
        // An empty range where the runs end has the hole that may lie before it count as well.
        let runs_end = unmapped.start..unmapped.start;
        let mut end = 0;
        for range in stored.into_iter().chain(iter::once(runs_end)) {
            // In a file that is only partly on the volume, a hole is not zeroes but a stretch
            // that is elsewhere.
            if self.offline && end < range.start {
                mark(&mut bad, end..range.start);
            }
            end = range.end;
            let mut offset = range.start;
            while offset < range.end {
                let chunk = &mut buf[..(range.end - offset).min(CHUNK as u64) as usize];
                if let Err(error) = self.copy(&out, offset, chunk, &mut bad)? {
                    return give_up(SkipReason::Unreadable, error.to_string());
                }
                offset += chunk.len() as u64;
            }
        }
        // Bytes that the stream counts as written, in clusters that nothing says where to
        // find, are as lost as those on a bad sector.
        if !unmapped.is_empty() {
            mark(&mut bad, unmapped);
        }
        Ok(Ok(bad))
    }

    /// Copies as much of the stream from byte `offset` on as `chunk` takes. With `skip_bad`,
    /// what the device fails to read is read again in the smaller pieces that tell where the
    /// failure lies, and what still cannot be read then is added to `bad` instead.
    fn copy(
        &self,
        out: &fs::File,
        offset: u64,
        chunk: &mut [u8],
        bad: &mut Vec<Range<u64>>,
    ) -> io::Result<Result<(), Error>> {
        match read_stream_range(self.reader, self.boot, self.stream, offset, chunk) {
            Ok(_) => out.write_all_at(chunk, offset)?,
            Err(Error::Io { .. }) if self.skip_bad => match self.step(offset, chunk.len()) {
                Some(step) => {
                    for (piece, at) in chunk.chunks_mut(step).zip((offset..).step_by(step)) {
                        if let Err(error) = self.copy(out, at, piece, bad)? {
                            return Ok(Err(error));
                        }
                    }
                }
                // The same read would only fail the same way.
                None => mark(bad, offset..offset + chunk.len() as u64),
            },
            Err(error) => return Ok(Err(error)),
        }
        Ok(Ok(()))
    }

    /// The size of the pieces in which to retry a read of `len` bytes at byte `offset` that
    /// failed, or `None` if anything smaller would have to read the same clusters.
    fn step(&self, offset: u64, len: usize) -> Option<usize> {
        let cluster = self.boot.cluster_size as usize;
        let step = match &self.stream.content {
            // A compression unit decodes as a whole, so that any part of it takes all of it
            // to read. Only one that is stored as it is comes a cluster at a time.
            Content::NonResident(data) if self.stream.compressed => {
                let unit = COMPRESSION_UNIT as usize * cluster;
                if len > unit {
                    unit
                } else if is_verbatim(data, offset / cluster as u64) {
                    cluster
                } else {
                    return None;
                }
            }
            // One cluster at a time is as close as a retry gets to a bad sector.
            _ => cluster,
        };
        (len > step).then_some(step)
    }
}

/// Whether the compression unit that holds cluster `vcn` is stored as it is, which shows in
/// its runs: none of them is a hole.
fn is_verbatim(data: &NonResident, vcn: u64) -> bool {
    let unit = vcn - vcn % COMPRESSION_UNIT..vcn - vcn % COMPRESSION_UNIT + COMPRESSION_UNIT;
    let from = data
        .runs
        .partition_point(|run| run.vcn + run.clusters <= unit.start);
    let mut within = data.runs[from..]
        .iter()
        .take_while(|run| run.vcn < unit.end);
    within.all(|run| run.lcn.is_some())
}

/// Adds `range` to `bad`, whose ranges are in ascending order and stay apart.
fn mark(bad: &mut Vec<Range<u64>>, range: Range<u64>) {
    match bad.last_mut() {
        Some(last) if last.end >= range.start => last.end = last.end.max(range.end),
        _ => bad.push(range),
    }
}

/// The byte ranges of `stream` that clusters or the MFT back, and the range at the end of its
/// valid data that no run maps, or none that makes a whole compression unit, which is empty
/// unless the runs were cut short.
///
/// Everything else, holes and whatever lies past the valid data, reads as zeroes and need not
/// be read at all, which keeps the work in proportion to what a sparse file stores rather than
/// to its size.
fn layout(stream: &Stream, cluster: u64) -> (Vec<Range<u64>>, Range<u64>) {
    let mut ranges: Vec<Range<u64>> = Vec::new();
    let data = match &stream.content {
        Content::Resident(data) => {
            ranges.push(0..data.len() as u64);
            return (ranges, 0..0);
        }
        Content::NonResident(data) => data,
    };
    let valid = data.data_size.min(data.initialized_size);
    // A compression unit decodes as a whole from the clusters that lead it.
    let unit = if stream.compressed {
        COMPRESSION_UNIT
    } else {
        1
    };
    // A hole is a run like any other. What lies behind the last run is not in the stream, and
    // neither is the rest of a unit that the runs end in: what it holds may be LZNT1 that
    // nothing can decode any more.
    let mut mapped = data.clusters().saturating_mul(cluster);
    if mapped < valid {
        mapped -= mapped % (unit * cluster);
    }
    let mapped = valid.min(mapped);
    for run in data.runs.iter().filter(|run| run.lcn.is_some()) {
        let bytes = |vcn: u64| vcn.saturating_mul(cluster).min(mapped);
        let start = bytes(run.vcn - run.vcn % unit);
        let end = (run.vcn + run.clusters).checked_next_multiple_of(unit);
        let end = bytes(end.unwrap_or(u64::MAX));
        match ranges.last_mut() {
            Some(last) if last.end >= start => last.end = last.end.max(end),
            _ if start < end => ranges.push(start..end),
            _ => {}
        }
    }
    (ranges, mapped..valid)
}

/// Turns `name` into a path component that is safe to create and that the directory does not
/// hold yet: free of separators and control characters, not `.` or `..`, no longer than a name
/// may be, and numbered if it would be a duplicate.
///
/// `taken` counts how often each name was asked for, so that the search for a free number
/// does not start over with every duplicate.
fn unique(taken: &mut HashMap<String, u64>, name: &str) -> String {
    let truncated = |name: &str, max: usize| {
        let mut end = name.len().min(max);
        while !name.is_char_boundary(end) {
            end -= 1;
        }
        name[..end].to_string()
    };
    let safe = |c: char| if c == '/' || c.is_control() { '_' } else { c };
    let mut name: String = name.chars().map(safe).collect();
    // On their own these would name the directory itself, its parent, or nothing.
    if matches!(name.as_str(), "" | "." | "..") {
        name.insert(0, '_');
    }
    let name = truncated(&name, NAME_MAX);
    let mut copies = taken.get(&name).map_or(1, |copies| copies + 1);
    let mut candidate = name.clone();
    while copies > 1 {
        let suffix = format!("~{copies}");
        candidate = truncated(&name, NAME_MAX - suffix.len()) + &suffix;
        // The numbered name may be one that the volume holds as well.
        if !taken.contains_key(&candidate) {
            taken.insert(candidate.clone(), 1);
            break;
        }
        copies += 1;
    }
    taken.insert(name, copies);
    candidate
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_further_name_never_replaces_what_is_there() {
        // An earlier process of the same number may have died with the directory in place.
        let dir = std::env::temp_dir().join(format!("fswitch-link-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        let (source, taken) = (dir.join("source"), dir.join("taken"));
        fs::write(&source, "linked").unwrap();
        fs::write(&taken, "salvaged").unwrap();

        let refused = link(&source, &taken).unwrap_err();
        assert_eq!(refused.kind(), ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&taken).unwrap(), b"salvaged");
        link(&source, &dir.join("free")).unwrap();
        assert_eq!(fs::read(dir.join("free")).unwrap(), b"linked");
        fs::remove_dir_all(&dir).unwrap();
    }
}
