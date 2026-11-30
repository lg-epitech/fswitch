//! Tolerant, read-only extraction of a volume's files into a directory.

use std::collections::{HashMap, VecDeque};
use std::fs::{self, OpenOptions};
use std::io;
use std::ops::Range;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};

use ntfs_core::{
    AttrType, BlockReader, BootSector, Content, Error, Stream, VolumeModel, read_stream_range,
};
use serde::Serialize;

use crate::PathIndex;
use crate::query::reparse_kind;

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
    /// in [`SalvageReport::bad_ranges`], rather than give up on the file.
    pub skip_bad_sectors: bool,
    /// Also extract NTFS's own metadata files and what lies in `$Extend`.
    pub include_system: bool,
}

#[derive(Debug, Default, Serialize)]
pub struct SalvageReport {
    pub directories: u64,
    /// Files written, alternate data streams among them: each is a file called `name:stream`.
    pub files: u64,
    /// Further names of files already written, linked to them.
    pub hard_links: u64,
    /// Logical size of everything written, holes and unreadable ranges included.
    pub bytes: u64,
    /// What was left out, and why.
    pub skipped: Vec<Skipped>,
    /// Stretches of written files that could not be read and hold zeroes instead.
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
    /// The contents, if any, are not in the file's own stream. A directory is still created
    /// and filled, as a plain one.
    ReparsePoint,
    /// The volume would not give the contents up.
    Unreadable,
    /// The output directory would not take the name or the size.
    Unwritable,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BadRange {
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
}

/// Extracts every file that `index` has a path for into `options.out_dir`.
///
/// Fails only on the output side: an output directory that is not empty, or one that stops
/// taking data. Whatever the volume refuses to give up is left out and listed in the report.
///
/// No name on the volume can make a path leave the output directory: every component is
/// stripped of separators, is never `.` or `..`, and is created anew in a directory that this
/// run created, so that none leads through a symlink either. Reparse points are never
/// recreated as links.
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
        return Err(io::Error::new(io::ErrorKind::DirectoryNotEmpty, message));
    }

    let nodes = index.nodes();
    let mut report = SalvageReport::default();
    let mut dirs = vec![out.clone()];
    let mut jobs = Vec::new();
    // Files with several names: the job that writes each, and the names still to link to it.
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
                report.skip(index.path(child), record, SkipReason::ReparsePoint, detail);
                if !entry.is_directory {
                    continue;
                }
            }
            if let Some(&job) = written.get(&at) {
                links.push((job, dir, name));
                continue;
            }
            let streams = file.streams.iter();
            let mut contents = false;
            for stream in streams.filter(|stream| stream.ty == AttrType::DATA) {
                let unnamed = stream.name.units().is_empty() && !entry.is_directory;
                contents |= unnamed;
                let name = if unnamed {
                    name.clone()
                } else {
                    unique(&mut taken, &format!("{}:{}", entry.name, stream.name))
                };
                if stream.encrypted {
                    let path = stream_path(index, child, stream);
                    report.skip(path, record, SkipReason::Encrypted, String::new());
                    continue;
                }
                if unnamed && index.nodes_of(at).len() > 1 {
                    written.insert(at, jobs.len());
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
                });
            }
            // NTFS keeps some of its own files as nothing but indexes or named streams.
            if !contents && !entry.is_directory && !entry.system {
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
        let path = || stream_path(index, job.node, job.stream);
        let skip_bad = options.skip_bad_sectors;
        match extract(reader, &model.boot, job.stream, &dest, skip_bad, &mut buf)? {
            Ok(bad) => {
                done[at] = true;
                report.files += 1;
                report.bytes = report.bytes.saturating_add(job.stream.size());
                let bad = bad.into_iter().map(|range| BadRange {
                    path: path(),
                    offset: range.start,
                    len: range.end - range.start,
                });
                report.bad_ranges.extend(bad);
            }
            Err((reason, detail)) => report.skip(path(), Some(job.record), reason, detail),
        }
    }
    for (job, dir, name) in links {
        // A file that was left out is on record under its first name.
        if !done[job] {
            continue;
        }
        let source = dirs[jobs[job].dir].join(&jobs[job].name);
        let dest = dirs[dir].join(name);
        // Not every filesystem that a rescue lands on has hard links.
        fs::hard_link(&source, &dest).or_else(|_| fs::copy(&source, &dest).map(drop))?;
        report.hard_links += 1;
    }
    Ok(report)
}

/// The path of `node`, followed by the name of `stream` unless it is the unnamed one.
fn stream_path(index: &PathIndex, node: usize, stream: &Stream) -> String {
    let path = index.path(node);
    if stream.name.units().is_empty() {
        path
    } else {
        format!("{path}:{}", stream.name)
    }
}

/// Copies `stream` into a new file at `dest` and returns the byte ranges that could not be
/// read, which are none unless `skip_bad` allows for any.
///
/// The inner error leaves no file behind and costs only this one; the outer one is the
/// output directory's, and ends the run.
fn extract(
    reader: &dyn BlockReader,
    boot: &BootSector,
    stream: &Stream,
    dest: &Path,
    skip_bad: bool,
    buf: &mut [u8],
) -> io::Result<Extracted> {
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
    if let Err(error) = out.set_len(stream.size()) {
        return give_up(SkipReason::Unwritable, error.to_string());
    }
    // One cluster at a time is as close as a retry gets to a bad sector.
    let step = (boot.cluster_size as usize).min(buf.len());
    let mut bad: Vec<Range<u64>> = Vec::new();
    let mut copy = || {
        for range in stored(stream, boot.cluster_size.into()) {
            let mut offset = range.start;
            while offset < range.end {
                let chunk = &mut buf[..(range.end - offset).min(CHUNK as u64) as usize];
                match read_stream_range(reader, boot, stream, offset, chunk) {
                    Ok(_) => out.write_all_at(chunk, offset)?,
                    Err(Error::Io { .. }) if skip_bad => {
                        for (piece, at) in chunk.chunks_mut(step).zip((offset..).step_by(step)) {
                            match read_stream_range(reader, boot, stream, at, piece) {
                                Ok(_) => out.write_all_at(piece, at)?,
                                Err(Error::Io { .. }) => {
                                    let end = at + piece.len() as u64;
                                    match bad.last_mut() {
                                        Some(last) if last.end == at => last.end = end,
                                        _ => bad.push(at..end),
                                    }
                                }
                                Err(error) => return Ok(Err(error)),
                            }
                        }
                    }
                    Err(error) => return Ok(Err(error)),
                }
                offset += chunk.len() as u64;
            }
        }
        Ok::<_, io::Error>(Ok(()))
    };
    match copy()? {
        Ok(()) => Ok(Ok(bad)),
        Err(error) => give_up(SkipReason::Unreadable, error.to_string()),
    }
}

/// The byte ranges of `stream` that clusters or the MFT back. Everything else, holes and
/// whatever lies past the valid data, reads as zeroes and need not be read at all, which keeps
/// the work in proportion to what a sparse file stores rather than to its size.
fn stored(stream: &Stream, cluster: u64) -> Vec<Range<u64>> {
    let mut ranges: Vec<Range<u64>> = Vec::new();
    let data = match &stream.content {
        Content::Resident(data) => {
            ranges.push(0..data.len() as u64);
            return ranges;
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
    for run in data.runs.iter().filter(|run| run.lcn.is_some()) {
        let bytes = |vcn: u64| vcn.saturating_mul(cluster).min(valid);
        let start = bytes(run.vcn - run.vcn % unit);
        let end = (run.vcn + run.clusters).checked_next_multiple_of(unit);
        let end = bytes(end.unwrap_or(u64::MAX));
        match ranges.last_mut() {
            Some(last) if last.end >= start => last.end = end,
            _ if start < end => ranges.push(start..end),
            _ => {}
        }
    }
    ranges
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
