//! Questions answered from the MFT alone, without reading a byte of file contents: volume
//! summary, search, disk usage and record dumps.

use std::error::Error;
use std::fmt;
use std::num::ParseIntError;
use std::str::FromStr;

use crate::ntfs_core::{
    AttrType, Content, File, Hibernation, LogFileState, Namespace, ReparseKind, Stream,
    VolumeInformation, VolumeModel,
};
use serde::Serialize;

use crate::ntfs_ops::PathIndex;
use crate::ntfs_ops::path::{display, sanitized};

/// What `fswitch info` prints. State that could not be determined is `None`; the volume's
/// diagnostics say why.
#[derive(Clone, Debug, Serialize)]
pub struct VolumeInfo {
    pub label: Option<String>,
    /// The 64-bit serial number in hexadecimal.
    pub serial: String,
    pub ntfs_version: Option<String>,
    pub bytes_per_sector: u32,
    pub sectors_per_cluster: u32,
    pub cluster_size: u32,
    pub total_sectors: u64,
    pub total_clusters: u64,
    pub mft_lcn: u64,
    pub mft_mirr_lcn: u64,
    pub mft_record_size: u32,
    pub index_block_size: u32,
    /// Record slots that `$MFT` holds, in use or not.
    pub mft_records: u64,
    /// Runs of clusters that `$MFT` lies in, physically adjacent ones counted as one.
    pub mft_fragments: usize,
    /// Files and directories in use.
    pub files: usize,
    /// Whether `$Volume` flags the volume as not cleanly dismounted, or as left to chkdsk.
    pub dirty: Option<bool>,
    pub logfile: Option<&'static str>,
    pub hibernation: &'static str,
    pub allocated_clusters: Option<u64>,
    pub free_clusters: Option<u64>,
    pub allocated_bytes: Option<u64>,
    pub free_bytes: Option<u64>,
    /// How much damage the engine reported while parsing.
    pub diagnostics: usize,
}

pub fn info(model: &VolumeModel) -> VolumeInfo {
    let boot = &model.boot;
    let cluster = u64::from(boot.cluster_size);
    let mft = model
        .file(0)
        .and_then(|file| file.stream(AttrType::DATA, ""));
    let mft_fragments = match mft.map(|mft| &mft.content) {
        Some(Content::NonResident(data)) => {
            let mut end = None;
            let runs = data
                .runs
                .iter()
                .filter_map(|run| Some((run.lcn?, run.clusters)));
            let jumps = runs
                .filter(|&(lcn, clusters)| end.replace(lcn.saturating_add(clusters)) != Some(lcn));
            jumps.count()
        }
        _ => 0,
    };
    let allocated = model.bitmap.as_ref().map(|bitmap| bitmap.allocated());
    let free = allocated.map(|allocated| boot.total_clusters() - allocated);
    let volume = model.volume_info;
    let unclean = VolumeInformation::DIRTY | VolumeInformation::CHKDSK_UNDERWAY;
    VolumeInfo {
        label: model.volume_name.as_ref().map(display),
        serial: format!("{:016X}", boot.volume_serial),
        ntfs_version: volume.map(|volume| format!("{}.{}", volume.major, volume.minor)),
        bytes_per_sector: boot.bytes_per_sector,
        sectors_per_cluster: boot.sectors_per_cluster,
        cluster_size: boot.cluster_size,
        total_sectors: boot.total_sectors,
        total_clusters: boot.total_clusters(),
        mft_lcn: boot.mft_lcn,
        mft_mirr_lcn: boot.mft_mirr_lcn,
        mft_record_size: boot.mft_record_size,
        index_block_size: boot.index_block_size,
        mft_records: mft.map_or(0, Stream::size) / u64::from(boot.mft_record_size),
        mft_fragments,
        files: model.files.len(),
        dirty: volume.map(|volume| volume.flags & unclean != 0),
        logfile: model.logfile.map(|state| match state {
            LogFileState::Clean => "clean",
            LogFileState::Empty => "empty",
            LogFileState::Dirty => "dirty",
            LogFileState::Corrupt => "corrupt",
        }),
        hibernation: match model.hibernation {
            Hibernation::Inactive => "inactive",
            Hibernation::Hibernated => "hibernated",
            Hibernation::Resuming => "resuming",
            Hibernation::Unknown => "unknown",
        },
        allocated_clusters: allocated,
        free_clusters: free,
        allocated_bytes: allocated.map(|clusters| clusters * cluster),
        free_bytes: free.map(|clusters| clusters * cluster),
        diagnostics: model.diagnostics.len(),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    File,
    Directory,
}

/// What `find` keeps; a default filter keeps everything.
#[derive(Clone, Debug, Default)]
pub struct FindFilter {
    /// Matched against the name, not the path: `*` is any run of characters, `?` any one.
    pub name: Option<String>,
    /// NTFS names are not, so neither is matching unless asked.
    pub case_sensitive: bool,
    /// What follows the name's last dot, given with or without one. A name that only starts
    /// with a dot has no extension.
    pub ext: Option<String>,
    pub min_size: Option<u64>,
    pub max_size: Option<u64>,
    pub kind: Option<Kind>,
    /// Keeps what was last modified at this time or later.
    pub modified_after: Option<FileTime>,
    /// Keeps what was last modified earlier than this time.
    pub modified_before: Option<FileTime>,
}

/// A point in time as NTFS keeps it: in 100 ns ticks since 1601-01-01 UTC. Parsed from
/// `YYYY-MM-DD`, which is that day's first tick, or `YYYY-MM-DDTHH:MM:SSZ`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct FileTime(pub u64);

/// Why a string is no [`FileTime`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidTime;

impl fmt::Display for InvalidTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("expected a date from 1601 on as YYYY-MM-DD or YYYY-MM-DDTHH:MM:SSZ")
    }
}

impl Error for InvalidTime {}

impl FromStr for FileTime {
    type Err = InvalidTime;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        /// Three numbers of the given widths with `separator` between them.
        fn fields(text: &str, separator: char, widths: [usize; 3]) -> Option<[u64; 3]> {
            let mut parts = text.split(separator);
            let mut fields = [0; 3];
            for (field, width) in fields.iter_mut().zip(widths) {
                let part = parts.next().filter(|part| part.len() == width)?;
                // Parsing alone would let a sign through.
                let digits = part.bytes().all(|byte| byte.is_ascii_digit());
                *field = part.parse().ok().filter(|_| digits)?;
            }
            parts.next().is_none().then_some(fields)
        }

        let parse = || {
            let (date, time) = match text.split_once('T') {
                Some((date, time)) => (date, time.strip_suffix('Z')?),
                None => (text, "00:00:00"),
            };
            let [year, month, day] = fields(date, '-', [4, 2, 2])?;
            let [hour, minute, second] = fields(time, ':', [2, 2, 2])?;
            let leap =
                year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
            let days = [
                31,
                28 + u64::from(leap),
                31,
                30,
                31,
                30,
                31,
                31,
                30,
                31,
                30,
                31,
            ];
            let days = *days.get(month.checked_sub(1)? as usize)?;
            let valid = year >= 1601 && (1..=days).contains(&day);
            if !valid || hour >= 24 || minute >= 60 || second >= 60 {
                return None;
            }
            // The inverse of what `timestamp` does: the year starts in March, so that the leap
            // day ends it.
            let year = year - u64::from(month <= 2);
            let (era, year_of_era) = (year / 400, year % 400);
            let shifted_month = if month > 2 { month - 3 } else { month + 9 };
            let day_of_year = (153 * shifted_month + 2) / 5 + day - 1;
            let day_of_era = 365 * year_of_era + year_of_era / 4 - year_of_era / 100 + day_of_year;
            let days = era * 146_097 + day_of_era - EPOCH_DAY;
            let seconds = days * 86_400 + hour * 3600 + minute * 60 + second;
            Some(Self(seconds * TICKS_PER_SECOND))
        };
        parse().ok_or(InvalidTime)
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct FindEntry {
    pub path: String,
    pub record: u64,
    pub is_directory: bool,
    /// Size of the contents: the unnamed `$DATA` stream.
    pub size: u64,
    /// Bytes that all of the file's streams take up outside the MFT.
    pub allocated: u64,
    pub modified: Option<String>,
}

/// Lists every path that passes `filter`, hard links once per path, in tree order.
pub fn find(model: &VolumeModel, index: &PathIndex, filter: &FindFilter) -> Vec<FindEntry> {
    let cluster = u64::from(model.boot.cluster_size);
    let fold = |text: &str| -> Vec<char> {
        if filter.case_sensitive {
            text.chars().collect()
        } else {
            text.chars().flat_map(char::to_lowercase).collect()
        }
    };
    let pattern = filter.name.as_deref().map(fold);
    let ext = filter.ext.as_deref();
    let ext = ext.map(|ext| fold(ext.strip_prefix('.').unwrap_or(ext)));

    let mut found = Vec::new();
    for (id, node) in index.nodes().iter().enumerate().skip(1) {
        // The directories made up under `lost+found` are not on the volume.
        let Some(file) = node.file.map(|file| &model.files[file]) else {
            continue;
        };
        let size = data_size(file);
        let kind = if node.is_directory {
            Kind::Directory
        } else {
            Kind::File
        };
        // A file without timestamps is neither before nor after anything.
        let modified = file.standard_info.map(|info| FileTime(info.modified));
        let mut keep = filter.kind.is_none_or(|wanted| wanted == kind)
            && filter.min_size.is_none_or(|min| size >= min)
            && filter.max_size.is_none_or(|max| size <= max)
            && filter
                .modified_after
                .is_none_or(|after| modified >= Some(after))
            && filter
                .modified_before
                .is_none_or(|before| modified.is_some_and(|at| at < before));
        if keep && (pattern.is_some() || ext.is_some()) {
            let name = fold(&node.name);
            let dot = name.iter().rposition(|&c| c == '.').filter(|&dot| dot > 0);
            keep = pattern.as_ref().is_none_or(|pattern| glob(pattern, &name))
                && ext
                    .as_ref()
                    .is_none_or(|ext| dot.is_some_and(|dot| name[dot + 1..] == ext[..]));
        }
        if keep {
            found.push(FindEntry {
                path: index.path(id),
                record: file.record,
                is_directory: node.is_directory,
                size,
                allocated: allocated(file, cluster),
                modified: modified.map(|at| timestamp(at.0)),
            });
        }
    }
    found
}

/// Whether `name` matches `pattern`, in which `*` stands for any run of characters and `?`
/// for any one.
fn glob(pattern: &[char], name: &[char]) -> bool {
    let (mut p, mut n) = (0, 0);
    // Where to resume when a match attempt fails: behind the last `*`, with it taking in one
    // more character of the name.
    let mut retry = None;
    while n < name.len() {
        match pattern.get(p) {
            Some('*') => {
                retry = Some((p + 1, n));
                p += 1;
            }
            Some(&c) if c == '?' || c == name[n] => (p, n) = (p + 1, n + 1),
            _ => match retry {
                Some((after, taken)) => {
                    (p, n) = (after, taken + 1);
                    retry = Some((after, taken + 1));
                }
                None => return false,
            },
        }
    }
    pattern[p..].iter().all(|&c| c == '*')
}

/// A directory with everything beneath it added up.
#[derive(Clone, Debug, Serialize)]
pub struct DuEntry {
    pub path: String,
    /// Sizes of all `$DATA` streams, as the files read.
    pub logical: u64,
    /// Bytes taken up outside the MFT, by streams of any type.
    pub allocated: u64,
    pub files: u64,
}

/// Adds up every directory no more than `max_depth` levels below the root, largest on disk
/// first. A file counts once however many names it has, and NTFS's own metadata files, which
/// no directory accounts for, not at all.
pub fn du(model: &VolumeModel, index: &PathIndex, max_depth: Option<usize>) -> Vec<DuEntry> {
    let nodes = index.nodes();
    let cluster = u64::from(model.boot.cluster_size);
    let mut totals = vec![[0u64; 3]; nodes.len()];
    let mut depth = vec![0; nodes.len()];
    for (id, node) in nodes.iter().enumerate().skip(1) {
        depth[id] = depth[node.parent] + 1;
        let counted = |file: &usize| {
            let mut paths = index.nodes_of(*file).iter();
            !node.system && paths.find(|&&path| !nodes[path].system) == Some(&id)
        };
        if let Some(file) = node.file.filter(counted) {
            let file = &model.files[file];
            let data = file
                .streams
                .iter()
                .filter(|stream| stream.ty == AttrType::DATA);
            let logical = data.fold(0u64, |sum, stream| sum.saturating_add(stream.size()));
            totals[id] = [
                logical,
                allocated(file, cluster),
                (!node.is_directory).into(),
            ];
        }
    }
    // Every directory precedes what it holds, so going backwards settles each before its
    // total is passed on.
    for id in (1..nodes.len()).rev() {
        let own = totals[id];
        let parent = &mut totals[nodes[id].parent];
        *parent = [0, 1, 2].map(|at| parent[at].saturating_add(own[at]));
    }

    let listed = |&id: &usize| {
        nodes[id].is_directory && !nodes[id].system && max_depth.is_none_or(|max| depth[id] <= max)
    };
    let mut entries: Vec<_> = (0..nodes.len())
        .filter(listed)
        .map(|id| {
            let [logical, allocated, files] = totals[id];
            DuEntry {
                path: index.path(id),
                logical,
                allocated,
                files,
            }
        })
        .collect();
    entries.sort_by(|a, b| {
        let size = |entry: &DuEntry| (entry.allocated, entry.logical);
        size(b).cmp(&size(a)).then_with(|| a.path.cmp(&b.path))
    });
    entries
}

/// What `inspect` looks up: a path, or `#` and a record number.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InspectTarget {
    Path(String),
    Record(u64),
}

impl fmt::Display for InspectTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Path(path) => f.write_str(path),
            Self::Record(record) => write!(f, "#{record}"),
        }
    }
}

impl FromStr for InspectTarget {
    type Err = ParseIntError;

    fn from_str(target: &str) -> Result<Self, Self::Err> {
        match target.strip_prefix('#') {
            Some(record) => record.parse().map(Self::Record),
            None => Ok(Self::Path(target.into())),
        }
    }
}

/// Everything the MFT holds on one file.
#[derive(Clone, Debug, Serialize)]
pub struct Inspection {
    pub record: u64,
    /// Where on the volume the record starts, in bytes; `None` if `$MFT` maps no cluster
    /// there.
    pub offset: Option<u64>,
    pub sequence: u16,
    pub hard_links: u16,
    pub is_directory: bool,
    /// Every path that leads to the file.
    pub paths: Vec<String>,
    pub names: Vec<NameInfo>,
    /// The DOS attribute flags that are set.
    pub attributes: Vec<&'static str>,
    pub created: Option<String>,
    pub modified: Option<String>,
    pub mft_modified: Option<String>,
    pub accessed: Option<String>,
    pub streams: Vec<StreamInfo>,
    pub reparse: Option<ReparseInfo>,
    /// Linux ownership and mode, as WSL stores them.
    pub wsl: Option<WslInfo>,
}

#[derive(Clone, Debug, Serialize)]
pub struct NameInfo {
    pub name: String,
    pub namespace: &'static str,
    pub parent: u64,
    pub parent_sequence: u16,
}

#[derive(Clone, Debug, Serialize)]
pub struct StreamInfo {
    /// The attribute as NTFS writes it, `$DATA:name` for instance.
    pub attribute: String,
    pub type_code: u32,
    pub resident: bool,
    pub size: u64,
    pub allocated_size: u64,
    /// Valid data length: the stream reads as zeroes from here on.
    pub initialized_size: u64,
    pub compressed: bool,
    pub encrypted: bool,
    pub sparse: bool,
    pub runs: Vec<RunInfo>,
}

#[derive(Clone, Debug, Serialize)]
pub struct RunInfo {
    pub vcn: u64,
    /// `None` for a sparse hole.
    pub lcn: Option<u64>,
    pub clusters: u64,
    /// Where on the volume the run starts, in bytes.
    pub offset: Option<u64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ReparseInfo {
    pub tag: u32,
    pub kind: &'static str,
    pub target: Option<String>,
}

#[derive(Clone, Copy, Debug, Serialize)]
pub struct WslInfo {
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub mode: Option<u32>,
}

const DOS_ATTRIBUTES: [(u32, &str); 12] = [
    (0x0001, "read-only"),
    (0x0002, "hidden"),
    (0x0004, "system"),
    (0x0020, "archive"),
    (0x0100, "temporary"),
    (0x0200, "sparse"),
    (0x0400, "reparse-point"),
    (0x0800, "compressed"),
    (0x1000, "offline"),
    (0x2000, "not-indexed"),
    (0x4000, "encrypted"),
    (0x0001_0000, "virtual"),
];

/// Dumps the record that `target` names; `None` if nothing on the volume answers to it.
pub fn inspect(
    model: &VolumeModel,
    index: &PathIndex,
    target: &InspectTarget,
) -> Option<Inspection> {
    let file = match target {
        InspectTarget::Record(record) => {
            let found = model.files.binary_search_by_key(record, |file| file.record);
            found.ok()?
        }
        InspectTarget::Path(path) => index.nodes()[index.lookup(path)?].file?,
    };
    let paths = index.nodes_of(file).iter();
    let file = &model.files[file];
    let cluster = u64::from(model.boot.cluster_size);
    let info = file.standard_info;
    let stamp = |pick: fn(&crate::ntfs_core::StandardInformation) -> u64| {
        info.as_ref().map(|info| timestamp(pick(info)))
    };
    let flags = info.map_or(0, |info| info.dos_attributes);
    let set = DOS_ATTRIBUTES.iter().filter(|(flag, _)| flags & flag != 0);
    let wsl = file.wsl;
    let within = file.record * u64::from(model.boot.mft_record_size);
    let mft = model.file(0).map(|mft| mft.stream(AttrType::DATA, ""));
    let offset = match mft.flatten().map(|mft| &mft.content) {
        Some(Content::NonResident(data)) => {
            let vcn = within / cluster;
            let run = data
                .runs
                .iter()
                .find(|run| (run.vcn..run.vcn + run.clusters).contains(&vcn));
            let lcn = run.and_then(|run| run.lcn?.checked_add(vcn - run.vcn));
            lcn.and_then(|lcn| lcn.checked_mul(cluster)?.checked_add(within % cluster))
        }
        _ => None,
    };
    Some(Inspection {
        record: file.record,
        offset,
        sequence: file.sequence,
        hard_links: file.hard_links,
        is_directory: file.is_directory,
        paths: paths.map(|&node| index.path(node)).collect(),
        names: file
            .names
            .iter()
            .map(|name| NameInfo {
                name: display(&name.name),
                namespace: match name.namespace {
                    Namespace::Posix => "posix",
                    Namespace::Win32 => "win32",
                    Namespace::Dos => "dos",
                    Namespace::Win32AndDos => "win32+dos",
                },
                parent: name.parent.record,
                parent_sequence: name.parent.sequence,
            })
            .collect(),
        attributes: set.map(|&(_, name)| name).collect(),
        created: stamp(|info| info.created),
        modified: stamp(|info| info.modified),
        mft_modified: stamp(|info| info.mft_modified),
        accessed: stamp(|info| info.accessed),
        streams: file
            .streams
            .iter()
            .map(|stream| stream_info(stream, cluster))
            .collect(),
        reparse: file.reparse.as_ref().map(|reparse| {
            let (kind, target) = reparse_kind(&reparse.kind);
            ReparseInfo {
                tag: reparse.tag,
                kind,
                target,
            }
        }),
        wsl: (wsl != Default::default()).then_some(WslInfo {
            uid: wsl.uid,
            gid: wsl.gid,
            mode: wsl.mode,
        }),
    })
}

fn stream_info(stream: &Stream, cluster: u64) -> StreamInfo {
    let (allocated_size, initialized_size, runs) = match &stream.content {
        Content::Resident(_) => (0, stream.size(), Vec::new()),
        Content::NonResident(data) => {
            let runs = data.runs.iter().map(|run| RunInfo {
                vcn: run.vcn,
                lcn: run.lcn,
                clusters: run.clusters,
                offset: run.lcn.map(|lcn| lcn.saturating_mul(cluster)),
            });
            (data.allocated_size, data.initialized_size, runs.collect())
        }
    };
    StreamInfo {
        attribute: stream_label(stream),
        type_code: stream.ty.0,
        resident: matches!(stream.content, Content::Resident(_)),
        size: stream.size(),
        allocated_size,
        initialized_size,
        compressed: stream.compressed,
        encrypted: stream.encrypted,
        sparse: stream.sparse,
        runs,
    }
}

/// A reparse point's kind in a word, and where it points if it is a link, sanitized.
pub(crate) fn reparse_kind(kind: &ReparseKind) -> (&'static str, Option<String>) {
    match kind {
        ReparseKind::Symlink { target, .. } => ("symlink", Some(display(target))),
        ReparseKind::Junction { target } => ("junction", Some(display(target))),
        ReparseKind::WslSymlink { target } => {
            let target = sanitized(&String::from_utf8_lossy(target));
            ("wsl-symlink", Some(target))
        }
        ReparseKind::Wof => ("wof", None),
        ReparseKind::Dedup => ("dedup", None),
        ReparseKind::Cloud => ("cloud", None),
        ReparseKind::WslSpecial => ("wsl-special", None),
        ReparseKind::Unknown => ("unknown", None),
    }
}

/// A stream as NTFS writes it: the attribute type, then the name if there is one, sanitized.
pub(crate) fn stream_label(stream: &Stream) -> String {
    let ty = match stream.ty {
        AttrType::ATTRIBUTE_LIST => "$ATTRIBUTE_LIST".into(),
        AttrType(0x40) => "$OBJECT_ID".into(),
        AttrType(0x50) => "$SECURITY_DESCRIPTOR".into(),
        AttrType::VOLUME_NAME => "$VOLUME_NAME".into(),
        AttrType::VOLUME_INFORMATION => "$VOLUME_INFORMATION".into(),
        AttrType::DATA => "$DATA".into(),
        AttrType::INDEX_ROOT => "$INDEX_ROOT".into(),
        AttrType::INDEX_ALLOCATION => "$INDEX_ALLOCATION".into(),
        AttrType::BITMAP => "$BITMAP".into(),
        AttrType::REPARSE_POINT => "$REPARSE_POINT".into(),
        AttrType(0xD0) => "$EA_INFORMATION".into(),
        AttrType::EA => "$EA".into(),
        AttrType(0x100) => "$LOGGED_UTILITY_STREAM".into(),
        other => format!("attribute {other}"),
    };
    if stream.name.units().is_empty() {
        ty
    } else {
        format!("{ty}:{}", display(&stream.name))
    }
}

/// Size of a file's contents: its unnamed `$DATA` stream.
pub(crate) fn data_size(file: &File) -> u64 {
    file.stream(AttrType::DATA, "").map_or(0, Stream::size)
}

/// Bytes that the streams of `file` take up outside the MFT.
fn allocated(file: &File, cluster: u64) -> u64 {
    let clusters = file
        .streams
        .iter()
        .flat_map(|stream| match &stream.content {
            Content::Resident(_) => &[][..],
            Content::NonResident(data) => &data.runs,
        });
    let real = clusters.filter(|run| run.lcn.is_some());
    real.fold(0u64, |sum, run| sum.saturating_add(run.clusters))
        .saturating_mul(cluster)
}

const TICKS_PER_SECOND: u64 = 10_000_000;
/// 1601-01-01 as a count of days from 0000-03-01.
const EPOCH_DAY: u64 = 584_694;

/// Renders a FILETIME, 100 ns ticks since 1601-01-01 UTC, as an RFC 3339 timestamp.
pub(crate) fn timestamp(filetime: u64) -> String {
    let (seconds, ticks) = (filetime / TICKS_PER_SECOND, filetime % TICKS_PER_SECOND);
    let (days, second) = (seconds / 86_400, seconds % 86_400);
    // Days to civil date after Howard Hinnant's algorithm: count from 0000-03-01, so that the
    // leap day ends a year, in eras of 400 years.
    let day = days + EPOCH_DAY;
    let (era, day_of_era) = (day / 146_097, day % 146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day_of_month = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    };
    let year = era * 400 + year_of_era + u64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day_of_month:02}T{:02}:{:02}:{:02}.{ticks:07}Z",
        second / 3600,
        second % 3600 / 60,
        second % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn globs_backtrack_only_as_far_as_the_last_star() {
        let matches = |pattern: &str, name: &str| {
            let chars = |text: &str| text.chars().collect::<Vec<_>>();
            glob(&chars(pattern), &chars(name))
        };
        assert!(matches("*.jpg", "holiday.jpg"));
        assert!(!matches("*.jpg", "holiday.jpeg"));
        assert!(
            matches("a*b*c", "a-b-b-c"),
            "the second star gives back a b"
        );
        assert!(!matches("a*b*c", "a-b-b-"));
        assert!(matches("?t?", "été"), "one character, not one byte");
        assert!(!matches("?", ""));
        assert!(matches("**", ""));
        assert!(matches("report-??.*", "report-07.tar.gz"));
        assert!(!matches("report", "report-07"), "the whole name must match");
    }

    #[test]
    fn renders_filetimes_as_calendar_dates() {
        assert_eq!(timestamp(0), "1601-01-01T00:00:00.0000000Z");
        assert_eq!(
            timestamp(116_444_736_000_000_000),
            "1970-01-01T00:00:00.0000000Z"
        );
        // The last tick of a leap day in a year divisible by 400, and the first one after.
        let march = 125_963_424_000_000_000;
        assert_eq!(timestamp(march - 1), "2000-02-29T23:59:59.9999999Z");
        assert_eq!(timestamp(march), "2000-03-01T00:00:00.0000000Z");
        // 1900 was no leap year.
        assert_eq!(
            timestamp(94_405_824_000_000_000),
            "1900-03-01T00:00:00.0000000Z"
        );

        // And back: a date is its first tick.
        let parsed = |text: &str| text.parse::<FileTime>().map(|time| time.0);
        assert_eq!(parsed("1601-01-01"), Ok(0));
        assert_eq!(parsed("1970-01-01T00:00:00Z"), Ok(116_444_736_000_000_000));
        assert_eq!(parsed("2000-03-01"), Ok(march));
        assert_eq!(parsed("2000-02-29T23:59:59Z"), Ok(march - TICKS_PER_SECOND));
        for invalid in [
            "1900-02-29",
            "1600-12-31",
            "2000-13-01",
            "2000-1-01",
            "+200-01-01",
            "2000-01-01T24:00:00Z",
            "2000-01-01T00:00:00",
            "2000-01-01 00:00:00Z",
        ] {
            assert_eq!(parsed(invalid), Err(InvalidTime), "{invalid}");
        }
    }
}
