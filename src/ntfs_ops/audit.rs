//! Structural audit: who owns which cluster, whether `$Bitmap` and the directory indexes agree
//! with the MFT, and what stands between the volume and a conversion.

use std::fmt;
use std::ops::Range;

use crate::ext4_plan::{Blocker, Listed, Triage, triage};
use crate::ntfs_core::{
    AttrType, BlockReader, Content, Diagnostic, Hibernation, IndexEntry, LogFileState, VolumeModel,
    read_directory,
};
use serde::Serialize;

use crate::ntfs_ops::path::display;
use crate::ntfs_ops::query::{info, stream_label};
use crate::ntfs_ops::{PathIndex, VolumeInfo};

const BOOT: u64 = 7;
const BAD_CLUS: u64 = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Worth knowing, and nothing more.
    Info,
    /// An inconsistency or a state that costs no data, but that writing to the volume must
    /// not ignore.
    Warning,
    /// Structural damage.
    Corruption,
    /// Sound, but more than a conversion handles.
    Blocker,
}

#[derive(Debug, Serialize)]
pub struct Finding {
    pub severity: Severity,
    pub message: String,
    #[serde(flatten)]
    pub issue: Issue,
}

/// A stream that lays claim to clusters.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Claimant {
    pub record: u64,
    pub path: String,
    /// The attribute as NTFS writes it, `$DATA:name` for instance.
    pub stream: String,
}

impl fmt::Display for Claimant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            record,
            path,
            stream,
        } = self;
        write!(f, "{path} (record {record}, {stream})")
    }
}

/// What a finding is about, for programs; its message says the same in words.
#[derive(Debug, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Issue {
    /// Damage that the engine came across while parsing the volume.
    Diagnostic,
    /// The volume was left in a state that Windows means to pick up from.
    State,
    /// Two streams claim the same clusters.
    CrossLink {
        lcn: u64,
        clusters: u64,
        claimants: [Claimant; 2],
    },
    /// A stream lies on clusters that `$BadClus` lists as bad.
    OnBadClusters {
        lcn: u64,
        clusters: u64,
        claimant: Claimant,
    },
    /// Clusters that a stream claims are free in `$Bitmap`.
    Unmarked {
        lcn: u64,
        clusters: u64,
        claimant: Claimant,
    },
    /// Clusters that are allocated in `$Bitmap` belong to nothing.
    Leak {
        lcn: u64,
        clusters: u64,
    },
    /// Parts of a directory's index cannot be read; `unlisted` of its names are not in the
    /// rest.
    DamagedIndex {
        directory: u64,
        path: String,
        unlisted: usize,
    },
    /// A file names a directory whose index does not list it.
    MissingIndexEntry {
        directory: u64,
        record: u64,
        path: String,
    },
    /// A directory's index lists a name that no file has.
    StaleIndexEntry {
        directory: u64,
        record: u64,
        path: String,
    },
    /// A directory's index lists a name under a key that places it in another directory:
    /// `parent`, at sequence number `parent_sequence`.
    MisplacedIndexEntry {
        directory: u64,
        record: u64,
        path: String,
        parent: u64,
        parent_sequence: u16,
    },
    /// A directory's index lists a name of a file more than once.
    DuplicateIndexEntry {
        directory: u64,
        record: u64,
        path: String,
    },
    /// A file without a name, or with one in what is no live directory.
    Orphan {
        record: u64,
        path: String,
    },
    /// Directories that contain one another.
    Cycle {
        records: Vec<u64>,
    },
    /// A directory with a second name, which NTFS allows no directory.
    DirectoryLink {
        record: u64,
        parent: u64,
    },
    ClusterSize {
        cluster_size: u32,
    },
    /// A volume of more bytes than a conversion lays an ext4 filesystem out over.
    VolumeTooLarge {
        bytes: u64,
    },
    /// `$BadClus` lists bad clusters.
    BadClusters {
        clusters: u64,
    },
    /// Files that use what conversion does not carry over, or not as it is.
    Unsupported {
        feature: Feature,
        files: u64,
        /// What their contents add up to.
        bytes: u64,
        /// Paths of the first few.
        examples: Vec<String>,
    },
}

/// What about a file a conversion does not carry over, or not as it is: everything that a
/// plan refuses a file for, by the name that the plan has for it, and what it carries over
/// with a warning.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Feature {
    Encrypted,
    Compressed,
    Wof,
    Dedup,
    Cloud,
    UnknownReparse,
    /// A name that Linux cannot hold: too long in UTF-8, invalid UTF-16, `/` or NUL, or one of
    /// `.` and `..`.
    Name,
    /// A name that another entry of the same directory has too.
    DuplicateName,
    /// A name in the root directory that a conversion needs for itself: `lost+found` or
    /// `.fswitch`.
    ReservedName,
    /// A link whose target ext4 cannot hold, or a link that is a directory with entries.
    Link,
    /// More links than ext4 counts for a file, or for a directory without a hash tree.
    TooManyLinks,
    /// A FIFO, socket or device node, as WSL 1 and the kernel's ntfs3 mark them in `$LXMOD`,
    /// WSL 2 by a reparse tag, and Interix and ntfs-3g a device node by its contents.
    SpecialFile,
    /// A file of more bytes than an ext4 file holds.
    TooLarge,
    AlternateStream,
    /// No alternate stream but the `Zone.Identifier` that browsers leave on downloads, which
    /// a conversion is in the way of unless it is told to leave the stream out.
    ZoneIdentifier,
    /// A junction or absolute symlink, whose target only means something to Windows.
    AbsoluteLink,
    /// A symlink as Interix and ntfs-3g keep one, in the contents of a file with the system
    /// attribute. A conversion makes it the symlink that ntfs-3g shows, where Windows and
    /// the kernel's ntfs3 show the file.
    InterixSymlink,
}

/// Every reason that a plan has to refuse a file is one that an audit reports, under the
/// same name. A reason that is added to the one is missing here until it is added to the
/// other, and the compiler says so.
impl From<Blocker> for Feature {
    fn from(blocker: Blocker) -> Self {
        match blocker {
            Blocker::Encrypted => Self::Encrypted,
            Blocker::Compressed => Self::Compressed,
            Blocker::Wof => Self::Wof,
            Blocker::Dedup => Self::Dedup,
            Blocker::Cloud => Self::Cloud,
            Blocker::UnknownReparse => Self::UnknownReparse,
            Blocker::Name => Self::Name,
            Blocker::DuplicateName => Self::DuplicateName,
            Blocker::ReservedName => Self::ReservedName,
            Blocker::Link => Self::Link,
            Blocker::TooManyLinks => Self::TooManyLinks,
            Blocker::SpecialFile => Self::SpecialFile,
            Blocker::TooLarge => Self::TooLarge,
            Blocker::AlternateStream => Self::AlternateStream,
            Blocker::ZoneIdentifier => Self::ZoneIdentifier,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Summary {
    pub info: u64,
    pub warnings: u64,
    pub corruptions: u64,
    pub blockers: u64,
    /// Clusters that more than one stream claims, each counted once.
    pub cross_linked_clusters: u64,
    /// Clusters that a stream claims but `$Bitmap` has free.
    pub unmarked_clusters: u64,
    /// Clusters that `$Bitmap` has allocated to nothing.
    pub leaked_clusters: u64,
}

#[derive(Debug, Serialize)]
pub struct AuditReport {
    pub volume: VolumeInfo,
    pub summary: Summary,
    pub findings: Vec<Finding>,
}

impl AuditReport {
    fn push(&mut self, severity: Severity, issue: Issue, message: String) {
        let summary = &mut self.summary;
        *match severity {
            Severity::Info => &mut summary.info,
            Severity::Warning => &mut summary.warnings,
            Severity::Corruption => &mut summary.corruptions,
            Severity::Blocker => &mut summary.blockers,
        } += 1;
        self.findings.push(Finding {
            severity,
            message,
            issue,
        });
    }
}

/// Checks the volume's structures against one another. Reads directory indexes, and nothing
/// else that the model does not already hold.
pub fn audit(reader: &dyn BlockReader, model: &VolumeModel, index: &PathIndex) -> AuditReport {
    let mut report = AuditReport {
        volume: info(model),
        summary: Summary::default(),
        findings: Vec::new(),
    };
    for diagnostic in &model.diagnostics {
        // Nothing consults the backup boot sector for as long as the primary can be read.
        let severity = match diagnostic {
            Diagnostic::BackupBootMismatch
            | Diagnostic::BackupBootMissing { .. }
            | Diagnostic::BackupBootUnreadable(_) => Severity::Warning,
            _ => Severity::Corruption,
        };
        report.push(severity, Issue::Diagnostic, diagnostic.to_string());
    }
    state(model, &mut report);
    clusters(model, index, &mut report);
    indexes(reader, model, index, &mut report);
    tree(model, index, &mut report);
    readiness(model, index, &mut report);
    report
}

/// The first path of the file at index `file`, or its record number if it has none.
fn path_of(model: &VolumeModel, index: &PathIndex, file: usize) -> String {
    match index.nodes_of(file).first() {
        Some(&node) => index.path(node),
        None => format!("#{}", model.files[file].record),
    }
}

/// How the volume was left: flagged dirty, with an open journal, or hibernated.
fn state(model: &VolumeModel, report: &mut AuditReport) {
    let dirty = report.volume.dirty == Some(true);
    let mut note = |severity, message: &str| report.push(severity, Issue::State, message.into());
    if dirty {
        note(
            Severity::Warning,
            "$Volume flags the volume dirty: it was not cleanly dismounted, or chkdsk is due",
        );
    }
    match model.logfile {
        Some(LogFileState::Dirty) => note(
            Severity::Warning,
            "$LogFile holds transactions that were never replayed",
        ),
        Some(LogFileState::Corrupt) => note(
            Severity::Corruption,
            "$LogFile has a torn or invalid restart page, so its state is unknown",
        ),
        _ => {}
    }
    match model.hibernation {
        Hibernation::Hibernated => note(
            Severity::Warning,
            "Windows is hibernated or shut down with Fast Startup: its memory image expects \
             the volume as it is",
        ),
        Hibernation::Resuming => note(
            Severity::Warning,
            "Windows was interrupted while resuming from hibernation",
        ),
        Hibernation::Unknown => note(
            Severity::Warning,
            "there is no telling whether Windows is hibernated: hiberfil.sys cannot be read",
        ),
        Hibernation::Inactive => {}
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Owner {
    /// The boot sector, which is where it is whatever became of `$Boot`'s record.
    BootSector,
    Stream {
        file: usize,
        stream: usize,
    },
}

/// Clusters `start..end` as one run of a stream claims them.
#[derive(Clone, Copy)]
struct Claim {
    start: u64,
    end: u64,
    owner: Owner,
}

/// Sorts every run on the volume by where it starts and sweeps over them once, which finds
/// the clusters claimed twice and, laid over `$Bitmap`'s free extents, those that the bitmap
/// and the runs disagree on. The clusters that `$BadClus` lists are swept apart from the rest:
/// lying on one is another matter than sharing it, and must hide neither. Time and memory grow
/// with the number of runs, not with the size of the volume.
fn clusters(model: &VolumeModel, index: &PathIndex, report: &mut AuditReport) {
    let files = &model.files;
    let total = model.boot.total_clusters();
    let mut claims = vec![Claim {
        start: 0,
        end: 1,
        owner: Owner::BootSector,
    }];
    let mut listed = Vec::new();
    for (file, entry) in files.iter().enumerate() {
        for (stream, entry) in entry.streams.iter().enumerate() {
            let Content::NonResident(data) = &entry.content else {
                continue;
            };
            let owner = Owner::Stream { file, stream };
            let bad = files[file].record == BAD_CLUS
                && entry.ty == AttrType::DATA
                && entry.name == *"$Bad";
            // The engine reports runs that leave the volume; what lies within still counts.
            let runs = data.runs.iter().filter_map(|run| {
                let start = run.lcn?;
                let end = start.saturating_add(run.clusters).min(total);
                (start < end).then_some(Claim { start, end, owner })
            });
            if bad {
                listed.extend(runs);
            } else {
                claims.extend(runs);
            }
        }
    }
    // Stable, so that of two claims to the same clusters the lower record comes first.
    claims.sort_by_key(|claim| claim.start);
    listed.sort_by_key(|claim| claim.start);
    // The bad clusters as ranges that neither overlap nor touch.
    let mut bad: Vec<Claim> = Vec::with_capacity(listed.len());
    for claim in listed {
        match bad.last_mut() {
            Some(last) if last.end >= claim.start => last.end = last.end.max(claim.end),
            _ => bad.push(claim),
        }
    }

    let record = |owner| match owner {
        Owner::BootSector => BOOT,
        Owner::Stream { file, .. } => files[file].record,
    };
    let claimant = |owner| match owner {
        Owner::BootSector => Claimant {
            record: BOOT,
            path: "/$Boot".into(),
            stream: "boot sector".into(),
        },
        Owner::Stream { file, stream } => Claimant {
            record: files[file].record,
            path: path_of(model, index, file),
            stream: stream_label(&files[file].streams[stream]),
        },
    };

    // The claims that reach past where the sweep stands: on a sound volume, never more than
    // the one it last came by.
    let mut active: Vec<&Claim> = Vec::new();
    // Where the cross-linked clusters counted so far end.
    let mut crossed = 0;
    for claim in &claims {
        active.retain(|held| held.end > claim.start);
        for held in &active {
            // `$Boot` is the boot sector's own file.
            if held.owner == Owner::BootSector && record(claim.owner) == BOOT {
                continue;
            }
            let (lcn, end) = (claim.start, claim.end.min(held.end));
            // Every overlap starts no earlier than the last, so what one adds to them all is
            // what lies past their end.
            report.summary.cross_linked_clusters += end.saturating_sub(crossed.max(lcn));
            crossed = crossed.max(end);
            let claimants = [claimant(held.owner), claimant(claim.owner)];
            let message = format!(
                "clusters {lcn}..{end} are claimed by both {} and {}",
                claimants[0], claimants[1]
            );
            let issue = Issue::CrossLink {
                lcn,
                clusters: end - lcn,
                claimants,
            };
            report.push(Severity::Corruption, issue, message);
        }
        active.push(claim);

        let first = bad.partition_point(|bad| bad.end <= claim.start);
        for bad in bad[first..].iter().take_while(|bad| bad.start < claim.end) {
            let (lcn, end) = (claim.start.max(bad.start), claim.end.min(bad.end));
            let claimant = claimant(claim.owner);
            let message =
                format!("{claimant} lies on clusters {lcn}..{end}, which $BadClus lists as bad");
            let issue = Issue::OnBadClusters {
                lcn,
                clusters: end - lcn,
                claimant,
            };
            report.push(Severity::Corruption, issue, message);
        }
    }
    let clusters: u64 = bad.iter().map(|bad| bad.end - bad.start).sum();
    if clusters != 0 {
        let message = format!("$BadClus lists {clusters} bad clusters");
        report.push(Severity::Blocker, Issue::BadClusters { clusters }, message);
    }

    // Without a usable `$Bitmap`, which the engine has reported, there is nothing to compare.
    let Some(bitmap) = &model.bitmap else {
        return;
    };
    // Every claimed cluster with the first to claim it, in ascending order. A bad cluster is
    // `$BadClus`'s own unless a file lies on it.
    claims.extend(bad);
    claims.sort_by_key(|claim| claim.start);
    let mut owned = Vec::with_capacity(claims.len());
    let mut covered = 0;
    for claim in &claims {
        if claim.end > covered {
            owned.push((claim.start.max(covered)..claim.end, claim.owner));
            covered = claim.end;
        }
    }
    overlay(owned, bitmap.free_extents(), total, |range, owner, free| {
        let (lcn, clusters) = (range.start, range.end - range.start);
        let range = format!("clusters {lcn}..{}", range.end);
        match (owner, free) {
            (Some(owner), true) => {
                report.summary.unmarked_clusters += clusters;
                let claimant = claimant(owner);
                let message = format!("{range} belong to {claimant} but are free in $Bitmap");
                let issue = Issue::Unmarked {
                    lcn,
                    clusters,
                    claimant,
                };
                report.push(Severity::Corruption, issue, message);
            }
            (None, false) => {
                report.summary.leaked_clusters += clusters;
                let message = format!("{range} are allocated in $Bitmap but belong to nothing");
                report.push(Severity::Warning, Issue::Leak { lcn, clusters }, message);
            }
            _ => {}
        }
    });
}

/// Walks `0..end` piece by piece, cutting wherever a range of either list starts or ends, and
/// tells `visit` who owns each piece and whether it is free. Both lists are in ascending order
/// and overlap nowhere.
fn overlay<T: Copy>(
    owned: impl IntoIterator<Item = (Range<u64>, T)>,
    free: impl Iterator<Item = Range<u64>>,
    end: u64,
    mut visit: impl FnMut(Range<u64>, Option<T>, bool),
) {
    let (mut owned, mut free) = (owned.into_iter().peekable(), free.peekable());
    let mut pos = 0;
    while pos < end {
        while owned.next_if(|(range, _)| range.end <= pos).is_some() {}
        while free.next_if(|range| range.end <= pos).is_some() {}
        let (owner, owned_edge) = match owned.peek() {
            Some((range, owner)) if range.start <= pos => (Some(*owner), range.end),
            Some((range, _)) => (None, range.start),
            None => (None, end),
        };
        let (is_free, free_edge) = match free.peek() {
            Some(range) if range.start <= pos => (true, range.end),
            Some(range) => (false, range.start),
            None => (false, end),
        };
        let next = owned_edge.min(free_edge);
        visit(pos..next, owner, is_free);
        pos = next;
    }
}

/// Holds every directory's `$I30` index against the names that the MFT places in it.
fn indexes(
    reader: &dyn BlockReader,
    model: &VolumeModel,
    index: &PathIndex,
    report: &mut AuditReport,
) {
    // Each name with the directory it lies in and the file it belongs to, by directory.
    let names = model.files.iter().flat_map(|file| {
        let names = file.names.iter();
        names.map(move |name| {
            let parent = (name.parent.record, name.parent.sequence);
            (parent, (file.record, file.sequence), &name.name)
        })
    });
    let mut names: Vec<_> = names.collect();
    names.sort_unstable();

    let directories = model.files.iter().enumerate();
    for (at, directory) in directories.filter(|(_, file)| file.is_directory) {
        let mut damage = Vec::new();
        let entries = read_directory(reader, &model.boot, directory, &mut damage);
        let own = (directory.record, directory.sequence);
        // An entry is keyed by a copy of the name that it lists, parent reference and all.
        let placed = |entry: &&IndexEntry| {
            let parent = entry.name.parent;
            (parent.record, parent.sequence) != own
        };
        let misplaced: Vec<_> = entries.iter().filter(placed).collect();
        let listed = entries.iter().map(|entry| {
            let file = (entry.file.record, entry.file.sequence);
            (file, &entry.name.name)
        });
        let mut listed: Vec<_> = listed.collect();
        listed.sort_unstable();
        let repeated = listed.windows(2).filter(|pair| pair[0] == pair[1]);
        let mut repeated: Vec<_> = repeated.map(|pair| pair[0]).collect();
        repeated.dedup();
        listed.dedup();
        let start = names.partition_point(|&(parent, ..)| parent < own);
        let expected = &names[start..names.partition_point(|&(parent, ..)| parent <= own)];

        let unlisted = expected.iter();
        let unlisted: Vec<_> = unlisted
            .filter(|&&(_, file, name)| listed.binary_search(&(file, name)).is_err())
            .collect();
        let known = |entry| expected.binary_search_by_key(entry, |&(_, file, name)| (file, name));
        let stale = listed.iter().filter(|&entry| known(entry).is_err());
        let stale: Vec<_> = stale.collect();
        let sound = damage.is_empty() && unlisted.is_empty() && stale.is_empty();
        if sound && misplaced.is_empty() && repeated.is_empty() {
            continue;
        }

        let path = path_of(model, index, at);
        let child = |name| format!("{}/{}", path.trim_end_matches('/'), display(name));
        let (directory, sequence) = own;
        // What a damaged block listed is anyone's guess, so the names that went with it are
        // only counted, once for all the blocks that the directory lost.
        if !damage.is_empty() {
            let damage: Vec<_> = damage.iter().map(Diagnostic::to_string).collect();
            let (damage, unlisted) = (damage.join("; "), unlisted.len());
            let message =
                format!("{path}: {damage}; {unlisted} names are in no block that is left");
            let issue = Issue::DamagedIndex {
                directory,
                path: path.clone(),
                unlisted,
            };
            report.push(Severity::Corruption, issue, message);
        }
        for &&(_, (record, _), name) in unlisted.iter().filter(|_| damage.is_empty()) {
            let path = child(name);
            let message = format!("{path} (record {record}) is not in its directory's index");
            let issue = Issue::MissingIndexEntry {
                directory,
                record,
                path,
            };
            report.push(Severity::Corruption, issue, message);
        }
        for &((record, _), name) in stale {
            let path = child(name);
            let message =
                format!("{path} is indexed as record {record}, which has no such name there");
            let issue = Issue::StaleIndexEntry {
                directory,
                record,
                path,
            };
            report.push(Severity::Corruption, issue, message);
        }
        for entry in misplaced {
            let (path, record) = (child(&entry.name.name), entry.file.record);
            let (parent, parent_sequence) = (entry.name.parent.record, entry.name.parent.sequence);
            let message = format!(
                "{path} is indexed under a key that places it in record {parent}, sequence \
                 {parent_sequence}, not in record {directory}, sequence {sequence}"
            );
            let issue = Issue::MisplacedIndexEntry {
                directory,
                record,
                path,
                parent,
                parent_sequence,
            };
            report.push(Severity::Corruption, issue, message);
        }
        for ((record, _), name) in repeated {
            let path = child(name);
            let message =
                format!("{path} (record {record}) is in its directory's index more than once");
            let issue = Issue::DuplicateIndexEntry {
                directory,
                record,
                path,
            };
            report.push(Severity::Corruption, issue, message);
        }
    }
}

/// What the path index had to route around: orphans, cycles and doubly named directories.
fn tree(model: &VolumeModel, index: &PathIndex, report: &mut AuditReport) {
    for &node in &index.orphans {
        let Some(file) = index.nodes()[node].file else {
            continue;
        };
        let (record, path) = (model.files[file].record, index.path(node));
        let message = format!("record {record} lies in no live directory; it is kept as {path}");
        report.push(
            Severity::Corruption,
            Issue::Orphan { record, path },
            message,
        );
    }
    for records in &index.cycles {
        let message = format!("directories {records:?} contain one another");
        let records = records.clone();
        report.push(Severity::Corruption, Issue::Cycle { records }, message);
    }
    for &(record, parent) in &index.dropped {
        let message = format!("directory {record} has a second name, in directory {parent}");
        let issue = Issue::DirectoryLink { record, parent };
        report.push(Severity::Corruption, issue, message);
    }
}

/// What a conversion to ext4 would refuse, or carry over other than as it is.
///
/// Which files those are is not decided here: the walk that a plan refuses a volume by is
/// the one that examines them, for a conversion that is asked for nothing in particular.
fn readiness(model: &VolumeModel, index: &PathIndex, report: &mut AuditReport) {
    let Triage {
        shape,
        blocked,
        absolute,
        interix,
    } = triage(model, index);
    if let Some(cluster_size) = shape.cluster_size {
        let message = format!("clusters of {cluster_size} bytes are no multiple of 4096");
        let issue = Issue::ClusterSize { cluster_size };
        report.push(Severity::Blocker, issue, message);
    }
    if let Some(bytes) = shape.too_large {
        let message =
            format!("a volume of {bytes} bytes is past the 256 TiB that a conversion handles");
        let issue = Issue::VolumeTooLarge { bytes };
        report.push(Severity::Blocker, issue, message);
    }

    let blocked = blocked.into_iter().map(|(blocker, listed)| {
        let (feature, what) = (Feature::from(blocker), blocker.describe());
        (Severity::Blocker, feature, what, listed)
    });
    let absolute = (
        Severity::Info,
        Feature::AbsoluteLink,
        "junctions and absolute symlinks, whose targets stay as they are",
        absolute,
    );
    let interix = (
        Severity::Info,
        Feature::InterixSymlink,
        "Interix symlinks from ntfs-3g, which become ext4 symlinks",
        interix,
    );
    let carried = [absolute, interix].into_iter();
    let carried = carried.filter(|(.., listed)| listed.count != 0);
    for (severity, feature, what, listed) in blocked.chain(carried) {
        let Listed {
            count: files,
            bytes,
            examples,
        } = listed;
        let more = if files > examples.len() as u64 {
            ", …"
        } else {
            ""
        };
        let examples_shown = examples.join(", ");
        let message = format!("{what}: {files}, of {bytes} bytes in all: {examples_shown}{more}");
        let issue = Issue::Unsupported {
            feature,
            files,
            bytes,
            examples,
        };
        report.push(severity, issue, message);
    }
}
