//! What must hold before a layout is worth working out: the state that the volume was left
//! in, and what each file to carry over is made of.

use std::collections::BTreeMap;
use std::mem;
use std::ops::Range;

use crate::ntfs_core::{
    AttrType, Content as Stored, Diagnostic, File, Hibernation, InterixKind, LogFileState,
    ReparseKind, Stream, VolumeInformation, VolumeModel,
};
use crate::ntfs_ops::{AuditReport, Finding, Issue, PathIndex, Severity};

use crate::ext4_plan::geometry::Span;
use crate::ext4_plan::refusal::{EXAMPLES, listed};
use crate::ext4_plan::{
    ANCHOR_INO, BLOCK_SIZE, Blocker, DirEntry, FIRST_INO, FSWITCH_INO, Kind, LOST_FOUND_INO,
    MAX_FILE_BLOCKS, PlanOptions, ROOT_INO, Refusal, Times, Timestamp, UNDO_INO,
};

const BAD_CLUS: u64 = 8;
/// What Windows keeps in the root directory for itself, and Linux has no use for.
const WINDOWS_SYSTEM: [&str; 4] = [
    "System Volume Information",
    "pagefile.sys",
    "hiberfil.sys",
    "swapfile.sys",
];
const LOST_FOUND: &str = "lost+found";
const FSWITCH: &str = ".fswitch";
/// The longest symlink target: a block, less the NUL that ends it.
const MAX_TARGET: usize = BLOCK_SIZE as usize - 1;
/// Bytes of a directory block that entries fill; a checksum takes the twelve that are left.
const DIR_BLOCK: usize = BLOCK_SIZE as usize - 12;
/// The most links that ext4 counts for an inode. Only a directory with a hash tree may have
/// more, and no directory has one before the conversion is finalized.
const LINK_MAX: u16 = 65000;
/// `FILE_ATTRIBUTE_ENCRYPTED`, which EFS sets on what it encrypts.
const ENCRYPTED: u32 = 0x4000;
/// The bits of a mode that say what kind of file it is the mode of.
const S_IFMT: u32 = 0o170_000;

/// The clusters that `$BadClus` lists as bad.
pub(crate) fn bad_clusters(model: &VolumeModel) -> Vec<Range<u64>> {
    let bad = model.file(BAD_CLUS);
    let bad = bad.and_then(|file| file.stream(AttrType::DATA, "$Bad"));
    let Some(Stored::NonResident(data)) = bad.map(|stream| &stream.content) else {
        return Vec::new();
    };
    let listed = data.runs.iter().filter_map(|run| {
        let lcn = run.lcn?;
        Some(lcn..lcn.saturating_add(run.clusters))
    });
    listed.collect()
}

/// Refusals over the volume as a whole: damage, how it was last shut down, and its geometry.
pub(crate) fn state(
    model: &VolumeModel,
    audit: &AuditReport,
    options: &PlanOptions,
) -> Vec<Refusal> {
    let mut refusals = Vec::new();
    // A conversion wipes the backup boot sector, so one that is not where or what it should
    // be is in the way, though nothing is wrong with the volume for it.
    let backup = |diagnostic: &&Diagnostic| {
        matches!(
            diagnostic,
            Diagnostic::BackupBootMismatch
                | Diagnostic::BackupBootMissing { .. }
                | Diagnostic::BackupBootUnreadable(_)
        )
    };
    let (backup, damage): (Vec<_>, Vec<_>) = model.diagnostics.iter().partition(backup);
    // Whatever could not be read at all has left a diagnostic that says why.
    let unread = model.bitmap.is_none() || model.volume_info.is_none() || model.logfile.is_none();
    // A torn `$LogFile` is the one state that the audit counts as damage. It has a refusal
    // of its own below, and nothing about it makes the tree any less reliable.
    let torn = |finding: &&Finding| {
        finding.severity == Severity::Corruption && matches!(finding.issue, Issue::State)
    };
    let torn = audit.findings.iter().filter(torn).count() as u64;
    let corruptions = audit.summary.corruptions.saturating_sub(torn);
    let corruptions = corruptions.max(damage.len() as u64);
    if corruptions != 0 || unread {
        let corruptions = corruptions.max(1);
        refusals.push(Refusal::Corrupt { corruptions });
    }
    refusals.extend(backup.into_iter().map(|diagnostic| Refusal::BackupBoot {
        problem: diagnostic.to_string(),
    }));
    // The anchor would hold on to them like to anything else that `$Bitmap` has allocated,
    // but a bitmap that is wrong about them is not one to build on.
    let clusters = audit.summary.leaked_clusters;
    if clusters != 0 {
        refusals.push(Refusal::LeakedClusters { clusters });
    }

    let unclean = VolumeInformation::DIRTY | VolumeInformation::CHKDSK_UNDERWAY;
    if model
        .volume_info
        .is_some_and(|volume| volume.flags & unclean != 0)
    {
        refusals.push(Refusal::Dirty);
    }
    // `Empty` is how mkntfs and ntfs-3g leave a journal that holds nothing.
    refusals.extend(match model.logfile {
        Some(LogFileState::Dirty) => Some(Refusal::UnreplayedJournal),
        Some(LogFileState::Corrupt) => Some(Refusal::UnknownJournal),
        _ => None,
    });
    refusals.extend(match model.hibernation {
        Hibernation::Hibernated | Hibernation::Resuming => Some(Refusal::Hibernated),
        Hibernation::Unknown => Some(Refusal::UnknownHibernation),
        Hibernation::Inactive => None,
    });
    let cluster_size = model.boot.cluster_size;
    let shape = Shape::of(model);
    let span = shape.span;
    if let Some(cluster_size) = shape.cluster_size {
        refusals.push(Refusal::ClusterSize { cluster_size });
    }
    if let Some(bytes) = shape.too_large {
        refusals.push(Refusal::VolumeTooLarge { bytes });
    }
    let bad = bad_clusters(model);
    // Where a cluster starts, in bytes, which say so whatever the size of a cluster.
    let at = |cluster: u64| cluster.saturating_mul(cluster_size.into());
    let under_header = |bad: &Range<u64>| at(bad.start) < span.header() * BLOCK_SIZE;
    // e2fsprogs reads the list of the bad blocks inode in 32 bits, and takes the highest
    // number that these hold for none at all.
    let past_bad_blocks_inode = |bad: &Range<u64>| at(bad.end) > u64::from(u32::MAX) * BLOCK_SIZE;
    let (under_header, past_bad_blocks_inode) = (
        bad.iter().any(under_header),
        bad.iter().any(past_bad_blocks_inode),
    );
    if !bad.is_empty() && (under_header || past_bad_blocks_inode || !options.map_bad_blocks) {
        refusals.push(Refusal::BadClusters {
            clusters: bad.iter().map(|bad| bad.end - bad.start).sum(),
            under_header,
            past_bad_blocks_inode,
        });
    }
    refusals
}

/// What the size of a volume and of its clusters has against a conversion, whatever is on
/// the volume.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Shape {
    pub(crate) span: Span,
    /// The size of a cluster, if it is no multiple of an ext4 block.
    pub(crate) cluster_size: Option<u32>,
    /// The size of the volume in bytes, if it is more than the layout has numbers for.
    pub(crate) too_large: Option<u64>,
}

impl Shape {
    pub(crate) fn of(model: &VolumeModel) -> Self {
        let cluster_size = model.boot.cluster_size;
        let span = Span::of(&model.boot);
        Self {
            span,
            cluster_size: Some(cluster_size)
                .filter(|&size| !u64::from(size).is_multiple_of(BLOCK_SIZE)),
            too_large: span.too_large().then_some(span.backup_vbr_offset),
        }
    }
}

/// Everything that the ext4 filesystem holds, before any of it has a block.
#[derive(Debug)]
pub(crate) struct Namespace<'m> {
    pub(crate) root: Planned<'m>,
    /// Every other inode from [`FIRST_INO`] on, in the order of their numbers.
    pub(crate) rest: Vec<Planned<'m>>,
    /// When the NTFS root directory last changed.
    pub(crate) stamp: Timestamp,
    pub(crate) warnings: Vec<String>,
}

/// An inode to be.
#[derive(Debug)]
pub(crate) struct Planned<'m> {
    pub(crate) kind: Kind,
    pub(crate) mode: u16,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    pub(crate) times: Times,
    pub(crate) links: u16,
    pub(crate) content: Content<'m>,
}

#[derive(Debug)]
pub(crate) enum Content<'m> {
    /// A file's unnamed `$DATA`, which a file without contents can do without.
    Data(Option<&'m Stream>),
    /// The entries of each block. While the tree is walked, the one block holds them all.
    Directory(Vec<Vec<DirEntry>>),
    /// A symlink's target.
    Link(Box<[u8]>),
    /// `/.fswitch/ntfs-anchor`.
    Anchor,
    /// `/.fswitch/undo`.
    Undo,
}

impl<'m> Planned<'m> {
    /// An inode that the conversion adds of its own, which root owns.
    fn added(kind: Kind, mode: u16, stamp: Timestamp, content: Content<'m>) -> Self {
        let times = Times {
            accessed: stamp,
            changed: stamp,
            modified: stamp,
            created: stamp,
        };
        Self {
            kind,
            mode,
            uid: 0,
            gid: 0,
            times,
            links: 1,
            content,
        }
    }

    /// The inode that `file` becomes, with the owner and mode that WSL left it, if any.
    fn of(file: &File, kind: Kind, content: Content<'m>, options: &PlanOptions) -> Self {
        let mode = match (kind, file.wsl.mode) {
            // A symlink's own mode means nothing.
            (Kind::Symlink, _) => 0o777,
            (_, Some(mode)) => (mode & 0o7777) as u16,
            (Kind::Directory, None) => 0o777 & !options.umask,
            (_, None) => 0o666 & !options.umask,
        };
        let stamp = Timestamp::from_filetime;
        let times = file.standard_info.map(|info| Times {
            accessed: stamp(info.accessed),
            changed: stamp(info.mft_modified),
            modified: stamp(info.modified),
            created: stamp(info.created),
        });
        Self {
            kind,
            mode,
            uid: file.wsl.uid.unwrap_or(options.uid),
            gid: file.wsl.gid.unwrap_or(options.gid),
            times: times.unwrap_or_default(),
            links: 0,
            content,
        }
    }
}

/// How many there are of something, what their contents add up to, and where the first few
/// of them are.
#[derive(Debug, Default)]
pub(crate) struct Listed {
    pub(crate) count: u64,
    /// Bytes of the unnamed `$DATA` of each, added up.
    pub(crate) bytes: u64,
    pub(crate) examples: Vec<String>,
}

impl Listed {
    fn add(&mut self, bytes: u64, path: impl FnOnce() -> String) {
        self.count += 1;
        self.bytes = self.bytes.saturating_add(bytes);
        if self.examples.len() < EXAMPLES {
            self.examples.push(path());
        }
    }
}

/// Files that stand in the way, by what it is about them.
#[derive(Default)]
struct Tally(BTreeMap<Blocker, Listed>);

impl Tally {
    fn add(&mut self, blocker: Blocker, bytes: u64, path: impl FnOnce() -> String) {
        self.0.entry(blocker).or_default().add(bytes, path);
    }
}

/// Bytes of the contents of `file`: its unnamed `$DATA`.
fn contents(file: &File) -> u64 {
    file.stream(AttrType::DATA, "").map_or(0, Stream::size)
}

/// What is carried over other than as it is, and what a refusal has to say besides which
/// files it is about.
#[derive(Default)]
struct Notes {
    /// Junctions and absolute symlinks.
    absolute: Listed,
    /// Symlinks as Interix and ntfs-3g keep them, which become symlinks of ext4.
    interix: Listed,
    /// Alternate data streams that are left out.
    dropped: Listed,
    /// Bytes that the LZNT1-compressed streams expand to.
    compressed: u64,
    /// Bytes that the WOF-compressed files expand to.
    wof: u64,
}

fn entry(ino: u32, kind: Kind, name: &str) -> DirEntry {
    let name = name.into();
    DirEntry { ino, kind, name }
}

/// The two entries that every directory starts with.
fn dots(ino: u32, parent: u32) -> Vec<DirEntry> {
    let directory = Kind::Directory;
    vec![entry(ino, directory, "."), entry(parent, directory, "..")]
}

/// Where the inode `ino` is in [`Namespace::rest`].
fn slot(ino: u32) -> usize {
    (ino - FIRST_INO) as usize
}

/// What walking the tree of a volume finds: an inode for every file that is carried over,
/// an entry in its directory for every name, and whatever of them is in the way.
struct Survey<'m> {
    root: Planned<'m>,
    rest: Vec<Planned<'m>>,
    stamp: Timestamp,
    /// Whether the root directory has no record, which is damage: the root that there is
    /// here is then one that stands in for it, so that what is known to lie in it can be
    /// examined all the same.
    rootless: bool,
    tally: Tally,
    notes: Notes,
    /// Windows system files in the root directory that are left out.
    excluded: u64,
}

/// Walks the tree once and examines every file in it that a conversion with `options`
/// would carry over. This is the one place that decides what is in a conversion's way:
/// [`walk`] refuses by what it finds, and [`triage`] reports it.
///
/// NTFS's own metadata files are left out, and so are the Windows system files in the root
/// directory unless `options` asks for them.
fn survey<'m>(model: &'m VolumeModel, index: &PathIndex, options: &PlanOptions) -> Survey<'m> {
    let nodes = index.nodes();
    let root = nodes[0].file.map(|file| &model.files[file]);
    let stamp = root.and_then(|root| root.standard_info);
    let stamp = stamp.map_or_else(Timestamp::default, |info| {
        Timestamp::from_filetime(info.modified)
    });
    let directory = Kind::Directory;
    let (mut tally, mut notes) = (Tally::default(), Notes::default());
    // The root directory has streams and can be a link like any other, though to nothing
    // that could stand in for it.
    if let Some(root) = root {
        let path = || index.path(0);
        let mut block = |blocker| tally.add(blocker, contents(root), path);
        if examine(root, options, &path, &mut block, &mut notes).0 != directory {
            block(Blocker::Link);
        }
    }
    let mut entries = dots(ROOT_INO, ROOT_INO);
    entries.push(entry(LOST_FOUND_INO, directory, LOST_FOUND));
    entries.push(entry(FSWITCH_INO, directory, FSWITCH));
    let entries = Content::Directory(vec![entries]);
    let mut root = match root {
        Some(root) => Planned::of(root, directory, entries, options),
        None => Planned::added(directory, 0o755, stamp, entries),
    };
    let mut fswitch = dots(FSWITCH_INO, ROOT_INO);
    fswitch.push(entry(ANCHOR_INO, Kind::Regular, "ntfs-anchor"));
    fswitch.push(entry(UNDO_INO, Kind::Regular, "undo"));
    let lost_found = Content::Directory(vec![dots(LOST_FOUND_INO, ROOT_INO)]);
    let mut rest = vec![
        Planned::added(directory, 0o700, stamp, lost_found),
        Planned::added(directory, 0o700, stamp, Content::Directory(vec![fswitch])),
        Planned::added(Kind::Regular, 0o400, stamp, Content::Anchor),
        Planned::added(Kind::Regular, 0o600, stamp, Content::Undo),
    ];
    // The node that each of `rest` was first found as, which is where its path comes from,
    // and the bytes of its contents.
    let mut found_as = vec![0; rest.len()];
    let mut sizes = vec![0; rest.len()];

    // The inode of each node and of each file; zero for what is left out.
    let mut ino_of_node = vec![0; nodes.len()];
    let mut ino_of_file = vec![0; model.files.len()];
    ino_of_node[0] = ROOT_INO;
    let mut excluded = 0u64;
    for (id, node) in nodes.iter().enumerate().skip(1) {
        let parent = ino_of_node[node.parent];
        let (Some(at), Some(link)) = (node.file, node.link) else {
            continue;
        };
        if parent == 0 || node.system {
            continue;
        }
        let file = &model.files[at];
        let name = &file.names[link].name;
        let system = |system: &&str| name.eq_ignore_ascii_case(system);
        if node.parent == 0 && !options.include_system && WINDOWS_SYSTEM.iter().any(system) {
            excluded += 1;
            continue;
        }
        let path = || index.path(id);
        let bytes = contents(file);
        // A name that ext4 cannot hold gets no entry, and so is in no other name's way.
        let name = name.to_path_component().ok();
        if name.is_none() {
            tally.add(Blocker::Name, bytes, path);
        }
        if ino_of_file[at] == 0 {
            let mut block = |blocker| tally.add(blocker, bytes, path);
            let (kind, mut content) = examine(file, options, &path, &mut block, &mut notes);
            // Windows keeps a link to a directory as a directory, though an empty one.
            if kind == Kind::Symlink && !index.children(id).is_empty() {
                block(Blocker::Link);
            }
            // Memory runs out long before the 32 bits of an inode number do.
            let ino = FIRST_INO + rest.len() as u32;
            if kind == directory {
                content = Content::Directory(vec![dots(ino, parent)]);
            }
            ino_of_file[at] = ino;
            rest.push(Planned::of(file, kind, content, options));
            found_as.push(id);
            sizes.push(bytes);
        }
        let ino = ino_of_file[at];
        ino_of_node[id] = ino;
        let kind = rest[slot(ino)].kind;
        let siblings = match parent {
            ROOT_INO => &mut root.content,
            parent => &mut rest[slot(parent)].content,
        };
        // What lies in a link has been reported along with the link.
        if let (Content::Directory(blocks), Some(name)) = (siblings, name) {
            blocks[0].push(DirEntry { ino, kind, name });
            let links = &mut rest[slot(ino)].links;
            // The first name too many is the one that the file is reported for.
            if *links == LINK_MAX {
                tally.add(Blocker::TooManyLinks, bytes, path);
            }
            *links = links.saturating_add(1);
        }
    }

    let directories = [(&mut root, 0, true)].into_iter().chain(
        rest.iter_mut()
            .zip(found_as)
            .map(|(planned, node)| (planned, node, false)),
    );
    for (planned, node, is_root) in directories {
        let Content::Directory(blocks) = &mut planned.content else {
            continue;
        };
        let entries = mem::take(&mut blocks[0]);
        // Of two entries with one name, the one that is reported is the one that came
        // later, which in the root directory is never one of the conversion's own.
        let mut names: Vec<_> = entries
            .iter()
            .map(|entry| (entry.name.as_str(), entry.ino))
            .collect();
        names.sort_unstable();
        for pair in names.windows(2).filter(|pair| pair[0].0 == pair[1].0) {
            let (name, ino) = pair[1];
            let reserved = is_root && [LOST_FOUND, FSWITCH].contains(&name);
            let blocker = if reserved {
                Blocker::ReservedName
            } else {
                Blocker::DuplicateName
            };
            let directory = index.path(node);
            let bytes = ino.checked_sub(FIRST_INO);
            let bytes = bytes.and_then(|slot| sizes.get(slot as usize));
            let bytes = bytes.copied().unwrap_or(0);
            tally.add(blocker, bytes, || {
                format!("{}/{name}", directory.trim_end_matches('/'))
            });
        }
        // Its own two entries and one for each directory in it. A count of 1, which stands
        // for not counting, is not for a directory without a hash tree to have.
        let links = entries.iter().filter(|entry| entry.kind == directory);
        let links = links.count();
        if links > usize::from(LINK_MAX) {
            tally.add(Blocker::TooManyLinks, 0, || index.path(node));
        }
        planned.links = links as u16;
        *blocks = pack(entries);
    }
    Survey {
        root,
        rest,
        stamp,
        rootless: nodes[0].file.is_none(),
        tally,
        notes,
        excluded,
    }
}

/// What of a volume is in the way of a conversion that leaves nothing out that it is not
/// asked to: the files, by what it is about them, and the size of the volume and of its
/// clusters.
#[derive(Debug)]
pub(crate) struct Triage {
    pub(crate) shape: Shape,
    /// The files that [`walk`] refuses, as it counts and lists them.
    pub(crate) blocked: Vec<(Blocker, Listed)>,
    /// Junctions and absolute symlinks, which are carried over with targets that lead
    /// nowhere on Linux.
    pub(crate) absolute: Listed,
    /// Interix symlinks, which are carried over as the symlinks that ntfs-3g shows them as,
    /// and not as the files that Windows and the kernel's ntfs3 do.
    pub(crate) interix: Listed,
}

/// Examines every file of the volume as [`walk`] does for a conversion that is asked for
/// nothing in particular, and reports what that would refuse rather than refusing.
///
/// Unlike a plan, this is for a volume in whatever state: one that is damaged has what is
/// left of its tree examined, down to a root directory that has no record.
pub(crate) fn triage(model: &VolumeModel, index: &PathIndex) -> Triage {
    let Survey { tally, notes, .. } = survey(model, index, &PlanOptions::default());
    Triage {
        shape: Shape::of(model),
        blocked: tally.0.into_iter().collect(),
        absolute: notes.absolute,
        interix: notes.interix,
    }
}

/// Gives every file that is carried over an inode and every name an entry in its directory,
/// or lists the files that cannot be carried over.
///
/// NTFS's own metadata files are left out, and so are the Windows system files in the root
/// directory unless `options` asks for them. What is left out keeps its clusters, which the
/// anchor holds on to.
pub(crate) fn walk<'m>(
    model: &'m VolumeModel,
    index: &PathIndex,
    options: &PlanOptions,
) -> Result<Namespace<'m>, Vec<Refusal>> {
    let Survey {
        root,
        rest,
        stamp,
        rootless,
        tally,
        notes,
        excluded,
    } = survey(model, index, options);
    // A root directory without a record is damage, which never gets this far.
    if rootless {
        return Err(vec![Refusal::Corrupt { corruptions: 1 }]);
    }
    if !tally.0.is_empty() {
        let blockers = tally.0.into_iter();
        let refusal = |(blocker, listed): (Blocker, Listed)| Refusal::Files {
            blocker,
            files: listed.count,
            uncompressed_bytes: match blocker {
                Blocker::Compressed => Some(notes.compressed),
                Blocker::Wof => Some(notes.wof),
                _ => None,
            },
            examples: listed.examples,
        };
        return Err(blockers.map(refusal).collect());
    }
    let mut warnings = Vec::new();
    let mut note = |count: u64, what: &str| {
        if count != 0 {
            warnings.push(format!("{what}: {count}"));
        }
    };
    note(
        excluded,
        "Windows system files that are left out, and keep their clusters until the conversion \
         is finalized, unless --include-system carries them over",
    );
    note(
        notes.absolute.count,
        "junctions and absolute symlinks that keep their Windows targets, which lead nowhere \
         on Linux",
    );
    note(
        notes.interix.count,
        "Interix symlinks from ntfs-3g that become ext4 symlinks",
    );
    let Listed {
        count, examples, ..
    } = notes.dropped;
    if count != 0 {
        let dropped = listed(count, &examples);
        warnings.push(format!(
            "alternate data streams that are left out: {dropped}"
        ));
    }
    Ok(Namespace {
        root,
        rest,
        stamp,
        warnings,
    })
}

/// Decides what `file`, which is found at `path`, becomes, and reports through `block`
/// whatever keeps it from being carried over. A file that is blocked still becomes something,
/// so that the rest of the tree can be examined around it.
fn examine<'m>(
    file: &'m File,
    options: &PlanOptions,
    path: &dyn Fn() -> String,
    block: &mut dyn FnMut(Blocker),
    notes: &mut Notes,
) -> (Kind, Content<'m>) {
    let data = || {
        let streams = file.streams.iter();
        streams.filter(|stream| stream.ty == AttrType::DATA)
    };
    // A directory that EFS has marked has no stream to say so, only the attribute.
    let marked = |info: crate::ntfs_core::StandardInformation| info.dos_attributes & ENCRYPTED != 0;
    if data().any(|stream| stream.encrypted) || file.standard_info.is_some_and(marked) {
        block(Blocker::Encrypted);
    }
    let mut compressed = data().filter(|stream| stream.compressed).peekable();
    if compressed.peek().is_some() {
        block(Blocker::Compressed);
        let expanded = |bytes: u64, stream: &Stream| bytes.saturating_add(stream.size());
        notes.compressed = compressed.fold(notes.compressed, expanded);
    }
    // WSL 1 and the kernel's ntfs3 keep a FIFO, a socket or a device node as a file that
    // only its mode tells from any other, and whose contents mean nothing. WSL 2 gives one a
    // reparse tag as well, and Interix and ntfs-3g keep the numbers of a device node as the
    // contents of a file. Whichever of them say so, the file is the one special file.
    let special =
        |mode: u32| matches!(mode & S_IFMT, 0o010_000 | 0o020_000 | 0o060_000 | 0o140_000);
    let reparse = file.reparse.as_ref().map(|reparse| &reparse.kind);
    let device = matches!(
        file.interix,
        Some(InterixKind::CharDevice { .. } | InterixKind::BlockDevice { .. })
    );
    if file.wsl.mode.is_some_and(special) || device || reparse == Some(&ReparseKind::WslSpecial) {
        block(Blocker::SpecialFile);
    }
    let alternate = || data().filter(|stream| !stream.name.units().is_empty());
    let zone = |stream: &Stream| stream.name.eq_ignore_ascii_case("Zone.Identifier");
    if options.drop_ads || (options.drop_zone_identifier && alternate().all(zone)) {
        for stream in alternate() {
            notes
                .dropped
                .add(stream.size(), || format!("{}:{}", path(), stream.name));
        }
    } else if !alternate().all(zone) {
        block(Blocker::AlternateStream);
    } else if alternate().next().is_some() {
        block(Blocker::ZoneIdentifier);
    }

    let text = |target: &crate::ntfs_core::NtfsName| String::from_utf16(target.units()).ok();
    let target = match reparse {
        // What Interix has for a target is a path as Linux writes them, separators and all.
        None => match &file.interix {
            Some(InterixKind::Symlink { target }) => Some(text(target).map(String::into_bytes)),
            _ => None,
        },
        // A path from the link's own directory means the same on Linux, separators aside.
        Some(ReparseKind::Symlink {
            target,
            relative: true,
        }) => Some(text(target).map(|target| target.replace('\\', "/").into_bytes())),
        Some(ReparseKind::Symlink { target, .. } | ReparseKind::Junction { target }) => {
            notes.absolute.add(contents(file), path);
            Some(text(target).map(String::into_bytes))
        }
        Some(ReparseKind::WslSymlink { target }) => Some(Some(target.to_vec())),
        // Reported above, as the special file that it is.
        Some(ReparseKind::WslSpecial) => None,
        Some(kind) => {
            block(match kind {
                // The unnamed stream is a hole as large as what the file expands to.
                ReparseKind::Wof => {
                    let expanded = file.stream(AttrType::DATA, "").map_or(0, Stream::size);
                    notes.wof = notes.wof.saturating_add(expanded);
                    Blocker::Wof
                }
                ReparseKind::Dedup => Blocker::Dedup,
                ReparseKind::Cloud => Blocker::Cloud,
                _ => Blocker::UnknownReparse,
            });
            None
        }
    };
    if let Some(target) = target {
        let fits = |target: &Vec<u8>| {
            !target.is_empty() && target.len() <= MAX_TARGET && !target.contains(&0)
        };
        let target = target.filter(fits).unwrap_or_else(|| {
            block(Blocker::Link);
            Vec::new()
        });
        // Only a link that is carried over is one to say so of.
        if file.interix.is_some() && !target.is_empty() {
            notes.interix.add(contents(file), path);
        }
        return (Kind::Symlink, Content::Link(target.into()));
    }
    if file.is_directory {
        return (Kind::Directory, Content::Directory(Vec::new()));
    }
    let stream = file.stream(AttrType::DATA, "");
    if stream.is_some_and(|stream| stream.size() > MAX_FILE_BLOCKS * BLOCK_SIZE) {
        block(Blocker::TooLarge);
    }
    (Kind::Regular, Content::Data(stream))
}

/// Splits the entries of a directory into as many blocks as they take, in order.
fn pack(entries: Vec<DirEntry>) -> Vec<Vec<DirEntry>> {
    let (mut blocks, mut block, mut used) = (Vec::new(), Vec::new(), 0);
    for entry in entries {
        if used + entry.size() > DIR_BLOCK {
            blocks.push(mem::take(&mut block));
            used = 0;
        }
        used += entry.size();
        block.push(entry);
    }
    blocks.push(block);
    blocks
}
