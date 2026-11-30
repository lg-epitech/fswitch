//! What must hold before a layout is worth working out: the state that the volume was left
//! in, and what each file to carry over is made of.

use std::collections::BTreeMap;
use std::mem;
use std::ops::Range;

use ntfs_core::{
    AttrType, Content as Stored, Diagnostic, File, Hibernation, LogFileState, ReparseKind, Stream,
    VolumeInformation, VolumeModel,
};
use ntfs_ops::{AuditReport, PathIndex};

use crate::refusal::EXAMPLES;
use crate::{
    ANCHOR_INO, BLOCK_SIZE, Blocker, DirEntry, FIRST_INO, FST_INO, Kind, LOST_FOUND_INO,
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
const FST: &str = ".fst";
/// The longest symlink target: a block, less the NUL that ends it.
const MAX_TARGET: usize = BLOCK_SIZE as usize - 1;
/// Bytes of a directory block that entries fill; a checksum takes the twelve that are left.
const DIR_BLOCK: usize = BLOCK_SIZE as usize - 12;
/// The most links that ext4 counts for a directory. One with more has a count of 1, which
/// stands for not counting.
const DIR_LINK_MAX: usize = 65000;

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
    // Whatever state could not be read has left a diagnostic that says why.
    let unknown = model.bitmap.is_none()
        || model.volume_info.is_none()
        || matches!(model.logfile, None | Some(LogFileState::Corrupt))
        || model.hibernation == Hibernation::Unknown;
    let corruptions = audit.summary.corruptions.max(damage.len() as u64);
    if corruptions != 0 || unknown {
        let corruptions = corruptions.max(1);
        refusals.push(Refusal::Corrupt { corruptions });
    }
    refusals.extend(backup.into_iter().map(|diagnostic| Refusal::BackupBoot {
        problem: diagnostic.to_string(),
    }));

    let unclean = VolumeInformation::DIRTY | VolumeInformation::CHKDSK_UNDERWAY;
    if model
        .volume_info
        .is_some_and(|volume| volume.flags & unclean != 0)
    {
        refusals.push(Refusal::Dirty);
    }
    // `Empty` is how mkntfs and ntfs-3g leave a journal that holds nothing.
    if model.logfile == Some(LogFileState::Dirty) {
        refusals.push(Refusal::UnreplayedJournal);
    }
    if matches!(
        model.hibernation,
        Hibernation::Hibernated | Hibernation::Resuming
    ) {
        refusals.push(Refusal::Hibernated);
    }
    let cluster_size = model.boot.cluster_size;
    if !u64::from(cluster_size).is_multiple_of(BLOCK_SIZE) {
        refusals.push(Refusal::ClusterSize { cluster_size });
    }
    let bad = bad_clusters(model);
    if !bad.is_empty() && !options.map_bad_blocks {
        let clusters = bad.iter().map(|bad| bad.end - bad.start).sum();
        refusals.push(Refusal::BadClusters {
            clusters,
            under_header: false,
        });
    }
    refusals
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
    /// `/.fst/ntfs-anchor`.
    Anchor,
    /// `/.fst/undo`.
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

/// Files that stand in the way, by what it is about them.
#[derive(Default)]
struct Tally(BTreeMap<Blocker, (u64, Vec<String>)>);

impl Tally {
    fn add(&mut self, blocker: Blocker, path: impl FnOnce() -> String) {
        let (files, examples) = self.0.entry(blocker).or_default();
        *files += 1;
        if examples.len() < EXAMPLES {
            examples.push(path());
        }
    }
}

/// What is carried over other than as it is.
#[derive(Default)]
struct Notes {
    /// Junctions and absolute symlinks.
    absolute: u64,
    /// Alternate data streams that are left out.
    dropped: u64,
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
    let nodes = index.nodes();
    // A root directory without a record is damage, which never gets this far.
    let Some(root) = nodes[0].file.map(|file| &model.files[file]) else {
        return Err(vec![Refusal::Corrupt { corruptions: 1 }]);
    };
    let stamp = root.standard_info;
    let stamp = stamp.map_or_else(Timestamp::default, |info| {
        Timestamp::from_filetime(info.modified)
    });
    let directory = Kind::Directory;
    let mut entries = dots(ROOT_INO, ROOT_INO);
    entries.push(entry(LOST_FOUND_INO, directory, LOST_FOUND));
    entries.push(entry(FST_INO, directory, FST));
    let mut root = Planned::of(root, directory, Content::Directory(vec![entries]), options);
    let mut fst = dots(FST_INO, ROOT_INO);
    fst.push(entry(ANCHOR_INO, Kind::Regular, "ntfs-anchor"));
    fst.push(entry(UNDO_INO, Kind::Regular, "undo"));
    let lost_found = Content::Directory(vec![dots(LOST_FOUND_INO, ROOT_INO)]);
    let mut rest = vec![
        Planned::added(directory, 0o700, stamp, lost_found),
        Planned::added(directory, 0o700, stamp, Content::Directory(vec![fst])),
        Planned::added(Kind::Regular, 0o400, stamp, Content::Anchor),
        Planned::added(Kind::Regular, 0o600, stamp, Content::Undo),
    ];
    // The node that each of `rest` was first found as, which is where its path comes from.
    let mut found_as = vec![0; rest.len()];

    let (mut tally, mut notes) = (Tally::default(), Notes::default());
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
        let name = name.to_path_component().unwrap_or_else(|_| {
            tally.add(Blocker::Name, || index.path(id));
            name.to_string()
        });
        if ino_of_file[at] == 0 {
            let mut block = |blocker| tally.add(blocker, || index.path(id));
            let (kind, mut content) = examine(file, options, &mut block, &mut notes);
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
        }
        let ino = ino_of_file[at];
        ino_of_node[id] = ino;
        let kind = rest[slot(ino)].kind;
        let siblings = match parent {
            ROOT_INO => &mut root.content,
            parent => &mut rest[slot(parent)].content,
        };
        // What lies in a link has been reported along with the link.
        if let Content::Directory(blocks) = siblings {
            blocks[0].push(DirEntry { ino, kind, name });
            rest[slot(ino)].links += 1;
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
        let mut names: Vec<_> = entries.iter().map(|entry| entry.name.as_str()).collect();
        names.sort_unstable();
        for pair in names.windows(2).filter(|pair| pair[0] == pair[1]) {
            let reserved = is_root && [LOST_FOUND, FST].contains(&pair[0]);
            let blocker = if reserved {
                Blocker::ReservedName
            } else {
                Blocker::DuplicateName
            };
            let directory = index.path(node);
            tally.add(blocker, || {
                format!("{}/{}", directory.trim_end_matches('/'), pair[0])
            });
        }
        // Its own two entries and one for each directory in it.
        let links = entries.iter().filter(|entry| entry.kind == directory);
        planned.links = match links.count() {
            links if links > DIR_LINK_MAX => 1,
            links => links as u16,
        };
        *blocks = pack(entries);
    }

    if !tally.0.is_empty() {
        let blockers = tally.0.into_iter();
        let refusal = |(blocker, (files, examples))| Refusal::Files {
            blocker,
            files,
            examples,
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
        notes.absolute,
        "junctions and absolute symlinks that keep their Windows targets, which lead nowhere \
         on Linux",
    );
    note(notes.dropped, "alternate data streams that are left out");
    Ok(Namespace {
        root,
        rest,
        stamp,
        warnings,
    })
}

/// Decides what `file` becomes, and reports through `block` whatever keeps it from being
/// carried over. A file that is blocked still becomes something, so that the rest of the tree
/// can be examined around it.
fn examine<'m>(
    file: &'m File,
    options: &PlanOptions,
    block: &mut dyn FnMut(Blocker),
    notes: &mut Notes,
) -> (Kind, Content<'m>) {
    let data = || {
        let streams = file.streams.iter();
        streams.filter(|stream| stream.ty == AttrType::DATA)
    };
    if data().any(|stream| stream.encrypted) {
        block(Blocker::Encrypted);
    }
    if data().any(|stream| stream.compressed) {
        block(Blocker::Compressed);
    }
    let alternate = || data().filter(|stream| !stream.name.units().is_empty());
    let zone = |stream: &Stream| stream.name == *"Zone.Identifier";
    if options.drop_ads || (options.drop_zone_identifier && alternate().all(zone)) {
        notes.dropped += alternate().count() as u64;
    } else if !alternate().all(zone) {
        block(Blocker::AlternateStream);
    } else if alternate().next().is_some() {
        block(Blocker::ZoneIdentifier);
    }

    let text = |target: &ntfs_core::NtfsName| String::from_utf16(target.units()).ok();
    let target = match file.reparse.as_ref().map(|reparse| &reparse.kind) {
        None => None,
        // A path from the link's own directory means the same on Linux, separators aside.
        Some(ReparseKind::Symlink {
            target,
            relative: true,
        }) => Some(text(target).map(|target| target.replace('\\', "/").into_bytes())),
        Some(ReparseKind::Symlink { target, .. } | ReparseKind::Junction { target }) => {
            notes.absolute += 1;
            Some(text(target).map(String::into_bytes))
        }
        Some(ReparseKind::WslSymlink { target }) => Some(Some(target.to_vec())),
        Some(kind) => {
            block(match kind {
                ReparseKind::Wof => Blocker::Wof,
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
