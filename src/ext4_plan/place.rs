//! Gives everything a block. File data stays where NTFS has it wherever ext4 can map it
//! there; whatever ext4 adds, and the few blocks that have to be copied, go where NTFS has
//! nothing; and the anchor takes what is left of NTFS's.

use std::borrow::Cow;
use std::ops::Range;
use std::{iter, slice};

use crate::ntfs_core::{BootSector, ClusterBitmap, Content as Stored, Stream, VolumeModel};

use crate::ext4_plan::geometry::{self, Geometry, Group, Span};
use crate::ext4_plan::preflight::{Content, Namespace, Planned, bad_clusters};
use crate::ext4_plan::ranges::{Blocks, Pool, len, merged, subtract};
use crate::ext4_plan::{
    ANCHOR_INO, BAD_INO, BLOCK_SIZE, BLOCKS_PER_GROUP, Body, EXT_INIT_MAX_LEN,
    EXT_UNWRITTEN_MAX_LEN, Ext4Plan, Extent, FAST_SYMLINK_MAX, FIRST_INO, INODES_PER_BLOCK, Inode,
    Kind, MAX_FILE_BLOCKS, PlanBudget, PlanOptions, ROOT_INO, Refusal, Source, Staged, Times, Tree,
    invariant, tree_levels,
};

/// The reserve that is asked for by default stops growing with the volume at 64 MiB.
const MAX_DEFAULT_RESERVE: u64 = (64 << 20) / BLOCK_SIZE;

/// What every attempt at a layout starts from.
struct Site<'a, 'm> {
    options: &'a PlanOptions,
    namespace: &'a Namespace<'m>,
    /// Blocks in a cluster.
    ratio: u64,
    total_blocks: u64,
    groups: u64,
    /// Blocks that the header takes: block 0 and the group descriptors.
    header: u64,
    backup_group: Option<u64>,
    /// What NTFS has allocated.
    allocated: Vec<Blocks>,
    /// What NTFS has free, less the header and the backup of it.
    free: Vec<Blocks>,
    bad: Vec<Blocks>,
}

/// A layout that fits.
struct Layout<'m> {
    inodes_per_group: u32,
    groups: Vec<Group>,
    /// The tree of each inode but [`BAD_INO`], the root directory's first; a symlink that
    /// holds its own target has none.
    trees: Vec<Option<Tree>>,
    bad: Tree,
    staged: Vec<Staged<'m>>,
    undo: Vec<u64>,
    /// Blocks of file contents among `staged`.
    relocated: u64,
    /// Blocks that only the anchor holds.
    pinned: u64,
    /// Blocks taken from the free space, the backup of the header included.
    taken: u64,
    left: u64,
}

/// Lays the filesystem out, with as many inodes as the free space has room for. The volume
/// is one that [`preflight::state`](crate::ext4_plan::preflight::state) has nothing to say against.
pub(crate) fn place<'m>(
    model: &'m VolumeModel,
    bitmap: &ClusterBitmap,
    options: &PlanOptions,
    namespace: Namespace<'m>,
) -> Result<Ext4Plan<'m>, Refusal> {
    let boot = &model.boot;
    let ratio = u64::from(boot.cluster_size) / BLOCK_SIZE;
    let span = Span::of(boot);
    let Span {
        backup_vbr_offset,
        total_blocks,
        groups,
        gdt_blocks,
    } = span;
    let header = span.header();

    let allocated = allocated(model, bitmap);
    let bad = merged(bad_clusters(model).iter().map(blocks(boot)).collect());
    let free = subtract(slice::from_ref(&(header..total_blocks)), &allocated);
    let backup_group = geometry::backup_group(&free, groups, header);
    let backup = backup_group.map(|group| {
        let start = group * BLOCKS_PER_GROUP;
        start..start + header
    });
    let free = subtract(&free, backup.as_slice());

    let site = Site {
        options,
        namespace: &namespace,
        ratio,
        total_blocks,
        groups,
        header,
        backup_group,
        allocated,
        free,
        bad,
    };
    let needed = u64::from(FIRST_INO) - 1 + namespace.rest.len() as u64;
    // The first count that makes for a layout is the one. There is always one to try, and
    // if none will do, the least of them says why. Fewer inodes leave no fewer blocks to pin.
    let counts = geometry::inode_counts(needed, groups, len(&site.free), options.max_extra_inodes);
    let mut attempt = None;
    for inodes_per_group in counts? {
        attempt = Some(site.attempt(inodes_per_group));
        if matches!(attempt, Some(Ok(_) | Err(Refusal::PinnedTooLarge { .. }))) {
            break;
        }
    }
    let layout = attempt.expect("no number of inodes per group was tried")?;

    let Site {
        allocated, free, ..
    } = site;
    let Namespace {
        root,
        rest,
        stamp,
        mut warnings,
    } = namespace;
    if backup_group.is_none() {
        warnings.push(
            "no block group past the first has its first blocks free, so the superblock gets \
             no backup"
                .into(),
        );
    }
    let mut inodes = Vec::with_capacity(rest.len() + 2);
    if !layout.bad.extents.is_empty() {
        inodes.push(Inode {
            ino: BAD_INO,
            kind: Kind::BadBlocks,
            mode: 0,
            uid: 0,
            gid: 0,
            links: 0,
            size: layout.bad.mapped() * BLOCK_SIZE,
            times: Times::default(),
            immutable: false,
            body: Body::Extents(layout.bad),
        });
    }
    let numbered = iter::once(ROOT_INO).chain(FIRST_INO..);
    let planned = iter::once(root).chain(rest);
    for ((ino, planned), tree) in numbered.zip(planned).zip(layout.trees) {
        inodes.push(inode(ino, planned, tree));
    }

    let label = model.volume_name.as_ref();
    let mut label = label.map(ToString::to_string).unwrap_or_default();
    while label.len() > 16 {
        label.pop();
    }
    let geometry = Geometry {
        total_blocks,
        groups,
        gdt_blocks,
        inodes_per_group: layout.inodes_per_group,
        backup_group,
        uuid: options.uuid.unwrap_or_else(|| uuid(boot, options)),
        label,
        stamp,
        backup_vbr_offset,
        sector_size: boot.bytes_per_sector,
    };
    let overwritten = header - len(&subtract(slice::from_ref(&(0..header)), &allocated));
    let budget = PlanBudget {
        total_blocks,
        block_groups: groups,
        inodes_total: u64::from(layout.inodes_per_group) * groups,
        inodes_used: needed,
        backup_group,
        bytes_staged: layout.taken * BLOCK_SIZE,
        bytes_relocated: layout.relocated * BLOCK_SIZE,
        bytes_source_overwritten: overwritten * BLOCK_SIZE + u64::from(boot.bytes_per_sector),
        bytes_anchor_pinned: layout.pinned * BLOCK_SIZE,
        bytes_free_after_staging: layout.left * BLOCK_SIZE,
        warnings,
    };
    let mut plan = Ext4Plan {
        geometry,
        groups: layout.groups,
        inodes,
        staged: layout.staged,
        undo: layout.undo,
        ntfs_allocated: allocated,
        ext4_allocated: Vec::new(),
        budget,
    };
    plan.ext4_allocated = invariant::verify(&plan, &free);
    Ok(plan)
}

/// Turns clusters into the blocks that they are made of, as far as the volume has whole ones.
fn blocks(boot: &BootSector) -> impl Fn(&Range<u64>) -> Blocks {
    let ratio = u64::from(boot.cluster_size) / BLOCK_SIZE;
    let total_blocks = Span::of(boot).total_blocks;
    move |clusters| {
        let block = |cluster: u64| cluster.saturating_mul(ratio).min(total_blocks);
        block(clusters.start)..block(clusters.end)
    }
}

/// Every block that NTFS may think allocated, as sorted ranges that neither overlap nor touch.
pub(crate) fn allocated(model: &VolumeModel, bitmap: &ClusterBitmap) -> Vec<Blocks> {
    let claims = claims(model, bitmap);
    merged(claims.iter().map(blocks(&model.boot)).collect())
}

/// Every run of clusters that NTFS may think allocated: what `$Bitmap` has set, what any
/// stream of any file maps, the bad clusters among them, and the boot sector's own.
fn claims(model: &VolumeModel, bitmap: &ClusterBitmap) -> Vec<Range<u64>> {
    // What the bitmap has allocated is what lies between its free extents.
    let (mut claims, mut allocated) = (Vec::new(), 0);
    for free in bitmap.free_extents() {
        claims.push(allocated..free.start);
        allocated = free.end;
    }
    claims.push(allocated..bitmap.clusters());
    // The boot sector is where it is, whatever became of `$Boot`.
    claims.push(0..1);
    let streams = model.files.iter().flat_map(|file| &file.streams);
    for stream in streams {
        if let Stored::NonResident(data) = &stream.content {
            claims.extend(data.runs.iter().filter_map(|run| {
                let lcn = run.lcn?;
                Some(lcn..lcn.saturating_add(run.clusters))
            }));
        }
    }
    claims
}

/// A UUID that the same volume converted the same way always gets: a keyed hash, marked as
/// the custom kind that RFC 9562 calls version 8.
fn uuid(boot: &BootSector, options: &PlanOptions) -> [u8; 16] {
    let mut hasher = blake3::Hasher::new_derive_key("fswitch 2026 ext4 filesystem UUID");
    hasher.update(&boot.volume_serial.to_le_bytes());
    hasher.update(&boot.total_sectors.to_le_bytes());
    hasher.update(&boot.bytes_per_sector.to_le_bytes());
    hasher.update(&options.uid.to_le_bytes());
    hasher.update(&options.gid.to_le_bytes());
    hasher.update(&options.umask.to_le_bytes());
    hasher.update(&[
        options.drop_zone_identifier.into(),
        options.drop_ads.into(),
        options.include_system.into(),
        options.map_bad_blocks.into(),
    ]);
    // What changes the layout changes the filesystem, and no two of them share a UUID.
    for limit in [options.min_reserve_blocks, options.max_extra_inodes] {
        hasher.update(&[limit.is_some().into()]);
        hasher.update(&limit.unwrap_or(0).to_le_bytes());
    }
    let mut uuid = [0; 16];
    uuid.copy_from_slice(&hasher.finalize().as_bytes()[..16]);
    uuid[6] = uuid[6] & 0x0F | 0x80;
    uuid[8] = uuid[8] & 0x3F | 0x80;
    uuid
}

fn inode(ino: u32, planned: Planned<'_>, tree: Option<Tree>) -> Inode {
    let immutable = matches!(
        planned.content,
        Content::Data(_) | Content::Anchor | Content::Undo
    );
    let mapped = tree.as_ref().map_or(0, Tree::mapped) * BLOCK_SIZE;
    let (size, body) = match (planned.content, tree) {
        (Content::Link(target), None) => (target.len() as u64, Body::FastSymlink(target)),
        (Content::Link(target), Some(tree)) => (target.len() as u64, Body::Extents(tree)),
        (Content::Directory(blocks), tree) => {
            let tree = tree.unwrap_or_default();
            (mapped, Body::Directory { tree, blocks })
        }
        (Content::Data(stream), tree) => (
            stream.map_or(0, Stream::size),
            Body::Extents(tree.unwrap_or_default()),
        ),
        (Content::Anchor | Content::Undo, tree) => {
            (mapped, Body::Extents(tree.unwrap_or_default()))
        }
    };
    Inode {
        ino,
        kind: planned.kind,
        mode: planned.mode,
        uid: planned.uid,
        gid: planned.gid,
        links: planned.links,
        size,
        times: planned.times,
        immutable,
        body,
    }
}

impl<'m> Site<'_, 'm> {
    /// Lays everything out with inode tables for `inodes_per_group` inodes each.
    fn attempt(&self, inodes_per_group: u32) -> Result<Layout<'m>, Refusal> {
        let mut pool = Pool::new(self.free.clone(), self.total_blocks);
        // The tables come first: nothing else needs its blocks in a row.
        let blocks = u64::from(inodes_per_group) / INODES_PER_BLOCK;
        let tables = pool.take_runs(blocks, self.groups);
        let tables = tables.ok_or(Refusal::InodeTables { blocks })?;
        let groups = tables.into_iter().map(|inode_table| Group {
            block_bitmap: pool.take(),
            inode_bitmap: pool.take(),
            inode_table,
        });
        let groups = groups.collect();

        let mut work = Work {
            site: self,
            pool,
            staged: Vec::new(),
            undo: Vec::new(),
            shared: Vec::new(),
            relocated: 0,
        };
        let namespace = self.namespace;
        let planned = iter::once(&namespace.root).chain(&namespace.rest);
        let mut trees: Vec<_> = planned.map(|planned| work.lay(planned)).collect();
        // What no file maps and no bad block accounts for is the anchor's to hold.
        let held = merged([&work.shared[..], &self.bad].concat());
        let outside = subtract(&self.allocated, slice::from_ref(&(0..self.header)));
        let pinned = subtract(&outside, &held);
        let anchor = work.tree(pin(&pinned)?);
        trees[1 + (ANCHOR_INO - FIRST_INO) as usize] = Some(anchor);
        let bad = work.tree(pin(&self.bad)?);

        let pool = work.pool;
        let backup = self.backup_group.map_or(0, |_| self.header);
        let taken = pool.taken() + backup;
        let reserve = self.options.min_reserve_blocks.unwrap_or_else(|| {
            let floor = (self.total_blocks / 8).min(MAX_DEFAULT_RESERVE);
            (taken / 4).max(floor)
        });
        if pool.overdrawn() || pool.left() < reserve {
            return Err(Refusal::InsufficientSpace {
                needed_blocks: taken.saturating_add(reserve),
                free_blocks: len(&self.free) + backup,
            });
        }
        Ok(Layout {
            inodes_per_group,
            groups,
            trees,
            bad,
            staged: work.staged,
            undo: work.undo,
            relocated: work.relocated,
            pinned: len(&pinned),
            taken,
            left: pool.left(),
        })
    }
}

/// One attempt at a layout, as far as it has got.
struct Work<'a, 'm> {
    site: &'a Site<'a, 'm>,
    pool: Pool,
    staged: Vec<Staged<'m>>,
    undo: Vec<u64>,
    /// Blocks that a file maps where NTFS has them.
    shared: Vec<Blocks>,
    relocated: u64,
}

impl<'m> Work<'_, 'm> {
    /// Takes a block that is to be filled from `source`.
    fn stage(&mut self, source: Source<'m>) -> u64 {
        let block = self.pool.take();
        self.staged.push(Staged { block, source });
        block
    }

    /// Takes the blocks that a tree of `extents` needs for its nodes.
    fn tree(&mut self, extents: Vec<Extent>) -> Tree {
        let nodes: usize = tree_levels(extents.len()).iter().sum();
        let index = (0..nodes).map(|_| self.pool.take()).collect();
        Tree { extents, index }
    }

    /// Gives an inode its blocks. The anchor's wait until every other inode has its own.
    fn lay(&mut self, planned: &Planned<'m>) -> Option<Tree> {
        let mut extents = Vec::new();
        match &planned.content {
            Content::Data(None) => {}
            Content::Data(Some(stream)) => self.map(stream, &mut extents),
            Content::Directory(blocks) => {
                for logical in 0..blocks.len() as u64 {
                    push(&mut extents, logical, self.pool.take(), 1, false);
                }
            }
            Content::Link(target) if target.len() <= FAST_SYMLINK_MAX => return None,
            Content::Link(target) => {
                let block = self.stage(Source::Bytes(Cow::Owned(target.to_vec())));
                push(&mut extents, 0, block, 1, false);
            }
            // The record's header and the boot sector that it holds a copy of, then all of
            // the volume's header as it was and as it is to be. Nothing stale may show
            // through before the record is written.
            Content::Undo => {
                for logical in 0..2 + 2 * self.site.header {
                    let block = self.stage(Source::Bytes(Cow::Borrowed(&[])));
                    self.undo.push(block);
                    push(&mut extents, logical, block, 1, false);
                }
            }
            Content::Anchor => return None,
        }
        Some(self.tree(extents))
    }

    /// Maps the contents of a file: clusters where they are, anything else from a copy.
    fn map(&mut self, stream: &'m Stream, extents: &mut Vec<Extent>) {
        let data = match &stream.content {
            // ext4 could keep so little in the inode too, but only at the price of a feature
            // that the checkers of a conversion would all have to know.
            Stored::Resident(bytes) => {
                for (logical, chunk) in bytes.chunks(BLOCK_SIZE as usize).enumerate() {
                    let block = self.stage(Source::Bytes(Cow::Borrowed(chunk)));
                    self.relocated += 1;
                    push(extents, logical as u64, block, 1, false);
                }
                return;
            }
            Stored::NonResident(data) => data,
        };
        let ratio = self.site.ratio;
        let size = data.data_size;
        // Clusters past the end of the file are left to the anchor.
        let blocks = size.div_ceil(BLOCK_SIZE);
        let valid = data.initialized_size.min(size);
        // Blocks that hold nothing but valid data, as far as the file goes. The last block of
        // a file that is valid to its end stays where it is, with whatever its cluster holds
        // past that end: copying it would cost every file a block, so it is zeroed in place
        // once the conversion is finalized and there is no going back to NTFS.
        let whole = if valid == size {
            blocks
        } else {
            valid / BLOCK_SIZE
        };
        // The valid data may end within a block, the rest of which holds whatever the
        // clusters held before. NTFS reads zeroes there, which ext4 only does from a copy.
        let partial = valid < size && valid % BLOCK_SIZE != 0;
        let unwritten = whole + u64::from(partial);
        for run in &data.runs {
            let Some(lcn) = run.lcn else {
                continue;
            };
            // A run that a damaged record puts past any number of blocks maps none of them.
            let start = run.vcn.saturating_mul(ratio);
            let end = run.vcn.saturating_add(run.clusters);
            let end = end.saturating_mul(ratio).min(blocks);
            let physical = |logical: u64| lcn.saturating_mul(ratio).saturating_add(logical - start);
            let stop = end.min(whole);
            if start < stop {
                self.keep(extents, start, physical(start), stop - start, Some(size));
            }
            if partial && (start..end).contains(&whole) {
                let source = Source::Device {
                    offset: physical(whole) * BLOCK_SIZE,
                    len: (valid % BLOCK_SIZE) as u32,
                };
                let block = self.stage(source);
                self.relocated += 1;
                push(extents, whole, block, 1, false);
            }
            let from = start.max(unwritten);
            if from < end {
                self.keep(extents, from, physical(from), end - from, None);
            }
        }
    }

    /// Maps `len` blocks of a file where NTFS has them, from `physical` on. They hold valid
    /// data of a file of `size` bytes, or none at all.
    ///
    /// Blocks that lie where the header goes cannot stay. Data is copied out of the way; a
    /// block without any becomes a hole, which reads as zeroes just the same.
    fn keep(
        &mut self,
        extents: &mut Vec<Extent>,
        logical: u64,
        physical: u64,
        len: u64,
        size: Option<u64>,
    ) {
        let colliding = self.site.header.saturating_sub(physical).min(len);
        if let Some(size) = size {
            for moved in 0..colliding {
                let offset = (logical + moved) * BLOCK_SIZE;
                let source = Source::Device {
                    offset: (physical + moved) * BLOCK_SIZE,
                    len: (size - offset).min(BLOCK_SIZE) as u32,
                };
                let block = self.stage(source);
                self.relocated += 1;
                push(extents, logical + moved, block, 1, false);
            }
        }
        if colliding < len {
            let (logical, physical, len) =
                (logical + colliding, physical + colliding, len - colliding);
            push(extents, logical, physical, len, size.is_none());
            self.shared.push(physical..physical + len);
        }
    }
}

/// Appends `len` blocks to `extents`, as part of the last extent if they go on where it ends
/// and otherwise as extents of their own, each no longer than its kind may be.
fn push(
    extents: &mut Vec<Extent>,
    mut logical: u64,
    mut physical: u64,
    mut len: u64,
    unwritten: bool,
) {
    let max = u64::from(if unwritten {
        EXT_UNWRITTEN_MAX_LEN
    } else {
        EXT_INIT_MAX_LEN
    });
    let continues = |last: &&mut Extent| {
        let len = u64::from(last.len);
        last.unwritten == unwritten
            && u64::from(last.logical) + len == logical
            && last.physical + len == physical
    };
    // How many of the blocks have found their place.
    let mut placed = match extents.last_mut().filter(continues) {
        Some(last) => {
            let grown = (max - u64::from(last.len)).min(len);
            last.len += grown as u32;
            grown
        }
        None => 0,
    };
    while placed < len {
        (logical, physical, len) = (logical + placed, physical + placed, len - placed);
        placed = len.min(max);
        extents.push(Extent {
            // No file is planned with more blocks than a logical block number counts.
            logical: logical as u32,
            physical,
            len: placed as u32,
            unwritten,
        });
    }
}

/// Maps `ranges` one after another, for an inode that is only there to own them.
fn pin(ranges: &[Blocks]) -> Result<Vec<Extent>, Refusal> {
    let blocks = len(ranges);
    if blocks > MAX_FILE_BLOCKS {
        let bytes = blocks.saturating_mul(BLOCK_SIZE);
        return Err(Refusal::PinnedTooLarge { bytes });
    }
    let (mut extents, mut logical) = (Vec::new(), 0);
    for range in ranges {
        let len = range.end - range.start;
        push(&mut extents, logical, range.start, len, false);
        logical += len;
    }
    Ok(extents)
}
