//! The steps of a conversion that write to the volume: the commit, and the three ways on
//! from it.
//!
//! A commit and a rollback both rewrite the header of the volume, and the volume is neither
//! filesystem while they do. Each is therefore a fixed sequence of writes, every one made
//! durable before the next, with block 0 last: whatever else has been written, the volume
//! is what block 0 says it is, and the undo record holds all that it takes to go on from
//! any point, or to go back. Everything that such a sequence writes is in memory before it
//! starts, and nothing is read once it has.

use std::ffi::OsStr;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read, Write as _};
use std::ops::Range;
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use crate::ext4_plan::{ANCHOR_INO, BLOCK_SIZE, Extent, FSWITCH_INO, Kind, PlanBudget};
use crate::ext4_plan::{PlanOptions, ROOT_INO, UNDO_INO};
use crate::ext4_synth::{Block, BlockSink, synthesize_header, synthesize_staging};
use crate::ntfs_core::{BlockReader, FileReader, VolumeModel};
use crate::ntfs_ops::PathIndex;
use serde::Serialize;

use crate::migrate::device::{self, Overlay, Partition, directory};
use crate::migrate::part::{self, PartitionType, PartitionTypeBackup, Retype};
use crate::migrate::preview::{self, Gate};
use crate::migrate::progress::{Progress, Stage, Stages};
use crate::migrate::seal::{self, Ext4, IMMUTABLE_FL};
use crate::migrate::undo::{self, Found, UndoHost, UndoRecord, UndoSource, UndoState, absent};
use crate::migrate::{BlockDevice, CommitShield, MigrateError, OsDevice, StagingGuard, on_host};

const BLOCK: usize = BLOCK_SIZE as usize;
/// How many files have what is past their ends zeroed at a time: as many blocks as the
/// device is told of ahead.
const AHEAD: usize = 512;
/// How long the ends of files that were zeroed go without being made durable, at most. A
/// disk that turns takes longer than that over one batch of them, and what does not would
/// spend its time on little else if every batch were.
const DURABLE_EVERY: Duration = Duration::from_secs(1);
/// What a pipe holds, and so how much goes into one at a time.
const PIPE: usize = 1 << 16;
/// Where each of the five passes of `e2fsck` begins and the last one ends, in hundredths of
/// the whole check: what `e2fsck` itself goes by for the bar that it draws.
const PASSES: [u64; 6] = [0, 70, 90, 92, 95, 100];

/// What [`migrate_run`] is free to decide.
#[derive(Clone, Debug, Default)]
pub struct RunOptions {
    pub plan: PlanOptions,
    /// Where the copy of the undo record on the host goes, in place of
    /// [`UndoRecord::default_path`].
    pub undo_file: Option<PathBuf>,
    /// Keep no copy of the undo record on the host. The one on the volume is then the only
    /// way back, which takes `i_understand`.
    pub no_external_undo: bool,
    pub i_understand: bool,
    /// Compare the contents of every file with what NTFS reads, rather than of the files
    /// that were copied in part and one in a hundred of the others.
    pub verify_full: bool,
    /// Leave the type of the partition as it is.
    pub no_part_type: bool,
    /// Told every warning as soon as there is one to give, which for a warning of where
    /// the conversion runs is before anything is written. The report has them all again.
    pub warn: Option<fn(&str)>,
    /// Told how far along the conversion is, whenever that changes.
    pub progress: Option<fn(&Progress)>,
}

/// How long each part of a conversion took. The volume is neither filesystem for no longer
/// than the commit takes.
#[derive(Clone, Copy, Debug, Serialize)]
pub struct Timings {
    pub plan_ms: u64,
    pub stage_ms: u64,
    pub verify_ms: u64,
    pub commit_ms: u64,
}

/// A conversion that went through.
#[derive(Debug, Serialize)]
pub struct MigrateReport {
    /// The UUID of the new filesystem.
    pub uuid: String,
    /// The copy of the undo record on the host, if one was kept.
    pub undo_file: Option<PathBuf>,
    pub timings: Timings,
    /// What was staged, copied and overwritten, in bytes, and what the conversion did other
    /// than one might expect.
    pub budget: PlanBudget,
    /// The type of the partition before and after, if it was changed.
    pub partition: Option<PartitionTypeBackup>,
    /// What there is to say against where the conversion ran, though it went through.
    pub warnings: Vec<String>,
    pub next_steps: Vec<String>,
}

/// Which way [`migrate_recover`] takes a volume.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    /// On to ext4 if block 0 holds its superblock, whole, and back to NTFS if not.
    Auto,
    Rollback,
    RollForward,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// No commit had begun: the volume is the NTFS volume that it always was.
    Untouched,
    /// The volume is NTFS again, as it was before the commit.
    RolledBack,
    /// The volume is ext4, as the commit meant it to be.
    RolledForward,
}

/// What [`migrate_recover`] or [`migrate_rollback`] made of a volume.
#[derive(Debug, Serialize)]
pub struct RecoverReport {
    pub outcome: Outcome,
    /// Where the undo record was found that the volume was taken there by.
    pub undo: Option<UndoSource>,
    /// The type that the partition had until now and the one that it has, if it was
    /// changed.
    pub partition: Option<PartitionTypeBackup>,
    pub warnings: Vec<String>,
}

/// What [`migrate_finalize`] is free to decide.
#[derive(Clone, Copy, Debug, Default)]
pub struct FinalizeOptions {
    /// Give the directories hash trees, which makes large ones fast to search.
    pub htree: bool,
    /// Told how far along the finalization is, whenever that changes.
    pub progress: Option<fn(&Progress)>,
}

/// A conversion that there is no way back from any more.
#[derive(Debug, Serialize)]
pub struct FinalizeReport {
    pub uuid: String,
    pub label: String,
    /// The line of `/etc/fstab` that mounts the filesystem.
    pub fstab: String,
    /// Files that lost their immutability in this run. `/.fswitch/ntfs-anchor` and
    /// `/.fswitch/undo`, which are removed as they are, are not among them.
    pub files_unsealed: u64,
    /// Files whose last block had the bytes past the end of the file zeroed in this run.
    pub tails_zeroed: u64,
    /// Whether an earlier finalization of the volume had begun, and stopped. What that one
    /// unsealed and zeroed is done, and is counted in neither of the two.
    pub resumed: bool,
    pub htree: bool,
    pub warnings: Vec<String>,
}

/// The copy of the undo record on the host, opened before anything is committed so that
/// nothing is left to look up while it is.
struct HostCopy {
    path: PathBuf,
    file: File,
    /// The directory that the file is in, which has to be synced for the file to be there.
    dir: File,
}

impl HostCopy {
    /// Opens the file at `path`, or makes it if it is to be `new`: then there must be none
    /// yet, so that nothing is ever written over but what a conversion wrote itself, and
    /// nobody else gets to read it. Either way the file is the one that is named, and no
    /// link to another.
    fn open(path: &Path, new: bool) -> Result<Self, MigrateError> {
        let open = || {
            let dir = File::open(directory(path))?;
            let mut file = File::options();
            file.write(true).custom_flags(libc::O_NOFOLLOW);
            if new {
                file.create_new(true).mode(0o600);
            }
            Ok((file.open(path)?, dir))
        };
        let (file, dir) = open().map_err(on_host(path))?;
        let path = path.to_owned();
        Ok(Self { path, file, dir })
    }

    /// Writes `bytes` over the start of the file, and returns once they are durable.
    fn write(&self, bytes: &[u8]) -> io::Result<()> {
        self.file.write_all_at(bytes, 0)?;
        self.file.sync_all()?;
        self.dir.sync_all()
    }

    /// Takes the file away, and returns once it is gone for good.
    fn remove(&self) -> io::Result<()> {
        fs::remove_file(&self.path)?;
        self.dir.sync_all()
    }
}

/// Where staged blocks go on their way to the volume, to tell how many of them have gone.
struct Counted<'a, S> {
    sink: S,
    stages: &'a Stages,
    done: u64,
    /// How many blocks the plan has staged.
    all: u64,
}

impl<S: BlockSink> BlockSink for Counted<'_, S> {
    fn write_block(&mut self, block: u64, data: &Block) -> io::Result<()> {
        self.sink.write_block(block, data)?;
        self.done += 1;
        if self.done.is_multiple_of(1024) {
            let done = self.done.min(self.all);
            self.stages.at(Stage::Staging, done, self.all);
        }
        Ok(())
    }
}

/// Writes `bytes` to the volume at `offset` and makes them durable, as the part of a commit
/// or a rollback that `step` names.
fn put(
    device: &dyn BlockDevice,
    step: &'static str,
    offset: u64,
    bytes: &[u8],
) -> Result<(), MigrateError> {
    let written = device.write_all_at(offset, bytes);
    let durable = written.and_then(|()| device.sync_data());
    durable.map_err(|source| MigrateError::Interrupted {
        step,
        resume: "recover",
        source,
    })
}

/// The type that the partition table gives the volume at `path`, if the volume is a
/// partition: an error for a table that is not understood, or for a volume that cannot be
/// told to be a partition or none, and no type for a logical partition, whose type is not
/// read.
fn partition_type(path: &Path) -> Option<Result<Option<PartitionType>, String>> {
    let Partition {
        disk,
        number,
        start,
        sector_size,
    } = match device::partition(path) {
        Ok(partition) => partition?,
        Err(error) => return Some(Err(error.to_string())),
    };
    let disk = FileReader::open(disk).map_err(|error| error.to_string());
    Some(disk.and_then(|disk| part::partition_type(&disk, sector_size, number, start)))
}

/// A change of the type of the partition that a volume is, ready to be written.
struct Retyped {
    disk: OsDevice,
    partition: Partition,
    change: Retype,
}

impl Retyped {
    /// Works out the change that `to` makes of the type of the partition at `path`: `None`
    /// for what is no partition, and an error for one whose table is not understood well
    /// enough to write to, or for what cannot be told to be a partition or none. `between`
    /// is what [`part::retype`] takes it for.
    fn plan(
        path: &Path,
        between: Option<[PartitionType; 2]>,
        to: impl FnOnce(PartitionType) -> PartitionType,
    ) -> Result<Option<Self>, String> {
        let Some(partition) = device::partition(path).map_err(|error| error.to_string())? else {
            return Ok(None);
        };
        let disk = OsDevice::open_disk(&partition.disk).map_err(|error| error.to_string())?;
        let Partition {
            sector_size,
            number,
            start,
            ..
        } = partition;
        let change = part::retype(&disk, sector_size, number, start, between, to)?;
        Ok(Some(Self {
            disk,
            partition,
            change,
        }))
    }

    fn backup(&self) -> PartitionTypeBackup {
        PartitionTypeBackup {
            disk: self.partition.disk.display().to_string(),
            index: self.partition.number,
            old: self.change.old,
            new: self.change.new,
        }
    }

    /// What was changed, if anything was.
    fn changed(&self) -> Option<PartitionTypeBackup> {
        (self.change.old != self.change.new).then(|| self.backup())
    }

    /// The bytes that [`write`](Self::write) writes.
    fn buffers(&self) -> impl Iterator<Item = &[u8]> {
        let patches = self.change.steps.iter().flatten();
        patches.map(|patch| &patch.bytes[..])
    }

    /// Writes the change, one step after the other, each durable before the next begins:
    /// of the two copies of a GPT, one is whole wherever this stops.
    fn write(&self) -> Result<(), MigrateError> {
        for step in &self.change.steps {
            let mut written = step
                .iter()
                .map(|patch| self.disk.write_all_at(patch.offset, &patch.bytes));
            let durable = written
                .try_for_each(|written| written)
                .and_then(|()| self.disk.sync_data());
            durable.map_err(|source| MigrateError::Interrupted {
                step: "retyping the partition",
                resume: "recover",
                source,
            })?;
        }
        Ok(())
    }
}

/// Joins blocks that follow one another into runs.
fn runs(blocks: &[u64]) -> Vec<Range<u64>> {
    let mut runs: Vec<Range<u64>> = Vec::new();
    for &block in blocks {
        match runs.last_mut() {
            Some(run) if run.end == block => run.end += 1,
            _ => runs.push(block..block + 1),
        }
    }
    runs
}

fn uuid_text(uuid: &[u8; 16]) -> String {
    let hex = |bytes: &[u8]| {
        bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    };
    let parts = [
        &uuid[..4],
        &uuid[4..6],
        &uuid[6..8],
        &uuid[8..10],
        &uuid[10..],
    ];
    parts.map(hex).join("-")
}

fn first_block(volume: &dyn BlockReader) -> io::Result<[u8; BLOCK]> {
    let mut block = [0; BLOCK];
    volume.read_exact_at(0, &mut block)?;
    Ok(block)
}

/// Converts the NTFS volume on `device`, which is at `path`, to ext4.
///
/// The volume is planned for, staged and verified, none of which costs NTFS a byte: a
/// failure up to there leaves the volume as it was, and says so. Then the undo record is
/// saved and the header is written. A failure from there on is
/// [`Interrupted`](MigrateError::Interrupted), and [`migrate_recover`] settles it.
pub fn migrate_run(
    device: &dyn BlockDevice,
    path: &Path,
    options: &RunOptions,
) -> Result<MigrateReport, MigrateError> {
    if options.no_external_undo && !options.i_understand {
        return Err(MigrateError::Refused(
            "without a copy of the undo record on the host, the one on the volume is the only \
             way back, and a volume that is damaged takes it along; --i-understand accepts that"
                .into(),
        ));
    }
    CommitShield::start_workers();
    let order = [
        Stage::Planning,
        Stage::Staging,
        Stage::Verifying,
        Stage::Committing,
    ];
    let stages = Stages::new(options.progress, order.into());

    let started = Instant::now();
    stages.at(Stage::Planning, 0, 0);
    let mut warnings = Vec::new();
    let mut warn = |warning: String| {
        if let Some(warn) = options.warn {
            warn(&warning);
        }
        warnings.push(warning);
    };
    // What the partition table takes the volume for says what the machine needs it for,
    // whatever is to become of that type. A table that does not say is not one to convert
    // a partition of: it may well be one that the machine needs as it is.
    let mut retype = !options.no_part_type;
    match partition_type(path) {
        Some(Ok(Some(kind))) => {
            if let Some(what) = kind.protected() {
                return Err(MigrateError::Refused(format!(
                    "the partition has the type {kind}, which is that of {what}: the machine \
                     or Windows relies on it as it is, and it is not converted"
                )));
            }
        }
        Some(Ok(None)) => {
            warn(
                "the partition is a logical one, whose type is not in the MBR: it cannot be \
                 told, and stays what it is"
                    .into(),
            );
            retype = false;
        }
        Some(Err(why)) => {
            return Err(MigrateError::Refused(format!(
                "the type of the partition cannot be told: {why}; the machine or Windows may \
                 rely on the partition as it is, and it is not converted before its partition \
                 table is sound"
            )));
        }
        None => {}
    }
    let model = VolumeModel::open(device)?;
    let index = PathIndex::build(&model);
    let audit = crate::ntfs_ops::audit(device, &model, &index);
    let plan = crate::ext4_plan::plan(&model, &audit, &index, &options.plan);
    let plan = plan.map_err(MigrateError::Ineligible)?;
    let fingerprint = model.fingerprint(device)?;
    let geometry = &plan.geometry;
    let location = runs(&plan.undo);
    if location.len() > UndoRecord::MAX_RUNS {
        return Err(MigrateError::Refused(format!(
            "the free space is too fragmented: the undo record would lie in {} pieces",
            location.len()
        )));
    }
    let undo_file = (!options.no_external_undo).then(|| {
        let default = || UndoRecord::default_path(model.boot.volume_serial);
        options.undo_file.clone().unwrap_or_else(default)
    });
    if let Some(file) = &undo_file
        && device::undo_file(file, path)?
    {
        // A record that is there already may be all that leads back from a conversion: of
        // this volume, which then never came to an end, or of another. And whatever else
        // is there is not this conversion's to write over.
        let kept = undo::read_file(file).and_then(|raw| UndoRecord::parse(&raw));
        let whose = match kept {
            Ok(kept) if kept.explains(&first_block(device)?) => {
                "holds the undo record of an earlier conversion of this volume, which was \
                 interrupted; `fswitch migrate recover` settles it"
            }
            Ok(_) => {
                "holds the undo record of another volume, which may yet need it; --undo-file \
                 names another place"
            }
            Err(_) => {
                "is there already, and nothing is written over it; --undo-file names a file \
                 that is yet to be made"
            }
        };
        let file = file.display();
        return Err(MigrateError::Refused(format!("{file} {whose}")));
    }
    let undo_dir = undo_file.as_deref().map(directory);
    if let Some(dir) = undo_dir {
        fs::create_dir_all(dir).map_err(on_host(dir))?;
    }
    // What there is to say against where the conversion runs is said before it writes.
    device::guardrails(path, undo_dir)?
        .into_iter()
        .for_each(&mut warn);
    let plan_ms = started.elapsed().as_millis() as u64;

    // Staged: all of ext4 but its header, in what NTFS has free.
    let started = Instant::now();
    let header = synthesize_header(&plan).concat();
    let mut sink = Counted {
        sink: StagingGuard::new(&plan, device),
        stages: &stages,
        done: 0,
        all: plan.budget.bytes_staged / BLOCK_SIZE,
    };
    stages.at(Stage::Staging, 0, sink.all);
    synthesize_staging(&plan, device, &mut sink)?;
    device.sync_data()?;
    let stage_ms = started.elapsed().as_millis() as u64;

    // Verified: by everything that can tell without the header being there.
    let started = Instant::now();
    stages.at(Stage::Verifying, 0, 0);
    let gate = Gate {
        device,
        path,
        plan: &plan,
        model: &model,
        index: &index,
        header: &header,
        full: options.verify_full,
        stages: &stages,
    };
    gate.verify()?;
    if model.fingerprint(device)? != fingerprint {
        return Err(MigrateError::SourceChanged);
    }
    let verify_ms = started.elapsed().as_millis() as u64;

    // Everything that the commit writes, and the record of what it overwrites.
    let mut old_header = vec![0; header.len()];
    device.read_exact_at(0, &mut old_header)?;
    let mut old_backup_vbr = vec![0; geometry.sector_size as usize];
    device.read_exact_at(geometry.backup_vbr_offset, &mut old_backup_vbr)?;
    if old_backup_vbr != old_header[..old_backup_vbr.len()] {
        return Err(MigrateError::SourceChanged);
    }
    let staged = Overlay::new(device, vec![(0, &header)]);
    let seal = seal::summarize(
        &Ext4::open(&staged, 0)?,
        plan.inodes_used(),
        &plan.ntfs_allocated,
    )?;
    let sealed = |inode: &&crate::ext4_plan::Inode| inode.immutable && inode.kind == Kind::Regular;
    if seal.sealed_inode_count as usize != plan.inodes.iter().filter(sealed).count() {
        return Err(MigrateError::Verification(
            "the inode tables hold another number of immutable files than was planned".into(),
        ));
    }
    let retyped = match retype {
        true => Retyped::plan(path, None, PartitionType::linux),
        false => Ok(None),
    };
    let retyped = retyped.unwrap_or_else(|why| {
        warn(format!("the type of the partition stays what it is: {why}"));
        None
    });
    let mut record = UndoRecord {
        state: UndoState::Armed,
        ext4_uuid: geometry.uuid,
        ntfs_serial: model.boot.volume_serial,
        ntfs_fingerprint: *fingerprint.as_bytes(),
        commit_timestamp: preview::now(),
        total_blocks: geometry.total_blocks,
        header_blocks: geometry.header_blocks(),
        backup_vbr_offset: geometry.backup_vbr_offset,
        partition: retyped.as_ref().map(Retyped::backup),
        seal,
        location,
        old_backup_vbr,
        old_header,
        new_header: header,
    };
    let armed = record.to_bytes();
    let committed = record.sector(UndoState::Committed);
    let wipe = vec![0; record.old_backup_vbr.len()];
    let header = &record.new_header;
    let on_volume = record.location[0].start * BLOCK_SIZE;

    let started = Instant::now();
    stages.at(Stage::Committing, 0, 0);
    let mut written = Vec::from([&armed[..], &committed[..], &wipe[..], &header[..]]);
    written.extend(retyped.iter().flat_map(Retyped::buffers));
    let shield = CommitShield::new(&written)?;
    // 1. The undo record, twice. Nothing of NTFS's is overwritten before both are whole.
    let host = save(device, &armed, &record.location, undo_file.as_deref());
    let host = host.map_err(|error| {
        MigrateError::Refused(format!(
            "the undo record could not be saved, so nothing of NTFS's was touched: {error}"
        ))
    })?;
    // 2. The group descriptors, which mean nothing to anyone yet.
    put(
        device,
        "writing the group descriptors",
        BLOCK_SIZE,
        &header[BLOCK..],
    )?;
    // 3. Block 0, in one write: from here on, the volume is ext4.
    put(device, "writing block 0", 0, &header[..BLOCK])?;
    // 4. The boot sector that NTFS keeps past its end, by which it could still be found.
    put(
        device,
        "wiping the backup boot sector",
        record.backup_vbr_offset,
        &wipe,
    )?;
    // 5. What says so to everyone else: the partition table, and the record on the volume.
    if let Some(retyped) = &retyped {
        retyped.write()?;
    }
    put(device, "marking the undo record", on_volume, &committed)?;
    drop(shield);
    // The file on the host comes last, when the volume has nothing left to wait for. One
    // that stays behind is no harm: the copy on the volume is further along, and counts.
    if let Some(host) = &host
        && let Err(error) = host.write(&committed)
    {
        let file = host.path.display();
        warn(format!(
            "{file} could not be marked: {error}; the record on the volume says that the \
             commit went through, and is the one that counts"
        ));
    }
    let commit_ms = started.elapsed().as_millis() as u64;

    let device_name = path.display();
    let mut next_steps = vec![
        "the volume is ext4 on probation: mount it, read-only or not, and look it over".to_string(),
        format!(
            "`fswitch migrate rollback {device_name}` brings the NTFS volume back, bit for bit, for as long as no file that was carried over is made mutable"
        ),
        format!(
            "`fswitch migrate finalize {device_name}` ends the probation: it frees what only NTFS needed and adds a journal, and there is no way back from it"
        ),
    ];
    if let Some(file) = &undo_file {
        next_steps.push(format!(
            "keep {} until then: it is the way back",
            file.display()
        ));
    }
    Ok(MigrateReport {
        uuid: uuid_text(&record.ext4_uuid),
        undo_file,
        timings: Timings {
            plan_ms,
            stage_ms,
            verify_ms,
            commit_ms,
        },
        budget: plan.budget,
        partition: record.partition,
        warnings,
        next_steps,
    })
}

/// The first step of a commit: saves the record `armed` to a new file at `file`, if one is
/// named, and to the blocks `location` of the volume, and returns once both are durable.
///
/// If it fails, no commit has begun, and nothing is left behind that says that one did:
/// not the file, and not the block that the copy on the volume begins with.
fn save(
    device: &dyn BlockDevice,
    armed: &[u8],
    location: &[Range<u64>],
    file: Option<&Path>,
) -> Result<Option<HostCopy>, MigrateError> {
    let host = file.map(|file| HostCopy::open(file, true)).transpose()?;
    let saved = || -> Result<(), MigrateError> {
        if let Some(host) = &host {
            host.write(armed).map_err(on_host(&host.path))?;
        }
        let mut at = 0;
        for run in location {
            let len = (run.end - run.start) as usize * BLOCK;
            device.write_all_at(run.start * BLOCK_SIZE, &armed[at..at + len])?;
            at += len;
        }
        Ok(device.sync_data()?)
    };
    match saved() {
        Ok(()) => Ok(host),
        Err(error) => {
            // Whatever of this fails is no worse than what has failed already.
            if let Some(host) = &host {
                let _ = host.remove();
            }
            let first = location[0].start * BLOCK_SIZE;
            let wiped = device.write_all_at(first, &[0; BLOCK]);
            let _ = wiped.and_then(|()| device.sync_data());
            Err(error)
        }
    }
}

/// Whether the volume holds an ext4 filesystem that was finalized: one with a journal,
/// which a filesystem on probation has none of. Nothing else is asked: the inodes of
/// `/.fswitch` are free once it is, and the next files that are made may get them.
fn finalized(volume: &dyn BlockReader) -> io::Result<bool> {
    let fs = absent(Ext4::open(volume, 0))?;
    Ok(fs.is_some_and(|fs| fs.has_journal))
}

/// Passes a volume that no undo record was found of as the NTFS volume that no commit has
/// touched: nothing of NTFS's is overwritten before both copies of the record are whole.
///
/// A boot sector does not make it one. The volume has to read as NTFS, and to have the copy
/// of its boot sector past its end still, which a commit wipes.
fn untouched(device: &dyn BlockDevice, block0: &[u8; BLOCK]) -> Result<(), MigrateError> {
    if block0[3..11] != *b"NTFS    " || block0[510..512] != [0x55, 0xAA] {
        return Err(MigrateError::NoUndo);
    }
    let boot = VolumeModel::open(device)?.boot;
    let sector = u64::from(boot.bytes_per_sector);
    let mut backup = vec![0; sector as usize];
    device.read_exact_at(boot.total_sectors * sector, &mut backup)?;
    if block0.get(..backup.len()) != Some(&backup[..]) {
        return Err(MigrateError::Refused(
            "no undo record was found, and the volume is not the NTFS volume that no commit \
             has touched either: the copy of its boot sector past its end is not what the \
             boot sector is"
                .into(),
        ));
    }
    Ok(())
}

/// Settles a commit or a rollback that was interrupted, by the undo record that is found on
/// the host, where `host` says to look, and on the volume.
///
/// What tells where a commit stopped is the undo record and block 0, read as they are and
/// not through anything that guesses at filesystems: a write of block 0 that the power cut
/// short on a disk with sectors of 512 bytes leaves neither a boot sector nor a superblock
/// whose checksum holds, and the volume goes back to NTFS.
pub fn migrate_recover(
    device: &dyn BlockDevice,
    path: &Path,
    host: UndoHost<'_>,
    direction: Direction,
) -> Result<RecoverReport, MigrateError> {
    CommitShield::start_workers();
    let mut warnings = Vec::new();
    let block0 = first_block(device)?;
    // Whatever reads like an undo record in a filesystem that was finalized is none.
    if finalized(device)? {
        return Err(MigrateError::NotInProbation(
            "it was finalized, which leaves nothing to settle and no way back".into(),
        ));
    }
    let Some(found) = undo::discover(device, path, host, &mut warnings)? else {
        untouched(device, &block0)?;
        return Ok(RecoverReport {
            outcome: Outcome::Untouched,
            undo: None,
            partition: None,
            warnings,
        });
    };
    let record = &found.record;
    let committed = record.is_committed(&block0);
    let forward = match (direction, record.state) {
        (_, UndoState::Finalizing) => {
            return Err(MigrateError::Refused(
                "the volume is being finalized, which leaves no way back: `fswitch migrate \
                 finalize` completes it"
                    .into(),
            ));
        }
        (Direction::RollForward, UndoState::RollingBack) => {
            return Err(MigrateError::Refused(
                "a rollback of this volume is under way, and can only be completed".into(),
            ));
        }
        (Direction::RollForward, _) => true,
        (Direction::Rollback, _) | (_, UndoState::RollingBack) => false,
        (Direction::Auto, UndoState::Committed) if !committed => {
            return Err(MigrateError::Refused(
                "the commit went through, and yet block 0 no longer holds the superblock that \
                 it left there; --direction says which way to take the volume"
                    .into(),
            ));
        }
        (Direction::Auto, _) => committed,
    };
    if forward {
        return roll_forward(device, path, found, &block0, warnings);
    }
    // A commit that got as far as its superblock, or that its record says went through,
    // has left a volume that may have been mounted since, and is only taken back if the
    // seal holds. One that did not has left a volume that nothing could mount, and nothing
    // to check a seal by. A rollback that is under way has held the volume to its seal
    // before it began, and has no filesystem left to hold to it.
    let sealed = (committed || record.state == UndoState::Committed)
        && record.state != UndoState::RollingBack;
    roll_back(device, path, found, sealed, warnings)
}

/// Brings back the NTFS volume that `device`, which is at `path`, was before it was
/// converted: bit for bit, by writing the old header.
///
/// Refuses with [`SealBroken`](MigrateError::SealBroken), before it writes anything, unless
/// every block of NTFS's is known to be as it was. Whatever was added to the ext4
/// filesystem since the commit is lost.
pub fn migrate_rollback(
    device: &dyn BlockDevice,
    path: &Path,
    host: UndoHost<'_>,
) -> Result<RecoverReport, MigrateError> {
    CommitShield::start_workers();
    let mut warnings = Vec::new();
    let found = undo::discover(device, path, host, &mut warnings)?.ok_or(MigrateError::NoUndo)?;
    let state = found.record.state;
    if state == UndoState::Finalizing {
        return Err(MigrateError::NotInProbation(
            "it is being finalized, which leaves no way back: `fswitch migrate finalize` \
             completes it"
                .into(),
        ));
    }
    if !found.record.is_committed(&first_block(device)?) || state == UndoState::RollingBack {
        return Err(MigrateError::NotInProbation(
            "a commit or a rollback of it was interrupted, which `fswitch migrate recover` settles"
                .into(),
        ));
    }
    roll_back(device, path, found, true, warnings)
}

/// Puts the old header back, onto a volume that is known to be the one that it was taken
/// from: one that passes [`seal::verify`] if it is `sealed`, which is to say that it may
/// have been mounted as ext4, and one whose NTFS reads as it did if not.
fn roll_back(
    device: &dyn BlockDevice,
    path: &Path,
    found: Found,
    sealed: bool,
    mut warnings: Vec<String>,
) -> Result<RecoverReport, MigrateError> {
    let Found {
        mut record,
        source,
        host,
        on_volume,
    } = found;
    let mut header = vec![0; record.old_header.len()];
    device.read_exact_at(0, &mut header)?;
    let mut backup_vbr = vec![0; record.old_backup_vbr.len()];
    device.read_exact_at(record.backup_vbr_offset, &mut backup_vbr)?;
    // A rollback that got as far as block 0 has nothing left to restore.
    let restore = header != record.old_header || backup_vbr != record.old_backup_vbr;
    if restore && sealed {
        seal::verify(device, &record)?;
    } else if restore || on_volume.is_some() {
        // The old header is only good for the volume that it was taken from. Written over
        // one that was mounted as NTFS and changed since, it would undo what changed. And a
        // record that was found on a volume that has its old header may be one that was
        // put there, in a file that is gone since: what it says the partition was is only
        // believed of the volume that it was taken of. Nor is the copy on such a volume
        // one to write to, whichever copy led here: a rollback that stopped with the old
        // header on has left NTFS to be mounted, and the blocks of the copy for it to give
        // to a file.
        let ntfs = record.ntfs(device);
        let model = VolumeModel::open(&ntfs);
        let fingerprint = model.and_then(|model| model.fingerprint(&ntfs));
        if fingerprint.ok().map(|hash| *hash.as_bytes()) != Some(record.ntfs_fingerprint) {
            return Err(MigrateError::Refused(
                "the volume is not what the undo record was taken of: with the old header on, \
                 it would not be the NTFS volume that was converted, so nothing is written. A \
                 volume that reads as NTFS has no use for the record, which can be deleted"
                    .into(),
            ));
        }
    }
    // The copy on the volume is marked and retired where it lies, which is only done where
    // NTFS has nothing: what it has given to a file since is that file's, whatever it holds.
    if on_volume.is_some() && !record.in_free_space(device)? {
        return Err(MigrateError::Refused(
            "the undo record on the volume lies in blocks that NTFS has allocated, so nothing \
             is written. A volume that reads as NTFS has no use for the record, which can be \
             deleted"
                .into(),
        ));
    }
    // The partition gets back the type that it had, in whichever of the copies of its table
    // a change that was cut short has left another.
    let backup = record.partition.clone();
    let retyped = match &backup {
        Some(backup) => {
            let old = |now| if now == backup.new { backup.old } else { now };
            Retyped::plan(path, Some([backup.old, backup.new]), old)
        }
        None => Ok(None),
    };
    let host = host.map(|(file, _)| HostCopy::open(&file, false));
    let host = host.transpose()?;
    let on_volume = on_volume.map(|(at, _)| at);
    let rolling = record.sector(UndoState::RollingBack);
    let (old, old_vbr) = (&record.old_header, &record.old_backup_vbr);
    let retired = [0; BLOCK];

    let mut written = Vec::from([&old[..], &old_vbr[..], &rolling[..], &retired[..]]);
    written.extend(retyped.iter().flatten().flat_map(Retyped::buffers));
    let shield = CommitShield::new(&written)?;
    if restore {
        // Block 0 still says ext4 while the rest goes back, so every copy of the record
        // has to say that there is no going on from here.
        if let Some(host) = &host {
            host.write(&rolling).map_err(on_host(&host.path))?;
        }
        if let Some(on_volume) = on_volume {
            put(device, "marking the undo record", on_volume, &rolling)?;
        }
        put(
            device,
            "restoring the backup boot sector",
            record.backup_vbr_offset,
            old_vbr,
        )?;
        put(
            device,
            "restoring what the group descriptors overwrote",
            BLOCK_SIZE,
            &old[BLOCK..],
        )?;
        put(device, "restoring block 0", 0, &old[..BLOCK])?;
    }
    // The record has done what it was for once the partition is what it was too, and must
    // never be applied again then: the volume will change, and the old header is not the
    // header of what it changes into. Until then it is what says what the partition was.
    let spent = match (&retyped, &backup) {
        (Ok(Some(retyped)), _) => {
            retyped.write()?;
            true
        }
        (Ok(None), Some(backup)) => {
            let PartitionTypeBackup {
                disk, index, old, ..
            } = backup;
            warnings.push(format!(
                "partition {index} of {disk} had the type {old} before the conversion, and {} \
                 is no partition for that type to be given back to",
                path.display()
            ));
            true
        }
        (Ok(None), None) => true,
        (Err(why), _) => {
            warnings.push(format!(
                "the type of the partition stays what it is: {why}; the undo record is kept, \
                 and `fswitch migrate recover` gives the partition its type back by it once the \
                 partition table is sound"
            ));
            false
        }
    };
    if let Some(on_volume) = on_volume.filter(|_| spent) {
        put(device, "retiring the undo record", on_volume, &retired)?;
    }
    drop(shield);
    if let Some(host) = host.as_ref().filter(|_| spent) {
        // The volume is NTFS again whatever becomes of the file, which a volume that has
        // changed is never restored from anyway.
        if let Err(error) = host.write(&retired).and_then(|()| host.remove()) {
            let file = host.path.display();
            warnings.push(format!(
                "{file} is spent, and could not be removed: {error}"
            ));
        }
    }
    let retyped = retyped.ok().flatten();
    Ok(RecoverReport {
        outcome: Outcome::RolledBack,
        undo: Some(source),
        partition: retyped.and_then(|retyped| retyped.changed()),
        warnings,
    })
}

/// Completes a commit: whatever of the new header is not there yet is written.
fn roll_forward(
    device: &dyn BlockDevice,
    path: &Path,
    found: Found,
    block0: &[u8; BLOCK],
    mut warnings: Vec<String>,
) -> Result<RecoverReport, MigrateError> {
    let Found {
        mut record,
        source,
        host,
        on_volume,
    } = found;
    let committed = record.is_committed(block0);
    if !committed {
        // Going on from before block 0 takes a staged filesystem that is all there, which
        // is what the seal says of one that has its header.
        let staged = Overlay::new(device, vec![(0, &record.new_header)]);
        seal::verify(&staged, &record)?;
    }
    let mark = record.sector(UndoState::Committed);
    let new = &record.new_header;
    // The superblock may have been written since by whoever mounted the filesystem: one
    // that is whole stays. Around it, block 0 is what the commit has there.
    let mut first = new[..BLOCK].to_vec();
    if committed {
        first[1024..2048].copy_from_slice(&block0[1024..2048]);
    }
    // The group descriptors were durable before block 0 was written, and a filesystem that
    // was mounted has changed them. Only one that is as the commit left it gets them anew.
    let mut descriptors = vec![0; new.len() - BLOCK];
    device.read_exact_at(BLOCK_SIZE, &mut descriptors)?;
    let pristine = !committed || block0[1024..2048] == new[1024..2048];
    // Whatever of the backup boot sector is still there goes: a wipe that was cut short
    // has left some sectors of it and not others.
    let mut backup_vbr = vec![0; record.old_backup_vbr.len()];
    device.read_exact_at(record.backup_vbr_offset, &mut backup_vbr)?;
    let wipe = vec![0; backup_vbr.len()];
    let backup = record.partition.clone();
    let retyped = match &backup {
        Some(backup) => {
            let new = |now| if now == backup.old { backup.new } else { now };
            Retyped::plan(path, Some([backup.old, backup.new]), new)
        }
        None => Ok(None),
    };
    let retyped = retyped.unwrap_or_else(|why| {
        warnings.push(format!("the type of the partition stays what it is: {why}"));
        None
    });
    // Either copy of the record may be behind the other.
    let behind = |state: UndoState| state != UndoState::Committed;
    let host = host.filter(|&(_, state)| behind(state));
    let host = host.map(|(file, _)| HostCopy::open(&file, false));
    let host = host.transpose()?;
    let on_volume = on_volume.filter(|&(_, state)| behind(state));

    let mut written = Vec::from([&new[..], &first[..], &wipe[..], &mark[..]]);
    written.extend(retyped.iter().flat_map(Retyped::buffers));
    let shield = CommitShield::new(&written)?;
    if pristine && descriptors != new[BLOCK..] {
        put(
            device,
            "writing the group descriptors",
            BLOCK_SIZE,
            &new[BLOCK..],
        )?;
    }
    if first != block0[..] {
        put(device, "writing block 0", 0, &first)?;
    }
    if backup_vbr != wipe {
        put(
            device,
            "wiping the backup boot sector",
            record.backup_vbr_offset,
            &wipe,
        )?;
    }
    if let Some(retyped) = &retyped {
        retyped.write()?;
    }
    if let Some((on_volume, _)) = on_volume {
        put(device, "marking the undo record", on_volume, &mark)?;
    }
    drop(shield);
    // The volume is done, and the file on the host is what is left to bring up to it.
    if let Some(host) = &host
        && let Err(error) = host.write(&mark)
    {
        let file = host.path.display();
        warnings.push(format!(
            "{file} could not be marked: {error}; the record on the volume says that the \
             commit went through, and is the one that counts"
        ));
    }
    Ok(RecoverReport {
        outcome: Outcome::RolledForward,
        undo: Some(source),
        partition: retyped.and_then(|retyped| retyped.changed()),
        warnings,
    })
}

/// Has `debugfs` carry out `requests` on `volume`, which go in through a pipe, and tells
/// `sent` how many bytes of them have gone in: it carries them out as it reads them.
///
/// It exits with 0 whatever becomes of them, and says what went wrong on standard error,
/// where all that it has to say of a run that went well is its version.
fn debugfs(volume: &OsStr, requests: &str, sent: &dyn Fn(u64)) -> Result<(), MigrateError> {
    let mut debugfs = Command::new("debugfs");
    let debugfs = debugfs.args(["-w", "-f", "-"]).arg(volume);
    let debugfs = debugfs.env("LC_ALL", "C").stdin(Stdio::piped());
    let debugfs = debugfs.stdout(Stdio::null()).stderr(Stdio::piped());
    let mut debugfs = debugfs.spawn().map_err(preview::unrunnable("debugfs"))?;
    let mut pipe = debugfs.stdin.take().expect("stdin is piped");
    // The requests are written while what debugfs says is read: neither waits for the other.
    let (asked, output) = thread::scope(|scope| {
        let output = scope.spawn(move || debugfs.wait_with_output());
        let mut went = 0;
        let asked = requests.as_bytes().chunks(PIPE).try_for_each(|chunk| {
            pipe.write_all(chunk)?;
            went += chunk.len() as u64;
            sent(went);
            io::Result::Ok(())
        });
        // The end of the requests is what debugfs exits at.
        drop(pipe);
        (asked, output.join())
    });
    let output = output.unwrap_or_else(|panic| std::panic::resume_unwind(panic))?;
    let said = String::from_utf8_lossy(&output.stderr);
    let version = |line: &&str| line.starts_with("debugfs ") && !line.contains(':');
    let problems: Vec<&str> = said.lines().filter(|line| !version(line)).collect();
    if asked.is_ok() && output.status.success() && problems.is_empty() {
        return Ok(());
    }
    let problem = match problems.is_empty() {
        true => "did not take its requests".into(),
        false => problems.join("; "),
    };
    Err(MigrateError::Tool {
        tool: "debugfs",
        problem,
    })
}

/// Runs `e2fsck` with `flags` on `volume`, and returns what it exited with and what it
/// printed. `told` is told how far along the check is, in thousandths of the whole.
///
/// With `-C 2`, `e2fsck` says so on standard error, a line at a time: the pass that it is
/// in, how much of that pass is done, how much there is to it, and the volume.
fn e2fsck(
    flags: &str,
    volume: &OsStr,
    told: &dyn Fn(u64),
) -> Result<(ExitStatus, Vec<u8>), MigrateError> {
    let mut check = Command::new("e2fsck");
    let check = check.args([flags, "-C", "2"]).arg(volume);
    let check = check.env("LC_ALL", "C").stdin(Stdio::null());
    let check = check.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut check = check.spawn().map_err(preview::unrunnable("e2fsck"))?;
    let mut printed = check.stdout.take().expect("stdout is piped");
    let said = BufReader::new(check.stderr.take().expect("stderr is piped"));
    let thousandths = |line: &[u8]| {
        let mut fields = str::from_utf8(line).ok()?.split(' ');
        let mut number = || fields.next()?.parse::<u64>().ok();
        let (pass, done, total) = (number()?, number()?, number()?);
        let from = *PASSES.get(pass.checked_sub(1)? as usize)?;
        let to = *PASSES.get(pass as usize)?;
        let within = (to - from) * 10 * done.min(total) / total.max(1);
        Some(from * 10 + within)
    };
    // What it prints is read while what it says is: neither waits for the other.
    let printed = thread::scope(|scope| {
        let printed = scope.spawn(move || {
            let mut all = Vec::new();
            printed.read_to_end(&mut all).map(|_| all)
        });
        let mut last = 0;
        // Whatever else it says there is its version, or what it prints of a problem too.
        for at in said.split(b'\n').map_while(Result::ok) {
            if let Some(at) = thousandths(&at).filter(|&at| at > last) {
                last = at;
                told(at);
            }
        }
        printed.join()
    });
    // It is waited for whatever became of what it printed.
    let status = check.wait();
    let printed = printed.unwrap_or_else(|panic| std::panic::resume_unwind(panic))?;
    Ok((status?, printed))
}

/// Adapter for `map_err` that makes an interruption of whatever stops a finalization once
/// it has begun to write: the volume is no longer the one that it was, whatever the failure
/// was of, and `fswitch migrate finalize` is what takes it up again.
fn finalizing<E: Into<MigrateError>>(step: &'static str) -> impl FnOnce(E) -> MigrateError {
    move |error| MigrateError::Interrupted {
        step,
        resume: "finalize",
        source: match error.into() {
            MigrateError::Io(source) => source,
            error => io::Error::other(error.to_string()),
        },
    }
}

/// Ends the probation of the ext4 filesystem on `device`, which is at `path`: from here on
/// it is a filesystem like any other, and there is no way back to NTFS.
///
/// That is only done to a filesystem that is known to be on probation: one that fswitch made,
/// without a journal, whose `/.fswitch` holds the anchor and the undo record, both sealed, and
/// whose undo record says that its commit went through.
///
/// The bytes past the end of each file in its last block, which are whatever NTFS left
/// there, are zeroed where they lie, once every copy of the undo record says that the
/// volume is being finalized: from the first of those writes on, the old header no longer
/// brings back the volume that was. Then e2fsprogs does the rest, on a volume that stays
/// claimed for as long as it can be: `debugfs` lifts the immutability and removes the
/// anchor, which frees every block that only NTFS had a use for, `tune2fs` adds the
/// journal, `debugfs` removes `/.fswitch` and the record in it, and `e2fsck` gives the
/// directories their hash trees if `htree` asks for them and has the last word on the
/// result. Neither `tune2fs` nor `e2fsck` takes a block device that another has claimed,
/// so the claim is given up for each of the two, and it is looked at once more each time
/// whether the volume is mounted nowhere and still the one that was opened.
///
/// How far along all of this is goes to the `progress` of `options`, a stage at a time.
///
/// Whatever of this stops once it has begun is [`Interrupted`](MigrateError::Interrupted),
/// and is taken up again by doing it once more, by a record that says that the volume is
/// being finalized: the one in `/.fswitch`, which stays until the journal is there, and the
/// file on the host, which stays until there is nothing left to do.
pub fn migrate_finalize(
    device: impl BlockDevice,
    path: &Path,
    host: UndoHost<'_>,
    options: &FinalizeOptions,
) -> Result<FinalizeReport, MigrateError> {
    let htree = options.htree;
    let mut warnings = Vec::new();
    let not_on_probation = |why: &str| MigrateError::NotInProbation(why.into());
    // e2fsprogs is given the volume by its name, which is to be a name of what is open here,
    // and to stay one while the volume is not held open: what the name leads to is noted
    // before it is held against what is open, and is what it must lead to from then on.
    let another = || {
        let path = path.display();
        MigrateError::Refused(format!(
            "{path} is another volume than the one that was opened"
        ))
    };
    let named = identity(path)?;
    if !device.same_file(path)? {
        return Err(another());
    }
    // What is looked at each time the claim to the volume was given up: nothing has
    // mounted the volume, and its name still leads to it.
    let unchanged = || {
        device::unmounted(path)?;
        match identity(path)? == named {
            true => Ok(()),
            false => Err(another()),
        }
    };
    let fs = Ext4::open(&device, 0).map_err(|error| match error.kind() {
        io::ErrorKind::InvalidData => not_on_probation(&error.to_string()),
        _ => error.into(),
    })?;
    let block0 = first_block(&device)?;
    let found = undo::discover(&device, path, host, &mut warnings)?;
    let found = found.filter(|found| found.record.is_committed(&block0));
    let (uuid, label) = (uuid_text(&fs.uuid), fs.label.clone());
    // A finalization that stopped left a journal, or a record that says what was under way.
    let finalizing_already = |found: &Found| found.record.state == UndoState::Finalizing;
    let resumed = fs.has_journal || found.as_ref().is_some_and(finalizing_already);
    // What there is to go through, for whoever is told how far along it is. A filesystem
    // with a journal has what comes before the journal behind it.
    let before = [Stage::Inodes, Stage::Tails, Stage::Freeing];
    let before = before.iter().filter(|_| !fs.has_journal);
    let after = [
        Some(Stage::Journal),
        Some(Stage::Record),
        htree.then_some(Stage::Htree),
        Some(Stage::Check),
    ];
    let order = before.copied().chain(after.into_iter().flatten());
    let stages = Stages::new(options.progress, order.collect());
    let (record, host, files_unsealed, tails_zeroed) = if fs.has_journal {
        // Only finalizing adds a journal, and what it does next is to take the record out
        // of `/.fswitch`, and last of all the file from the host. Either that is still there
        // and says that the volume is being finalized is of a finalization that stopped
        // after the journal. Nothing else reads a record from a filesystem with a journal.
        let kept = absent(UndoRecord::left_finalizing(&device))?;
        let (record, host) = match (kept, found) {
            // The file is a copy of the record on the volume, however far behind it is.
            (Some(kept), found) => {
                let found = found.filter(|found| found.record.same_conversion(&kept));
                (kept, found.and_then(|found| found.host))
            }
            (None, Some(found)) if found.record.state == UndoState::Finalizing => {
                (found.record, found.host)
            }
            (None, _) => {
                return Err(not_on_probation(
                    "it has a journal, so it was finalized already",
                ));
            }
        };
        let host = host.map(|(file, _)| HostCopy::open(&file, false));
        (record, host.transpose()?, 0, 0)
    } else {
        let found = found.ok_or_else(|| {
            not_on_probation(
                "no undo record of it was found, so it is none that fswitch converted and has yet \
                 to finalize",
            )
        })?;
        end_probation(&device, path, &fs, found, &stages)?
    };

    // A directory only gets a hash tree in a filesystem that says it has them. Neither
    // feature is added to a filesystem that has it already.
    let volume: &OsStr = path.as_ref();
    let features = if htree {
        "has_journal,dir_index"
    } else {
        "has_journal"
    };
    // tune2fs claims a block device for itself to make the journal on, and gives up on one
    // that is claimed already. With the claim goes what kept the volume from being mounted,
    // so that it is looked at once more whether it is.
    drop(device);
    let journal = || {
        unchanged()?;
        stages.at(Stage::Journal, 0, 0);
        preview::output("tune2fs", &["-O".as_ref(), features.as_ref(), volume])
    };
    journal().map_err(finalizing("adding the journal"))?;
    // The record in `/.fswitch` was what said what is under way for as long as the filesystem
    // had no journal to say so. It goes from a volume that is claimed again, and that is
    // the one that the claim was given up on.
    let retired = || {
        stages.at(Stage::Record, 0, 0);
        let device = OsDevice::open(path)?;
        if !device.same_file(path)? || identity(path)? != named {
            return Err(another());
        }
        retire(&device, path, &record)
    };
    retired().map_err(finalizing("removing the undo record"))?;
    // e2fsck takes no volume that another has claimed either, and the claim went with
    // what took the record away.
    let check = |stage: Stage, flags: &str, sound: &[i32]| {
        stages.at(stage, 0, 1000);
        let (status, printed) = e2fsck(flags, volume, &|done| stages.at(stage, done, 1000))?;
        if status.code().is_some_and(|code| sound.contains(&code)) {
            return Ok(());
        }
        let problem = String::from_utf8_lossy(&printed).trim().to_string();
        Err(MigrateError::Tool {
            tool: "e2fsck",
            problem,
        })
    };
    let checked = || {
        unchanged()?;
        // Rebuilding directories changes the filesystem, which e2fsck reports as it would
        // report having repaired one: by exiting with 1.
        if htree {
            check(Stage::Htree, "-fyD", &[0, 1])?;
        }
        check(Stage::Check, "-fn", &[0])
    };
    checked().map_err(finalizing("checking the filesystem"))?;
    // The file on the host was what a finalization that stopped is taken up again by. With
    // nothing left to take up, it goes too.
    if let Some(host) = &host
        && let Err(error) = host.remove()
    {
        let file = host.path.display();
        warnings.push(format!(
            "{file} is spent, and could not be removed: {error}"
        ));
    }
    let named = |c: char| c.is_ascii_alphanumeric() || "-_.".contains(c);
    let name: String = label
        .chars()
        .map(|c| if named(c) { c } else { '_' })
        .collect();
    let name = if name.is_empty() { "data" } else { &name };
    Ok(FinalizeReport {
        fstab: format!("UUID={uuid} /mnt/{name} ext4 defaults,noatime 0 2"),
        uuid,
        label,
        files_unsealed,
        tails_zeroed,
        resumed,
        htree,
        warnings,
    })
}

/// What tells the file or the device at `path` from any other that could come to have its
/// name: the inode that the name leads to and, for a device, which device that is the
/// node of.
fn identity(path: &Path) -> io::Result<(u64, u64, u64)> {
    let named = fs::metadata(path)?;
    Ok((named.dev(), named.ino(), named.rdev()))
}

/// The part of [`migrate_finalize`] that there is no way back from: marks the undo record
/// `found` of the filesystem `fs` on `device`, zeroes what NTFS left past the ends of
/// files, lifts the seal and frees what only NTFS had a use for.
///
/// `/.fswitch/undo` stays, sealed as it is, until [`retire`] takes it away: with no journal
/// yet, it is what says that the volume is being finalized, and all that does if there is
/// no file on the host. Doing this once more to a volume that it was done to finds nothing
/// left to do.
///
/// Returns the record, the copy of it on the host, and how many files were unsealed and
/// how many had the end of their last block zeroed. `stages` is told how far along it is.
fn end_probation(
    device: &dyn BlockDevice,
    path: &Path,
    fs: &Ext4<'_>,
    found: Found,
    stages: &Stages,
) -> Result<(UndoRecord, Option<HostCopy>, u64, u64), MigrateError> {
    let not_on_probation = |why: &str| MigrateError::NotInProbation(why.into());
    let Found {
        mut record,
        host,
        on_volume,
        ..
    } = found;
    match record.state {
        UndoState::Committed | UndoState::Finalizing => {}
        UndoState::Armed => {
            return Err(not_on_probation(
                "its commit was interrupted, which `fswitch migrate recover` settles",
            ));
        }
        UndoState::RollingBack => {
            return Err(MigrateError::Refused(
                "a rollback of the volume is under way, which `fswitch migrate recover` completes"
                    .into(),
            ));
        }
    }
    // `/.fswitch` and the two files in it. A finalization that was interrupted may have taken
    // them away already, and is told by its record alone.
    let fswitch = fs.lookup(ROOT_INO, ".fswitch")? == Some(FSWITCH_INO);
    let within =
        |name, ino| Ok::<_, io::Error>(fswitch && fs.lookup(FSWITCH_INO, name)? == Some(ino));
    let (anchor, undo) = (
        within("ntfs-anchor", ANCHOR_INO)?,
        within("undo", UNDO_INO)?,
    );
    let sealed = |ino| fs.inode(ino).map(|inode| inode.is_sealed());
    let on_probation = anchor && undo && sealed(ANCHOR_INO)? && sealed(UNDO_INO)?;
    if !on_probation && record.state != UndoState::Finalizing {
        return Err(not_on_probation(
            "/.fswitch does not hold the anchor and the undo record that a filesystem on \
             probation has, each of them sealed",
        ));
    }

    // What there is to do, before any of it is done: the blocks to zero the ends of, and
    // the files to make mutable again.
    let made = record.seal.inodes_used;
    let mut reserved = fs.metadata();
    let mut tails = Vec::new();
    let mut requests = String::new();
    let mut files_unsealed = 0;
    // The inodes come in ascending order, and every few thousand of them are worth telling.
    let mut told = 0;
    stages.at(Stage::Inodes, 0, made.into());
    fs.sealed(made, |inode| {
        if inode.ino / 4096 != told {
            told = inode.ino / 4096;
            stages.at(Stage::Inodes, inode.ino.into(), made.into());
        }
        // A file that ends within a block was mapped where NTFS has it, with whatever its
        // cluster holds past that end. A block that was never written reads as zeroes
        // anyway, and a file that ends with a block has nothing past its end to look for.
        let size = inode.size();
        let (last, tail) = (size / BLOCK_SIZE, (size % BLOCK_SIZE) as usize);
        if tail != 0 {
            let (extents, nodes) = fs.tree(inode)?;
            reserved.extend(nodes.into_iter().map(|node| node..node + 1));
            let holds = |extent: &&Extent| {
                let logical = u64::from(extent.logical);
                (logical..logical + u64::from(extent.len)).contains(&last)
            };
            let written = extents
                .iter()
                .find(holds)
                .filter(|extent| !extent.unwritten);
            if let Some(extent) = written {
                let block = extent.physical + (last - u64::from(extent.logical));
                tails.push((inode.ino, block, tail));
            }
        }
        // The two files of `/.fswitch` are removed as they are, the record after the anchor:
        // it stays where the superblock leads to it for as long as it is there.
        if ![ANCHOR_INO, UNDO_INO].contains(&inode.ino) {
            let flags = inode.flags() & !IMMUTABLE_FL;
            let _ = writeln!(requests, "set_inode_field <{}> flags {flags:#x}", inode.ino);
            files_unsealed += 1;
        }
        Ok(())
    })?;
    // The blocks are taken in the order that they lie in, whatever the order of the files
    // that end in them: a disk that turns seeks no further than to the next of them.
    tails.sort_unstable_by_key(|&(_, block, _)| block);
    // Zeroes only go where the contents of a file are: past the header, on the volume, and
    // in no block that holds a bitmap, inodes or a node of an extent tree instead.
    reserved.sort_by_key(|blocks| blocks.start);
    reserved.dedup_by(|next, last| {
        let joined = next.start <= last.end;
        if joined {
            last.end = last.end.max(next.end);
        }
        joined
    });
    let contents = |block: u64| {
        let next = reserved.partition_point(|taken| taken.end <= block);
        let taken = reserved.get(next).is_some_and(|taken| taken.start <= block);
        (fs.header_blocks()..fs.total_blocks).contains(&block) && !taken
    };
    if let Some((ino, block, _)) = tails.iter().find(|(_, block, _)| !contents(*block)) {
        return Err(MigrateError::Refused(format!(
            "inode {ino} ends in block {block}, which is none that holds the contents of a \
             file: the filesystem is damaged, and nothing was written to it"
        )));
    }
    if anchor {
        requests += "rm /.fswitch/ntfs-anchor\n";
    }

    // The way back is gone from here on, and every copy of the record says so before the
    // first block is written that NTFS had: a rollback from a volume that stopped being
    // what it was would bring back another than the one that was. Whatever fails from the
    // first write to the volume on has interrupted what is under way, and refused nothing.
    let host = host.map(|(file, _)| HostCopy::open(&file, false));
    let host = host.transpose()?;
    let mark = record.sector(UndoState::Finalizing);
    if let Some(host) = &host {
        host.write(&mark).map_err(on_host(&host.path))?;
    }
    if let Some((on_volume, _)) = on_volume {
        let marked = device.write_all_at(on_volume, &mark);
        let durable = marked.and_then(|()| device.sync_data());
        durable.map_err(finalizing("marking the undo record"))?;
    }
    // Writing part of a block takes the rest of it, which is read from the device first:
    // one block at a time, each waited for, unless the device is told of them ahead. It is
    // told of a batch of them before the first is written, to read them as many at once
    // and in the order that suits it. What is zeroed is made durable as it goes, so that
    // what is told as done is never far ahead of what is on the device, and the device is
    // not left with all of it to write at the end.
    let zeroes = [0; BLOCK];
    let total = tails.len() as u64;
    let (mut zeroed, mut durable) = (0, Instant::now());
    let mut zero = |batch: &[(u32, u64, usize)]| -> io::Result<()> {
        let blocks: Vec<u64> = batch.iter().map(|&(_, block, _)| block).collect();
        for ahead in runs(&blocks) {
            let len = (ahead.end - ahead.start) * BLOCK_SIZE;
            device.will_need(ahead.start * BLOCK_SIZE, len);
        }
        for &(_, block, tail) in batch {
            device.write_all_at(block * BLOCK_SIZE + tail as u64, &zeroes[tail..])?;
        }
        zeroed += batch.len() as u64;
        if zeroed == total || durable.elapsed() >= DURABLE_EVERY {
            device.sync_data()?;
            durable = Instant::now();
        }
        stages.at(Stage::Tails, zeroed, total);
        Ok(())
    };
    stages.at(Stage::Tails, 0, total);
    let durable = tails.chunks(AHEAD).try_for_each(&mut zero);
    durable.map_err(finalizing("zeroing what NTFS left past the ends of files"))?;

    // e2fsprogs opens the volume itself. It stays claimed here meanwhile, so that nothing
    // mounts a filesystem that is half of what it is to be.
    let freed = || -> Result<(), MigrateError> {
        // Told of before debugfs is started, and when an earlier attempt left it nothing
        // to do: it is a stage that this has either way.
        let all = requests.len() as u64;
        stages.at(Stage::Freeing, 0, all);
        if !requests.is_empty() {
            debugfs(path.as_ref(), &requests, &|sent| {
                stages.at(Stage::Freeing, sent, all);
            })?;
            // Every request may have failed without a word, so the volume is asked.
            let fs = Ext4::open(device, 0)?;
            let mut left = 0;
            fs.sealed(made, |inode| {
                left += u64::from(inode.ino != UNDO_INO);
                Ok(())
            })?;
            let kept = anchor && fs.allocated(ANCHOR_INO)?;
            if left != 0 || kept {
                let kept = if kept {
                    ", and the anchor where it was"
                } else {
                    ""
                };
                return Err(MigrateError::Tool {
                    tool: "debugfs",
                    problem: format!("left {left} files immutable{kept}"),
                });
            }
        }
        Ok(())
    };
    freed().map_err(finalizing("freeing what only NTFS needed"))?;
    Ok((record, host, files_unsealed, tails.len() as u64))
}

/// The last that [`migrate_finalize`] does to a volume that it holds, once the journal is
/// there: takes away `/.fswitch` and the copy of `record` in it, if they are still there.
fn retire(device: &dyn BlockDevice, path: &Path, record: &UndoRecord) -> Result<(), MigrateError> {
    let fs = Ext4::open(device, 0)?;
    // A finalization that was interrupted may have taken them away already, and whatever
    // else has their names by now is none of the conversion's.
    let fswitch = fs.lookup(ROOT_INO, ".fswitch")? == Some(FSWITCH_INO);
    let undo = fswitch && fs.lookup(FSWITCH_INO, "undo")? == Some(UNDO_INO);
    if fswitch {
        let requests = if undo {
            "rm /.fswitch/undo\nrmdir /.fswitch\n"
        } else {
            "rmdir /.fswitch\n"
        };
        debugfs(path.as_ref(), requests, &|_| {})?;
        // Every request may have failed without a word, so the volume is asked.
        let fs = Ext4::open(device, 0)?;
        let kept = fs.lookup(ROOT_INO, ".fswitch")? == Some(FSWITCH_INO)
            || fs.allocated(FSWITCH_INO)?
            || (undo && fs.allocated(UNDO_INO)?);
        if kept {
            return Err(MigrateError::Tool {
                tool: "debugfs",
                problem: "left /.fswitch where it was".into(),
            });
        }
    }
    // The blocks of the record are free now, and a record that still lies there goes
    // before a file comes to lie around it. Unless one has: a filesystem that was mounted
    // since they were freed may have given them to a file, which the block then belongs
    // to, whatever it holds.
    let first = record.location[0].start;
    let free = Ext4::open(device, 0)?.first_free(&record.location)? == Some(first);
    let stale = match free {
        true => UndoRecord::read_at(device, first)?,
        false => None,
    };
    if stale.is_some_and(|stale| stale.same_conversion(record)) {
        device.write_all_at(first * BLOCK_SIZE, &[0; BLOCK])?;
        device.sync_data()?;
    }
    Ok(())
}
