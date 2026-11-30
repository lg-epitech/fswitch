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
use std::io::{self, Write as _};
use std::ops::Range;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;

use ext4_plan::{ANCHOR_INO, BLOCK_SIZE, Kind, PlanBudget, PlanOptions};
use ext4_synth::{synthesize_header, synthesize_staging};
use ntfs_core::{BlockReader, FileReader, VolumeModel};
use ntfs_ops::PathIndex;
use serde::Serialize;

use crate::device::{self, Overlay, Partition};
use crate::part::{self, PartitionType, PartitionTypeBackup, Retype};
use crate::preview::{self, Gate};
use crate::seal::{self, Ext4, IMMUTABLE_FL};
use crate::undo::{self, Found, UndoRecord, UndoSource, UndoState};
use crate::{BlockDevice, CommitShield, MigrateError, OsDevice, StagingGuard};

const BLOCK: usize = BLOCK_SIZE as usize;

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

/// A conversion that there is no way back from any more.
#[derive(Debug, Serialize)]
pub struct FinalizeReport {
    pub uuid: String,
    pub label: String,
    /// The line of `/etc/fstab` that mounts the filesystem.
    pub fstab: String,
    /// Files that lost their immutability, `/.fst/ntfs-anchor` and `/.fst/undo` among them.
    pub files_unsealed: u64,
    /// Files whose last block had the bytes past the end of the file zeroed.
    pub tails_zeroed: u64,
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

/// The directory that `file` is in, which for a bare name is the current one.
fn directory(file: &Path) -> &Path {
    let named = file.parent().filter(|dir| *dir != Path::new(""));
    named.unwrap_or(Path::new("."))
}

impl HostCopy {
    fn open(path: &Path, create: bool) -> Result<Self, MigrateError> {
        let open = || {
            let mut file = File::options();
            file.write(true).create(create).truncate(create);
            Ok((file.open(path)?, File::open(directory(path))?))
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
}

/// Adapter for `map_err` that says which file on the host an error is about.
fn on_host(path: &Path) -> impl FnOnce(io::Error) -> MigrateError {
    let path = path.to_owned();
    move |source| MigrateError::Host { path, source }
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
    durable.map_err(|source| MigrateError::Interrupted { step, source })
}

/// A change of the type of the partition that a volume is, ready to be written.
struct Retyped {
    disk: OsDevice,
    partition: Partition,
    change: Retype,
}

impl Retyped {
    /// Works out the change that `to` makes of the type of the partition at `path`. `None`
    /// for what is no partition, and, with a warning, for one whose table is not understood
    /// well enough to write to.
    fn plan(
        path: &Path,
        to: impl FnOnce(PartitionType) -> PartitionType,
        warnings: &mut Vec<String>,
    ) -> Option<Self> {
        let partition = device::partition(path)?;
        let disk = OsDevice::open_disk(&partition.disk).map_err(|error| error.to_string());
        let planned = disk.and_then(|disk| {
            let Partition {
                sector_size,
                number,
                start,
                ..
            } = partition;
            let change = part::retype(&disk, sector_size, number, start, to)?;
            Ok((disk, change))
        });
        match planned {
            Ok((disk, change)) => Some(Self {
                disk,
                partition,
                change,
            }),
            Err(why) => {
                warnings.push(format!("the type of the partition stays what it is: {why}"));
                None
            }
        }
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

    fn write(&self) -> Result<(), MigrateError> {
        let patches = self.change.patches.iter();
        let mut written = patches.map(|patch| self.disk.write_all_at(patch.offset, &patch.bytes));
        let durable = written
            .try_for_each(|written| written)
            .and_then(|()| self.disk.sync_data());
        durable.map_err(|source| MigrateError::Interrupted {
            step: "retyping the partition",
            source,
        })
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

    let started = Instant::now();
    let model = VolumeModel::open(device)?;
    let index = PathIndex::build(&model);
    let audit = ntfs_ops::audit(device, &model, &index);
    let plan = ext4_plan::plan(&model, &audit, &index, &options.plan);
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
    if let Some(file) = &undo_file {
        // A record that is there already may be all that leads back from a conversion: of
        // this volume, which then never came to an end, or of another.
        let kept = fs::read(file).ok();
        if let Some(kept) = kept.and_then(|raw| UndoRecord::parse(&raw).ok()) {
            let whose = if kept.explains(&first_block(device)?) {
                "an earlier conversion of this volume, which was interrupted; `fst migrate \
                 recover` settles it"
            } else {
                "another volume, which may yet need it; --undo-file names another place"
            };
            let file = file.display();
            return Err(MigrateError::Refused(format!(
                "{file} holds the undo record of {whose}"
            )));
        }
    }
    let undo_dir = undo_file.as_deref().map(directory);
    if let Some(dir) = undo_dir {
        fs::create_dir_all(dir).map_err(on_host(dir))?;
    }
    let mut warnings = device::guardrails(path, undo_dir)?;
    let plan_ms = started.elapsed().as_millis() as u64;

    // Staged: all of ext4 but its header, in what NTFS has free.
    let started = Instant::now();
    let header = synthesize_header(&plan).concat();
    synthesize_staging(&plan, device, &mut StagingGuard::new(&plan, device))?;
    device.sync_data()?;
    let stage_ms = started.elapsed().as_millis() as u64;

    // Verified: by everything that can tell without the header being there.
    let started = Instant::now();
    let gate = Gate {
        device,
        path,
        plan: &plan,
        model: &model,
        index: &index,
        header: &header,
        full: options.verify_full,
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
    let sealed = |inode: &&ext4_plan::Inode| inode.immutable && inode.kind == Kind::Regular;
    if seal.sealed_inode_count as usize != plan.inodes.iter().filter(sealed).count() {
        return Err(MigrateError::Verification(
            "the inode tables hold another number of immutable files than was planned".into(),
        ));
    }
    let retyped = if options.no_part_type {
        None
    } else {
        Retyped::plan(path, PartitionType::linux, &mut warnings)
    };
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
    let host = undo_file.as_deref().map(|file| HostCopy::open(file, true));
    let host = host.transpose()?;
    let header = &record.new_header;
    let on_volume = record.location[0].start * BLOCK_SIZE;

    let started = Instant::now();
    let shield = CommitShield::new(&[&armed, &committed, &wipe])?;
    // 1. The undo record, twice. Nothing of NTFS's is overwritten before both are whole.
    let saved = || {
        if let Some(host) = &host {
            host.write(&armed).map_err(on_host(&host.path))?;
        }
        let mut at = 0;
        for run in &record.location {
            let len = (run.end - run.start) as usize * BLOCK;
            device.write_all_at(run.start * BLOCK_SIZE, &armed[at..at + len])?;
            at += len;
        }
        Ok(device.sync_data()?)
    };
    saved().map_err(|error: MigrateError| {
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
    // 5. What says so to everyone else: the partition table, and both copies of the record.
    if let Some(retyped) = &retyped {
        retyped.write()?;
    }
    let marked = host.as_ref().map_or(Ok(()), |host| host.write(&committed));
    marked.map_err(|source| MigrateError::Interrupted {
        step: "marking the undo file",
        source,
    })?;
    put(device, "marking the undo record", on_volume, &committed)?;
    drop(shield);
    let commit_ms = started.elapsed().as_millis() as u64;

    let device_name = path.display();
    let mut next_steps = vec![
        "the volume is ext4 on probation: mount it, read-only or not, and look it over".to_string(),
        format!(
            "`fst migrate rollback {device_name}` brings the NTFS volume back, bit for bit, for as long as no file that was carried over is made mutable"
        ),
        format!(
            "`fst migrate finalize {device_name}` ends the probation: it frees what only NTFS needed and adds a journal, and there is no way back from it"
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

/// Settles a commit or a rollback that was interrupted, by the undo record in `undo_file`
/// or, if none is named or it is of no use, by one that is found on the host or on the
/// volume.
///
/// What tells where a commit stopped is the undo record and block 0, read as they are and
/// not through anything that guesses at filesystems: a write of block 0 that the power cut
/// short on a disk with sectors of 512 bytes leaves neither a boot sector nor a superblock
/// whose checksum holds, and the volume goes back to NTFS.
pub fn migrate_recover(
    device: &dyn BlockDevice,
    path: &Path,
    undo_file: Option<&Path>,
    direction: Direction,
) -> Result<RecoverReport, MigrateError> {
    CommitShield::start_workers();
    let mut warnings = Vec::new();
    let block0 = first_block(device)?;
    let Some(found) = undo::discover(device, undo_file, &mut warnings)? else {
        // Nothing of NTFS's is overwritten before both copies of the record are whole.
        let ntfs = block0[3..11] == *b"NTFS    " && block0[510..512] == [0x55, 0xAA];
        return match ntfs {
            true => Ok(RecoverReport {
                outcome: Outcome::Untouched,
                undo: None,
                partition: None,
                warnings,
            }),
            false => Err(MigrateError::NoUndo),
        };
    };
    let record = &found.record;
    let committed = record.is_committed(&block0);
    let forward = match (direction, record.state) {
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
    // A commit that went through is only taken back if the seal holds. One that did not
    // has left a volume that nothing could mount, and nothing to check a seal by.
    let sealed = committed && record.state != UndoState::RollingBack;
    if sealed {
        seal::verify(device, record)?;
    }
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
    undo_file: Option<&Path>,
) -> Result<RecoverReport, MigrateError> {
    CommitShield::start_workers();
    let mut warnings = Vec::new();
    let found = undo::discover(device, undo_file, &mut warnings)?.ok_or(MigrateError::NoUndo)?;
    if !found.record.is_committed(&first_block(device)?)
        || found.record.state == UndoState::RollingBack
    {
        return Err(MigrateError::NotInProbation(
            "a commit or a rollback of it was interrupted, which `fst migrate recover` settles"
                .into(),
        ));
    }
    seal::verify(device, &found.record)?;
    roll_back(device, path, found, true, warnings)
}

/// Puts the old header back. `sealed` says that [`seal::verify`] has passed the volume.
fn roll_back(
    device: &dyn BlockDevice,
    path: &Path,
    found: Found,
    sealed: bool,
    mut warnings: Vec<String>,
) -> Result<RecoverReport, MigrateError> {
    let Found { mut record, source } = found;
    let mut header = vec![0; record.old_header.len()];
    device.read_exact_at(0, &mut header)?;
    let mut backup_vbr = vec![0; record.old_backup_vbr.len()];
    device.read_exact_at(record.backup_vbr_offset, &mut backup_vbr)?;
    // A rollback that got as far as block 0 has nothing left to restore.
    let restore = header != record.old_header || backup_vbr != record.old_backup_vbr;
    if restore && !sealed {
        // The old header is only good for the volume that it was taken from. Written over
        // one that was mounted as NTFS and changed since, it would undo what changed.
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
    let backup = record.partition.clone();
    let retyped = backup.as_ref().and_then(|backup| {
        let old = |now| if now == backup.new { backup.old } else { now };
        Retyped::plan(path, old, &mut warnings)
    });
    let host = source.file().map(|file| HostCopy::open(file, false));
    let host = host.transpose()?;
    let on_volume = record.on_volume(device)?.map(|(at, _)| at);
    let rolling = record.sector(UndoState::RollingBack);
    let (old, old_vbr) = (&record.old_header, &record.old_backup_vbr);
    let retired = [0; BLOCK];

    let shield = CommitShield::new(&[old, old_vbr, &rolling])?;
    if restore {
        // Block 0 still says ext4 while the rest goes back, so the record has to say that
        // there is no going on from here.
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
    if let Some(retyped) = &retyped {
        retyped.write()?;
    }
    // The record has done what it was for, and must never be applied again: the volume
    // will change, and the old header is not the header of what it changes into.
    if let Some(on_volume) = on_volume {
        put(device, "retiring the undo record", on_volume, &retired)?;
    }
    if let Some(host) = &host {
        // The volume is NTFS again whatever becomes of the file, which a volume that has
        // changed is never restored from anyway.
        let retired = host.write(&retired);
        if let Err(error) = retired.and_then(|()| fs::remove_file(&host.path)) {
            let file = host.path.display();
            warnings.push(format!(
                "{file} is spent, and could not be removed: {error}"
            ));
        }
    }
    drop(shield);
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
    let Found { mut record, source } = found;
    let committed = record.is_committed(block0);
    if !committed {
        // Going on from before block 0 takes a staged filesystem that is all there, which
        // is what the seal says of one that has its header.
        let staged = Overlay::new(device, vec![(0, &record.new_header)]);
        seal::verify(&staged, &record)?;
    }
    // Either copy of the record may be behind the other.
    let marked = record.state == UndoState::Committed;
    let on_volume = record.on_volume(device)?;
    let on_volume = on_volume.filter(|&(_, state)| state != UndoState::Committed as u32);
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
    let mut backup_vbr = vec![0; record.old_backup_vbr.len()];
    device.read_exact_at(record.backup_vbr_offset, &mut backup_vbr)?;
    let wipe = vec![0; backup_vbr.len()];
    let backup = record.partition.clone();
    let retyped = backup.as_ref().and_then(|backup| {
        let new = |now| if now == backup.old { backup.new } else { now };
        Retyped::plan(path, new, &mut warnings)
    });
    let host = source.file().map(|file| HostCopy::open(file, false));
    let host = host.transpose()?;

    let shield = CommitShield::new(&[new, &first, &wipe])?;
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
    if backup_vbr == record.old_backup_vbr {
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
    if let Some(host) = host.as_ref().filter(|_| !marked) {
        host.write(&mark).map_err(on_host(&host.path))?;
    }
    if let Some((on_volume, _)) = on_volume {
        put(device, "marking the undo record", on_volume, &mark)?;
    }
    drop(shield);
    Ok(RecoverReport {
        outcome: Outcome::RolledForward,
        undo: Some(source),
        partition: retyped.and_then(|retyped| retyped.changed()),
        warnings,
    })
}

/// Ends the probation of the ext4 filesystem on `device`: from here on it is a filesystem
/// like any other, and there is no way back to NTFS.
///
/// The bytes past the end of each file in its last block, which are whatever NTFS left
/// there, are zeroed where they lie. Then e2fsprogs does the rest, on a volume that is
/// handed over to it: `debugfs` lifts the immutability and removes `/.fst`, which frees
/// every block that only NTFS had a use for, `tune2fs` adds the journal, and `e2fsck`
/// gives the directories their hash trees if `htree` asks for them and has the last word on
/// the result.
pub fn migrate_finalize(
    device: OsDevice,
    undo_file: Option<&Path>,
    htree: bool,
) -> Result<FinalizeReport, MigrateError> {
    let mut warnings = Vec::new();
    let not_on_probation = |why: String| MigrateError::NotInProbation(why);
    let fs = Ext4::open(&device, 0).map_err(|error| not_on_probation(error.to_string()))?;
    if fs.has_journal {
        return Err(not_on_probation(
            "it has a journal, so it was finalized already".into(),
        ));
    }
    if !fs.inode(ANCHOR_INO)?.is_sealed() {
        return Err(not_on_probation(
            "/.fst/ntfs-anchor is not there; if finalizing was interrupted, `tune2fs -O \
             has_journal` is what was left to do"
                .into(),
        ));
    }
    // The record says which inodes the conversion made. Without it, every immutable file
    // counts as one of them, which costs a file that was made immutable since no more than
    // that.
    let found = undo::discover(&device, undo_file, &mut warnings)?;
    let made = found
        .as_ref()
        .map_or(fs.inodes, |found| found.record.seal.inodes_used);
    let zeroes = [0; BLOCK];
    let mut requests = String::new();
    let (mut files_unsealed, mut tails_zeroed) = (0, 0);
    fs.sealed(made, |inode| {
        let size = inode.size();
        let tail = (size % BLOCK_SIZE) as usize;
        // A file that ends within a block was mapped where NTFS has it, with whatever its
        // cluster holds past that end. A block that was never written reads as zeroes anyway.
        let last = size / BLOCK_SIZE;
        let extents = fs.extents(inode)?;
        let holds = |extent: &&ext4_plan::Extent| {
            let logical = u64::from(extent.logical);
            (logical..logical + u64::from(extent.len)).contains(&last)
        };
        let block = extents
            .iter()
            .find(holds)
            .filter(|extent| tail != 0 && !extent.unwritten);
        if let Some(extent) = block {
            let block = extent.physical + (last - u64::from(extent.logical));
            device.write_all_at(block * BLOCK_SIZE + tail as u64, &zeroes[tail..])?;
            tails_zeroed += 1;
        }
        let flags = inode.flags() & !IMMUTABLE_FL;
        let _ = writeln!(requests, "set_inode_field <{}> flags {flags:#x}", inode.ino);
        files_unsealed += 1;
        Ok(())
    })?;
    // The way back is gone from here on, and the record with it, before its blocks are
    // someone else's.
    let on_volume = found.as_ref().map(|found| found.record.on_volume(&device));
    if let Some((on_volume, _)) = on_volume.transpose()?.flatten() {
        device.write_all_at(on_volume, &zeroes)?;
    }
    device.sync_data()?;
    requests += "rm /.fst/ntfs-anchor\nrm /.fst/undo\nrmdir /.fst\n";
    let (uuid, label) = (uuid_text(&fs.uuid), fs.label.clone());

    // e2fsprogs opens the volume itself, and e2fsck only one that nothing else has claimed.
    let path = device.path().to_owned();
    drop(device);
    let volume: &OsStr = path.as_ref();
    // The requests go in through a pipe, and what debugfs has to say of each goes nowhere.
    let mut debugfs = Command::new("debugfs");
    let debugfs = debugfs.args(["-w", "-f", "-"]).arg(volume);
    let debugfs = debugfs.stdin(Stdio::piped()).stdout(Stdio::null());
    let debugfs = debugfs.stderr(Stdio::null()).spawn();
    let mut debugfs = debugfs.map_err(preview::unrunnable("debugfs"))?;
    let asked = debugfs.stdin.take().expect("stdin is piped");
    { asked }.write_all(requests.as_bytes())?;
    debugfs.wait()?;
    // debugfs succeeds whatever becomes of its requests, so the volume is asked.
    let reader = FileReader::open(&path)?;
    let fs = Ext4::open(&reader, 0)?;
    let mut left = 0;
    fs.sealed(made, |_| {
        left += 1;
        Ok(())
    })?;
    if left != 0 {
        return Err(MigrateError::Tool {
            tool: "debugfs",
            problem: format!("left {left} files immutable"),
        });
    }
    // A directory only gets a hash tree in a filesystem that says it has them.
    let features = if htree {
        "has_journal,dir_index"
    } else {
        "has_journal"
    };
    preview::output("tune2fs", &["-O".as_ref(), features.as_ref(), volume])?;
    let check = |flags: &str, sound: &[i32]| {
        let check = preview::run("e2fsck", &[flags.as_ref(), volume])?;
        if check
            .status
            .code()
            .is_some_and(|code| sound.contains(&code))
        {
            return Ok(());
        }
        let problem = String::from_utf8_lossy(&check.stdout).trim().to_string();
        Err(MigrateError::Tool {
            tool: "e2fsck",
            problem,
        })
    };
    // Rebuilding directories changes the filesystem, which e2fsck reports as it would
    // report having repaired one: by exiting with 1.
    if htree {
        check("-fyD", &[0, 1])?;
    }
    check("-fn", &[0])?;
    if let Some(file) = found.as_ref().and_then(|found| found.source.file()) {
        let _ = fs::remove_file(file);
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
        htree,
        warnings,
    })
}
