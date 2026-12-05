//! The steps of a conversion that write to the volume.

use std::error::Error;
use std::io::{self, Write};
use std::path::Path;

use fswitch::migrate::{
    Direction, FinalizeOptions, FinalizeReport, MigrateError, MigrateReport, OsDevice, Outcome,
    PartitionTypeBackup, RecoverReport, RunOptions, UndoHost, UndoRecord, UndoSource,
    migrate_finalize, migrate_recover, migrate_rollback, migrate_run,
};

use crate::cli::ntfs::{PlanReport, count, is_damage, print_json, size};
use crate::cli::progress::{self, Watch};
use crate::cli::source::SourceFs;
use crate::cli::target::TargetFs;
use crate::{CORRUPTION, Migrate, OK, Run, Volume, WARNINGS, Way};

/// Where the copy of the undo record of `volume` on this machine is looked for.
fn host(volume: &Volume) -> UndoHost<'_> {
    match &volume.undo_file {
        Some(file) => UndoHost::File(file),
        None => UndoHost::Dir(Path::new(UndoRecord::HOST_DIR)),
    }
}

pub(crate) fn run(step: &Migrate, out: &mut impl Write) -> Result<u8, Box<dyn Error>> {
    let (volume, report) = match step {
        Migrate::Plan(_) => unreachable!("a plan writes nothing"),
        Migrate::Run(run) => return convert(run, out),
        Migrate::Rollback(volume) => {
            let device = OsDevice::open(&volume.device)?;
            (
                volume,
                migrate_rollback(&device, &volume.device, host(volume))?,
            )
        }
        Migrate::Recover { volume, direction } => {
            let direction = match direction {
                Way::Auto => Direction::Auto,
                Way::Rollback => Direction::Rollback,
                Way::RollForward => Direction::RollForward,
            };
            let device = OsDevice::open(&volume.device)?;
            (
                volume,
                migrate_recover(&device, &volume.device, host(volume), direction)?,
            )
        }
        Migrate::Finalize { volume, htree } => {
            let device = OsDevice::open(&volume.device)?;
            let watch = Watch::start();
            let options = FinalizeOptions {
                htree: *htree,
                progress: watch.told(),
            };
            let report = migrate_finalize(device, &volume.device, host(volume), &options);
            watch.stop(report.is_ok());
            let report = report?;
            if volume.json {
                print_json(out, &report)?;
            } else {
                print_finalized(out, &report)?;
            }
            // A warning here is of a file on the host: one that was of no use, or one that
            // is spent and could not be removed.
            return Ok(if report.warnings.is_empty() {
                OK
            } else {
                WARNINGS
            });
        }
    };
    if volume.json {
        print_json(out, &report)?;
    } else {
        print_recovered(out, &report)?;
    }
    // A warning here is of a copy of the undo record that was of no use, or of a partition
    // whose type could not be given back.
    Ok(if report.warnings.is_empty() {
        OK
    } else {
        WARNINGS
    })
}

fn convert(run: &Run, out: &mut impl Write) -> Result<u8, Box<dyn Error>> {
    let (volume, conversion) = (&run.volume, &run.conversion);
    let device = OsDevice::open(&volume.device)?;
    let fs = match run.from {
        Some(fs) => fs,
        None => SourceFs::detect(&device)?,
    };
    // One conversion so far. Another is another pair here, and what carries it out below.
    let (SourceFs::Ntfs, TargetFs::Ext4) = (fs, conversion.to);
    let watch = Watch::start();
    let options = RunOptions {
        plan: conversion.options(),
        undo_file: volume.undo_file.clone(),
        no_external_undo: run.no_external_undo,
        i_understand: run.i_understand,
        verify_full: run.verify_full,
        no_part_type: run.no_part_type,
        // What speaks against where a conversion runs is to be read before it has run.
        warn: Some(|warning| progress::say(&format!("fswitch: warning: {warning}"))),
        progress: watch.told(),
    };
    let ran = migrate_run(&device, &volume.device, &options);
    watch.stop(ran.is_ok());
    let report = match ran {
        Ok(report) => report,
        // A volume that is not converted is told why as a plan would tell it.
        Err(MigrateError::Ineligible(refusals)) => {
            let report = PlanReport::new(conversion.to, Err(refusals));
            return Ok(report.print(out, volume.json)?);
        }
        Err(MigrateError::Ntfs(error)) if is_damage(&error) => {
            eprintln!("fswitch: {}: {error}", volume.device.display());
            return Ok(CORRUPTION);
        }
        Err(error) => return Err(error.into()),
    };
    if volume.json {
        print_json(out, &report)?;
    } else {
        print_converted(out, &report)?;
    }
    Ok(OK)
}

fn print_warnings(out: &mut impl Write, warnings: &[String]) -> io::Result<()> {
    for warning in warnings {
        writeln!(out, "{:<11}{warning}", "warning")?;
    }
    Ok(())
}

fn retyped(partition: &PartitionTypeBackup) -> String {
    let PartitionTypeBackup {
        disk,
        index,
        old,
        new,
    } = partition;
    format!("partition {index} of {disk} was {old} and is {new}")
}

fn print_converted(out: &mut impl Write, report: &MigrateReport) -> io::Result<()> {
    let (budget, timings) = (&report.budget, report.timings);
    print_warnings(out, &budget.warnings)?;
    print_warnings(out, &report.warnings)?;
    let undo_file = report.undo_file.as_ref();
    let rows = [
        ("Filesystem", format!("ext4, UUID {}", report.uuid)),
        (
            "Undo file",
            undo_file.map_or(
                "none: the undo record is on the volume alone".into(),
                |file| file.display().to_string(),
            ),
        ),
        (
            "Partition type",
            report
                .partition
                .as_ref()
                .map_or("left as it is".into(), retyped),
        ),
        (
            "Staged",
            format!("{} written to free space", size(budget.bytes_staged)),
        ),
        (
            "Relocated",
            format!("{} of file contents copied", size(budget.bytes_relocated)),
        ),
        (
            "Overwritten",
            format!("{} of NTFS's own", size(budget.bytes_source_overwritten)),
        ),
        (
            "Took",
            format!(
                "{} ms to plan, {} ms to stage, {} ms to verify, {} ms to commit",
                timings.plan_ms, timings.stage_ms, timings.verify_ms, timings.commit_ms
            ),
        ),
    ];
    for (label, value) in rows {
        writeln!(out, "{label:<19}{value}")?;
    }
    for next in &report.next_steps {
        writeln!(out, "{:<11}{next}", "next")?;
    }
    writeln!(out, "converted to ext4, on probation")
}

fn print_recovered(out: &mut impl Write, report: &RecoverReport) -> io::Result<()> {
    print_warnings(out, &report.warnings)?;
    let found = match &report.undo {
        Some(UndoSource::File(file)) => format!("in {}", file.display()),
        Some(UndoSource::Superblock { group }) => {
            format!("on the volume, where the superblock in group {group} leads to it")
        }
        Some(UndoSource::Scan) => "on the volume, by reading it from its start".into(),
        None => String::new(),
    };
    if report.undo.is_some() {
        writeln!(out, "the undo record was found {found}")?;
    }
    if let Some(partition) = &report.partition {
        writeln!(out, "{}", retyped(partition))?;
    }
    writeln!(
        out,
        "{}",
        match report.outcome {
            Outcome::Untouched =>
                "untouched: no commit had begun, and the volume is NTFS as it was",
            Outcome::RolledBack =>
                "rolled back: the volume is NTFS again, as it was before the commit",
            Outcome::RolledForward => "rolled forward: the volume is ext4, on probation",
        }
    )
}

fn print_finalized(out: &mut impl Write, report: &FinalizeReport) -> io::Result<()> {
    print_warnings(out, &report.warnings)?;
    // What an attempt that stopped has done is not done again, and is not counted here:
    // nothing left to do is not nothing done.
    let done = |files: u64, did: String| match (report.resumed, files) {
        (true, 0) => "already done in an earlier attempt".into(),
        (true, _) => format!("{did} (resumed)"),
        (false, _) => did,
    };
    let rows = [
        ("Filesystem", format!("ext4, UUID {}", report.uuid)),
        (
            "Unsealed",
            done(report.files_unsealed, count(report.files_unsealed, "file")),
        ),
        (
            "Zeroed",
            done(
                report.tails_zeroed,
                format!("past the end of {}", count(report.tails_zeroed, "file")),
            ),
        ),
        (
            "Directories",
            if report.htree {
                "with hash trees"
            } else {
                "linear"
            }
            .into(),
        ),
        ("fstab", report.fstab.clone()),
    ];
    for (label, value) in rows {
        writeln!(out, "{label:<19}{value}")?;
    }
    writeln!(
        out,
        "finalized: the volume is ext4 with a journal, and there is no way back"
    )
}
