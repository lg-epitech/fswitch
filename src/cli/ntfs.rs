//! The commands as NTFS answers them.

use std::cell::LazyCell;
use std::error::Error;
use std::io::{self, Write};

use fswitch::ext4_plan::{PlanBudget, PlanOptions, Refusal};
use fswitch::ntfs_core::{BlockReader, BootError, Error as NtfsError, VolumeModel};
use fswitch::ntfs_ops::{
    AuditReport, DuEntry, FindFilter, Inspection, Kind, PathIndex, SalvageOptions, SalvageReport,
    Severity, SkipReason, VolumeInfo,
};
use serde::Serialize;

use crate::cli::target::TargetFs;
use crate::{CORRUPTION, Command, Conversion, EntryType, Migrate, OK, REFUSED, Source, WARNINGS};

/// Whether `error` says that the volume is too damaged to open, rather than that it is not
/// one to open at all.
pub(crate) fn is_damage(error: &NtfsError) -> bool {
    matches!(
        error,
        NtfsError::Boot(BootError::Invalid { .. } | BootError::BeyondDevice { .. })
            | NtfsError::MftBootstrap(_)
            | NtfsError::OutOfVolume { .. }
            | NtfsError::Unmapped { .. }
            | NtfsError::TooLarge(_)
    )
}

pub(crate) fn run(
    reader: &dyn BlockReader,
    command: &Command,
    source: &Source,
    out: &mut impl Write,
) -> Result<u8, Box<dyn Error>> {
    let model = match VolumeModel::open(reader) {
        Ok(model) => model,
        // To an audit, a volume too damaged to open is a finding and not a refusal, and it is
        // the same finding to whoever asks whether the volume can be converted.
        Err(error)
            if is_damage(&error)
                && matches!(command, Command::Audit(_) | Command::Migrate { .. }) =>
        {
            eprintln!("fswitch: {}: {error}", source.device.display());
            return Ok(CORRUPTION);
        }
        Err(error) => return Err(error.into()),
    };
    // Built for the commands that go by path, which `info` does not.
    let index = LazyCell::new(|| PathIndex::build(&model));
    let json = source.json;
    // `info`, `audit` and a plan say that something is wrong themselves; the other answers
    // are just not to be taken for complete.
    let damage = model.diagnostics.len();
    let reports = matches!(
        command,
        Command::Info(_) | Command::Audit(_) | Command::Migrate { .. }
    );
    if damage != 0 && !reports {
        eprintln!("fswitch: the volume is damaged in {damage} places; `fswitch audit` lists them");
    }
    Ok(match command {
        Command::Info(_) => {
            let info = fswitch::ntfs_ops::info(&model);
            if json {
                print_json(out, &info)?;
            } else {
                print_info(out, &info)?;
            }
            OK
        }
        Command::Audit(_) => {
            let report = fswitch::ntfs_ops::audit(reader, &model, &index);
            if json {
                print_json(out, &report)?;
            } else {
                print_audit(out, &report)?;
            }
            match report.summary {
                summary if summary.corruptions != 0 => CORRUPTION,
                summary if summary.warnings != 0 => WARNINGS,
                _ => OK,
            }
        }
        Command::Find {
            name,
            case_sensitive,
            ext,
            min_size,
            max_size,
            kind,
            modified_after,
            modified_before,
            ..
        } => {
            let filter = FindFilter {
                name: name.clone(),
                case_sensitive: *case_sensitive,
                ext: ext.clone(),
                min_size: *min_size,
                max_size: *max_size,
                kind: kind.map(|kind| match kind {
                    EntryType::File => Kind::File,
                    EntryType::Dir => Kind::Directory,
                }),
                modified_after: *modified_after,
                modified_before: *modified_before,
            };
            for entry in fswitch::ntfs_ops::find(&model, &index, &filter) {
                if json {
                    serde_json::to_writer(&mut *out, &entry)?;
                    writeln!(out)?;
                } else {
                    writeln!(out, "{}", entry.path)?;
                }
            }
            OK
        }
        Command::Du { max_depth, .. } => {
            let entries = fswitch::ntfs_ops::du(&model, &index, *max_depth);
            if json {
                print_json(out, &entries)?;
            } else {
                print_du(out, &entries)?;
            }
            OK
        }
        Command::Inspect { target, .. } => {
            let inspection = fswitch::ntfs_ops::inspect(&model, &index, target)
                .ok_or_else(|| format!("nothing on the volume answers to {target}"))?;
            if json {
                print_json(out, &inspection)?;
            } else {
                print_inspection(out, &inspection)?;
            }
            OK
        }
        Command::Salvage {
            out: out_dir,
            skip_bad_sectors,
            include_system,
            ..
        } => {
            let options = SalvageOptions {
                out_dir: out_dir.clone(),
                skip_bad_sectors: *skip_bad_sectors,
                include_system: *include_system,
            };
            let report = fswitch::ntfs_ops::salvage(reader, &model, &index, &options)?;
            if json {
                print_json(out, &report)?;
            } else {
                print_salvage(out, &report)?;
            }
            let complete = report.skipped.is_empty() && report.bad_ranges.is_empty();
            if complete && damage == 0 {
                OK
            } else {
                WARNINGS
            }
        }
        Command::Migrate {
            step: Migrate::Plan(plan),
        } => {
            let audit = fswitch::ntfs_ops::audit(reader, &model, &index);
            let conversion = &plan.conversion;
            let planned = match conversion.to {
                TargetFs::Ext4 => {
                    fswitch::ext4_plan::plan(&model, &audit, &index, &conversion.options())
                }
            };
            let planned = planned.map(|planned| planned.budget);
            PlanReport::new(conversion.to, planned).print(out, json)?
        }
        // The steps that write open the volume themselves, and for writing.
        Command::Migrate { .. } => unreachable!("only a plan reads the volume"),
    })
}

impl Conversion {
    pub(crate) fn options(&self) -> PlanOptions {
        PlanOptions {
            uid: self.uid,
            gid: self.gid,
            umask: self.umask,
            drop_zone_identifier: self.drop_zone_identifier,
            drop_ads: self.drop_ads,
            include_system: self.include_system,
            map_bad_blocks: self.map_bad_blocks,
            ..PlanOptions::default()
        }
    }
}

/// What `fswitch migrate plan` prints: what the conversion costs, or why there will be none.
#[derive(Serialize)]
pub(crate) struct PlanReport {
    eligible: bool,
    target: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    budget: Option<PlanBudget>,
    refusals: Vec<Refused>,
}

#[derive(Serialize)]
struct Refused {
    message: String,
    #[serde(flatten)]
    refusal: Refusal,
}

impl PlanReport {
    pub(crate) fn new(target: TargetFs, planned: Result<PlanBudget, Vec<Refusal>>) -> Self {
        let (budget, refusals) = match planned {
            Ok(budget) => (Some(budget), Vec::new()),
            Err(refusals) => (None, refusals),
        };
        let refused = |refusal: Refusal| Refused {
            message: refusal.to_string(),
            refusal,
        };
        Self {
            eligible: budget.is_some(),
            target: target.to_string(),
            budget,
            refusals: refusals.into_iter().map(refused).collect(),
        }
    }

    /// Prints the report, and returns what to exit with: a volume that is damaged is not
    /// refused for what it holds.
    pub(crate) fn print(&self, out: &mut impl Write, json: bool) -> io::Result<u8> {
        if json {
            print_json(out, self)?;
        } else {
            print_plan(out, self)?;
        }
        let damaged = |refused: &Refused| refused.refusal.is_corruption();
        Ok(match &self.refusals[..] {
            [] => OK,
            refusals if refusals.iter().any(damaged) => CORRUPTION,
            _ => REFUSED,
        })
    }
}

pub(crate) fn print_json(out: &mut impl Write, value: &impl Serialize) -> io::Result<()> {
    serde_json::to_writer_pretty(&mut *out, value)?;
    writeln!(out)
}

/// A count with its noun, in the plural unless there is one.
pub(crate) fn count(count: u64, noun: &str) -> String {
    let plural = if count == 1 { "" } else { "s" };
    format!("{count} {noun}{plural}")
}

/// A byte count in the largest binary unit that leaves it at least 1.
pub(crate) fn size(bytes: u64) -> String {
    const UNITS: [&str; 6] = ["KiB", "MiB", "GiB", "TiB", "PiB", "EiB"];
    let Some(unit) = bytes.checked_ilog(1024).filter(|&unit| unit != 0) else {
        return format!("{bytes} B");
    };
    let scaled = bytes as f64 / 1024f64.powi(unit as i32);
    format!("{scaled:.1} {}", UNITS[unit as usize - 1])
}

fn print_info(out: &mut impl Write, info: &VolumeInfo) -> io::Result<()> {
    let unknown = || "unknown".to_string();
    let clusters = |clusters: Option<u64>, bytes: Option<u64>| match (clusters, bytes) {
        (Some(clusters), Some(bytes)) => format!("{} ({clusters} clusters)", size(bytes)),
        _ => unknown(),
    };
    let volume = info.total_clusters * u64::from(info.cluster_size);
    let rows = [
        (
            "Label",
            info.label.clone().unwrap_or_else(|| "(none)".into()),
        ),
        ("Serial number", info.serial.clone()),
        (
            "NTFS version",
            info.ntfs_version.clone().unwrap_or_else(unknown),
        ),
        ("Sector size", format!("{} bytes", info.bytes_per_sector)),
        (
            "Cluster size",
            format!(
                "{} bytes ({} sectors)",
                info.cluster_size, info.sectors_per_cluster
            ),
        ),
        (
            "Volume size",
            clusters(Some(info.total_clusters), Some(volume)),
        ),
        (
            "Allocated",
            clusters(info.allocated_clusters, info.allocated_bytes),
        ),
        ("Free", clusters(info.free_clusters, info.free_bytes)),
        (
            "$MFT",
            format!(
                "cluster {}, {} records of {} bytes in {}",
                info.mft_lcn,
                info.mft_records,
                info.mft_record_size,
                count(info.mft_fragments as u64, "fragment")
            ),
        ),
        ("$MFTMirr", format!("cluster {}", info.mft_mirr_lcn)),
        (
            "Index block size",
            format!("{} bytes", info.index_block_size),
        ),
        ("Files in use", info.files.to_string()),
        (
            "Dirty flag",
            info.dirty
                .map_or_else(unknown, |dirty| if dirty { "set" } else { "clear" }.into()),
        ),
        ("$LogFile", info.logfile.map_or_else(unknown, Into::into)),
        ("Hibernation", info.hibernation.into()),
        ("Diagnostics", info.diagnostics.to_string()),
    ];
    for (label, value) in rows {
        writeln!(out, "{label:<18}{value}")?;
    }
    Ok(())
}

fn print_audit(out: &mut impl Write, report: &AuditReport) -> io::Result<()> {
    for finding in &report.findings {
        let severity = match finding.severity {
            Severity::Info => "info",
            Severity::Warning => "warning",
            Severity::Corruption => "corruption",
            Severity::Blocker => "blocker",
        };
        writeln!(out, "{severity:<11}{}", finding.message)?;
    }
    let summary = &report.summary;
    writeln!(
        out,
        "{}, {}, {}, {}",
        count(summary.corruptions, "corruption"),
        count(summary.warnings, "warning"),
        count(summary.blockers, "conversion blocker"),
        count(summary.info, "note")
    )?;
    writeln!(
        out,
        "clusters: {} cross-linked, {} claimed but free in $Bitmap, {} allocated to nothing",
        summary.cross_linked_clusters, summary.unmarked_clusters, summary.leaked_clusters
    )
}

fn print_plan(out: &mut impl Write, report: &PlanReport) -> io::Result<()> {
    let target = &report.target;
    for refused in &report.refusals {
        writeln!(out, "{:<11}{}", "refused", refused.message)?;
    }
    let Some(budget) = &report.budget else {
        let refusals = count(report.refusals.len() as u64, "refusal");
        return writeln!(out, "not eligible for conversion to {target}: {refusals}");
    };
    for warning in &budget.warnings {
        writeln!(out, "{:<11}{warning}", "warning")?;
    }
    let backup = budget.backup_group;
    let rows = [
        (
            "Volume",
            format!(
                "{} in {} of 4096 bytes, {}",
                size(budget.total_blocks * 4096),
                count(budget.total_blocks, "block"),
                count(budget.block_groups, "block group")
            ),
        ),
        (
            "Inodes",
            format!("{} of {} in use", budget.inodes_used, budget.inodes_total),
        ),
        (
            "Backup superblock",
            backup.map_or("none".into(), |group| format!("in group {group}")),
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
            format!(
                "{} of NTFS's own at the commit",
                size(budget.bytes_source_overwritten)
            ),
        ),
        (
            "Pinned",
            format!(
                "{} left to NTFS until finalized",
                size(budget.bytes_anchor_pinned)
            ),
        ),
        ("Free afterwards", size(budget.bytes_free_after_staging)),
    ];
    for (label, value) in rows {
        writeln!(out, "{label:<19}{value}")?;
    }
    writeln!(out, "eligible for conversion to {target}")
}

fn print_du(out: &mut impl Write, entries: &[DuEntry]) -> io::Result<()> {
    writeln!(out, "{:>11} {:>11} {:>9}  PATH", "ON DISK", "SIZE", "FILES")?;
    for entry in entries {
        let (allocated, logical) = (size(entry.allocated), size(entry.logical));
        writeln!(
            out,
            "{allocated:>11} {logical:>11} {:>9}  {}",
            entry.files, entry.path
        )?;
    }
    Ok(())
}

fn print_inspection(out: &mut impl Write, file: &Inspection) -> io::Result<()> {
    let kind = if file.is_directory {
        "directory"
    } else {
        "file"
    };
    writeln!(
        out,
        "Record {}, sequence {}: {kind} with {}",
        file.record,
        file.sequence,
        count(file.hard_links.into(), "hard link")
    )?;
    if let Some(offset) = file.offset {
        writeln!(out, "  offset      byte {offset}")?;
    }
    for path in &file.paths {
        writeln!(out, "  path        {path}")?;
    }
    for name in &file.names {
        writeln!(
            out,
            "  name        {} ({}, in record {} sequence {})",
            name.name, name.namespace, name.parent, name.parent_sequence
        )?;
    }
    writeln!(out, "  attributes  {}", file.attributes.join(" "))?;
    let times = [
        ("created", &file.created),
        ("modified", &file.modified),
        ("MFT changed", &file.mft_modified),
        ("accessed", &file.accessed),
    ];
    for (label, time) in times {
        writeln!(out, "  {label:<12}{}", time.as_deref().unwrap_or("unknown"))?;
    }
    if let Some(reparse) = &file.reparse {
        let target = reparse.target.as_deref().unwrap_or_default();
        writeln!(
            out,
            "  reparse     {} (tag {:#010x}) {target}",
            reparse.kind, reparse.tag
        )?;
    }
    if let Some(wsl) = &file.wsl {
        let shown = |value: Option<u32>| value.map_or("-".into(), |value| value.to_string());
        let mode = wsl.mode.map_or("-".into(), |mode| format!("{mode:o}"));
        writeln!(
            out,
            "  WSL         uid {} gid {} mode {mode}",
            shown(wsl.uid),
            shown(wsl.gid)
        )?;
    }
    for stream in &file.streams {
        let flags = [
            (stream.compressed, " compressed"),
            (stream.encrypted, " encrypted"),
            (stream.sparse, " sparse"),
        ];
        let flags: String = flags
            .iter()
            .filter(|flag| flag.0)
            .map(|flag| flag.1)
            .collect();
        if stream.resident {
            writeln!(
                out,
                "{}: {} bytes in the record{flags}",
                stream.attribute, stream.size
            )?;
            continue;
        }
        writeln!(
            out,
            "{}: {} bytes, {} valid, {} allocated{flags}",
            stream.attribute, stream.size, stream.initialized_size, stream.allocated_size
        )?;
        for run in &stream.runs {
            match (run.lcn, run.offset) {
                (Some(lcn), Some(offset)) => writeln!(
                    out,
                    "  VCN {:<10} {:>10} clusters at LCN {lcn} (byte {offset})",
                    run.vcn, run.clusters
                )?,
                _ => writeln!(
                    out,
                    "  VCN {:<10} {:>10} clusters, sparse",
                    run.vcn, run.clusters
                )?,
            }
        }
    }
    Ok(())
}

fn print_salvage(out: &mut impl Write, report: &SalvageReport) -> io::Result<()> {
    for skipped in &report.skipped {
        let reason = match skipped.reason {
            SkipReason::Encrypted => "encrypted",
            SkipReason::ReparsePoint => "reparse point",
            SkipReason::Unreadable => "unreadable",
            SkipReason::Unwritable => "cannot be written",
        };
        writeln!(
            out,
            "skipped     {}: {reason} {}",
            skipped.path, skipped.detail
        )?;
    }
    for reparsed in &report.reparse_points {
        writeln!(
            out,
            "reparse     {}: extracted as it is stored, {}",
            reparsed.path, reparsed.detail
        )?;
    }
    for bad in &report.bad_ranges {
        writeln!(
            out,
            "unreadable  {}: {} bytes from offset {} are zeroes",
            bad.path, bad.len, bad.offset
        )?;
    }
    writeln!(
        out,
        "extracted {} ({}) and {}; {} skipped, {}",
        count(report.files, "file"),
        size(report.bytes),
        count(report.hard_links, "hard link"),
        report.skipped.len(),
        count(report.bad_ranges.len() as u64, "unreadable range")
    )
}
