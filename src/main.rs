//! `fswitch`: native NTFS tooling for Linux. Inspects, audits, searches and salvages volumes
//! without mounting them, and converts them to ext4 in place. Nothing but the steps of a
//! conversion past its plan ever writes to a volume.
#![forbid(unsafe_code)]

mod cli;

use std::error::Error;
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, CommandFactory, FromArgMatches, Parser, Subcommand, ValueEnum};
use fswitch::migrate::MigrateError;
use fswitch::ntfs_core::FileReader;
use fswitch::ntfs_ops::{FileTime, InspectTarget};

use crate::cli::source::SourceFs;
use crate::cli::target::TargetFs;

/// What `fswitch` exits with when it has nothing to complain about.
const OK: u8 = 0;
/// Warnings, or a salvage that left something out.
const WARNINGS: u8 = 1;
/// The volume is damaged, or a step of a conversion stopped once it had begun to write,
/// and left the volume between what it was and what it was to be.
const CORRUPTION: u8 = 2;
/// The command line or the device is not something `fswitch` can work with. Nothing was
/// written.
const REFUSED: u8 = 3;

#[derive(Parser)]
#[command(name = "fswitch", version, about, propagate_version = true)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Args)]
struct Source {
    /// Block device or image file; it is only ever read
    device: PathBuf,
    /// Filesystem on the device, instead of detecting it
    #[arg(long, value_enum, value_name = "FS")]
    from: Option<SourceFs>,
    /// Print JSON instead of text
    #[arg(long)]
    json: bool,
}

#[derive(Subcommand)]
enum Command {
    /// Show a volume's geometry, state and space usage
    Info(Source),
    /// Check a volume's structures against one another
    Audit(Source),
    /// List files by name, extension, size, type or time of last change
    Find {
        #[command(flatten)]
        source: Source,
        /// Keep names that match; `*` is any run of characters, `?` any one
        #[arg(long, value_name = "GLOB")]
        name: Option<String>,
        /// Tell upper case from lower when matching names and extensions
        #[arg(long)]
        case_sensitive: bool,
        /// Keep names that end in this extension
        #[arg(long)]
        ext: Option<String>,
        /// Keep what is at least this large
        #[arg(long, value_name = "BYTES")]
        min_size: Option<u64>,
        /// Keep what is at most this large
        #[arg(long, value_name = "BYTES")]
        max_size: Option<u64>,
        /// Keep files alone, or directories alone
        #[arg(long = "type", value_enum)]
        kind: Option<EntryType>,
        /// Keep what was last modified at this time or later, in UTC
        #[arg(long, value_name = "YYYY-MM-DD[THH:MM:SSZ]")]
        modified_after: Option<FileTime>,
        /// Keep what was last modified before this time, in UTC
        #[arg(long, value_name = "YYYY-MM-DD[THH:MM:SSZ]")]
        modified_before: Option<FileTime>,
    },
    /// Add up the space that each directory takes
    Du {
        #[command(flatten)]
        source: Source,
        /// List directories down to this many levels below the root
        #[arg(long, value_name = "N")]
        max_depth: Option<usize>,
    },
    /// Dump the MFT record of one file
    Inspect {
        #[command(flatten)]
        source: Source,
        /// Path of the file, or `#` and its record number
        target: InspectTarget,
    },
    /// Copy every file that can still be read into a directory
    Salvage {
        #[command(flatten)]
        source: Source,
        /// Directory to extract into; it must be empty or not exist yet
        #[arg(long, value_name = "DIR")]
        out: PathBuf,
        /// Carry on past unreadable clusters, reporting the ranges they cost
        #[arg(long)]
        skip_bad_sectors: bool,
        /// Also extract the filesystem's own metadata files
        #[arg(long)]
        include_system: bool,
    },
    /// Convert a volume to another filesystem in place
    Migrate {
        #[command(subcommand)]
        step: Migrate,
    },
}

/// The steps of a conversion. All but the first write to the volume.
#[derive(Subcommand)]
enum Migrate {
    /// Work out what a conversion would do and cost, without writing a byte
    Plan(Plan),
    /// Convert a volume, and leave the result on probation
    Run(Run),
    /// Bring back the volume that was converted, while its probation lasts
    Rollback(Volume),
    /// Settle a conversion or a rollback that was interrupted
    Recover {
        #[command(flatten)]
        volume: Volume,
        /// Which way to take the volume, instead of going by what block 0 holds
        #[arg(long, value_enum, default_value_t = Way::Auto)]
        direction: Way,
    },
    /// End the probation: free what only the old filesystem needed, and add a journal
    Finalize {
        #[command(flatten)]
        volume: Volume,
        /// Give the directories hash trees, which makes large ones fast to search
        #[arg(long)]
        htree: bool,
    },
}

#[derive(Args)]
struct Plan {
    #[command(flatten)]
    source: Source,
    #[command(flatten)]
    conversion: Conversion,
}

/// What a conversion is to make of a volume.
#[derive(Args)]
struct Conversion {
    /// Filesystem to convert to
    #[arg(long, value_enum, value_name = "FS", default_value_t = TargetFs::Ext4)]
    to: TargetFs,
    /// Owner of whatever has none from WSL
    #[arg(long, default_value_t = 0)]
    uid: u32,
    /// Group of whatever has none from WSL
    #[arg(long, default_value_t = 0)]
    gid: u32,
    /// Permission bits to withhold from whatever has no mode from WSL
    #[arg(long, value_name = "OCTAL", default_value = "022", value_parser = umask)]
    umask: u16,
    /// Leave out the Zone.Identifier streams that browsers attach to downloads
    #[arg(long)]
    drop_zone_identifier: bool,
    /// Leave out every alternate data stream
    #[arg(long)]
    drop_ads: bool,
    /// Carry over the page, swap and hibernation files and System Volume Information too
    #[arg(long)]
    include_system: bool,
    /// Have the new filesystem avoid the clusters that $BadClus lists, instead of refusing
    #[arg(long)]
    map_bad_blocks: bool,
}

/// A volume that a step of a conversion writes to.
#[derive(Args)]
struct Volume {
    /// Block device, which takes root, or image file
    device: PathBuf,
    /// Where the copy of the undo record on this machine is, instead of in /var/lib/fswitch
    #[arg(long, value_name = "FILE")]
    undo_file: Option<PathBuf>,
    /// Print JSON instead of text
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct Run {
    #[command(flatten)]
    volume: Volume,
    /// Filesystem on the device, instead of detecting it
    #[arg(long, value_enum, value_name = "FS")]
    from: Option<SourceFs>,
    #[command(flatten)]
    conversion: Conversion,
    /// Keep the undo record on the volume alone, and no copy of it on this machine
    #[arg(long, conflicts_with = "undo_file")]
    no_external_undo: bool,
    /// Accept that --no-external-undo leaves a damaged volume without a way back
    #[arg(long)]
    i_understand: bool,
    /// Compare the contents of every file before the commit, not of a sample
    #[arg(long)]
    verify_full: bool,
    /// Leave the type of the partition as it is in the partition table
    #[arg(long)]
    no_part_type: bool,
}

#[derive(Clone, Copy, ValueEnum)]
enum Way {
    Auto,
    Rollback,
    RollForward,
}

fn umask(text: &str) -> Result<u16, &'static str> {
    let mask = u16::from_str_radix(text, 8).ok();
    mask.filter(|&mask| mask <= 0o777)
        .ok_or("expected permission bits in octal, such as 022")
}

#[derive(Clone, Copy, ValueEnum)]
enum EntryType {
    File,
    Dir,
}

impl Command {
    /// What the command reads, unless it is a step of a conversion that writes.
    fn source(&self) -> Option<&Source> {
        match self {
            Self::Info(source) | Self::Audit(source) => Some(source),
            Self::Find { source, .. }
            | Self::Du { source, .. }
            | Self::Inspect { source, .. }
            | Self::Salvage { source, .. } => Some(source),
            Self::Migrate {
                step: Migrate::Plan(plan),
            } => Some(&plan.source),
            Self::Migrate { .. } => None,
        }
    }

    fn device(&self) -> &Path {
        match self {
            Self::Migrate { step } => step.device(),
            _ => &self.source().expect("only a conversion writes").device,
        }
    }
}

impl Migrate {
    fn device(&self) -> &Path {
        match self {
            Self::Plan(plan) => &plan.source.device,
            Self::Run(run) => &run.volume.device,
            Self::Rollback(volume)
            | Self::Recover { volume, .. }
            | Self::Finalize { volume, .. } => &volume.device,
        }
    }
}

fn main() -> ExitCode {
    let parsed = cli::help::expanded(Cli::command()).try_get_matches();
    let cli = match parsed.and_then(|parsed| Cli::from_arg_matches(&parsed)) {
        Ok(cli) => cli,
        Err(error) => {
            // Printing fails only if there is no one left to read it.
            let _ = error.print();
            // Help and version are answers, not mistakes.
            return ExitCode::from(if error.use_stderr() { REFUSED } else { OK });
        }
    };
    match run(&cli.command) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            // What a write failed with, whether or not it was a JSON document's.
            let json = error.downcast_ref::<serde_json::Error>();
            let failure = json.and_then(serde_json::Error::io_error_kind);
            let failure = failure.or_else(|| error.downcast_ref().map(io::Error::kind));
            // A reader that hung up, `head` say, has all it asked for.
            if failure == Some(io::ErrorKind::BrokenPipe) {
                return ExitCode::from(OK);
            }
            eprintln!("fswitch: {}: {error}", cli.command.device().display());
            // A commit, a rollback or a finalization that stopped is no refusal: the volume
            // was written to, and is not known to be what it was or what it was to be.
            let interrupted = error.downcast_ref::<MigrateError>();
            let interrupted = matches!(interrupted, Some(MigrateError::Interrupted { .. }));
            ExitCode::from(if interrupted { CORRUPTION } else { REFUSED })
        }
    }
}

fn run(command: &Command) -> Result<u8, Box<dyn Error>> {
    let mut out = BufWriter::new(io::stdout().lock());
    let code = match (command, command.source()) {
        (Command::Migrate { step }, None) => cli::migrate::run(step, &mut out)?,
        (_, source) => {
            let source = source.expect("only a conversion writes");
            let reader = FileReader::open(&source.device)?;
            let fs = match source.from {
                Some(fs) => fs,
                None => SourceFs::detect(&reader)?,
            };
            match fs {
                SourceFs::Ntfs => cli::ntfs::run(&reader, command, source, &mut out)?,
            }
        }
    };
    out.flush()?;
    Ok(code)
}
