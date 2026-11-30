//! `fst`: native NTFS tooling for Linux. Inspects, audits, searches and salvages volumes
//! without mounting them, plans their conversion to ext4, and never writes to one.
#![forbid(unsafe_code)]

mod ntfs;
mod source;
mod target;

use std::error::Error;
use std::io::{self, BufWriter, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand, ValueEnum};
use ntfs_core::FileReader;
use ntfs_ops::{FileTime, InspectTarget};

use crate::source::SourceFs;
use crate::target::TargetFs;

/// What `fst` exits with when it has nothing to complain about.
const OK: u8 = 0;
/// Warnings, or a salvage that left something out.
const WARNINGS: u8 = 1;
const CORRUPTION: u8 = 2;
/// The command line or the device is not something `fst` can work with.
const REFUSED: u8 = 3;

#[derive(Parser)]
#[command(name = "fst", version, about, propagate_version = true)]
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
        #[arg(long, value_name = "BYTES")]
        min_size: Option<u64>,
        #[arg(long, value_name = "BYTES")]
        max_size: Option<u64>,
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

/// The steps of a conversion, of which only the one that writes nothing exists so far.
#[derive(Subcommand)]
enum Migrate {
    /// Work out what a conversion would do and cost, without writing a byte
    Plan(Plan),
}

#[derive(Args)]
struct Plan {
    #[command(flatten)]
    source: Source,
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
    fn source(&self) -> &Source {
        match self {
            Self::Info(source) | Self::Audit(source) => source,
            Self::Find { source, .. }
            | Self::Du { source, .. }
            | Self::Inspect { source, .. }
            | Self::Salvage { source, .. } => source,
            Self::Migrate {
                step: Migrate::Plan(plan),
            } => &plan.source,
        }
    }
}

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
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
            eprintln!("fst: {}: {error}", cli.command.source().device.display());
            ExitCode::from(REFUSED)
        }
    }
}

fn run(command: &Command) -> Result<u8, Box<dyn Error>> {
    let source = command.source();
    let reader = FileReader::open(&source.device)?;
    let fs = match source.from {
        Some(fs) => fs,
        None => SourceFs::detect(&reader)?,
    };
    let mut out = BufWriter::new(io::stdout().lock());
    let code = match fs {
        SourceFs::Ntfs => ntfs::run(&reader, command, &mut out)?,
    };
    out.flush()?;
    Ok(code)
}
