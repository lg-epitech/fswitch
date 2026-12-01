//! The canonical in-memory view of a volume.

use crate::ntfs_core::attr::{
    AttrType, Content, FileName, InterixKind, Namespace, NtfsName, ReparsePoint,
    StandardInformation, Stream, VolumeInformation, WslMetadata,
};
use crate::ntfs_core::stream::read_stream_range;
use crate::ntfs_core::{
    BlockReader, BootSector, ClusterBitmap, Diagnostic, Error, Hibernation, LogFileState, logfile,
    mft,
};

const MFT: u64 = 0;
const LOG_FILE: u64 = 2;
const VOLUME: u64 = 3;
const ROOT: u64 = 5;
const BITMAP: u64 = 6;

/// A file or directory: its base MFT record with every extension record folded in.
#[derive(Clone, Debug)]
pub struct File {
    /// MFT record number of the base record.
    pub record: u64,
    pub sequence: u16,
    pub hard_links: u16,
    pub is_directory: bool,
    pub standard_info: Option<StandardInformation>,
    /// One entry per `$FILE_NAME`: every hard link, plus any 8.3 aliases.
    pub names: Vec<FileName>,
    /// Every other attribute, `$DATA` or not, in type then name order.
    pub streams: Vec<Stream>,
    pub reparse: Option<ReparsePoint>,
    /// What the contents of the unnamed `$DATA` make of a file that has the system attribute
    /// and is no reparse point: the symlinks and device nodes of Interix, which ntfs-3g
    /// writes to this day.
    pub interix: Option<InterixKind>,
    pub wsl: WslMetadata,
}

impl File {
    /// Finds a stream by type and name; the default stream's name is empty.
    pub fn stream(&self, ty: AttrType, name: &str) -> Option<&Stream> {
        self.streams
            .iter()
            .find(|stream| stream.ty == ty && stream.name == *name)
    }

    /// The file's hard links: its names without the 8.3 aliases that only shadow one of them.
    pub fn links(&self) -> impl Iterator<Item = &FileName> {
        self.names
            .iter()
            .filter(|name| name.namespace != Namespace::Dos)
    }
}

/// Everything learned from one pass over a volume's metadata.
///
/// The optional state fields are `None` when they could not be determined; `diagnostics` says
/// why.
#[derive(Debug)]
pub struct VolumeModel {
    pub boot: BootSector,
    /// In-use files in ascending record order.
    pub files: Vec<File>,
    /// `None` also when `$Bitmap` does not store a bit for every cluster: zeroes read from a
    /// hole or from past its valid data would pass allocated clusters off as free.
    pub bitmap: Option<ClusterBitmap>,
    pub volume_info: Option<VolumeInformation>,
    /// The volume label; `None` on a volume without a `$VOLUME_NAME`, which has none.
    pub volume_name: Option<NtfsName>,
    pub logfile: Option<LogFileState>,
    pub hibernation: Hibernation,
    pub diagnostics: Vec<Diagnostic>,
    /// Bytes that the `$LogFile` restart pages span, or could span in a journal without any.
    restart_len: u64,
}

impl VolumeModel {
    /// Parses the volume's metadata. Fails only if the boot sector or `$MFT` is unusable;
    /// any other damage ends up in `diagnostics`.
    pub fn open(reader: &dyn BlockReader) -> Result<Self, Error> {
        let boot = BootSector::read(reader)?;
        let mut diagnostics = Vec::new();
        boot.check_backup(reader, &mut diagnostics);
        let files = mft::load(reader, &boot, &mut diagnostics)?;
        let mut model = Self {
            boot,
            files,
            bitmap: None,
            volume_info: None,
            volume_name: None,
            logfile: None,
            hibernation: Hibernation::Unknown,
            diagnostics,
            restart_len: logfile::DEFAULT_RESTART_LEN,
        };

        model.bitmap = model.inspect(BITMAP, AttrType::DATA, |stream| {
            ClusterBitmap::load(reader, &boot, stream)
        });
        model.volume_info = model.inspect(VOLUME, AttrType::VOLUME_INFORMATION, |stream| {
            let mut value = [0; 12];
            let read = read_stream_range(reader, &boot, stream, 0, &mut value)?;
            Ok(VolumeInformation::parse(&value[..read]))
        });
        let labelled = |file: &File| file.stream(AttrType::VOLUME_NAME, "").is_some();
        if model.file(VOLUME).is_some_and(labelled) {
            model.volume_name = model.inspect(VOLUME, AttrType::VOLUME_NAME, |stream| {
                // A label is far too short to ever leave its record.
                Ok(match &stream.content {
                    Content::Resident(label) => Some(NtfsName::from_le_bytes(label)),
                    Content::NonResident(_) => None,
                })
            });
        }
        let restart = model.inspect(LOG_FILE, AttrType::DATA, |stream| {
            logfile::state(reader, &boot, stream).map(Some)
        });
        if let Some((state, restart_len)) = restart {
            (model.logfile, model.restart_len) = (Some(state), restart_len);
        }
        // Located through the MFT rather than the root index so that a damaged index cannot
        // hide a hibernated Windows.
        let is_hiberfil = |name: &FileName| {
            name.parent.record == ROOT && name.name.eq_ignore_ascii_case("hiberfil.sys")
        };
        let hiberfil = model
            .files
            .iter()
            .find(|file| file.names.iter().any(is_hiberfil));
        model.hibernation = match hiberfil.map(|file| file.record) {
            Some(record) => {
                let header = model.inspect(record, AttrType::DATA, |stream| {
                    logfile::hibernation(reader, &boot, stream)
                });
                header.unwrap_or(Hibernation::Unknown)
            }
            // The record that would have been found may be one of those lost to damage.
            None if model.diagnostics.iter().any(Diagnostic::hides_files) => Hibernation::Unknown,
            None => Hibernation::Inactive,
        };
        Ok(model)
    }

    /// Looks up a file by the record number of its base record.
    pub fn file(&self, record: u64) -> Option<&File> {
        let index = self
            .files
            .binary_search_by_key(&record, |file| file.record)
            .ok()?;
        Some(&self.files[index])
    }

    /// Hashes the metadata that any write to the volume must disturb: the boot sector, `$MFT`
    /// (which holds the `$Volume` flags in record 3), `$Bitmap` and the `$LogFile` restart
    /// pages. Everything is read back from `reader`, so comparing fingerprints taken at
    /// different times detects a volume that changed in between.
    pub fn fingerprint(&self, reader: &dyn BlockReader) -> Result<blake3::Hash, Error> {
        let mut hasher = blake3::Hasher::new();
        let mut buf = vec![0; self.boot.bytes_per_sector as usize];
        reader.read_exact_at(0, &mut buf).map_err(Error::io(0))?;
        hasher.update(&buf);

        buf.resize(4 << 20, 0);
        let sections = [
            (MFT, u64::MAX),
            (BITMAP, u64::MAX),
            (LOG_FILE, self.restart_len),
        ];
        for (record, limit) in sections {
            let ty = AttrType::DATA;
            let stream = self.file(record).and_then(|file| file.stream(ty, ""));
            let stream = stream.ok_or(Error::MissingStream { record, ty })?;
            let len = stream.size().min(limit);
            // Length-prefixing keeps the sections from running into one another.
            hasher.update(&len.to_le_bytes());
            let mut offset = 0;
            while offset < len {
                let chunk = &mut buf[..(len - offset).min(4 << 20) as usize];
                read_stream_range(reader, &self.boot, stream, offset, chunk)?;
                hasher.update(chunk);
                offset += chunk.len() as u64;
            }
        }
        Ok(hasher.finalize())
    }

    /// Examines the default stream of a system file, turning any failure into a diagnostic.
    fn inspect<T>(
        &mut self,
        record: u64,
        ty: AttrType,
        examine: impl FnOnce(&Stream) -> Result<Option<T>, Error>,
    ) -> Option<T> {
        let outcome = match self.file(record).and_then(|file| file.stream(ty, "")) {
            None => Err(Diagnostic::MissingStream { record, ty }),
            Some(stream) => match examine(stream) {
                Ok(Some(value)) => Ok(value),
                Ok(None) => Err(Diagnostic::MalformedAttribute { record, ty }),
                Err(error) => Err(Diagnostic::UnreadableStream { record, ty, error }),
            },
        };
        outcome
            .map_err(|diagnostic| self.diagnostics.push(diagnostic))
            .ok()
    }
}
