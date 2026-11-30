//! The canonical in-memory view of a volume.

use crate::attr::{
    AttrType, FileName, ReparsePoint, StandardInformation, Stream, VolumeInformation, WslMetadata,
};
use crate::stream::{read_stream_range, zeroed};
use crate::{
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
    pub wsl: WslMetadata,
}

impl File {
    /// Finds a stream by type and name; the default stream's name is empty.
    pub fn stream(&self, ty: AttrType, name: &str) -> Option<&Stream> {
        self.streams.iter().find(|stream| stream.ty == ty && stream.name == *name)
    }
}

/// Everything learned from one pass over a volume's metadata.
///
/// The state fields are `None` when they could not be determined; `diagnostics` says why.
#[derive(Debug)]
pub struct VolumeModel {
    pub boot: BootSector,
    /// In-use files in ascending record order.
    pub files: Vec<File>,
    pub bitmap: Option<ClusterBitmap>,
    pub volume_info: Option<VolumeInformation>,
    pub logfile: Option<LogFileState>,
    pub hibernation: Option<Hibernation>,
    pub diagnostics: Vec<Diagnostic>,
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
            logfile: None,
            hibernation: None,
            diagnostics,
        };

        model.bitmap = model.inspect(BITMAP, AttrType::DATA, |stream| {
            // Sized by the geometry: whatever padding the stream adds is of no interest.
            let mut bitmap = zeroed(boot.total_clusters().div_ceil(8))?;
            let read = read_stream_range(reader, &boot, stream, 0, &mut bitmap)?;
            Ok(ClusterBitmap::from_bytes(&bitmap[..read], boot.total_clusters()))
        });
        model.volume_info = model.inspect(VOLUME, AttrType::VOLUME_INFORMATION, |stream| {
            let mut value = [0; 12];
            let read = read_stream_range(reader, &boot, stream, 0, &mut value)?;
            Ok(VolumeInformation::parse(&value[..read]))
        });
        model.logfile = model.inspect(LOG_FILE, AttrType::DATA, |stream| {
            logfile::state(reader, &boot, stream).map(Some)
        });
        // Located through the MFT rather than the root index so that a damaged index cannot
        // hide a hibernated Windows.
        let is_hiberfil = |name: &FileName| {
            name.parent.record == ROOT && name.name.eq_ignore_ascii_case("hiberfil.sys")
        };
        let hiberfil = model.files.iter().find(|file| file.names.iter().any(is_hiberfil));
        model.hibernation = match hiberfil.map(|file| file.record) {
            None => Some(Hibernation::Inactive),
            Some(record) => model.inspect(record, AttrType::DATA, |stream| {
                logfile::hibernation(reader, &boot, stream).map(Some)
            }),
        };
        Ok(model)
    }

    /// Looks up a file by the record number of its base record.
    pub fn file(&self, record: u64) -> Option<&File> {
        let index = self.files.binary_search_by_key(&record, |file| file.record).ok()?;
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
        let sections = [(MFT, u64::MAX), (BITMAP, u64::MAX), (LOG_FILE, logfile::RESTART_AREA)];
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
        outcome.map_err(|diagnostic| self.diagnostics.push(diagnostic)).ok()
    }
}
