//! Attribute values: the generic stream form plus decoders for the types the engine interprets.

use std::fmt;

use crate::{Run, le};

/// NTFS attribute type code.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AttrType(pub u32);

impl AttrType {
    pub const STANDARD_INFORMATION: Self = Self(0x10);
    pub const ATTRIBUTE_LIST: Self = Self(0x20);
    pub const FILE_NAME: Self = Self(0x30);
    pub const VOLUME_INFORMATION: Self = Self(0x70);
    pub const DATA: Self = Self(0x80);
    pub const INDEX_ROOT: Self = Self(0x90);
    pub const INDEX_ALLOCATION: Self = Self(0xA0);
    pub const BITMAP: Self = Self(0xB0);
    pub const REPARSE_POINT: Self = Self(0xC0);
    pub const EA: Self = Self(0xE0);
}

impl fmt::Display for AttrType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:#04x}", self.0)
    }
}

/// Reference to an MFT record: a 48-bit record number and the 16-bit sequence number the
/// record had when the reference was made.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FileRef {
    pub record: u64,
    pub sequence: u16,
}

impl FileRef {
    pub(crate) fn from_raw(raw: u64) -> Self {
        Self { record: raw & 0xFFFF_FFFF_FFFF, sequence: (raw >> 48) as u16 }
    }
}

/// A file or stream name exactly as stored: UTF-16 code units that need not be valid UTF-16.
#[derive(Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NtfsName(Box<[u16]>);

/// Why a name cannot be carried over to a Linux filesystem unchanged.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum NameError {
    #[error("name contains an unpaired UTF-16 surrogate")]
    UnpairedSurrogate,
    #[error("name contains {0:?}")]
    ForbiddenChar(char),
    #[error("name takes {0} bytes in UTF-8, over the 255-byte limit")]
    TooLong(usize),
}

impl NtfsName {
    /// `bytes` holds little-endian code units; a trailing odd byte is ignored.
    pub(crate) fn from_le_bytes(bytes: &[u8]) -> Self {
        Self(bytes.as_chunks().0.iter().map(|&unit| u16::from_le_bytes(unit)).collect())
    }

    pub fn units(&self) -> &[u16] {
        &self.0
    }

    /// Converts the name to a Linux path component, or reports why no lossless form exists.
    pub fn to_path_component(&self) -> Result<String, NameError> {
        let name: String = char::decode_utf16(self.0.iter().copied())
            .collect::<Result<_, _>>()
            .map_err(|_| NameError::UnpairedSurrogate)?;
        if let Some(forbidden) = name.chars().find(|&c| c == '/' || c == '\0') {
            return Err(NameError::ForbiddenChar(forbidden));
        }
        if name.len() > 255 {
            return Err(NameError::TooLong(name.len()));
        }
        Ok(name)
    }

    pub fn eq_ignore_ascii_case(&self, other: &str) -> bool {
        let lower = |unit: u16| u8::try_from(unit).map_or(unit, |c| c.to_ascii_lowercase().into());
        self.0.iter().copied().map(lower).eq(other.encode_utf16().map(lower))
    }
}

impl PartialEq<str> for NtfsName {
    fn eq(&self, other: &str) -> bool {
        self.0.iter().copied().eq(other.encode_utf16())
    }
}

/// Lossy: unpaired surrogates print as U+FFFD.
impl fmt::Display for NtfsName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&String::from_utf16_lossy(&self.0))
    }
}

impl fmt::Debug for NtfsName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", String::from_utf16_lossy(&self.0))
    }
}

/// One complete attribute: every extent stitched together, whichever MFT records held them.
#[derive(Clone, Debug)]
pub struct Stream {
    pub ty: AttrType,
    /// Empty for the default stream; `$I30` for directory indexes; the ADS name otherwise.
    pub name: NtfsName,
    pub compressed: bool,
    pub encrypted: bool,
    pub sparse: bool,
    pub content: Content,
}

#[derive(Clone, Debug)]
pub enum Content {
    Resident(Box<[u8]>),
    NonResident(NonResident),
}

#[derive(Clone, Debug)]
pub struct NonResident {
    /// Contiguous in VCN order, starting at VCN 0.
    pub runs: Vec<Run>,
    pub allocated_size: u64,
    pub data_size: u64,
    /// Valid data length: bytes from here to `data_size` read as zeroes.
    pub initialized_size: u64,
    /// Log2 of the compression unit in clusters; zero when the stream is not compressed.
    pub compression_unit: u8,
}

impl Stream {
    /// Logical size in bytes.
    pub fn size(&self) -> u64 {
        match &self.content {
            Content::Resident(data) => data.len() as u64,
            Content::NonResident(data) => data.data_size,
        }
    }
}

impl NonResident {
    /// Number of virtual clusters the runs map, holes included.
    pub fn clusters(&self) -> u64 {
        self.runs.last().map_or(0, |run| run.vcn + run.clusters)
    }
}

/// `$STANDARD_INFORMATION`. Timestamps are FILETIMEs: 100 ns ticks since 1601-01-01 UTC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StandardInformation {
    pub created: u64,
    pub modified: u64,
    pub mft_modified: u64,
    pub accessed: u64,
    /// DOS attribute flags (`FILE_ATTRIBUTE_*`).
    pub dos_attributes: u32,
}

impl StandardInformation {
    pub(crate) fn parse(value: &[u8]) -> Option<Self> {
        Some(Self {
            created: le::u64(value, 0)?,
            modified: le::u64(value, 8)?,
            mft_modified: le::u64(value, 16)?,
            accessed: le::u64(value, 24)?,
            dos_attributes: le::u32(value, 32)?,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Namespace {
    Posix,
    Win32,
    /// An 8.3 alias of a `Win32` name on the same file.
    Dos,
    /// A single name valid as both.
    Win32AndDos,
}

/// `$FILE_NAME`: one hard link.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileName {
    pub parent: FileRef,
    pub namespace: Namespace,
    pub name: NtfsName,
}

impl FileName {
    pub(crate) fn parse(value: &[u8]) -> Option<Self> {
        let namespace = match value.get(0x41)? {
            0 => Namespace::Posix,
            1 => Namespace::Win32,
            2 => Namespace::Dos,
            3 => Namespace::Win32AndDos,
            _ => return None,
        };
        let name = value.get(0x42..)?.get(..2 * usize::from(*value.get(0x40)?))?;
        Some(Self {
            parent: FileRef::from_raw(le::u64(value, 0)?),
            namespace,
            name: NtfsName::from_le_bytes(name),
        })
    }
}

/// `$REPARSE_POINT`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReparsePoint {
    pub tag: u32,
    pub kind: ReparseKind,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReparseKind {
    /// `target` is the substitute name: `\??\C:\…` when absolute.
    Symlink {
        target: NtfsName,
        relative: bool,
    },
    Junction {
        target: NtfsName,
    },
    /// A WSL symlink; `target` is the raw Linux path.
    WslSymlink {
        target: Box<[u8]>,
    },
    /// Windows Overlay Filter (CompactOS) compressed file.
    Wof,
    /// Windows Server data deduplication.
    Dedup,
    /// Cloud Files placeholder (OneDrive and the like).
    Cloud,
    Unknown,
}

impl ReparsePoint {
    pub(crate) fn parse(value: &[u8]) -> Option<Self> {
        let tag = le::u32(value, 0)?;
        let data = value.get(8..)?.get(..usize::from(le::u16(value, 4)?))?;
        let kind = match tag {
            0xA000_000C => ReparseKind::Symlink {
                target: substitute_name(data, 12)?,
                relative: le::u32(data, 8)? & 1 != 0,
            },
            0xA000_0003 => ReparseKind::Junction { target: substitute_name(data, 8)? },
            0xA000_001D => ReparseKind::WslSymlink { target: data.get(4..)?.into() },
            0x8000_0017 => ReparseKind::Wof,
            0x8000_0013 => ReparseKind::Dedup,
            // IO_REPARSE_TAG_CLOUD and its fifteen numbered variants.
            tag if tag & 0xFFFF_0FFF == 0x9000_001A => ReparseKind::Cloud,
            _ => ReparseKind::Unknown,
        };
        Some(Self { tag, kind })
    }
}

/// Extracts the substitute name of a symlink or junction whose path buffer starts at `buffer`.
fn substitute_name(data: &[u8], buffer: usize) -> Option<NtfsName> {
    let (offset, len) = (usize::from(le::u16(data, 0)?), usize::from(le::u16(data, 2)?));
    Some(NtfsName::from_le_bytes(data.get(buffer + offset..)?.get(..len)?))
}

/// Linux ownership and mode that WSL stores in `$EA`; each part is optional.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WslMetadata {
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub mode: Option<u32>,
}

impl WslMetadata {
    /// Picks `$LXUID`, `$LXGID` and `$LXMOD` out of a raw `$EA` value.
    pub(crate) fn parse(mut ea: &[u8]) -> Option<Self> {
        let mut wsl = Self::default();
        while !ea.is_empty() {
            let next = le::u32(ea, 0)? as usize;
            let name_len = usize::from(*ea.get(5)?);
            let name = ea.get(8..8 + name_len)?;
            // The value follows the name's NUL terminator.
            let value = ea.get(9 + name_len..)?.get(..usize::from(le::u16(ea, 6)?))?;
            let field = match name {
                b"$LXUID" => Some(&mut wsl.uid),
                b"$LXGID" => Some(&mut wsl.gid),
                b"$LXMOD" => Some(&mut wsl.mode),
                _ => None,
            };
            if let Some(field) = field {
                *field = Some(le::u32(value, 0)?);
            }
            if next == 0 {
                break;
            }
            ea = ea.get(next..)?;
        }
        Some(wsl)
    }
}

/// `$VOLUME_INFORMATION`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VolumeInformation {
    pub major: u8,
    pub minor: u8,
    pub flags: u16,
}

impl VolumeInformation {
    /// The volume was not cleanly dismounted.
    pub const DIRTY: u16 = 0x0001;
    /// `chkdsk` is running or was interrupted.
    pub const CHKDSK_UNDERWAY: u16 = 0x4000;
    pub const MODIFIED_BY_CHKDSK: u16 = 0x8000;

    pub(crate) fn parse(value: &[u8]) -> Option<Self> {
        Some(Self { major: *value.get(8)?, minor: *value.get(9)?, flags: le::u16(value, 10)? })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utf16(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    fn name(units: &[u16]) -> NtfsName {
        NtfsName(units.into())
    }

    #[test]
    fn converts_only_names_linux_can_hold() {
        let plain = NtfsName::from_le_bytes(&utf16("naïve 🦀.txt"));
        assert_eq!(plain.to_path_component().as_deref(), Ok("naïve 🦀.txt"));

        let lone_surrogate = name(&[0x61, 0xD83E, 0x62]);
        assert_eq!(lone_surrogate.to_path_component(), Err(NameError::UnpairedSurrogate));
        assert_eq!(lone_surrogate.to_string(), "a\u{FFFD}b");

        // Both are legal in the POSIX namespace.
        let slash = NtfsName::from_le_bytes(&utf16("a/b"));
        assert_eq!(slash.to_path_component(), Err(NameError::ForbiddenChar('/')));
        assert_eq!(name(&[0x61, 0]).to_path_component(), Err(NameError::ForbiddenChar('\0')));

        // 255 UTF-16 units is NTFS's limit, but each of these takes three bytes in UTF-8.
        let wide = |count| NtfsName::from_le_bytes(&utf16(&"€".repeat(count)));
        assert_eq!(wide(85).to_path_component().map(|name| name.len()), Ok(255));
        assert_eq!(wide(86).to_path_component(), Err(NameError::TooLong(258)));
    }

    fn reparse(tag: u32, data: &[u8]) -> Vec<u8> {
        let len = (data.len() as u16).to_le_bytes();
        [&tag.to_le_bytes()[..], &len, &[0, 0], data].concat()
    }

    /// A symlink (`flags` given) or junction buffer, print name first so that the substitute
    /// name sits at a non-zero offset.
    fn link(target: &str, print: &str, flags: Option<u32>) -> Vec<u8> {
        let (target, print) = (utf16(target), utf16(print));
        let lengths = [print.len(), target.len(), 0, print.len()].map(|len| len as u16);
        let mut data: Vec<u8> = lengths.into_iter().flat_map(u16::to_le_bytes).collect();
        data.extend(flags.into_iter().flat_map(u32::to_le_bytes));
        [data, print, target].concat()
    }

    #[test]
    fn classifies_reparse_points() {
        let kind = |value: &[u8]| ReparsePoint::parse(value).map(|reparse| reparse.kind);
        let target = |text| NtfsName::from_le_bytes(&utf16(text));

        let symlink = reparse(0xA000_000C, &link("..\\shared", "shared", Some(1)));
        let expected = ReparseKind::Symlink { target: target("..\\shared"), relative: true };
        assert_eq!(kind(&symlink), Some(expected));
        let symlink = reparse(0xA000_000C, &link("\\??\\C:\\Users", "C:\\Users", Some(0)));
        let expected = ReparseKind::Symlink { target: target("\\??\\C:\\Users"), relative: false };
        assert_eq!(kind(&symlink), Some(expected));
        let junction = reparse(0xA000_0003, &link("\\??\\D:\\data", "D:\\data", None));
        assert_eq!(
            kind(&junction),
            Some(ReparseKind::Junction { target: target("\\??\\D:\\data") })
        );

        assert_eq!(kind(&reparse(0x8000_0017, &[0; 16])), Some(ReparseKind::Wof));
        assert_eq!(kind(&reparse(0x8000_0013, &[])), Some(ReparseKind::Dedup));
        assert_eq!(kind(&reparse(0x9000_001A, &[])), Some(ReparseKind::Cloud));
        assert_eq!(kind(&reparse(0x9000_601A, &[])), Some(ReparseKind::Cloud));
        // An AF_UNIX socket: a tag the engine has no use for keeps its number.
        let socket = ReparsePoint { tag: 0x8000_0023, kind: ReparseKind::Unknown };
        assert_eq!(ReparsePoint::parse(&reparse(0x8000_0023, &[])), Some(socket));

        // A substitute name that runs past the buffer, and a buffer shorter than its header says.
        let mut overlong = link("target", "", Some(0));
        overlong[2] = 200;
        assert_eq!(kind(&reparse(0xA000_000C, &overlong)), None);
        assert_eq!(kind(&reparse(0x8000_0017, &[0; 16])[..20]), None);
    }
}
