//! Attribute values: the generic stream form plus decoders for the types the engine interprets.

use std::fmt;

use crate::ntfs_core::{Run, le};

/// NTFS attribute type code.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AttrType(pub u32);

impl AttrType {
    pub const STANDARD_INFORMATION: Self = Self(0x10);
    pub const ATTRIBUTE_LIST: Self = Self(0x20);
    pub const FILE_NAME: Self = Self(0x30);
    pub const VOLUME_NAME: Self = Self(0x60);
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
        Self {
            record: raw & 0xFFFF_FFFF_FFFF,
            sequence: (raw >> 48) as u16,
        }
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
    #[error("name is empty, `.` or `..`")]
    Reserved,
}

impl NtfsName {
    /// `bytes` holds little-endian code units; a trailing odd byte is ignored.
    pub(crate) fn from_le_bytes(bytes: &[u8]) -> Self {
        Self(
            bytes
                .as_chunks()
                .0
                .iter()
                .map(|&unit| u16::from_le_bytes(unit))
                .collect(),
        )
    }

    pub fn units(&self) -> &[u16] {
        &self.0
    }

    /// Converts the name to a Linux path component, or reports why no lossless form exists.
    ///
    /// The root directory names itself `.`, so it has to be recognised by its record number.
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
        // Joined to a path, these would name the parent's parent, the parent or nothing at all.
        if matches!(name.as_str(), "" | "." | "..") {
            return Err(NameError::Reserved);
        }
        Ok(name)
    }

    pub fn eq_ignore_ascii_case(&self, other: &str) -> bool {
        let lower = |unit: u16| u8::try_from(unit).map_or(unit, |c| c.to_ascii_lowercase().into());
        self.0
            .iter()
            .copied()
            .map(lower)
            .eq(other.encode_utf16().map(lower))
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

#[derive(Clone, Debug, PartialEq, Eq)]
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

    /// The part of the logical size that the stream can back: a resident value in full, a
    /// non-resident one as far as its runs reach.
    pub(crate) fn backed_size(&self, cluster_size: u32) -> u64 {
        match &self.content {
            Content::Resident(data) => data.len() as u64,
            Content::NonResident(data) => data
                .data_size
                .min(data.clusters().saturating_mul(cluster_size.into())),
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
        let name = value
            .get(0x42..)?
            .get(..2 * usize::from(*value.get(0x40)?))?;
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
    /// A socket, FIFO or device node as WSL keeps them: a file that only its tag tells from
    /// any other.
    WslSpecial,
    Unknown,
}

impl ReparsePoint {
    pub(crate) fn parse(value: &[u8]) -> Option<Self> {
        let tag = le::u32(value, 0)?;
        // Tags without the Microsoft bit put the 16-byte GUID of their owner ahead of the data.
        let header = if tag & 0x8000_0000 == 0 { 24 } else { 8 };
        let data = value
            .get(header..)?
            .get(..usize::from(le::u16(value, 4)?))?;
        let kind = match tag {
            0xA000_000C => ReparseKind::Symlink {
                target: substitute_name(data, 12)?,
                relative: le::u32(data, 8)? & 1 != 0,
            },
            0xA000_0003 => ReparseKind::Junction {
                target: substitute_name(data, 8)?,
            },
            // The target follows a version word, of which WSL has only ever written one.
            0xA000_001D => ReparseKind::WslSymlink {
                target: data.strip_prefix(&2u32.to_le_bytes())?.into(),
            },
            0x8000_0017 => ReparseKind::Wof,
            0x8000_0013 => ReparseKind::Dedup,
            // IO_REPARSE_TAG_CLOUD and its fifteen numbered variants.
            tag if tag & 0xFFFF_0FFF == 0x9000_001A => ReparseKind::Cloud,
            // IO_REPARSE_TAG_AF_UNIX, LX_FIFO, LX_CHR and LX_BLK.
            0x8000_0023..=0x8000_0026 => ReparseKind::WslSpecial,
            _ => ReparseKind::Unknown,
        };
        Some(Self { tag, kind })
    }
}

/// Extracts the substitute name of a symlink or junction whose path buffer starts at `buffer`.
fn substitute_name(data: &[u8], buffer: usize) -> Option<NtfsName> {
    let (offset, len) = (
        usize::from(le::u16(data, 0)?),
        usize::from(le::u16(data, 2)?),
    );
    // UTF-16 code units neither start nor end on an odd byte.
    if offset % 2 != 0 || len % 2 != 0 {
        return None;
    }
    Some(NtfsName::from_le_bytes(
        data.get(buffer + offset..)?.get(..len)?,
    ))
}

/// What Interix made of a file with the system attribute by the first bytes of its contents,
/// and ntfs-3g makes of one to this day: a symlink or a device node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InterixKind {
    /// `target` is the POSIX path that the link leads to.
    Symlink {
        target: NtfsName,
    },
    CharDevice {
        major: u64,
        minor: u64,
    },
    BlockDevice {
        major: u64,
        minor: u64,
    },
}

impl InterixKind {
    /// How many bytes of a file's contents say whether it is any of these.
    pub(crate) const MAGIC_LEN: usize = 8;
    const SYMLINK: &[u8; Self::MAGIC_LEN] = b"IntxLNK\x01";
    const CHAR_DEVICE: &[u8; Self::MAGIC_LEN] = b"IntxCHR\0";
    const BLOCK_DEVICE: &[u8; Self::MAGIC_LEN] = b"IntxBLK\0";

    /// Whether contents that start with `magic` can be any of these at all.
    pub(crate) fn is_magic(magic: &[u8]) -> bool {
        [Self::SYMLINK, Self::CHAR_DEVICE, Self::BLOCK_DEVICE]
            .iter()
            .any(|known| magic == &known[..])
    }

    /// Tells what the contents of a file with the system attribute make it, if anything
    /// but a regular file.
    ///
    /// A device node is its two numbers and nothing else. A symlink is a target of whole
    /// UTF-16 that holds no NUL: anything else that starts like one is taken for the
    /// contents of a file that happens to.
    pub(crate) fn parse(contents: &[u8]) -> Option<Self> {
        let (magic, rest) = contents.split_first_chunk::<{ Self::MAGIC_LEN }>()?;
        let device = || match rest.len() {
            16 => Some((le::u64(rest, 0)?, le::u64(rest, 8)?)),
            _ => None,
        };
        match magic {
            Self::SYMLINK => {
                let target = NtfsName::from_le_bytes(rest);
                let whole = !rest.is_empty() && rest.len().is_multiple_of(2);
                let mut text = char::decode_utf16(target.units().iter().copied());
                let sound = whole && text.all(|unit| unit.is_ok_and(|c| c != '\0'));
                sound.then_some(Self::Symlink { target })
            }
            Self::CHAR_DEVICE => device().map(|(major, minor)| Self::CharDevice { major, minor }),
            Self::BLOCK_DEVICE => device().map(|(major, minor)| Self::BlockDevice { major, minor }),
            _ => None,
        }
    }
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
            // The last entry has no successor and runs to the end of the value.
            let (entry, rest) = match le::u32(ea, 0)? as usize {
                0 => (ea, &[][..]),
                next => ea.split_at_checked(next)?,
            };
            let (name, value) = entry
                .get(8..)?
                .split_at_checked(usize::from(*entry.get(5)?))?;
            // The value follows the name's NUL terminator, and both lie within the entry.
            let value = value
                .strip_prefix(&[0])?
                .get(..usize::from(le::u16(entry, 6)?))?;
            let fields = [
                ("$LXUID", &mut wsl.uid),
                ("$LXGID", &mut wsl.gid),
                ("$LXMOD", &mut wsl.mode),
            ];
            // EA names compare without regard to case.
            let field = fields
                .into_iter()
                .find(|(known, _)| name.eq_ignore_ascii_case(known.as_bytes()));
            if let Some((_, field)) = field {
                *field = Some(u32::from_le_bytes(value.try_into().ok()?));
            }
            ea = rest;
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
        Some(Self {
            major: *value.get(8)?,
            minor: *value.get(9)?,
            flags: le::u16(value, 10)?,
        })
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
        assert_eq!(
            lone_surrogate.to_path_component(),
            Err(NameError::UnpairedSurrogate)
        );
        assert_eq!(lone_surrogate.to_string(), "a\u{FFFD}b");

        // Both are legal in the POSIX namespace.
        let slash = NtfsName::from_le_bytes(&utf16("a/b"));
        assert_eq!(
            slash.to_path_component(),
            Err(NameError::ForbiddenChar('/'))
        );
        assert_eq!(
            name(&[0x61, 0]).to_path_component(),
            Err(NameError::ForbiddenChar('\0'))
        );

        // 255 UTF-16 units is NTFS's limit, but each of these takes three bytes in UTF-8.
        let wide = |count| NtfsName::from_le_bytes(&utf16(&"€".repeat(count)));
        assert_eq!(wide(85).to_path_component().map(|name| name.len()), Ok(255));
        assert_eq!(wide(86).to_path_component(), Err(NameError::TooLong(258)));

        // Legal in the POSIX namespace too, but each would step outside its directory.
        for reserved in ["", ".", ".."] {
            let reserved = NtfsName::from_le_bytes(&utf16(reserved));
            assert_eq!(reserved.to_path_component(), Err(NameError::Reserved));
        }
        assert_eq!(name(&[0x2E; 3]).to_path_component().as_deref(), Ok("..."));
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
        let expected = ReparseKind::Symlink {
            target: target("..\\shared"),
            relative: true,
        };
        assert_eq!(kind(&symlink), Some(expected));
        let symlink = reparse(0xA000_000C, &link("\\??\\C:\\Users", "C:\\Users", Some(0)));
        let expected = ReparseKind::Symlink {
            target: target("\\??\\C:\\Users"),
            relative: false,
        };
        assert_eq!(kind(&symlink), Some(expected));
        let junction = reparse(0xA000_0003, &link("\\??\\D:\\data", "D:\\data", None));
        assert_eq!(
            kind(&junction),
            Some(ReparseKind::Junction {
                target: target("\\??\\D:\\data")
            })
        );

        assert_eq!(
            kind(&reparse(0x8000_0017, &[0; 16])),
            Some(ReparseKind::Wof)
        );
        assert_eq!(kind(&reparse(0x8000_0013, &[])), Some(ReparseKind::Dedup));
        assert_eq!(kind(&reparse(0x9000_001A, &[])), Some(ReparseKind::Cloud));
        assert_eq!(kind(&reparse(0x9000_601A, &[])), Some(ReparseKind::Cloud));
        // A socket, a FIFO and the two kinds of device node, as WSL tags them.
        for tag in 0x8000_0023..=0x8000_0026 {
            assert_eq!(kind(&reparse(tag, &[])), Some(ReparseKind::WslSpecial));
        }
        // An app execution alias: a tag the engine has no use for keeps its number.
        let alias = ReparsePoint {
            tag: 0x8000_001B,
            kind: ReparseKind::Unknown,
        };
        assert_eq!(ReparsePoint::parse(&reparse(0x8000_001B, &[])), Some(alias));
        assert_eq!(kind(&reparse(0x8000_0027, &[])), Some(ReparseKind::Unknown));

        // A third-party tag keeps its owner's GUID between the header and the data.
        let third_party = [
            &reparse(0x0000_0BAD, &[0xAA; 3])[..8],
            &[0x11; 16],
            &[0xAA; 3],
        ]
        .concat();
        assert_eq!(kind(&third_party), Some(ReparseKind::Unknown));
        assert_eq!(
            kind(&third_party[..26]),
            None,
            "data cut short behind the GUID"
        );

        let wsl = |version: u32| {
            reparse(
                0xA000_001D,
                &[&version.to_le_bytes()[..], b"../lib"].concat(),
            )
        };
        assert_eq!(
            kind(&wsl(2)),
            Some(ReparseKind::WslSymlink {
                target: (*b"../lib").into()
            })
        );
        assert_eq!(kind(&wsl(3)), None, "unknown layout version");

        // A substitute name that runs past the buffer, one that is not whole UTF-16 units, and
        // a buffer shorter than its header says.
        let mut overlong = link("target", "", Some(0));
        overlong[2] = 200;
        assert_eq!(kind(&reparse(0xA000_000C, &overlong)), None);
        let mut odd = link("target", "", Some(0));
        odd[2] -= 1;
        assert_eq!(kind(&reparse(0xA000_000C, &odd)), None);
        assert_eq!(kind(&reparse(0x8000_0017, &[0; 16])[..20]), None);
    }

    #[test]
    fn tells_interix_files_from_what_only_starts_like_one() {
        let parse = |magic: &[u8; 8], rest: &[u8]| InterixKind::parse(&[magic, rest].concat());
        let link = |rest: &[u8]| parse(b"IntxLNK\x01", rest);
        let target = NtfsName::from_le_bytes(&utf16("../a dir/\"café\" 🦀"));
        assert_eq!(
            link(&utf16("../a dir/\"café\" 🦀")),
            Some(InterixKind::Symlink { target })
        );
        // No target at all, half a code unit, half a surrogate pair, and a NUL.
        assert_eq!(link(&[]), None);
        assert_eq!(link(b"abc"), None);
        assert_eq!(link(&[0x61, 0, 0x3E, 0xD8]), None);
        assert_eq!(link(&[0x61, 0, 0, 0, 0x62, 0]), None);
        // The byte that ends the magic is part of it.
        assert_eq!(parse(b"IntxLNK\0", &utf16("target")), None);
        assert_eq!(InterixKind::parse(b"IntxLNK"), None);

        let numbers = [&5u64.to_le_bytes()[..], &(1u64 << 40).to_le_bytes()].concat();
        let (major, minor) = (5, 1 << 40);
        assert_eq!(
            parse(b"IntxCHR\0", &numbers),
            Some(InterixKind::CharDevice { major, minor })
        );
        assert_eq!(
            parse(b"IntxBLK\0", &numbers),
            Some(InterixKind::BlockDevice { major, minor })
        );
        // A device node is 24 bytes, not one less and not one more.
        assert_eq!(parse(b"IntxCHR\0", &numbers[..15]), None);
        assert_eq!(parse(b"IntxBLK\0", &[&numbers[..], &[0]].concat()), None);
        assert_eq!(parse(b"IntxCHR\x01", &numbers), None);

        for magic in [b"IntxLNK\x01", b"IntxCHR\0", b"IntxBLK\0"] {
            assert!(InterixKind::is_magic(magic));
        }
        assert!(!InterixKind::is_magic(b"IntxLNK\0"));
        assert!(!InterixKind::is_magic(b"IntxLNK"));
    }

    #[test]
    fn picks_wsl_metadata_out_of_ea() {
        // Offset to the next entry, flags, name length, value length, name, NUL, value.
        let ea = |next: u8, name: &[u8], value: &[u8]| {
            let header = [next, 0, 0, 0, 0, name.len() as u8, value.len() as u8, 0];
            let mut entry = [&header[..], name, &[0], value].concat();
            entry.resize(usize::from(next).max(entry.len()), 0);
            entry
        };
        let uid = 1000u32.to_le_bytes();
        let both = [ea(24, b"user.other", &[1]), ea(0, b"$lxuid", &uid)].concat();
        let expected = WslMetadata {
            uid: Some(1000),
            gid: None,
            mode: None,
        };
        assert_eq!(
            WslMetadata::parse(&both),
            Some(expected),
            "names match in any case"
        );

        assert_eq!(
            WslMetadata::parse(&ea(0, b"$LXUID", &uid[..2])),
            None,
            "short value"
        );
        let mut unterminated = ea(0, b"$LXUID", &uid);
        unterminated[8 + 6] = b'!';
        assert_eq!(WslMetadata::parse(&unterminated), None);
        // The value may not spill into the entry that follows.
        let spilling = [ea(16, b"$LXUID", &uid), ea(0, b"$LXGID", &uid)].concat();
        assert_eq!(WslMetadata::parse(&spilling), None);
    }
}
