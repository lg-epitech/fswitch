//! `$Boot` BIOS parameter block: volume geometry and the backup boot sector.

use crate::ntfs_core::{BlockReader, Diagnostic, Error};

const MAX_CLUSTER_SIZE: u64 = 2 << 20;

/// Validated geometry from the primary boot sector.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BootSector {
    pub bytes_per_sector: u32,
    pub sectors_per_cluster: u32,
    pub cluster_size: u32,
    /// Volume size; the backup boot sector occupies the one sector after it.
    pub total_sectors: u64,
    pub mft_lcn: u64,
    pub mft_mirr_lcn: u64,
    pub mft_record_size: u32,
    pub index_block_size: u32,
    pub volume_serial: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum BootError {
    #[error("volume is BitLocker-encrypted")]
    BitLocker,
    #[error("not an NTFS volume")]
    NotNtfs,
    #[error("invalid boot sector: {field} is {value:#x}")]
    Invalid { field: &'static str, value: u64 },
    #[error("volume spans {volume} bytes but its device holds only {device}")]
    BeyondDevice { volume: u64, device: u64 },
}

impl BootSector {
    pub(crate) fn read(reader: &dyn BlockReader) -> Result<Self, Error> {
        let mut sector = [0; 512];
        reader.read_exact_at(0, &mut sector).map_err(Error::io(0))?;
        let boot = Self::parse(&sector)?;
        // Every later allocation is sized from the geometry. Holding it to the device, which
        // need only be larger by the backup boot sector, keeps a forged size from exhausting
        // memory.
        let volume = boot.total_sectors * u64::from(boot.bytes_per_sector);
        let device = reader.len();
        if volume > device {
            return Err(BootError::BeyondDevice { volume, device }.into());
        }
        Ok(boot)
    }

    fn parse(sector: &[u8; 512]) -> Result<Self, BootError> {
        match &sector[3..11] {
            b"NTFS    " => {}
            b"-FVE-FS-" => return Err(BootError::BitLocker),
            _ => return Err(BootError::NotNtfs),
        }
        let check = |valid: bool, field, value: u64| {
            valid
                .then_some(())
                .ok_or(BootError::Invalid { field, value })
        };
        let u16_at = |at: usize| u16::from_le_bytes([sector[at], sector[at + 1]]);
        let u64_at = |at: usize| u64::from_le_bytes(std::array::from_fn(|i| sector[at + i]));

        let signature = u16_at(510);
        check(signature == 0xAA55, "boot signature", signature.into())?;

        let bytes_per_sector = u32::from(u16_at(0x0B));
        check(
            bytes_per_sector.is_power_of_two() && (512..=4096).contains(&bytes_per_sector),
            "bytes per sector",
            bytes_per_sector.into(),
        )?;

        // Above 0x80 the byte is a negated power of two: 0xF4 means 2^12 sectors.
        let raw = sector[0x0D];
        let sectors_per_cluster = match raw {
            0..=0x80 => u32::from(raw),
            _ => 1u32.checked_shl(256 - u32::from(raw)).unwrap_or(0),
        };
        let cluster_size = u64::from(bytes_per_sector) * u64::from(sectors_per_cluster);
        check(
            sectors_per_cluster.is_power_of_two() && cluster_size <= MAX_CLUSTER_SIZE,
            "sectors per cluster",
            raw.into(),
        )?;
        let cluster_size = cluster_size as u32;

        // Rejecting volumes whose byte size overflows keeps all later offset arithmetic exact.
        let total_sectors = u64_at(0x28);
        check(
            total_sectors != 0 && total_sectors.checked_mul(bytes_per_sector.into()).is_some(),
            "total sectors",
            total_sectors,
        )?;
        let total_clusters = total_sectors / u64::from(sectors_per_cluster);

        let mft_lcn = u64_at(0x30);
        check(mft_lcn < total_clusters, "$MFT cluster", mft_lcn)?;
        let mft_mirr_lcn = u64_at(0x38);
        check(
            mft_mirr_lcn < total_clusters,
            "$MFTMirr cluster",
            mft_mirr_lcn,
        )?;

        let record_size = |at: usize, field| {
            let invalid = BootError::Invalid {
                field,
                value: sector[at].into(),
            };
            record_size(sector[at], cluster_size).ok_or(invalid)
        };
        Ok(Self {
            bytes_per_sector,
            sectors_per_cluster,
            cluster_size,
            total_sectors,
            mft_lcn,
            mft_mirr_lcn,
            mft_record_size: record_size(0x40, "MFT record size")?,
            index_block_size: record_size(0x44, "index block size")?,
            volume_serial: u64_at(0x48),
        })
    }

    pub fn total_clusters(&self) -> u64 {
        self.total_sectors / u64::from(self.sectors_per_cluster)
    }

    /// Compares the backup boot sector, kept in the sector just past the volume, with the
    /// primary.
    pub(crate) fn check_backup(&self, reader: &dyn BlockReader, diagnostics: &mut Vec<Diagnostic>) {
        let len = self.bytes_per_sector as usize;
        let offset = self.total_sectors * u64::from(self.bytes_per_sector);
        if offset
            .checked_add(len as u64)
            .is_none_or(|end| end > reader.len())
        {
            diagnostics.push(Diagnostic::BackupBootMissing { offset });
            return;
        }
        let (mut primary, mut backup) = (vec![0; len], vec![0; len]);
        let read = (reader.read_exact_at(0, &mut primary).map_err(Error::io(0))).and_then(|()| {
            reader
                .read_exact_at(offset, &mut backup)
                .map_err(Error::io(offset))
        });
        match read {
            Err(error) => diagnostics.push(Diagnostic::BackupBootUnreadable(error)),
            Ok(()) if primary != backup => diagnostics.push(Diagnostic::BackupBootMismatch),
            Ok(()) => {}
        }
    }
}

/// Decodes an MFT record or index block size: a positive byte counts clusters, a negative one
/// is the negated log2 of a byte count.
fn record_size(raw: u8, cluster_size: u32) -> Option<u32> {
    let size = match raw.cast_signed() {
        0 => return None,
        clusters @ 1.. => u32::from(clusters.unsigned_abs()).checked_mul(cluster_size)?,
        shift => 1u32.checked_shl(shift.unsigned_abs().into())?,
    };
    // Fixups need whole 512-byte strides; 64 KiB is far beyond anything Windows formats.
    (size.is_power_of_two() && (512..=65536).contains(&size)).then_some(size)
}
