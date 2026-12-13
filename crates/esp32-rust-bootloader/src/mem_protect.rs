//! Bootloader memory region protection (MPU / PMP) for null-pointer and
//! unmapped-aperture trapping.

use crate::boot::BootError;
use crate::soc::ensure;

/// Access attribute for a bootloader memory protection region.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MpuRegionAttr {
    /// Trap all reads, writes, and instruction fetches.
    NoAccess,
    /// Permit reads/fetches only; trap writes.
    ReadOnly,
    /// Permit reads and writes.
    ReadWrite,
}

/// Static memory protection region descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MpuRegion {
    /// 4 KiB-aligned region base address.
    pub base: u32,
    /// 4 KiB-aligned region size in bytes (non-zero).
    pub size: u32,
    /// Access policy for the region.
    pub attr: MpuRegionAttr,
}

/// Default ESP32/RISC-V bootloader protection table: null page, Mask ROM
/// read-only guard, and unmapped high-aperture trap.
pub const BOOTLOADER_PROTECT_REGIONS: [MpuRegion; 3] = [
    MpuRegion {
        base: 0x0000_0000,
        size: 0x0000_1000,
        attr: MpuRegionAttr::NoAccess,
    },
    MpuRegion {
        base: 0x4000_0000,
        size: 0x0007_0000,
        attr: MpuRegionAttr::ReadOnly,
    },
    MpuRegion {
        base: 0x5000_0000,
        size: 0x1000_0000,
        attr: MpuRegionAttr::NoAccess,
    },
];

/// Abstract hardware interface for programming MPU/PMP region traps.
pub trait MemProtectOps {
    /// Programs null-pointer and unmapped-region protection traps.
    ///
    /// # Errors
    /// Returns `BootError::HwInitFailed` if region validation or programming
    /// fails.
    fn protect_null_and_unmapped_regions(&mut self) -> Result<(), BootError>;
}

/// Validates a static MPU/PMP region table for alignment and non-zero sizes.
///
/// # Errors
/// Returns `BootError::HardwareInit` if the table is empty, exceeds 8 entries,
/// or contains an unaligned/zero-sized region.
pub fn validate_region_table(regions: &[MpuRegion]) -> Result<(), BootError> {
    ensure(!regions.is_empty(), BootError::HardwareInit)?;
    ensure(regions.len() <= 8, BootError::HardwareInit)?;
    for region in regions.iter().take(8) {
        ensure(region.size > 0, BootError::HardwareInit)?;
        ensure((region.base & 0xFFF) == 0, BootError::HardwareInit)?;
        ensure((region.size & 0xFFF) == 0, BootError::HardwareInit)?;
    }
    Ok(())
}

/// Validates [`BOOTLOADER_PROTECT_REGIONS`] and applies region protection via
/// `ops`.
///
/// # Errors
/// Returns `BootError::HardwareInit` if validation or hardware programming
/// fails.
pub fn apply_region_protection<M: MemProtectOps>(ops: &mut M) -> Result<(), BootError> {
    validate_region_table(&BOOTLOADER_PROTECT_REGIONS)?;
    ops.protect_null_and_unmapped_regions()
}

/// Host/default region-protection driver that validates the region table.
#[derive(Debug, Default)]
pub struct StaticMemProtect {
    /// Count of applied protection regions.
    pub applied_count: usize,
}

impl MemProtectOps for StaticMemProtect {
    fn protect_null_and_unmapped_regions(&mut self) -> Result<(), BootError> {
        validate_region_table(&BOOTLOADER_PROTECT_REGIONS)?;
        ensure(
            BOOTLOADER_PROTECT_REGIONS[0].attr == MpuRegionAttr::NoAccess,
            BootError::HardwareInit,
        )?;
        self.applied_count = BOOTLOADER_PROTECT_REGIONS.len();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_region_table_validation_and_apply() {
        assert_eq!(validate_region_table(&BOOTLOADER_PROTECT_REGIONS), Ok(()));
        let bad_empty: [MpuRegion; 0] = [];
        assert_eq!(
            validate_region_table(&bad_empty),
            Err(BootError::HardwareInit)
        );
        let bad_align = [MpuRegion {
            base: 0x0000_0004,
            size: 0x1000,
            attr: MpuRegionAttr::NoAccess,
        }];
        assert_eq!(
            validate_region_table(&bad_align),
            Err(BootError::HardwareInit)
        );

        let mut ops = StaticMemProtect::default();
        assert_eq!(apply_region_protection(&mut ops), Ok(()));
        assert_eq!(ops.applied_count, 3);
    }
}
