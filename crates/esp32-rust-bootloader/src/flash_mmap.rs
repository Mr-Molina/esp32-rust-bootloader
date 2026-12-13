//! SPI0 cache-mapped decrypted flash reader (`BootMmapScratch`).
//!
//! Reserves the top two MMU pages of `DROM0` during second-stage boot
//! verification to read Flash-Encryption-protected sectors through the
//! hardware SPI0 decryptor, then tears down the scratch mapping before
//! application MMU programming.

use crate::rom_boundary::{CacheControl, CpuId, FlashError};
use crate::soc::{ensure, ACTIVE_SOC};

/// Maximum number of scratch MMU read iterations (`4096 * 16 KiB = 64 MiB`).
const MAX_MMAP_READ_CHUNKS: usize = 4096;

/// Two-page `DROM0` scratch window for SPI0 hardware-decrypted flash reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootMmapScratch {
    vaddr_base: u32,
    page_size: u32,
    mapped: bool,
}

impl Default for BootMmapScratch {
    fn default() -> Self {
        Self::new()
    }
}

impl BootMmapScratch {
    /// Creates a new unmapped `BootMmapScratch` at the top of `DROM0`.
    #[must_use]
    pub const fn new() -> Self {
        let page_size = ACTIVE_SOC.mmu_page_size;
        let vaddr_base = ACTIVE_SOC.drom0_end - 2 * page_size;
        Self {
            vaddr_base,
            page_size,
            mapped: false,
        }
    }

    /// Returns the base virtual address of the two-page `DROM0` scratch window.
    #[must_use]
    pub const fn vaddr_base(&self) -> u32 {
        self.vaddr_base
    }

    /// Returns `true` when scratch pages are currently mapped in the PRO MMU.
    #[must_use]
    pub const fn is_mapped(&self) -> bool {
        self.mapped
    }

    /// Maps up to `page_size` bytes starting at physical flash `paddr` into
    /// the `DROM0` scratch window and returns the virtual address for `paddr`.
    ///
    /// # Errors
    /// Returns [`FlashError`] if parameters are invalid or MMU mapping fails.
    pub fn map_window<C: CacheControl>(
        &mut self,
        cache: &mut C,
        paddr: u32,
        len: usize,
    ) -> Result<u32, FlashError> {
        ensure(
            self.page_size > 0 && self.page_size.is_power_of_two(),
            FlashError::ReadFailed,
        )?;
        ensure(
            self.vaddr_base >= ACTIVE_SOC.drom0_start,
            FlashError::OutOfBounds,
        )?;
        ensure(
            len > 0 && len <= self.page_size as usize,
            FlashError::OutOfBounds,
        )?;

        let page_mask = self.page_size - 1;
        let paddr_aligned = paddr & !page_mask;
        let in_page = paddr & page_mask;
        let span = in_page
            .checked_add(len as u32)
            .ok_or(FlashError::OutOfBounds)?;
        let page_count = if span > self.page_size { 2 } else { 1 };
        ensure(page_count == 1 || page_count == 2, FlashError::OutOfBounds)?;

        cache.disable_and_flush();
        let mapped_ok = cache.mmu_map_pages(CpuId::Pro, self.vaddr_base, paddr_aligned, page_count);
        ensure(mapped_ok, FlashError::ReadFailed)?;
        self.mapped = true;
        ensure(self.mapped, FlashError::ReadFailed)?;
        cache.flush_cache(CpuId::Pro);
        cache.enable_cache(CpuId::Pro);

        Ok(self.vaddr_base + in_page)
    }

    /// Unmaps the `DROM0` scratch pages and flushes the PRO cache so stale
    /// bootloader MMU entries never leak into application XIP execution.
    pub fn teardown<C: CacheControl>(&mut self, cache: &mut C) {
        cache.disable_and_flush();
        cache.mmu_init(CpuId::Pro);
        cache.flush_cache(CpuId::Pro);
        self.mapped = false;
    }

    /// Reads `out.len()` bytes starting at `offset` through `map_window` using
    /// `read_window(vaddr, paddr, dst)`, tearing down the scratch mapping on
    /// completion.
    ///
    /// # Errors
    /// Returns [`FlashError`] on bounds overflow, mapping failure, or read
    /// failure.
    pub fn read_with_mapper<C: CacheControl, F>(
        &mut self,
        cache: &mut C,
        offset: u32,
        out: &mut [u8],
        mut read_window: F,
    ) -> Result<(), FlashError>
    where
        F: FnMut(u32, u32, &mut [u8]) -> Result<(), FlashError>,
    {
        ensure(
            self.page_size > 0 && self.page_size.is_power_of_two(),
            FlashError::ReadFailed,
        )?;
        ensure(
            self.vaddr_base < ACTIVE_SOC.drom0_end,
            FlashError::OutOfBounds,
        )?;
        let total_u32 = u32::try_from(out.len()).map_err(|_| FlashError::OutOfBounds)?;
        ensure(
            offset.checked_add(total_u32).is_some(),
            FlashError::OutOfBounds,
        )?;

        if out.is_empty() {
            self.teardown(cache);
            ensure(!self.is_mapped(), FlashError::ReadFailed)?;
            return Ok(());
        }

        let mut written = 0usize;
        for _ in 0..MAX_MMAP_READ_CHUNKS {
            if written >= out.len() {
                break;
            }
            let remaining = out.len() - written;
            let chunk_len = remaining.min(self.page_size as usize);
            let curr_off = offset
                .checked_add(written as u32)
                .ok_or(FlashError::OutOfBounds)?;
            let vaddr = self.map_window(cache, curr_off, chunk_len)?;
            let dst = out
                .get_mut(written..written + chunk_len)
                .ok_or(FlashError::OutOfBounds)?;
            read_window(vaddr, curr_off, dst)?;
            written += chunk_len;
        }

        self.teardown(cache);
        ensure(written == out.len(), FlashError::OutOfBounds)?;
        ensure(!self.is_mapped(), FlashError::ReadFailed)?;
        Ok(())
    }

    /// Reads `out.len()` hardware-decrypted bytes from `offset` via the `DROM0`
    /// scratch MMU window on target hardware.
    ///
    /// # Errors
    /// Returns [`FlashError`] on bounds overflow, mapping failure, or invalid
    /// `DROM0` window address.
    // DEVIATION R8-8: Target architecture cfg gate for hardware DROM0 reads.
    // Approved by Jose Molina on 2026-12-13.
    #[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
    pub fn read_decrypted<C: CacheControl>(
        &mut self,
        cache: &mut C,
        offset: u32,
        out: &mut [u8],
    ) -> Result<(), FlashError> {
        ensure(self.page_size > 0, FlashError::ReadFailed)?;
        ensure(u32::try_from(out.len()).is_ok(), FlashError::OutOfBounds)?;
        self.read_with_mapper(cache, offset, out, read_volatile_drom_window)
    }
}

// DEVIATION R8-8: Target architecture cfg gate for hardware DROM0 reads.
// Approved by Jose Molina on 2026-12-13.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
fn read_volatile_drom_window(vaddr: u32, _paddr: u32, dst: &mut [u8]) -> Result<(), FlashError> {
    let dst_len = u32::try_from(dst.len()).map_err(|_| FlashError::OutOfBounds)?;
    let end = vaddr.checked_add(dst_len).ok_or(FlashError::OutOfBounds)?;
    ensure(
        vaddr >= ACTIVE_SOC.drom0_start && end <= ACTIVE_SOC.drom0_end,
        FlashError::OutOfBounds,
    )?;
    ensure(
        dst.len() <= ACTIVE_SOC.mmu_page_size as usize,
        FlashError::OutOfBounds,
    )?;

    for (idx, byte) in dst.iter_mut().enumerate() {
        let addr = vaddr + idx as u32;
        // DEVIATION R9-1: Volatile read from mapped DROM0 scratch window
        // requires unsafe. Approved by Jose Molina on 2026-12-13.
        // DEVIATION R9-2: Raw pointer cast to DROM0 virtual address required
        // for volatile read. Approved by Jose Molina on 2026-12-13.
        // JUSTIFICATION: Reading hardware-decrypted flash through SPI0 cache
        // requires a volatile load from the mapped DROM0 virtual window.
        // SAFETY: `vaddr..end` was mapped into `DROM0` by
        // `BootMmapScratch::map_window` and validated within
        // `[drom0_start, drom0_end]`.
        *byte = unsafe { core::ptr::read_volatile(addr as *const u8) };
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rom_boundary::{
        CacheControl, CpuId, FlashDecryptState, FlashIo, MockFlash, BOOTLOADER_FLASH_OFFSET,
    };
    use crate::soc::ACTIVE_SOC;

    #[test]
    fn mock_flash_diverges_raw_ciphertext_vs_hardware_mmap_decrypt() {
        let mut flash = MockFlash::<32>::new();
        let plain = [
            0xE9u8, 0x04, 0x02, 0x20, 0xAA, 0x50, 0x01, 0x02, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
            0x77, 0x88,
        ];
        flash
            .write_encrypted_boot_region(BOOTLOADER_FLASH_OFFSET, &plain)
            .unwrap();

        let mut raw = [0u8; 16];
        flash
            .read_raw_ciphertext(BOOTLOADER_FLASH_OFFSET, &mut raw)
            .unwrap();
        assert_ne!(raw, plain);

        flash.set_hardware_decryption_active(FlashDecryptState::HardwareMmapDecrypt);
        let mut decrypted = [0u8; 16];
        flash.read(BOOTLOADER_FLASH_OFFSET, &mut decrypted).unwrap();
        assert_eq!(decrypted, plain);

        let mut raw_after = [0u8; 16];
        flash
            .read_raw_ciphertext(BOOTLOADER_FLASH_OFFSET, &mut raw_after)
            .unwrap();
        assert_eq!(raw_after, raw);
    }

    #[test]
    fn boot_mmap_scratch_maps_cross_page_reads_and_tears_down() {
        struct RecordingCache {
            mapped_vaddr: u32,
            mapped_paddr: u32,
            mapped_pages: u32,
            mmu_init_calls: u32,
            flush_calls: u32,
            disable_calls: u32,
        }

        impl CacheControl for RecordingCache {
            fn disable_and_flush(&mut self) {
                self.disable_calls += 1;
            }
            fn mmu_init(&mut self, _cpu: CpuId) {
                self.mmu_init_calls += 1;
            }
            fn mmu_map_pages(
                &mut self,
                _cpu: CpuId,
                vaddr: u32,
                paddr: u32,
                page_count: u32,
            ) -> bool {
                self.mapped_vaddr = vaddr;
                self.mapped_paddr = paddr;
                self.mapped_pages = page_count;
                true
            }
            fn flush_cache(&mut self, _cpu: CpuId) {
                self.flush_calls += 1;
            }
            fn enable_cache(&mut self, _cpu: CpuId) {}
            fn flush_uart0(&mut self) {}
            fn delay_us(&mut self, _us: u32) {}
        }

        let mut cache = RecordingCache {
            mapped_vaddr: 0,
            mapped_paddr: 0,
            mapped_pages: 0,
            mmu_init_calls: 0,
            flush_calls: 0,
            disable_calls: 0,
        };
        let mut scratch = BootMmapScratch::new();
        let page_size = ACTIVE_SOC.mmu_page_size;
        assert_eq!(scratch.vaddr_base(), ACTIVE_SOC.drom0_end - 2 * page_size);

        let vaddr_base = scratch.vaddr_base();
        let offset = page_size - 8;
        let mut out = [0u8; 16];
        scratch
            .read_with_mapper(&mut cache, offset, &mut out, |vaddr, _paddr, dst| {
                assert!(vaddr >= vaddr_base);
                assert!(vaddr + dst.len() as u32 <= ACTIVE_SOC.drom0_end);
                for (i, b) in dst.iter_mut().enumerate() {
                    *b = (i as u8).wrapping_add(0x10);
                }
                Ok(())
            })
            .unwrap();
        assert_eq!(cache.mapped_pages, 2);
        assert_eq!(cache.mapped_paddr, 0);
        assert_eq!(out[0], 0x10);
        assert_eq!(out[15], 0x1F);

        scratch.teardown(&mut cache);
        assert!(!scratch.is_mapped());
        assert!(cache.mmu_init_calls >= 1);
        assert!(cache.flush_calls >= 1);
    }
}
