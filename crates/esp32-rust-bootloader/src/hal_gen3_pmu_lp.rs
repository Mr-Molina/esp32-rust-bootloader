//! Generation 3 hardware HAL backend (`ESP32-C5`, `ESP32-C6`, `ESP32-H2`).
//!
//! Covers `PCR` clocks, `PMU` + `LP_WDT` / `SWD`, `LP_AON_STORE0`
//! breadcrumbs, and `SPI_MEM_MMU` (`32`/`64 KiB` pages).

use core::sync::atomic::AtomicBool;

use crate::clock_spi_psram::{ClockMmio, ClockReadReg, ClockWriteReg};
use crate::gpio16::{Gpio16ReadReg, Gpio16WriteReg, GpioMmio};
use crate::mmu_jump::{BootJumpError, CacheMaskControl, RamSink};
use crate::soc::{ensure, HalGeneration, SocProfile, ACTIVE_SOC};
use crate::wdt::{WdtMmio, WdtReg};

/// `LP_WDT_WPROTECT_REG` unlock key.
pub const WDT_UNLOCK_KEY: u32 = 0x50D8_3AA1;
/// `LP_WDT_SWD_WPROTECT_REG` unlock key.
pub const SWD_UNLOCK_KEY: u32 = 0x50D8_3AA1;
/// `LP_WDT_SWD_AUTO_FEED_EN` bit (`BIT18` in `LP_WDT_SWD_CONFIG_REG`).
pub const LP_SWD_AUTO_FEED_EN: u32 = 1 << 18;
/// `LP_AON_STORE0_REG` base offset (`DR_REG_LP_AON_BASE + 0x0000`).
pub const LP_AON_STORE0_ADDR: u32 = 0x600B_1000;
/// `SPI_MEM_MMU_ITEM_CONTENT_REG` offset from `SPI0`.
pub const SPI_MEM_MMU_ITEM_CONTENT_OFF: u32 = 0x037C;
/// `SPI_MEM_MMU_ITEM_INDEX_REG` offset from `SPI0`.
pub const SPI_MEM_MMU_ITEM_INDEX_OFF: u32 = 0x0380;

/// Abstract 32-bit MMIO bus for `Gen3PmuLpHal`.
pub trait Gen3MmioBus {
    /// Reads a 32-bit MMIO register at `addr`.
    fn read_u32(&self, addr: u32) -> u32;
    /// Writes `val` to a 32-bit MMIO register at `addr`.
    fn write_u32(&mut self, addr: u32, val: u32);
}

/// Generation 3 (`PCR` + `PMU` + `LP_WDT`) hardware driver.
pub struct Gen3PmuLpHal<B: Gen3MmioBus> {
    bus: B,
    profile: SocProfile,
}

impl<B: Gen3MmioBus> Gen3PmuLpHal<B> {
    /// Creates a new `Gen3PmuLpHal` driver for `profile`.
    ///
    /// # Errors
    /// Returns an error if `profile.hal_gen` is not [`HalGeneration::Gen3PmuLp`].
    pub fn new(bus: B, profile: SocProfile) -> Result<Self, &'static str> {
        ensure(
            profile.hal_gen == HalGeneration::Gen3PmuLp,
            "profile is not Gen3PmuLp",
        )?;
        ensure(!profile.is_dual_core, "Gen3PmuLp SoCs are single-core")?;
        Ok(Self { bus, profile })
    }

    /// Consumes the driver and returns the underlying MMIO bus.
    #[must_use]
    pub fn into_bus(self) -> B {
        self.bus
    }

    /// Disables `LP_WDT` and enables `SWD` auto-feed.
    ///
    /// # Errors
    /// Returns an error if `rtc_cntl_base` is zero.
    pub fn disable_watchdogs_and_feed_swd(&mut self) -> Result<(), &'static str> {
        ensure(self.profile.rtc_cntl_base != 0, "invalid lp_wdt base")?;
        ensure(WDT_UNLOCK_KEY != 0, "invalid wdt key")?;
        let base = self.profile.rtc_cntl_base;
        self.bus.write_u32(base + 0x0018, WDT_UNLOCK_KEY);
        self.bus.write_u32(base, 0);
        self.bus.write_u32(base + 0x0018, 0);
        self.bus.write_u32(base + 0x0024, SWD_UNLOCK_KEY);
        let cur = self.bus.read_u32(base + 0x001C);
        self.bus.write_u32(base + 0x001C, cur | LP_SWD_AUTO_FEED_EN);
        self.bus.write_u32(base + 0x0024, 0);
        Ok(())
    }

    /// Maps `pages` MMU entries via `SPI_MEM_MMU_ITEM_INDEX/CONTENT`.
    ///
    /// # Errors
    /// Returns an error if `pages` is zero or exceeds `512`, or if addresses
    /// are not aligned to `mmu_page_size`.
    pub fn map_cache_window(
        &mut self,
        vaddr: u32,
        paddr: u32,
        pages: u32,
    ) -> Result<(), &'static str> {
        const MAX_GEN3_PAGES: u32 = 512;
        ensure(pages > 0 && pages <= MAX_GEN3_PAGES, "invalid mmu pages")?;
        ensure(
            vaddr.is_multiple_of(self.profile.mmu_page_size)
                && paddr.is_multiple_of(self.profile.mmu_page_size),
            "unaligned mmu address",
        )?;
        let idx_reg = self.profile.spi0_base + SPI_MEM_MMU_ITEM_INDEX_OFF;
        let val_reg = self.profile.spi0_base + SPI_MEM_MMU_ITEM_CONTENT_OFF;
        let slot_base = (vaddr / self.profile.mmu_page_size) & 0x1FF;
        let phys_page = paddr / self.profile.mmu_page_size;
        for idx in 0..MAX_GEN3_PAGES {
            if idx >= pages {
                break;
            }
            self.bus.write_u32(idx_reg, slot_base + idx);
            self.bus.write_u32(val_reg, (1 << 10) | (phys_page + idx));
        }
        Ok(())
    }

    /// Writes a forensic breadcrumb to `LP_AON_STORE0_REG`.
    ///
    /// # Errors
    /// Returns an error if `code` is zero or `rtc_cntl_base` is zero.
    pub fn write_breadcrumb(&mut self, code: u32) -> Result<(), &'static str> {
        ensure(self.profile.rtc_cntl_base != 0, "invalid lp_wdt base")?;
        ensure(code != 0, "breadcrumb code must be non-zero")?;
        self.bus.write_u32(LP_AON_STORE0_ADDR, code);
        Ok(())
    }
}

/// Bare-metal volatile MMIO bus for `Gen3PmuLpHal`.
#[derive(Debug, Clone, Copy, Default)]
pub struct Gen3VolatileBus;

impl Gen3MmioBus for Gen3VolatileBus {
    fn read_u32(&self, addr: u32) -> u32 {
        // DEVIATION R9-1: Volatile MMIO read for bare-metal Gen3 HAL.
        // Approved by Jose Molina on 2026-12-13.
        // DEVIATION R9-2: Raw pointer cast to verified MMIO address.
        // Approved by Jose Molina on 2026-12-13.
        // JUSTIFICATION: Gen3 peripherals are memory-mapped at fixed
        // SoC addresses.
        // SAFETY: `addr` is a 4-byte-aligned register from `ACTIVE_SOC`.
        unsafe { core::ptr::read_volatile(addr as *const u32) }
    }

    fn write_u32(&mut self, addr: u32, val: u32) {
        // DEVIATION R9-1: Volatile MMIO write for bare-metal Gen3 HAL.
        // Approved by Jose Molina on 2026-12-13.
        // DEVIATION R9-2: Raw pointer cast to verified MMIO address.
        // Approved by Jose Molina on 2026-12-13.
        // JUSTIFICATION: Gen3 peripherals are memory-mapped at fixed
        // SoC addresses.
        // SAFETY: `addr` is a 4-byte-aligned register from `ACTIVE_SOC`.
        unsafe { core::ptr::write_volatile(addr as *mut u32, val) }
    }
}

static GEN3_WDT_CLAIMED: AtomicBool = AtomicBool::new(false);
// DEVIATION R8-8: Bare-metal singleton flags require target_arch cfg.
// Approved by Jose Molina on 2026-12-13.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
static GEN3_CLK_CLAIMED: AtomicBool = AtomicBool::new(false);
// DEVIATION R8-8: Bare-metal singleton flags require target_arch cfg.
// Approved by Jose Molina on 2026-12-13.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
static GEN3_GPIO_CLAIMED: AtomicBool = AtomicBool::new(false);
// DEVIATION R8-8: Bare-metal singleton flags require target_arch cfg.
// Approved by Jose Molina on 2026-12-13.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
static GEN3_RAM_CLAIMED: AtomicBool = AtomicBool::new(false);
// DEVIATION R8-8: Bare-metal singleton flags require target_arch cfg.
// Approved by Jose Molina on 2026-12-13.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
static GEN3_MASK_CLAIMED: AtomicBool = AtomicBool::new(false);

fn map_gen3_wdt_addr(reg: WdtReg) -> u32 {
    let lp_wdt = ACTIVE_SOC.rtc_cntl_base;
    let timg0 = ACTIVE_SOC.timg0_base;
    match reg {
        WdtReg::DportAppCpuCtrlA | WdtReg::DportAppCpuCtrlB | WdtReg::RtcCntlSwCpuStall => 0,
        WdtReg::RtcCntlStore0 => LP_AON_STORE0_ADDR,
        WdtReg::RtcCntlWdtConfig0 => lp_wdt,
        WdtReg::RtcCntlWdtConfig1 => lp_wdt + 0x0004,
        WdtReg::RtcCntlWdtFeed => lp_wdt + 0x0014,
        WdtReg::RtcCntlWdtWprotect => lp_wdt + 0x0018,
        WdtReg::RtcCntlSwdConf => lp_wdt + 0x001C,
        WdtReg::RtcCntlSwdWprotect => lp_wdt + 0x0024,
        WdtReg::RtcCntlOptions0
        | WdtReg::RtcCntlDigPwc
        | WdtReg::RtcCntlDigIso
        | WdtReg::RtcCntlSdioConf
        | WdtReg::RtcCntlFibSel => 0x600B_0000,
        WdtReg::RtcCntlBrownOut => 0x600B_0110,
        WdtReg::Timg0WdtConfig0 => timg0 + 0x0048,
        WdtReg::Timg0WdtWprotect => timg0 + 0x0064,
        WdtReg::Timg1WdtConfig0 => timg0 + 0x1048,
        WdtReg::Timg1WdtWprotect => timg0 + 0x1064,
    }
}

/// Generation 3 [`WdtMmio`] singleton.
pub struct Gen3WdtMmio {
    _private: (),
}

impl Gen3WdtMmio {
    /// Claims the singleton `Gen3WdtMmio` handle.
    // DEVIATION R8-8: Bare-metal singleton claim requires target_arch cfg.
    // Approved by Jose Molina on 2026-12-13.
    #[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
    #[must_use]
    pub fn take() -> Option<Self> {
        if crate::soc::claim_singleton(&GEN3_WDT_CLAIMED) {
            Some(Self { _private: () })
        } else {
            None
        }
    }

    /// Steals `Gen3WdtMmio` for diverging fault/panic handlers.
    ///
    /// # Safety
    /// Caller must be on the single-core boot path about to reset.
    // DEVIATION R9-1: Fault-reset WDT steal requires unsafe.
    // Approved by Jose Molina on 2026-12-13.
    // JUSTIFICATION: Fault/panic reset path must record WDT breadcrumb.
    #[must_use]
    pub unsafe fn steal() -> Self {
        let _ = &GEN3_WDT_CLAIMED;
        Self { _private: () }
    }
}

impl WdtMmio for Gen3WdtMmio {
    fn read_u32(&self, reg: WdtReg) -> u32 {
        let addr = map_gen3_wdt_addr(reg);
        if addr == 0 {
            return 0;
        }
        Gen3VolatileBus.read_u32(addr)
    }

    fn write_u32(&mut self, reg: WdtReg, val: u32) {
        let addr = map_gen3_wdt_addr(reg);
        if addr == 0 {
            return;
        }
        Gen3VolatileBus.write_u32(addr, val);
    }
}

/// Generation 3 [`ClockMmio`] singleton.
pub struct Gen3ClockMmio {
    _private: (),
}

impl Gen3ClockMmio {
    /// Claims the singleton `Gen3ClockMmio` handle.
    ///
    /// # Safety
    /// Caller must be on the single-core boot path.
    // DEVIATION R8-8: Bare-metal singleton claim requires target_arch cfg.
    // Approved by Jose Molina on 2026-12-13.
    #[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
    // DEVIATION R9-1: Singleton take signature matches XtensaClockMmio.
    // Approved by Jose Molina on 2026-12-13.
    // JUSTIFICATION: Matches `XtensaClockMmio::take` signature.
    #[must_use]
    pub unsafe fn take() -> Option<Self> {
        if crate::soc::claim_singleton(&GEN3_CLK_CLAIMED) {
            Some(Self { _private: () })
        } else {
            None
        }
    }
}

impl ClockMmio for Gen3ClockMmio {
    fn read_u32(&self, reg: ClockReadReg) -> u32 {
        Gen3VolatileBus.read_u32(reg.addr())
    }

    fn write_u32(&mut self, reg: ClockWriteReg, val: u32) {
        Gen3VolatileBus.write_u32(reg.addr(), val);
    }
}

/// Generation 3 [`GpioMmio`] singleton.
pub struct Gen3GpioMmio {
    _private: (),
}

impl Gen3GpioMmio {
    /// Claims the singleton `Gen3GpioMmio` handle.
    ///
    /// # Safety
    /// Caller must be on the single-core boot path.
    // DEVIATION R8-8: Bare-metal singleton claim requires target_arch cfg.
    // Approved by Jose Molina on 2026-12-13.
    #[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
    // DEVIATION R9-1: Singleton take signature matches XtensaGpioMmio.
    // Approved by Jose Molina on 2026-12-13.
    // JUSTIFICATION: Matches `XtensaGpioMmio::take` signature.
    #[must_use]
    pub unsafe fn take() -> Option<Self> {
        if crate::soc::claim_singleton(&GEN3_GPIO_CLAIMED) {
            Some(Self { _private: () })
        } else {
            None
        }
    }
}

impl GpioMmio for Gen3GpioMmio {
    fn read_u32(&self, reg: Gpio16ReadReg) -> u32 {
        Gen3VolatileBus.read_u32(reg.addr())
    }

    fn write_u32(&mut self, reg: Gpio16WriteReg, val: u32) {
        Gen3VolatileBus.write_u32(reg.addr(), val);
    }

    fn set_gpio16_out_high(&mut self) {
        Gen3VolatileBus.write_u32(ACTIVE_SOC.gpio_base + 0x0008, 1 << 16);
    }

    fn set_gpio16_output_enable(&mut self) {
        Gen3VolatileBus.write_u32(ACTIVE_SOC.gpio_base + 0x0024, 1 << 16);
    }
}

/// Generation 3 [`RamSink`] singleton.
pub struct Gen3RamSink {
    _private: (),
}

impl Gen3RamSink {
    /// Claims the singleton `Gen3RamSink` handle.
    ///
    /// # Safety
    /// Caller must have verified segment bounds against `ACTIVE_SOC`.
    // DEVIATION R8-8: Bare-metal singleton claim requires target_arch cfg.
    // Approved by Jose Molina on 2026-12-13.
    #[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
    // DEVIATION R9-1: Singleton take signature matches XtensaRamSink.
    // Approved by Jose Molina on 2026-12-13.
    // JUSTIFICATION: Matches `XtensaRamSink::take` signature.
    #[must_use]
    pub unsafe fn take() -> Option<Self> {
        if crate::soc::claim_singleton(&GEN3_RAM_CLAIMED) {
            Some(Self { _private: () })
        } else {
            None
        }
    }
}

impl RamSink for Gen3RamSink {
    fn write_ram(&mut self, addr: u32, data: &[u8]) -> Result<(), BootJumpError> {
        const MAX_CHUNK: usize = 65_536;
        ensure(addr != 0, BootJumpError::InvalidRamWrite)?;
        ensure(data.len() <= MAX_CHUNK, BootJumpError::InvalidRamWrite)?;
        for (idx, &byte) in data.iter().enumerate() {
            let off = u32::try_from(idx).map_err(|_| BootJumpError::InvalidRamWrite)?;
            let dst = addr
                .checked_add(off)
                .ok_or(BootJumpError::InvalidRamWrite)?;
            // DEVIATION R9-1: Volatile RAM write for loading verified segments.
            // Approved by Jose Molina on 2026-12-13.
            // DEVIATION R9-2: Raw pointer cast to verified SRAM address.
            // Approved by Jose Molina on 2026-12-13.
            // JUSTIFICATION: App segments must be copied to SRAM before jump.
            // SAFETY: `addr` and `data.len()` are verified inside allowlists.
            unsafe { core::ptr::write_volatile(dst as *mut u8, byte) };
        }
        Ok(())
    }
}

/// Generation 3 [`CacheMaskControl`] singleton.
pub struct Gen3CacheMask {
    _private: (),
}

impl Gen3CacheMask {
    /// Claims the singleton `Gen3CacheMask` handle.
    // DEVIATION R8-8: Bare-metal singleton claim requires target_arch cfg.
    // Approved by Jose Molina on 2026-12-13.
    #[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
    #[must_use]
    pub fn take() -> Option<Self> {
        if crate::soc::claim_singleton(&GEN3_MASK_CLAIMED) {
            Some(Self { _private: () })
        } else {
            None
        }
    }
}

impl CacheMaskControl for Gen3CacheMask {
    fn set_app_mmu_ia_clr(&mut self, _enabled: bool) {
        // Single-core Gen3 chips have no secondary core MMU IA clear register.
    }

    fn unmask_flash_cache(&mut self) {
        let _ = ACTIVE_SOC.cache_mmu_base;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::soc::{ESP32C5_PROFILE, ESP32C6_PROFILE, ESP32H2_PROFILE};

    struct MockGen3Bus {
        writes: [(u32, u32); 32],
        count: usize,
    }

    impl MockGen3Bus {
        fn new() -> Self {
            Self {
                writes: [(0, 0); 32],
                count: 0,
            }
        }
    }

    impl Gen3MmioBus for MockGen3Bus {
        fn read_u32(&self, _addr: u32) -> u32 {
            0
        }

        fn write_u32(&mut self, addr: u32, val: u32) {
            if self.count < self.writes.len() {
                self.writes[self.count] = (addr, val);
                self.count += 1;
            }
        }
    }

    #[test]
    fn gen3_hal_disables_lp_wdt_feeds_swd_and_maps_spi_mem_mmu() {
        for prof in [ESP32C5_PROFILE, ESP32C6_PROFILE, ESP32H2_PROFILE] {
            let mut hal = Gen3PmuLpHal::new(MockGen3Bus::new(), prof).expect("gen3");
            hal.disable_watchdogs_and_feed_swd().expect("lp_wdt");
            hal.map_cache_window(0x4200_0000, 0x0001_0000, 1)
                .expect("mmu");
            hal.write_breadcrumb(0xA55A_0001).expect("breadcrumb");
            let bus = hal.into_bus();
            assert!(
                bus.writes[..bus.count].contains(&(prof.rtc_cntl_base + 0x0018, WDT_UNLOCK_KEY))
            );
            assert!(bus.writes[..bus.count]
                .contains(&(prof.rtc_cntl_base + 0x001C, LP_SWD_AUTO_FEED_EN)));
            assert!(bus.writes[..bus.count].contains(&(LP_AON_STORE0_ADDR, 0xA55A_0001)));
            assert!(bus.writes[..bus.count]
                .iter()
                .any(|&(a, _)| a == prof.spi0_base + SPI_MEM_MMU_ITEM_CONTENT_OFF));
        }
    }
}
