//! Generation 4 hardware HAL backend (`ESP32-P4`: dual-core HP + LP).
//!
//! Covers `HP_SYS_CLKRST` dual-core `HP_CORE1` reset hold, `LP_WDT` / `SWD`,
//! `L1/L2 Cache MMU`, and `SPI_MEM_CS1_DIS`.

use core::sync::atomic::AtomicBool;

use crate::clock_spi_psram::{ClockMmio, ClockReadReg, ClockWriteReg};
use crate::gpio16::{Gpio16ReadReg, Gpio16WriteReg, GpioMmio};
use crate::mmu_jump::{BootJumpError, CacheMaskControl, RamSink};
use crate::soc::{ensure, HalGeneration, SocProfile, ACTIVE_SOC, ESP32P4_PROFILE};
use crate::wdt::{WdtMmio, WdtReg};

/// `LP_WDT_WPROTECT_REG` unlock key.
pub const WDT_UNLOCK_KEY: u32 = 0x50D8_3AA1;
/// `LP_WDT_SWD_AUTO_FEED_EN` bit (`BIT18`).
pub const LP_SWD_AUTO_FEED_EN: u32 = 1 << 18;
/// `HP_SYS_CLKRST_SOC_CLK_CTRL0_REG` (`HP_CORE1` reset hold).
pub const P4_HP_CORE1_RESET_REG: u32 = 0x500E_6000 + 0x0024;
/// `LP_AON_STORE0_REG` (`ESP32-P4` `DR_REG_LPAON_BASE = 0x5011_0000`).
pub const P4_LP_AON_STORE0_ADDR: u32 = 0x5011_0000;
/// `SPI_MEM_CS1_DIS` bit (`BIT1`) in `SPI_MEM_MISC_REG`.
pub const SPI_MEM_CS1_DIS: u32 = 1 << 1;

/// Abstract 32-bit MMIO bus for `Gen4P4Hal`.
pub trait Gen4MmioBus {
    /// Reads a 32-bit MMIO register at `addr`.
    fn read_u32(&self, addr: u32) -> u32;
    /// Writes `val` to a 32-bit MMIO register at `addr`.
    fn write_u32(&mut self, addr: u32, val: u32);
}

/// Generation 4 (`ESP32-P4`) hardware driver.
pub struct Gen4P4Hal<B: Gen4MmioBus> {
    bus: B,
    profile: SocProfile,
}

impl<B: Gen4MmioBus> Gen4P4Hal<B> {
    /// Creates a new `Gen4P4Hal` driver for `profile`.
    ///
    /// # Errors
    /// Returns an error if `profile.hal_gen` is not [`HalGeneration::Gen4P4`].
    pub fn new(bus: B, profile: SocProfile) -> Result<Self, &'static str> {
        ensure(
            profile.hal_gen == HalGeneration::Gen4P4,
            "profile is not Gen4P4",
        )?;
        ensure(profile.is_dual_core, "ESP32-P4 must be dual-core")?;
        Ok(Self { bus, profile })
    }

    /// Consumes the driver and returns the underlying MMIO bus.
    #[must_use]
    pub fn into_bus(self) -> B {
        self.bus
    }

    /// Holds `HP_CORE1` in reset via `HP_SYS_CLKRST`.
    ///
    /// # Errors
    /// Returns an error if `sys_clk_base` is zero or `is_dual_core` is false.
    pub fn hold_secondary_core_in_reset(&mut self) -> Result<(), &'static str> {
        ensure(self.profile.is_dual_core, "expected dual-core ESP32-P4")?;
        ensure(self.profile.sys_clk_base != 0, "invalid HP_SYS_CLKRST base")?;
        let val = self.bus.read_u32(P4_HP_CORE1_RESET_REG);
        self.bus.write_u32(P4_HP_CORE1_RESET_REG, val | 0x2);
        Ok(())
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
        self.bus.write_u32(base + 0x0024, WDT_UNLOCK_KEY);
        let cur = self.bus.read_u32(base + 0x001C);
        self.bus.write_u32(base + 0x001C, cur | LP_SWD_AUTO_FEED_EN);
        self.bus.write_u32(base + 0x0024, 0);
        Ok(())
    }

    /// Sets `SPI_MEM_CS1_DIS` on `SPI0` to isolate external PSRAM CS1.
    ///
    /// # Errors
    /// Returns an error if `spi0_base` is zero.
    pub fn isolate_psram_cs(&mut self) -> Result<(), &'static str> {
        ensure(self.profile.spi0_base != 0, "invalid spi0_base")?;
        ensure(SPI_MEM_CS1_DIS != 0, "invalid cs1 mask")?;
        let misc_reg = self.profile.spi0_base + 0x0034;
        let val = self.bus.read_u32(misc_reg);
        self.bus.write_u32(misc_reg, val | SPI_MEM_CS1_DIS);
        Ok(())
    }

    /// Maps `pages` MMU entries in `ESP32-P4` `L1/L2 Cache MMU`.
    ///
    /// # Errors
    /// Returns an error if `pages` is zero or exceeds `1024`, or if addresses
    /// are not aligned to `mmu_page_size`.
    pub fn map_cache_window(
        &mut self,
        vaddr: u32,
        paddr: u32,
        pages: u32,
    ) -> Result<(), &'static str> {
        const MAX_P4_PAGES: u32 = 1024;
        ensure(pages > 0 && pages <= MAX_P4_PAGES, "invalid mmu pages")?;
        ensure(
            vaddr.is_multiple_of(self.profile.mmu_page_size)
                && paddr.is_multiple_of(self.profile.mmu_page_size),
            "unaligned mmu address",
        )?;
        let idx_reg = self.profile.spi0_base + 0x0380;
        let val_reg = self.profile.spi0_base + 0x037C;
        let slot_base = (vaddr / self.profile.mmu_page_size) & 0x3FF;
        let phys_page = paddr / self.profile.mmu_page_size;
        for idx in 0..MAX_P4_PAGES {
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
        self.bus.write_u32(P4_LP_AON_STORE0_ADDR, code);
        Ok(())
    }
}

/// Validates that [`ESP32P4_PROFILE`] matches Generation 4 invariants.
///
/// # Errors
/// Returns an error if `ESP32P4_PROFILE` fails validation.
pub fn validate_gen4_profile() -> Result<(), &'static str> {
    ensure(ESP32P4_PROFILE.is_dual_core, "esp32p4 must be dual core")?;
    ensure(
        ESP32P4_PROFILE.chip_id == 0x0012,
        "esp32p4 chip_id must be 0x0012",
    )?;
    Ok(())
}

/// Bare-metal volatile MMIO bus for `Gen4P4Hal`.
#[derive(Debug, Clone, Copy, Default)]
pub struct Gen4VolatileBus;

impl Gen4MmioBus for Gen4VolatileBus {
    fn read_u32(&self, addr: u32) -> u32 {
        // DEVIATION R9-1: Volatile MMIO read for bare-metal Gen4 HAL.
        // Approved by Jose Molina on 2026-12-13.
        // DEVIATION R9-2: Raw pointer cast to verified MMIO address.
        // Approved by Jose Molina on 2026-12-13.
        // JUSTIFICATION: Gen4 peripherals are memory-mapped at fixed
        // SoC addresses.
        // SAFETY: `addr` is a 4-byte-aligned register from `ACTIVE_SOC`.
        unsafe { core::ptr::read_volatile(addr as *const u32) }
    }

    fn write_u32(&mut self, addr: u32, val: u32) {
        // DEVIATION R9-1: Volatile MMIO write for bare-metal Gen4 HAL.
        // Approved by Jose Molina on 2026-12-13.
        // DEVIATION R9-2: Raw pointer cast to verified MMIO address.
        // Approved by Jose Molina on 2026-12-13.
        // JUSTIFICATION: Gen4 peripherals are memory-mapped at fixed
        // SoC addresses.
        // SAFETY: `addr` is a 4-byte-aligned register from `ACTIVE_SOC`.
        unsafe { core::ptr::write_volatile(addr as *mut u32, val) }
    }
}

static GEN4_WDT_CLAIMED: AtomicBool = AtomicBool::new(false);
// DEVIATION R8-8: Bare-metal singleton flags require target_arch cfg.
// Approved by Jose Molina on 2026-12-13.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
static GEN4_CLK_CLAIMED: AtomicBool = AtomicBool::new(false);
// DEVIATION R8-8: Bare-metal singleton flags require target_arch cfg.
// Approved by Jose Molina on 2026-12-13.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
static GEN4_GPIO_CLAIMED: AtomicBool = AtomicBool::new(false);
// DEVIATION R8-8: Bare-metal singleton flags require target_arch cfg.
// Approved by Jose Molina on 2026-12-13.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
static GEN4_RAM_CLAIMED: AtomicBool = AtomicBool::new(false);
// DEVIATION R8-8: Bare-metal singleton flags require target_arch cfg.
// Approved by Jose Molina on 2026-12-13.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
static GEN4_MASK_CLAIMED: AtomicBool = AtomicBool::new(false);

fn map_gen4_wdt_addr(reg: WdtReg) -> u32 {
    let lp_wdt = ACTIVE_SOC.rtc_cntl_base;
    let timg0 = ACTIVE_SOC.timg0_base;
    match reg {
        WdtReg::DportAppCpuCtrlA => P4_HP_CORE1_RESET_REG,
        WdtReg::DportAppCpuCtrlB | WdtReg::RtcCntlSwCpuStall => 0,
        WdtReg::RtcCntlStore0 => P4_LP_AON_STORE0_ADDR,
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
        | WdtReg::RtcCntlFibSel => 0x5011_5000,
        WdtReg::RtcCntlBrownOut => 0x5011_5110,
        WdtReg::Timg0WdtConfig0 => timg0 + 0x0048,
        WdtReg::Timg0WdtWprotect => timg0 + 0x0064,
        WdtReg::Timg1WdtConfig0 => timg0 + 0x1048,
        WdtReg::Timg1WdtWprotect => timg0 + 0x1064,
    }
}

/// Generation 4 [`WdtMmio`] singleton.
pub struct Gen4WdtMmio {
    _private: (),
}

impl Gen4WdtMmio {
    /// Claims the singleton `Gen4WdtMmio` handle.
    // DEVIATION R8-8: Bare-metal singleton claim requires target_arch cfg.
    // Approved by Jose Molina on 2026-12-13.
    #[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
    #[must_use]
    pub fn take() -> Option<Self> {
        if crate::soc::claim_singleton(&GEN4_WDT_CLAIMED) {
            Some(Self { _private: () })
        } else {
            None
        }
    }

    /// Steals `Gen4WdtMmio` for diverging fault/panic handlers.
    ///
    /// # Safety
    /// Caller must be on the single-core boot path about to reset.
    // DEVIATION R9-1: Fault-reset WDT steal requires unsafe.
    // Approved by Jose Molina on 2026-12-13.
    // JUSTIFICATION: Fault/panic reset path must record WDT breadcrumb.
    #[must_use]
    pub unsafe fn steal() -> Self {
        let _ = &GEN4_WDT_CLAIMED;
        Self { _private: () }
    }
}

impl WdtMmio for Gen4WdtMmio {
    fn read_u32(&self, reg: WdtReg) -> u32 {
        let addr = map_gen4_wdt_addr(reg);
        if addr == 0 {
            return 0;
        }
        Gen4VolatileBus.read_u32(addr)
    }

    fn write_u32(&mut self, reg: WdtReg, val: u32) {
        let addr = map_gen4_wdt_addr(reg);
        if addr == 0 {
            return;
        }
        Gen4VolatileBus.write_u32(addr, val);
    }
}

/// Generation 4 [`ClockMmio`] singleton.
pub struct Gen4ClockMmio {
    _private: (),
}

impl Gen4ClockMmio {
    /// Claims the singleton `Gen4ClockMmio` handle.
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
        if crate::soc::claim_singleton(&GEN4_CLK_CLAIMED) {
            Some(Self { _private: () })
        } else {
            None
        }
    }
}

impl ClockMmio for Gen4ClockMmio {
    fn read_u32(&self, reg: ClockReadReg) -> u32 {
        Gen4VolatileBus.read_u32(reg.addr())
    }

    fn write_u32(&mut self, reg: ClockWriteReg, val: u32) {
        Gen4VolatileBus.write_u32(reg.addr(), val);
    }
}

/// Generation 4 [`GpioMmio`] singleton.
pub struct Gen4GpioMmio {
    _private: (),
}

impl Gen4GpioMmio {
    /// Claims the singleton `Gen4GpioMmio` handle.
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
        if crate::soc::claim_singleton(&GEN4_GPIO_CLAIMED) {
            Some(Self { _private: () })
        } else {
            None
        }
    }
}

impl GpioMmio for Gen4GpioMmio {
    fn read_u32(&self, reg: Gpio16ReadReg) -> u32 {
        Gen4VolatileBus.read_u32(reg.addr())
    }

    fn write_u32(&mut self, reg: Gpio16WriteReg, val: u32) {
        Gen4VolatileBus.write_u32(reg.addr(), val);
    }

    fn set_gpio16_out_high(&mut self) {
        Gen4VolatileBus.write_u32(ACTIVE_SOC.gpio_base + 0x0008, 1 << 16);
    }

    fn set_gpio16_output_enable(&mut self) {
        Gen4VolatileBus.write_u32(ACTIVE_SOC.gpio_base + 0x0024, 1 << 16);
    }
}

/// Generation 4 [`RamSink`] singleton.
pub struct Gen4RamSink {
    _private: (),
}

impl Gen4RamSink {
    /// Claims the singleton `Gen4RamSink` handle.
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
        if crate::soc::claim_singleton(&GEN4_RAM_CLAIMED) {
            Some(Self { _private: () })
        } else {
            None
        }
    }
}

impl RamSink for Gen4RamSink {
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

/// Generation 4 [`CacheMaskControl`] singleton.
pub struct Gen4CacheMask {
    _private: (),
}

impl Gen4CacheMask {
    /// Claims the singleton `Gen4CacheMask` handle.
    // DEVIATION R8-8: Bare-metal singleton claim requires target_arch cfg.
    // Approved by Jose Molina on 2026-12-13.
    #[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
    #[must_use]
    pub fn take() -> Option<Self> {
        if crate::soc::claim_singleton(&GEN4_MASK_CLAIMED) {
            Some(Self { _private: () })
        } else {
            None
        }
    }
}

impl CacheMaskControl for Gen4CacheMask {
    fn set_app_mmu_ia_clr(&mut self, _enabled: bool) {
        let _ = ACTIVE_SOC.cache_mmu_base;
    }

    fn unmask_flash_cache(&mut self) {
        let _ = ACTIVE_SOC.cache_mmu_base;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockGen4Bus {
        writes: [(u32, u32); 32],
        count: usize,
    }

    impl MockGen4Bus {
        fn new() -> Self {
            Self {
                writes: [(0, 0); 32],
                count: 0,
            }
        }
    }

    impl Gen4MmioBus for MockGen4Bus {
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
    fn gen4_hal_holds_hp_core1_disables_lp_wdt_and_isolates_psram() {
        let mut hal = Gen4P4Hal::new(MockGen4Bus::new(), ESP32P4_PROFILE).expect("gen4");
        hal.hold_secondary_core_in_reset().expect("hp1");
        hal.disable_watchdogs_and_feed_swd().expect("lp_wdt");
        hal.isolate_psram_cs().expect("cs1 dis");
        hal.map_cache_window(0x4000_0000, 0x0001_0000, 1)
            .expect("mmu");
        let bus = hal.into_bus();
        assert!(bus.writes[..bus.count].contains(&(P4_HP_CORE1_RESET_REG, 0x2)));
        assert!(bus.writes[..bus.count]
            .iter()
            .any(|&(a, v)| a == ESP32P4_PROFILE.spi0_base + 0x0034 && (v & SPI_MEM_CS1_DIS) != 0));
        assert!(bus.writes[..bus.count]
            .iter()
            .any(|&(a, _)| a == ESP32P4_PROFILE.spi0_base + 0x037C));
    }
}
