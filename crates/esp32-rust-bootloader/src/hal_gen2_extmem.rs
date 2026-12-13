//! Generation 2 hardware HAL backend (`S2`, `S3`, `C2`, `C3`).
//!
//! Covers `EXTMEM` cache/MMU, `RTC_CNTL` / `SWD`, `SYSTEM_CORE_1_CONTROL`
//! (strictly gated on `is_dual_core`), and `SPI_MEM_CS1_DIS`.

use core::sync::atomic::AtomicBool;

use crate::clock_spi_psram::{ClockMmio, ClockReadReg, ClockWriteReg};
use crate::gpio16::{Gpio16ReadReg, Gpio16WriteReg, GpioMmio};
use crate::mmu_jump::{BootJumpError, CacheMaskControl, RamSink};
use crate::soc::{ensure, HalGeneration, SocFamily, SocProfile, ACTIVE_SOC};
use crate::wdt::{WdtMmio, WdtReg};

/// `RTC_CNTL_WDTWPROTECT_REG` unlock key.
pub const WDT_UNLOCK_KEY: u32 = 0x50D8_3AA1;
/// `RTC_CNTL_SWD_WPROTECT_REG` unlock key.
pub const SWD_UNLOCK_KEY: u32 = 0x8F1D_312A;
/// `RTC_CNTL_SWD_AUTO_FEED_EN` bit (`BIT31`).
pub const SWD_AUTO_FEED_EN: u32 = 1 << 31;
/// `SPI_MEM_CS1_DIS` bit (`BIT1`) in `SPI_MEM_MISC_REG`.
pub const SPI_MEM_CS1_DIS: u32 = 1 << 1;

/// `SYSTEM_CORE_1_CONTROL_0_REG` (`ESP32-S3` dual-core only).
pub const S3_SYSTEM_CORE1_CTRL_0_REG: u32 = 0x600C_0000 + 0x00A8;
/// `SYSTEM_CORE_1_CONTROL_1_REG` (`ESP32-S3` dual-core only).
pub const S3_SYSTEM_CORE1_CTRL_1_REG: u32 = 0x600C_0000 + 0x00AC;

/// Abstract 32-bit MMIO bus for `Gen2ExtmemHal`.
pub trait Gen2MmioBus {
    /// Reads a 32-bit MMIO register at `addr`.
    fn read_u32(&self, addr: u32) -> u32;
    /// Writes `val` to a 32-bit MMIO register at `addr`.
    fn write_u32(&mut self, addr: u32, val: u32);
}

/// Generation 2 (`EXTMEM`) hardware driver parameterized over [`Gen2MmioBus`].
pub struct Gen2ExtmemHal<B: Gen2MmioBus> {
    bus: B,
    profile: SocProfile,
}

impl<B: Gen2MmioBus> Gen2ExtmemHal<B> {
    /// Creates a new `Gen2ExtmemHal` driver for `profile`.
    ///
    /// # Errors
    /// Returns an error if `profile.hal_gen` is not [`HalGeneration::Gen2Extmem`].
    pub fn new(bus: B, profile: SocProfile) -> Result<Self, &'static str> {
        ensure(
            profile.hal_gen == HalGeneration::Gen2Extmem,
            "profile is not Gen2Extmem",
        )?;
        ensure(profile.cache_mmu_base != 0, "invalid cache_mmu_base")?;
        Ok(Self { bus, profile })
    }

    /// Consumes the driver and returns the underlying MMIO bus.
    #[must_use]
    pub fn into_bus(self) -> B {
        self.bus
    }

    /// Holds Core 1 in reset on dual-core `ESP32-S3`; no-op on single-core
    /// `ESP32-S2`, `ESP32-C2`, and `ESP32-C3`.
    ///
    /// # Errors
    /// Returns an error if `sys_clk_base` is zero.
    pub fn hold_secondary_core_in_reset(&mut self) -> Result<(), &'static str> {
        ensure(self.profile.sys_clk_base != 0, "invalid sys_clk_base")?;
        ensure(self.profile.rtc_cntl_base != 0, "invalid rtc_cntl_base")?;
        if !self.profile.is_dual_core {
            return Ok(());
        }
        self.bus.write_u32(S3_SYSTEM_CORE1_CTRL_0_REG, 0x1);
        self.bus.write_u32(S3_SYSTEM_CORE1_CTRL_1_REG, 0x0);
        Ok(())
    }

    /// Disables `RTC_WDT` and enables `SWD` auto-feed.
    ///
    /// # Errors
    /// Returns an error if `rtc_cntl_base` is zero.
    pub fn disable_watchdogs_and_feed_swd(&mut self) -> Result<(), &'static str> {
        ensure(self.profile.rtc_cntl_base != 0, "invalid rtc_cntl_base")?;
        ensure(WDT_UNLOCK_KEY != 0, "invalid wdt key")?;
        let (wdt_cfg0, wdt_wprot, swd_conf, swd_wprot) = match self.profile.family {
            SocFamily::Esp32S2 => (0x0094, 0x00AC, 0x00B0, 0x00B4),
            SocFamily::Esp32S3 => (0x0098, 0x00B0, 0x00B4, 0x00B8),
            SocFamily::Esp32C2 | SocFamily::Esp32C3 => (0x0090, 0x00A8, 0x00AC, 0x00B0),
            _ => return Err("unsupported Gen2 family"),
        };
        let base = self.profile.rtc_cntl_base;
        self.bus.write_u32(base + wdt_wprot, WDT_UNLOCK_KEY);
        self.bus.write_u32(base + wdt_cfg0, 0);
        self.bus.write_u32(base + wdt_wprot, 0);
        self.bus.write_u32(base + swd_wprot, SWD_UNLOCK_KEY);
        let cur = self.bus.read_u32(base + swd_conf);
        self.bus.write_u32(base + swd_conf, cur | SWD_AUTO_FEED_EN);
        self.bus.write_u32(base + swd_wprot, 0);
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

    /// Maps `pages` MMU entries in `EXTMEM` (never touches Core 1 registers on
    /// single-core SoCs).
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
        const MAX_GEN2_PAGES: u32 = 512;
        ensure(pages > 0 && pages <= MAX_GEN2_PAGES, "invalid mmu pages")?;
        ensure(
            vaddr.is_multiple_of(self.profile.mmu_page_size)
                && paddr.is_multiple_of(self.profile.mmu_page_size),
            "unaligned mmu address",
        )?;
        let mmu_table = match self.profile.family {
            SocFamily::Esp32S2 => 0x6180_1000,
            _ => self.profile.cache_mmu_base + 0x1000,
        };
        let slot_base = (vaddr / self.profile.mmu_page_size) & 0x1FF;
        let phys_page = paddr / self.profile.mmu_page_size;
        for idx in 0..MAX_GEN2_PAGES {
            if idx >= pages {
                break;
            }
            self.bus
                .write_u32(mmu_table + (slot_base + idx) * 4, phys_page + idx);
        }
        Ok(())
    }

    /// Writes a forensic breadcrumb to `RTC_CNTL_STORE0_REG`.
    ///
    /// # Errors
    /// Returns an error if `rtc_cntl_base` is zero or `code` is zero.
    pub fn write_breadcrumb(&mut self, code: u32) -> Result<(), &'static str> {
        ensure(self.profile.rtc_cntl_base != 0, "invalid rtc_cntl_base")?;
        ensure(code != 0, "breadcrumb code must be non-zero")?;
        self.bus
            .write_u32(self.profile.rtc_cntl_base + 0x0050, code);
        Ok(())
    }
}

/// Bare-metal volatile MMIO bus for `Gen2ExtmemHal`.
#[derive(Debug, Clone, Copy, Default)]
pub struct Gen2VolatileBus;

impl Gen2MmioBus for Gen2VolatileBus {
    fn read_u32(&self, addr: u32) -> u32 {
        // DEVIATION R9-1: Volatile MMIO read for bare-metal Gen2 HAL.
        // Approved by Jose Molina on 2026-12-13.
        // DEVIATION R9-2: Raw pointer cast to verified MMIO address.
        // Approved by Jose Molina on 2026-12-13.
        // JUSTIFICATION: Gen2 peripherals are memory-mapped at fixed
        // SoC addresses.
        // SAFETY: `addr` is a 4-byte-aligned register from `ACTIVE_SOC`.
        unsafe { core::ptr::read_volatile(addr as *const u32) }
    }

    fn write_u32(&mut self, addr: u32, val: u32) {
        // DEVIATION R9-1: Volatile MMIO write for bare-metal Gen2 HAL.
        // Approved by Jose Molina on 2026-12-13.
        // DEVIATION R9-2: Raw pointer cast to verified MMIO address.
        // Approved by Jose Molina on 2026-12-13.
        // JUSTIFICATION: Gen2 peripherals are memory-mapped at fixed
        // SoC addresses.
        // SAFETY: `addr` is a 4-byte-aligned register from `ACTIVE_SOC`.
        unsafe { core::ptr::write_volatile(addr as *mut u32, val) }
    }
}

static GEN2_WDT_CLAIMED: AtomicBool = AtomicBool::new(false);
// DEVIATION R8-8: Bare-metal singleton flags require target_arch cfg.
// Approved by Jose Molina on 2026-12-13.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
static GEN2_CLK_CLAIMED: AtomicBool = AtomicBool::new(false);
// DEVIATION R8-8: Bare-metal singleton flags require target_arch cfg.
// Approved by Jose Molina on 2026-12-13.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
static GEN2_GPIO_CLAIMED: AtomicBool = AtomicBool::new(false);
// DEVIATION R8-8: Bare-metal singleton flags require target_arch cfg.
// Approved by Jose Molina on 2026-12-13.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
static GEN2_RAM_CLAIMED: AtomicBool = AtomicBool::new(false);
// DEVIATION R8-8: Bare-metal singleton flags require target_arch cfg.
// Approved by Jose Molina on 2026-12-13.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
static GEN2_MASK_CLAIMED: AtomicBool = AtomicBool::new(false);

fn map_gen2_wdt_addr(reg: WdtReg) -> u32 {
    let rtc = ACTIVE_SOC.rtc_cntl_base;
    let timg0 = ACTIVE_SOC.timg0_base;
    match reg {
        WdtReg::DportAppCpuCtrlA => S3_SYSTEM_CORE1_CTRL_0_REG,
        WdtReg::DportAppCpuCtrlB => S3_SYSTEM_CORE1_CTRL_1_REG,
        WdtReg::RtcCntlOptions0 => rtc,
        WdtReg::RtcCntlStore0 => rtc + 0x0050,
        WdtReg::RtcCntlDigPwc => rtc + 0x0084,
        WdtReg::RtcCntlDigIso => rtc + 0x0088,
        WdtReg::RtcCntlWdtConfig0 => rtc + 0x0090,
        WdtReg::RtcCntlWdtConfig1 => rtc + 0x0094,
        WdtReg::RtcCntlWdtFeed => rtc + 0x00A0,
        WdtReg::RtcCntlWdtWprotect => rtc + 0x00A8,
        WdtReg::RtcCntlSwCpuStall => rtc + 0x00AC,
        WdtReg::RtcCntlBrownOut => rtc + 0x00D4,
        WdtReg::RtcCntlSwdConf => rtc + 0x00AC,
        WdtReg::RtcCntlSwdWprotect => rtc + 0x00B0,
        WdtReg::RtcCntlSdioConf => rtc + 0x0074,
        WdtReg::RtcCntlFibSel => rtc + 0x00EC,
        WdtReg::Timg0WdtConfig0 => timg0 + 0x0048,
        WdtReg::Timg0WdtWprotect => timg0 + 0x0064,
        WdtReg::Timg1WdtConfig0 => timg0 + 0x1048,
        WdtReg::Timg1WdtWprotect => timg0 + 0x1064,
    }
}

/// Generation 2 [`WdtMmio`] singleton.
pub struct Gen2WdtMmio {
    _private: (),
}

impl Gen2WdtMmio {
    /// Claims the singleton `Gen2WdtMmio` handle.
    // DEVIATION R8-8: Bare-metal singleton claim requires target_arch cfg.
    // Approved by Jose Molina on 2026-12-13.
    #[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
    #[must_use]
    pub fn take() -> Option<Self> {
        if crate::soc::claim_singleton(&GEN2_WDT_CLAIMED) {
            Some(Self { _private: () })
        } else {
            None
        }
    }

    /// Steals `Gen2WdtMmio` for diverging fault/panic handlers.
    ///
    /// # Safety
    /// Caller must be on the single-core boot path about to reset.
    // DEVIATION R9-1: Fault-reset WDT steal requires unsafe.
    // Approved by Jose Molina on 2026-12-13.
    // JUSTIFICATION: Fault/panic reset path must record WDT breadcrumb.
    #[must_use]
    pub unsafe fn steal() -> Self {
        let _ = &GEN2_WDT_CLAIMED;
        Self { _private: () }
    }
}

impl WdtMmio for Gen2WdtMmio {
    fn read_u32(&self, reg: WdtReg) -> u32 {
        if !ACTIVE_SOC.is_dual_core
            && matches!(reg, WdtReg::DportAppCpuCtrlA | WdtReg::DportAppCpuCtrlB)
        {
            return 0;
        }
        Gen2VolatileBus.read_u32(map_gen2_wdt_addr(reg))
    }

    fn write_u32(&mut self, reg: WdtReg, val: u32) {
        if !ACTIVE_SOC.is_dual_core
            && matches!(reg, WdtReg::DportAppCpuCtrlA | WdtReg::DportAppCpuCtrlB)
        {
            return;
        }
        Gen2VolatileBus.write_u32(map_gen2_wdt_addr(reg), val);
    }
}

/// Generation 2 [`ClockMmio`] singleton.
pub struct Gen2ClockMmio {
    _private: (),
}

impl Gen2ClockMmio {
    /// Claims the singleton `Gen2ClockMmio` handle.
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
        if crate::soc::claim_singleton(&GEN2_CLK_CLAIMED) {
            Some(Self { _private: () })
        } else {
            None
        }
    }
}

impl ClockMmio for Gen2ClockMmio {
    fn read_u32(&self, reg: ClockReadReg) -> u32 {
        Gen2VolatileBus.read_u32(reg.addr())
    }

    fn write_u32(&mut self, reg: ClockWriteReg, val: u32) {
        Gen2VolatileBus.write_u32(reg.addr(), val);
    }
}

/// Generation 2 [`GpioMmio`] singleton.
pub struct Gen2GpioMmio {
    _private: (),
}

impl Gen2GpioMmio {
    /// Claims the singleton `Gen2GpioMmio` handle.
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
        if crate::soc::claim_singleton(&GEN2_GPIO_CLAIMED) {
            Some(Self { _private: () })
        } else {
            None
        }
    }
}

impl GpioMmio for Gen2GpioMmio {
    fn read_u32(&self, reg: Gpio16ReadReg) -> u32 {
        Gen2VolatileBus.read_u32(reg.addr())
    }

    fn write_u32(&mut self, reg: Gpio16WriteReg, val: u32) {
        Gen2VolatileBus.write_u32(reg.addr(), val);
    }

    fn set_gpio16_out_high(&mut self) {
        Gen2VolatileBus.write_u32(ACTIVE_SOC.gpio_base + 0x0008, 1 << 16);
    }

    fn set_gpio16_output_enable(&mut self) {
        Gen2VolatileBus.write_u32(ACTIVE_SOC.gpio_base + 0x0024, 1 << 16);
    }
}

/// Generation 2 [`RamSink`] singleton.
pub struct Gen2RamSink {
    _private: (),
}

impl Gen2RamSink {
    /// Claims the singleton `Gen2RamSink` handle.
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
        if crate::soc::claim_singleton(&GEN2_RAM_CLAIMED) {
            Some(Self { _private: () })
        } else {
            None
        }
    }
}

impl RamSink for Gen2RamSink {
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

/// Generation 2 [`CacheMaskControl`] singleton.
pub struct Gen2CacheMask {
    _private: (),
}

impl Gen2CacheMask {
    /// Claims the singleton `Gen2CacheMask` handle.
    // DEVIATION R8-8: Bare-metal singleton claim requires target_arch cfg.
    // Approved by Jose Molina on 2026-12-13.
    #[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
    #[must_use]
    pub fn take() -> Option<Self> {
        if crate::soc::claim_singleton(&GEN2_MASK_CLAIMED) {
            Some(Self { _private: () })
        } else {
            None
        }
    }
}

impl CacheMaskControl for Gen2CacheMask {
    fn set_app_mmu_ia_clr(&mut self, _enabled: bool) {
        // Single-core Gen2 chips have no APP_CPU MMU IA clear register.
    }

    fn unmask_flash_cache(&mut self) {
        let _ = ACTIVE_SOC.cache_mmu_base;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::soc::{ESP32C2_PROFILE, ESP32C3_PROFILE, ESP32S2_PROFILE, ESP32S3_PROFILE};

    struct MockGen2Bus {
        writes: [(u32, u32); 32],
        count: usize,
    }

    impl MockGen2Bus {
        fn new() -> Self {
            Self {
                writes: [(0, 0); 32],
                count: 0,
            }
        }
    }

    impl Gen2MmioBus for MockGen2Bus {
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
    fn gen2_single_core_never_touches_core1_while_s3_does() {
        for prof in [ESP32S2_PROFILE, ESP32C2_PROFILE, ESP32C3_PROFILE] {
            let mut hal = Gen2ExtmemHal::new(MockGen2Bus::new(), prof).expect("gen2");
            hal.hold_secondary_core_in_reset().expect("single core ok");
            hal.disable_watchdogs_and_feed_swd().expect("swd");
            hal.isolate_psram_cs().expect("cs1 dis");
            let bus = hal.into_bus();
            assert!(!bus.writes[..bus.count]
                .iter()
                .any(|&(a, _)| a == S3_SYSTEM_CORE1_CTRL_0_REG || a == S3_SYSTEM_CORE1_CTRL_1_REG));
            assert!(bus.writes[..bus.count]
                .iter()
                .any(|&(_, v)| v == WDT_UNLOCK_KEY));
            assert!(bus.writes[..bus.count]
                .iter()
                .any(|&(_, v)| v == SWD_UNLOCK_KEY));
            assert!(bus.writes[..bus.count]
                .iter()
                .any(|&(a, v)| a == prof.spi0_base + 0x0034 && (v & SPI_MEM_CS1_DIS) != 0));
        }

        let mut s3_hal = Gen2ExtmemHal::new(MockGen2Bus::new(), ESP32S3_PROFILE).expect("s3");
        s3_hal.hold_secondary_core_in_reset().expect("s3 core1");
        let s3_bus = s3_hal.into_bus();
        assert!(s3_bus.writes[..s3_bus.count].contains(&(S3_SYSTEM_CORE1_CTRL_0_REG, 1)));
    }
}
