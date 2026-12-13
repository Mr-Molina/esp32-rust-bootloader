//! Generation 1 hardware HAL backend (`ESP32`: `DPORT`, `RTC_CNTL`, `GPIO16`).

use crate::soc::{ensure, SocProfile, ESP32_PROFILE};

/// `RTC_CNTL_WDTWPROTECT_REG` unlock key.
pub const WDT_UNLOCK_KEY: u32 = 0x50D8_3AA1;

/// `DPORT_APPCPU_CTRL_A_REG` (`ESP32`).
pub const DPORT_APPCPU_CTRL_A_REG: u32 = 0x3FF0_002C;
/// `DPORT_APPCPU_CTRL_B_REG` (`ESP32`).
pub const DPORT_APPCPU_CTRL_B_REG: u32 = 0x3FF0_0030;
/// `DPORT_PRO_CACHE_CTRL_REG` (`ESP32`).
pub const DPORT_PRO_CACHE_CTRL_REG: u32 = 0x3FF0_0040;
/// `DPORT_APP_CACHE_CTRL_REG` (`ESP32`).
pub const DPORT_APP_CACHE_CTRL_REG: u32 = 0x3FF0_0058;
/// `DPORT_PRO_MMU_TABLE_BASE` (`ESP32`).
pub const DPORT_PRO_MMU_TABLE_BASE: u32 = 0x3FF1_0000;
/// `DPORT_APP_MMU_TABLE_BASE` (`ESP32`).
pub const DPORT_APP_MMU_TABLE_BASE: u32 = 0x3FF1_2000;
/// `RTC_CNTL_WDTCONFIG0_REG` (`ESP32`).
pub const RTC_CNTL_WDTCONFIG0_REG: u32 = 0x3FF4_808C;
/// `RTC_CNTL_WDTWPROTECT_REG` (`ESP32`).
pub const RTC_CNTL_WDTWPROTECT_REG: u32 = 0x3FF4_80A4;
/// `RTC_CNTL_STORE0_REG` (`ESP32`).
pub const RTC_CNTL_STORE0_REG: u32 = 0x3FF4_804C;
/// `GPIO_OUT_W1TS_REG` (`ESP32`).
pub const GPIO_OUT_W1TS_REG: u32 = 0x3FF4_4008;
/// `GPIO_ENABLE_W1TS_REG` (`ESP32`).
pub const GPIO_ENABLE_W1TS_REG: u32 = 0x3FF4_4024;

/// Abstract 32-bit MMIO bus for `Gen1Esp32Hal` testing and bare-metal access.
pub trait Gen1MmioBus {
    /// Reads a 32-bit MMIO register at `addr`.
    fn read_u32(&self, addr: u32) -> u32;
    /// Writes `val` to a 32-bit MMIO register at `addr`.
    fn write_u32(&mut self, addr: u32, val: u32);
}

/// Generation 1 (`ESP32`) hardware driver parameterized over [`Gen1MmioBus`].
pub struct Gen1Esp32Hal<B: Gen1MmioBus> {
    bus: B,
    profile: SocProfile,
}

impl<B: Gen1MmioBus> Gen1Esp32Hal<B> {
    /// Creates a new `Gen1Esp32Hal` driver for `profile`.
    ///
    /// # Errors
    /// Returns an error if `profile` is not dual-core ESP32.
    pub fn new(bus: B, profile: SocProfile) -> Result<Self, &'static str> {
        ensure(profile.is_dual_core, "gen1 requires dual-core ESP32")?;
        ensure(profile.uart0_base != 0, "invalid uart0_base")?;
        Ok(Self { bus, profile })
    }

    /// Consumes the driver and returns the underlying MMIO bus.
    #[must_use]
    pub fn into_bus(self) -> B {
        self.bus
    }

    /// Holds `APP_CPU` in reset and gates its clock.
    ///
    /// # Errors
    /// Returns an error if the profile is not dual-core.
    pub fn hold_secondary_core_in_reset(&mut self) -> Result<(), &'static str> {
        ensure(self.profile.is_dual_core, "expected dual-core profile")?;
        ensure(self.profile.sys_clk_base != 0, "invalid sys_clk_base")?;
        self.bus.write_u32(DPORT_APPCPU_CTRL_A_REG, 1);
        self.bus.write_u32(DPORT_APPCPU_CTRL_B_REG, 0);
        Ok(())
    }

    /// Unlocks and disables `RTC_WDT`.
    ///
    /// # Errors
    /// Returns an error if `rtc_cntl_base` is invalid.
    pub fn disable_watchdogs(&mut self) -> Result<(), &'static str> {
        ensure(self.profile.rtc_cntl_base != 0, "invalid rtc_cntl_base")?;
        ensure(WDT_UNLOCK_KEY != 0, "invalid wdt key")?;
        self.bus.write_u32(RTC_CNTL_WDTWPROTECT_REG, WDT_UNLOCK_KEY);
        self.bus.write_u32(RTC_CNTL_WDTCONFIG0_REG, 0);
        self.bus.write_u32(RTC_CNTL_WDTWPROTECT_REG, 0);
        Ok(())
    }

    /// Parks `GPIO16` high for WROVER PSRAM CS# isolation.
    ///
    /// # Errors
    /// Returns an error if `gpio_base` is invalid.
    pub fn isolate_psram_cs(&mut self) -> Result<(), &'static str> {
        ensure(self.profile.gpio_base != 0, "invalid gpio_base")?;
        ensure(self.profile.io_mux_base != 0, "invalid io_mux_base")?;
        self.bus.write_u32(GPIO_OUT_W1TS_REG, 1 << 16);
        self.bus.write_u32(GPIO_ENABLE_W1TS_REG, 1 << 16);
        Ok(())
    }

    /// Maps `pages` MMU entries symmetrically on `PRO_CPU` and `APP_CPU`.
    ///
    /// # Errors
    /// Returns an error if `pages` is zero or exceeds `256`.
    pub fn map_cache_window(
        &mut self,
        vaddr: u32,
        paddr: u32,
        pages: u32,
    ) -> Result<(), &'static str> {
        const MAX_MMU_PAGES: u32 = 256;
        ensure(
            pages > 0 && pages <= MAX_MMU_PAGES,
            "invalid mmu page count",
        )?;
        ensure(
            vaddr.is_multiple_of(self.profile.mmu_page_size)
                && paddr.is_multiple_of(self.profile.mmu_page_size),
            "unaligned mmu address",
        )?;
        let base_slot = (vaddr / self.profile.mmu_page_size) & 0xFF;
        let phys_page = paddr / self.profile.mmu_page_size;
        for idx in 0..MAX_MMU_PAGES {
            if idx >= pages {
                break;
            }
            let slot_off = (base_slot + idx) * 4;
            let entry = phys_page + idx;
            self.bus
                .write_u32(DPORT_PRO_MMU_TABLE_BASE + slot_off, entry);
            self.bus
                .write_u32(DPORT_APP_MMU_TABLE_BASE + slot_off, entry);
        }
        Ok(())
    }

    /// Writes a forensic breadcrumb to `RTC_CNTL_STORE0_REG`.
    ///
    /// # Errors
    /// Returns an error if `rtc_cntl_base` is invalid.
    pub fn write_breadcrumb(&mut self, code: u32) -> Result<(), &'static str> {
        ensure(self.profile.rtc_cntl_base != 0, "invalid rtc_cntl_base")?;
        ensure(code != 0, "breadcrumb code must be non-zero")?;
        self.bus.write_u32(RTC_CNTL_STORE0_REG, code);
        Ok(())
    }
}

/// Validates that [`ESP32_PROFILE`] matches Generation 1 invariants.
///
/// # Errors
/// Returns an error if `ESP32_PROFILE` fails validation.
pub fn validate_gen1_profile() -> Result<(), &'static str> {
    ensure(ESP32_PROFILE.is_dual_core, "esp32 must be dual core")?;
    ensure(
        ESP32_PROFILE.chip_id == 0x0000,
        "esp32 chip_id must be 0x0000",
    )?;
    Ok(())
}

// DEVIATION R8-8: Bare-metal Gen1 target aliases require xtensa/riscv32 cfg
// gating. Approved by Jose Molina on 2026-12-13.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
pub type Gen1WdtMmio = crate::wdt::XtensaWdtMmio;
// DEVIATION R8-8: Bare-metal Gen1 target aliases require xtensa/riscv32 cfg
// gating. Approved by Jose Molina on 2026-12-13.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
pub type Gen1ClockMmio = crate::clock_spi_psram::XtensaClockMmio;
// DEVIATION R8-8: Bare-metal Gen1 target aliases require xtensa/riscv32 cfg
// gating. Approved by Jose Molina on 2026-12-13.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
pub type Gen1GpioMmio = crate::gpio16::XtensaGpioMmio;
// DEVIATION R8-8: Bare-metal Gen1 target aliases require xtensa/riscv32 cfg
// gating. Approved by Jose Molina on 2026-12-13.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
pub type Gen1RamSink = crate::mmu_jump::XtensaRamSink;
// DEVIATION R8-8: Bare-metal Gen1 target aliases require xtensa/riscv32 cfg
// gating. Approved by Jose Molina on 2026-12-13.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
pub type Gen1CacheMask = crate::mmu_jump::XtensaDportMask;

#[cfg(test)]
mod tests {
    use super::*;

    struct MockGen1Bus {
        writes: [(u32, u32); 32],
        count: usize,
    }

    impl MockGen1Bus {
        fn new() -> Self {
            Self {
                writes: [(0, 0); 32],
                count: 0,
            }
        }
    }

    impl Gen1MmioBus for MockGen1Bus {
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
    fn gen1_hal_holds_app_cpu_unlocks_wdt_and_maps_both_cores() {
        let mut hal = Gen1Esp32Hal::new(MockGen1Bus::new(), ESP32_PROFILE).expect("gen1 init");
        hal.hold_secondary_core_in_reset().expect("hold app cpu");
        hal.disable_watchdogs().expect("disable wdt");
        hal.isolate_psram_cs().expect("gpio16");
        hal.map_cache_window(0x3F40_0000, 0x0001_0000, 1)
            .expect("map mmu");
        let bus = hal.into_bus();
        assert!(bus.writes[..bus.count].contains(&(DPORT_APPCPU_CTRL_A_REG, 1)));
        assert!(bus.writes[..bus.count].contains(&(RTC_CNTL_WDTWPROTECT_REG, WDT_UNLOCK_KEY)));
        assert!(bus.writes[..bus.count].contains(&(GPIO_OUT_W1TS_REG, 1 << 16)));
        assert!(bus.writes[..bus.count]
            .iter()
            .any(|&(a, _)| a == DPORT_PRO_MMU_TABLE_BASE + 0x40 * 4));
        assert!(bus.writes[..bus.count]
            .iter()
            .any(|&(a, _)| a == DPORT_APP_MMU_TABLE_BASE + 0x40 * 4));
    }
}
