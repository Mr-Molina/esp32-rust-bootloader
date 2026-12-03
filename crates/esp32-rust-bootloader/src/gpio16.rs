//! Early GPIO 16 (PSRAM CS#) pull-up and output drive initialization.
//!
//! Enforces Invariants 70, 71, and 72 by ensuring PSRAM chip select is held
//! deasserted (high) during early boot stages, preventing bus floating and
//! maintaining hardware compatibility with ESP32-WROVER modules.

/// IO MUX configuration register for GPIO 16 (`soc/io_mux_reg.h`).
pub const IO_MUX_GPIO16_REG: u32 = 0x3FF4_904C;

/// GPIO 16 pull-up configuration: FUN_PU + FUN_IE + DRV=2 + MCU_SEL=2 GPIO.
pub const GPIO16_PULLUP_CFG: u32 = 0x0000_2B00;

/// RTC CNTL hold force register (`soc/rtc_cntl_reg.h`).
pub const RTC_CNTL_HOLD_FORCE_REG: u32 = 0x3FF4_80C8;

/// RTC IO digital pad hold register (`soc/rtc_io_reg.h`).
pub const RTC_IO_DIG_PAD_HOLD_REG: u32 = 0x3FF4_8474;

/// GPIO output set register for GPIOs 0..31 (`soc/gpio_reg.h`).
pub const GPIO_OUT_W1TS_REG: u32 = 0x3FF4_4008;

/// GPIO function output select configuration register for GPIO 16
/// (`soc/gpio_reg.h`).
pub const GPIO_FUNC16_OUT_SEL_CFG_REG: u32 = 0x3FF4_4570;

/// GPIO output enable set register for GPIOs 0..31 (`soc/gpio_reg.h`).
pub const GPIO_ENABLE_W1TS_REG: u32 = 0x3FF4_4024;

/// GPIO 16 simple output signal selection constant (bypass GPIO matrix).
pub const GPIO16_SIMPLE_OUT_SIG: u32 = 0x0000_0100;

/// Static table of GPIO 16 invariant words preserved in `.rodata` for
/// verification.
#[used]
pub static GPIO16_INVARIANT_WORDS: [u32; 7] = [
    IO_MUX_GPIO16_REG,
    GPIO16_PULLUP_CFG,
    RTC_CNTL_HOLD_FORCE_REG,
    RTC_IO_DIG_PAD_HOLD_REG,
    GPIO_OUT_W1TS_REG,
    GPIO_FUNC16_OUT_SEL_CFG_REG,
    GPIO_ENABLE_W1TS_REG,
];

/// Returns a pointer to the static invariant words table.
#[must_use]
pub fn invariant_words_ptr() -> *const u32 {
    GPIO16_INVARIANT_WORDS.as_ptr()
}

/// Verified 4-byte-aligned ESP32 MMIO registers accessed during early GPIO 16
/// (PSRAM CS#) initialization.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gpio16Reg {
    /// IO MUX configuration register for GPIO 16 (`0x3FF4_904C`).
    IoMuxGpio16 = IO_MUX_GPIO16_REG,
    /// RTC CNTL hold force register (`0x3FF4_80C8`).
    RtcCntlHoldForce = RTC_CNTL_HOLD_FORCE_REG,
    /// RTC IO digital pad hold register (`0x3FF4_8474`).
    RtcIoDigPadHold = RTC_IO_DIG_PAD_HOLD_REG,
    /// GPIO output set register for GPIOs 0..31 (`0x3FF4_4008`).
    GpioOutW1ts = GPIO_OUT_W1TS_REG,
    /// GPIO function output select configuration register for GPIO 16 (`0x3FF4_4570`).
    GpioFunc16OutSelCfg = GPIO_FUNC16_OUT_SEL_CFG_REG,
    /// GPIO output enable set register for GPIOs 0..31 (`0x3FF4_4024`).
    GpioEnableW1ts = GPIO_ENABLE_W1TS_REG,
    /// eFuse block 0 read data register 3 (`0x3FF5_A00C`), holding the chip
    /// package version (read-only).
    EfuseBlk0Rdata3 = crate::clock_spi_psram::EFUSE_BLK0_RDATA3_REG,
}

impl Gpio16Reg {
    /// Returns the verified 4-byte-aligned physical MMIO address for this
    /// register.
    #[must_use]
    #[inline]
    pub const fn addr(self) -> u32 {
        self as u32
    }
}

const _: () = {
    const ALL_REGS: [Gpio16Reg; 7] = [
        Gpio16Reg::IoMuxGpio16,
        Gpio16Reg::RtcCntlHoldForce,
        Gpio16Reg::RtcIoDigPadHold,
        Gpio16Reg::GpioOutW1ts,
        Gpio16Reg::GpioFunc16OutSelCfg,
        Gpio16Reg::GpioEnableW1ts,
        Gpio16Reg::EfuseBlk0Rdata3,
    ];
    let mut i = 0;
    while i < ALL_REGS.len() {
        let addr = ALL_REGS[i].addr();
        assert!(addr != 0 && (addr & 0x3) == 0);
        i += 1;
    }
};

/// Abstract MMIO read/write access for verified GPIO 16 registers.
pub trait GpioMmio {
    /// Reads a 32-bit value from the specified GPIO 16 MMIO register.
    fn read_u32(&self, reg: Gpio16Reg) -> u32;

    /// Writes a 32-bit value to the specified GPIO 16 MMIO register.
    fn write_u32(&mut self, reg: Gpio16Reg, val: u32);
}

/// GPIO 16 digital pad hold bit in `RTC_IO_DIG_PAD_HOLD_REG`.
///
/// ESP-IDF `GPIO_HOLD_MASK` (esp32 `gpio_periph.c`): GPIO16 -> `BIT(9)`
/// (GPIO17 -> `BIT(10)`, GPIO23 -> `BIT(16)`). GPIO16 is not an RTC pad, so
/// it has no bit in `RTC_CNTL_HOLD_FORCE_REG`.
pub const GPIO16_DIG_PAD_HOLD_BIT: u32 = 1 << 9;

/// Returns `true` if GPIO 16 is the PSRAM CS# line for the given 4-bit chip
/// package version (see `clock_spi_psram::decode_efuse_pkg_ver`).
///
/// GPIO16 is PSRAM CS# only on D0WDQ6 (`0`), D0WD/D0WDQ5 (`1`) and
/// D0WDR2-V3 (`3`) packages (WROVER-class modules). On D2WD (`2`), PICO-D2
/// (`4`), PICO-D4 (`5`) and PICO-V3-02 (`6`) it is wired to the embedded
/// flash/PSRAM bus and must not be driven; unknown encodings are treated
/// conservatively as "not PSRAM CS#".
#[must_use]
pub const fn gpio16_is_psram_cs(pkg_ver: u32) -> bool {
    matches!(pkg_ver, 0 | 1 | 3)
}

/// Releases any deep-sleep digital pad hold on GPIO 16 (PSRAM CS#).
///
/// Clears only GPIO16's bit in `RTC_IO_DIG_PAD_HOLD_REG`; all other pads'
/// hold bits are preserved. `RTC_CNTL_HOLD_FORCE_REG` only covers RTC pads
/// and is intentionally left untouched.
pub fn release_psram_cs_hold<M: GpioMmio>(mmio: &mut M) {
    #[cfg(target_arch = "xtensa")]
    {
        // JUSTIFICATION: Volatile read forces retention of invariant words
        // table in .rodata for verify_invariants scanning under aggressive LTO.
        // SAFETY: Pointer is obtained from static array of length 7.
        let _ = unsafe { core::ptr::read_volatile(invariant_words_ptr()) };
    }
    let rtc_pad = mmio.read_u32(Gpio16Reg::RtcIoDigPadHold);
    mmio.write_u32(
        Gpio16Reg::RtcIoDigPadHold,
        rtc_pad & !GPIO16_DIG_PAD_HOLD_BIT,
    );
}

/// Drives GPIO 16 as PSRAM CS# with pull-up and high output level, without
/// checking the chip package. Callers must have established that GPIO16 is
/// PSRAM CS# (see [`gpio16_is_psram_cs`]).
fn drive_gpio16_psram_cs<M: GpioMmio>(mmio: &mut M) {
    use Gpio16Reg::IoMuxGpio16 as IO_MUX_GPIO16_REG;

    release_psram_cs_hold(mmio);
    mmio.write_u32(IO_MUX_GPIO16_REG, GPIO16_PULLUP_CFG);
    mmio.write_u32(Gpio16Reg::GpioFunc16OutSelCfg, GPIO16_SIMPLE_OUT_SIG);
    mmio.write_u32(Gpio16Reg::GpioOutW1ts, 1 << 16);
    mmio.write_u32(Gpio16Reg::GpioEnableW1ts, 1 << 16);
}

/// Initializes GPIO 16 as PSRAM CS# with pull-up and high output level, but
/// only if the eFuse package version says GPIO16 is PSRAM CS#.
///
/// Returns `true` if GPIO16 was driven, `false` if the package (e.g.
/// ESP32-PICO-D4 / D2WD, where GPIO16 belongs to the embedded flash bus) was
/// left untouched.
pub fn init_gpio16_psram_cs<M: GpioMmio>(mmio: &mut M) -> bool {
    let rdata3 = mmio.read_u32(Gpio16Reg::EfuseBlk0Rdata3);
    let pkg_ver = crate::clock_spi_psram::decode_efuse_pkg_ver(rdata3);
    if !gpio16_is_psram_cs(pkg_ver) {
        return false;
    }
    drive_gpio16_psram_cs(mmio);
    true
}

#[cfg(target_arch = "xtensa")]
/// Real hardware MMIO accessor for Xtensa target.
pub struct XtensaGpioMmio;

#[cfg(target_arch = "xtensa")]
impl GpioMmio for XtensaGpioMmio {
    #[inline]
    fn read_u32(&self, reg: Gpio16Reg) -> u32 {
        // JUSTIFICATION: Reading verified hardware MMIO registers on physical
        // Xtensa SoC during early GPIO 16 (PSRAM CS#) initialization.
        // SAFETY: `Gpio16Reg` is a closed `#[repr(u32)]` enum restricted to
        // compile-time-verified, non-null, 4-byte-aligned ESP32 MMIO registers.
        unsafe { core::ptr::read_volatile(reg.addr() as *const u32) }
    }

    #[inline]
    fn write_u32(&mut self, reg: Gpio16Reg, val: u32) {
        // JUSTIFICATION: Writing verified hardware MMIO registers on physical
        // Xtensa SoC during early GPIO 16 (PSRAM CS#) initialization.
        // SAFETY: `Gpio16Reg` is a closed `#[repr(u32)]` enum restricted to
        // compile-time-verified, non-null, 4-byte-aligned ESP32 MMIO registers.
        unsafe { core::ptr::write_volatile(reg.addr() as *mut u32, val) }
    }
}

#[cfg(target_arch = "xtensa")]
/// Initializes GPIO 16 on physical Xtensa hardware. Self-guarding: reads the
/// eFuse package version first and leaves GPIO16 untouched on packages where
/// it is not PSRAM CS# (see [`init_gpio16_psram_cs`]).
pub fn init_gpio16_xtensa() {
    let mut mmio = XtensaGpioMmio;
    let _ = init_gpio16_psram_cs(&mut mmio);
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::clock_spi_psram::EFUSE_BLK0_RDATA3_REG;

    /// Encodes a 4-bit package version into an `EFUSE_BLK0_RDATA3` word
    /// (`[11:9]` low 3 bits, bit 2 = ECO3 4th bit).
    const fn rdata3_for_pkg(pkg_ver: u32) -> u32 {
        ((pkg_ver & 0x7) << 9) | (((pkg_ver >> 3) & 0x1) << 2)
    }

    struct MockGpioMmio {
        rtc_pad_val: u32,
        rtc_cntl_val: u32,
        efuse_rdata3: u32,
        log: [(u32, u32); 8],
        log_len: usize,
    }

    impl MockGpioMmio {
        const fn new(rtc_pad_val: u32, rtc_cntl_val: u32) -> Self {
            Self {
                rtc_pad_val,
                rtc_cntl_val,
                efuse_rdata3: 0,
                log: [(0, 0); 8],
                log_len: 0,
            }
        }

        const fn with_pkg(pkg_ver: u32) -> Self {
            let mut m = Self::new(0xFFFF_FFFF, 0xFFFF_FFFF);
            m.efuse_rdata3 = rdata3_for_pkg(pkg_ver);
            m
        }
    }

    impl GpioMmio for MockGpioMmio {
        fn read_u32(&self, reg: Gpio16Reg) -> u32 {
            match reg {
                Gpio16Reg::RtcIoDigPadHold => self.rtc_pad_val,
                Gpio16Reg::RtcCntlHoldForce => self.rtc_cntl_val,
                Gpio16Reg::EfuseBlk0Rdata3 => self.efuse_rdata3,
                _ => 0,
            }
        }

        fn write_u32(&mut self, reg: Gpio16Reg, val: u32) {
            if self.log_len < self.log.len() {
                self.log[self.log_len] = (reg.addr(), val);
                self.log_len += 1;
            }
        }
    }

    #[test]
    fn test_gpio16_init_sequence() {
        let mut mock = MockGpioMmio::new(0xFFFF_FFFF, 0xFFFF_FFFF);
        assert!(init_gpio16_psram_cs(&mut mock));

        assert_eq!(mock.log_len, 5);
        assert_eq!(mock.log[0], (RTC_IO_DIG_PAD_HOLD_REG, !(1 << 9)));
        assert_eq!(mock.log[1], (IO_MUX_GPIO16_REG, 0x0000_2B00));
        assert_eq!(mock.log[2], (GPIO_FUNC16_OUT_SEL_CFG_REG, 0x0000_0100));
        assert_eq!(mock.log[3], (GPIO_OUT_W1TS_REG, 1 << 16));
        assert_eq!(mock.log[4], (GPIO_ENABLE_W1TS_REG, 1 << 16));
        // GPIO16 is not an RTC pad: RTC_CNTL_HOLD_FORCE must never be written.
        assert!(!mock.log[..mock.log_len]
            .iter()
            .any(|&(addr, _)| addr == RTC_CNTL_HOLD_FORCE_REG));

        assert_eq!(GPIO16_INVARIANT_WORDS[1], 0x2B00);
        assert!(!invariant_words_ptr().is_null());
    }

    #[test]
    fn test_gpio16_hold_release_clears_only_bit9() {
        // ESP-IDF GPIO_HOLD_MASK: GPIO16 -> BIT(9), GPIO17 -> BIT(10),
        // GPIO23 -> BIT(16).
        assert_eq!(GPIO16_DIG_PAD_HOLD_BIT, 1 << 9);

        let mut mock = MockGpioMmio::new(0xFFFF_FFFF, 0xFFFF_FFFF);
        release_psram_cs_hold(&mut mock);
        assert_eq!(mock.log_len, 1);
        let (addr, written) = mock.log[0];
        assert_eq!(addr, RTC_IO_DIG_PAD_HOLD_REG);
        // Exactly one bit (GPIO16's) cleared; every other hold bit preserved.
        assert_eq!(0xFFFF_FFFF ^ written, 1 << 9);
        assert_ne!(written & (1 << 10), 0, "GPIO17 hold must be preserved");
        assert_ne!(written & (1 << 16), 0, "GPIO23 hold must be preserved");

        // No hold bits set: release must not set any.
        let mut clear = MockGpioMmio::new(0, 0);
        release_psram_cs_hold(&mut clear);
        assert_eq!(clear.log_len, 1);
        assert_eq!(clear.log[0], (RTC_IO_DIG_PAD_HOLD_REG, 0));
    }

    #[test]
    fn test_gpio16_is_psram_cs_by_package() {
        // D0WDQ6 (0), D0WD/D0WDQ5 (1), D0WDR2-V3 (3): GPIO16 is PSRAM CS#.
        for pkg in [0, 1, 3] {
            assert!(gpio16_is_psram_cs(pkg), "pkg {pkg}");
        }
        // D2WD (2), PICO-D2 (4), PICO-D4 (5), PICO-V3-02 (6): embedded flash;
        // unknown/reserved encodings are treated conservatively as "not CS".
        for pkg in [2, 4, 5, 6, 7, 8, 9, 15, 16, u32::MAX] {
            assert!(!gpio16_is_psram_cs(pkg), "pkg {pkg}");
        }
    }

    #[test]
    fn test_gpio16_init_skips_embedded_flash_packages() {
        for pkg in [2, 4, 5, 6, 7, 8, 15] {
            let mut mock = MockGpioMmio::with_pkg(pkg);
            assert!(!init_gpio16_psram_cs(&mut mock), "pkg {pkg}");
            assert_eq!(mock.log_len, 0, "pkg {pkg} must not touch GPIO16");
        }
        for pkg in [0, 1, 3] {
            let mut mock = MockGpioMmio::with_pkg(pkg);
            assert!(init_gpio16_psram_cs(&mut mock), "pkg {pkg}");
            assert_eq!(mock.log_len, 5, "pkg {pkg}");
            assert_eq!(mock.log[4], (GPIO_ENABLE_W1TS_REG, 1 << 16));
        }
    }

    #[test]
    fn test_gpio16_reg_discriminants_are_verified_aligned_addrs() {
        let pairs = [
            (Gpio16Reg::IoMuxGpio16, IO_MUX_GPIO16_REG),
            (Gpio16Reg::RtcCntlHoldForce, RTC_CNTL_HOLD_FORCE_REG),
            (Gpio16Reg::RtcIoDigPadHold, RTC_IO_DIG_PAD_HOLD_REG),
            (Gpio16Reg::GpioOutW1ts, GPIO_OUT_W1TS_REG),
            (Gpio16Reg::GpioFunc16OutSelCfg, GPIO_FUNC16_OUT_SEL_CFG_REG),
            (Gpio16Reg::GpioEnableW1ts, GPIO_ENABLE_W1TS_REG),
            (Gpio16Reg::EfuseBlk0Rdata3, EFUSE_BLK0_RDATA3_REG),
        ];
        for (reg, expected) in pairs {
            assert_eq!(reg.addr(), expected);
            assert_eq!(reg.addr() & 0x3, 0);
        }
    }
}
