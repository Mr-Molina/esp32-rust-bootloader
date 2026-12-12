//! Watchdog, brownout detection, and Wi-Fi domain isolation for early boot.
//!
//! Enforces Invariants 70 and 72 by re-arming the RTC watchdog timer, disabling
//! timer group 0 watchdog, isolating the Wi-Fi/RF power domain, and enabling
//! hardware brownout reset.

/// RTC CNTL options0 register for software reset (`soc/rtc_cntl_reg.h`).
pub const RTC_CNTL_OPTIONS0_REG: u32 = 0x3FF4_8000;

/// RTC CNTL digital power control register (`soc/rtc_cntl_reg.h`).
pub const RTC_CNTL_DIG_PWC_REG: u32 = 0x3FF4_8084;

/// RTC CNTL digital isolation register (`soc/rtc_cntl_reg.h`).
pub const RTC_CNTL_DIG_ISO_REG: u32 = 0x3FF4_8088;

/// RTC CNTL watchdog configuration register 0 (`soc/rtc_cntl_reg.h`).
pub const RTC_CNTL_WDTCONFIG0_REG: u32 = 0x3FF4_808C;

/// RTC CNTL watchdog configuration register 1 (`soc/rtc_cntl_reg.h`).
pub const RTC_CNTL_WDTCONFIG1_REG: u32 = 0x3FF4_8090;

/// RTC CNTL watchdog feed register (`soc/rtc_cntl_reg.h`).
pub const RTC_CNTL_WDTFEED_REG: u32 = 0x3FF4_80A0;

/// RTC CNTL watchdog write-protection register (`soc/rtc_cntl_reg.h`).
pub const RTC_CNTL_WDTWPROTECT_REG: u32 = 0x3FF4_80A4;

/// RTC CNTL store0 retention register (`soc/rtc_cntl_reg.h`).
///
/// Documented as "Reserved" in ESP-IDF `esp32/rom/rtc.h`; no ESP-IDF
/// component reads or writes it on ESP32. Used here for boot breadcrumbs, see
/// [`BOOT_BREADCRUMB_REG`].
pub const RTC_CNTL_STORE0_REG: u32 = 0x3FF4_804C;

/// RTC CNTL store1 retention register: ROM/ESP-IDF `RTC_SLOW_CLK_CAL_REG`.
pub const RTC_CNTL_STORE1_REG: u32 = 0x3FF4_8050;

/// RTC CNTL store2 retention register: ESP-IDF `RTC_BOOT_TIME_LOW_REG`.
pub const RTC_CNTL_STORE2_REG: u32 = 0x3FF4_8054;

/// RTC CNTL store3 retention register: ESP-IDF `RTC_BOOT_TIME_HIGH_REG`.
pub const RTC_CNTL_STORE3_REG: u32 = 0x3FF4_8058;

/// RTC CNTL store4 retention register: ROM/ESP-IDF `RTC_XTAL_FREQ_REG`
/// (bit 0 also disables ROM logging).
pub const RTC_CNTL_STORE4_REG: u32 = 0x3FF4_80B0;

/// RTC CNTL store5 retention register: ESP-IDF `RTC_APB_FREQ_REG`.
pub const RTC_CNTL_STORE5_REG: u32 = 0x3FF4_80B4;

/// RTC CNTL store6 retention register: ROM/ESP-IDF `RTC_ENTRY_ADDR_REG`
/// (deep-sleep wake stub entry) and `RTC_RESET_CAUSE_REG`.
pub const RTC_CNTL_STORE6_REG: u32 = 0x3FF4_80B8;

/// RTC CNTL store7 retention register: ROM/ESP-IDF `RTC_MEMORY_CRC_REG`
/// (CRC of RTC fast memory checked by the ROM on deep-sleep wake). Must not be
/// written by the bootloader.
pub const RTC_CNTL_STORE7_REG: u32 = 0x3FF4_80BC;

/// Register receiving boot stage breadcrumbs from [`record_boot_stage`].
///
/// `RTC_CNTL_STORE0_REG` is the only RTC store register that neither the ESP32
/// mask ROM nor ESP-IDF assigns a meaning to (STORE1..7 hold slow-clock
/// calibration, boot time, XTAL/APB frequency, wake entry / reset cause, and
/// the RTC memory CRC). It survives CPU/system resets (including the RTC WDT
/// stage-0 system reset configured here) but not RTC or power-on resets.
///
/// Residual risk: Espressif marks STORE0 "Reserved", so a future ROM/IDF
/// revision or an application/ULP program may claim it; such users will see the
/// last breadcrumb value (`0xB007_000x`) and the bootloader overwrites theirs.
pub const BOOT_BREADCRUMB_REG: u32 = RTC_CNTL_STORE0_REG;

/// RTC CNTL brownout detector configuration register (`soc/rtc_cntl_reg.h`).
pub const RTC_CNTL_BROWN_OUT_REG: u32 = 0x3FF4_80D4;

/// Timer Group 0 watchdog configuration register 0 (`soc/timer_group_reg.h`).
pub const TIMG0_WDTCONFIG0_REG: u32 = 0x3FF5_F048;

/// Timer Group 0 watchdog write-protection register (`soc/timer_group_reg.h`).
pub const TIMG0_WDTWPROTECT_REG: u32 = 0x3FF5_F064;

/// Watchdog unlock write key (`0x50D8_3AA1`).
pub const RTC_WDT_WKEY: u32 = 0x50D8_3AA1;

/// Brownout configuration word enabling brownout reset, maximum threshold,
/// and RF power down.
pub const BROWN_OUT_BOOT_CFG: u32 =
    (1 << 30) | (7 << 27) | (1 << 26) | (0x3FF << 16) | (1 << 15) | (1 << 14);

/// `RTC_CNTL_WDT_FEED` bit in `RTC_CNTL_WDTFEED_REG`.
pub const RTC_CNTL_WDT_FEED: u32 = 1 << 31;

/// RTC WDT stage action: reset both CPU cores (`RTC_WDT_STG_SEL_RESET_CPU`).
pub const RTC_WDT_STG_SEL_RESET_CPU: u32 = 2;

/// RTC WDT stage action: reset the digital system, RTC domain retained
/// (`RTC_WDT_STG_SEL_RESET_SYSTEM`).
pub const RTC_WDT_STG_SEL_RESET_SYSTEM: u32 = 3;

/// RTC WDT stage action: reset the digital system and the RTC domain
/// (`RTC_WDT_STG_SEL_RESET_RTC`).
pub const RTC_WDT_STG_SEL_RESET_RTC: u32 = 4;

/// RTC WDT CPU/system reset pulse length encoding for 3.2 us
/// (ESP-IDF `WDT_RESET_SIG_LENGTH_3_2us`).
pub const RTC_WDT_RESET_LENGTH_3_2US: u32 = 7;

/// `RTC_CNTL_WDT_EN` bit of `RTC_CNTL_WDTCONFIG0_REG`.
const RTC_CNTL_WDT_EN: u32 = 1 << 31;
/// `RTC_CNTL_WDT_STG0` field shift (3 bits).
const RTC_CNTL_WDT_STG0_S: u32 = 28;
/// `RTC_CNTL_WDT_CPU_RESET_LENGTH` field shift (3 bits).
const RTC_CNTL_WDT_CPU_RESET_LENGTH_S: u32 = 14;
/// `RTC_CNTL_WDT_SYS_RESET_LENGTH` field shift (3 bits).
const RTC_CNTL_WDT_SYS_RESET_LENGTH_S: u32 = 11;
/// `RTC_CNTL_WDT_PROCPU_RESET_EN` bit.
const RTC_CNTL_WDT_PROCPU_RESET_EN: u32 = 1 << 9;
/// `RTC_CNTL_WDT_APPCPU_RESET_EN` bit.
const RTC_CNTL_WDT_APPCPU_RESET_EN: u32 = 1 << 8;
/// `RTC_CNTL_SW_SYS_RST` bit of `RTC_CNTL_OPTIONS0_REG`.
const RTC_CNTL_SW_SYS_RST: u32 = 1 << 31;

/// Bootloader RTC WDT timeout in milliseconds (ESP-IDF default
/// `CONFIG_BOOTLOADER_WDT_TIME_MS`).
pub const RTC_WDT_BOOT_TIMEOUT_MS: u32 = 9_000;

/// Nominal ESP32 RTC slow clock frequency (internal 150 kHz RC oscillator, the
/// reset-default `RTC_SLOW_FREQ_RTC` source; uncalibrated, so the effective
/// timeout varies with the oscillator tolerance).
pub const RTC_SLOW_CLK_RC_HZ: u32 = 150_000;

/// Converts a timeout in milliseconds into RTC WDT slow-clock ticks using
/// ceiling division (`ceil(ms * slow_clk_hz / 1000)`), ensuring positive
/// timeouts never silently truncate to 0 hardware ticks.
///
/// Returns `None` if `timeout_ms > 0` with `slow_clk_hz == 0`, or if the
/// result does not fit the 32-bit stage hold register.
#[inline]
#[must_use]
pub const fn rtc_wdt_timeout_ticks(timeout_ms: u32, slow_clk_hz: u32) -> Option<u32> {
    if timeout_ms > 0 && slow_clk_hz == 0 {
        return None;
    }
    let Some(product) = (timeout_ms as u64).checked_mul(slow_clk_hz as u64) else {
        return None;
    };
    let ticks = product.div_ceil(1000);
    if ticks > u32::MAX as u64 {
        None
    } else {
        Some(ticks as u32)
    }
}

/// RTC WDT stage-0 hold value: [`RTC_WDT_BOOT_TIMEOUT_MS`] at
/// [`RTC_SLOW_CLK_RC_HZ`] (1,350,000 ticks, ~9 s).
pub const RTC_WDT_BOOT_STG0_TICKS: u32 =
    match rtc_wdt_timeout_ticks(RTC_WDT_BOOT_TIMEOUT_MS, RTC_SLOW_CLK_RC_HZ) {
        Some(ticks) => ticks,
        None => panic!("RTC WDT boot timeout overflows the stage-0 hold register"),
    };

/// RTC watchdog `WDTCONFIG0` word: enabled, stage 0 action = system reset
/// ([`RTC_WDT_STG_SEL_RESET_SYSTEM`], which keeps the RTC domain and therefore
/// the boot breadcrumb), stages 1..3 off, CPU and system reset pulse lengths
/// 3.2 us, PRO/APP CPU reset enabled, flash-boot mode off. The timeout is set
/// separately via `WDTCONFIG1` = [`RTC_WDT_BOOT_STG0_TICKS`] (~9 s).
pub const RTC_WDT_BOOT_CFG0: u32 = RTC_CNTL_WDT_EN
    | (RTC_WDT_STG_SEL_RESET_SYSTEM << RTC_CNTL_WDT_STG0_S)
    | (RTC_WDT_RESET_LENGTH_3_2US << RTC_CNTL_WDT_CPU_RESET_LENGTH_S)
    | (RTC_WDT_RESET_LENGTH_3_2US << RTC_CNTL_WDT_SYS_RESET_LENGTH_S)
    | RTC_CNTL_WDT_PROCPU_RESET_EN
    | RTC_CNTL_WDT_APPCPU_RESET_EN;

/// Abstract MMIO read/write access for Watchdog and RTC registers.
pub trait WdtMmio {
    /// Reads a 32-bit value from the specified MMIO register address.
    fn read_u32(&self, addr: u32) -> u32;

    /// Writes a 32-bit value to the specified MMIO register address.
    fn write_u32(&mut self, addr: u32, val: u32);
}

/// Configures watchdogs, Wi-Fi domain isolation, and brownout detection for
/// early boot.
pub fn configure_watchdogs_and_isolation<M: WdtMmio>(mmio: &mut M) {
    // 1. Disable Timer Group 0 MWDT.
    mmio.write_u32(TIMG0_WDTWPROTECT_REG, RTC_WDT_WKEY);
    mmio.write_u32(TIMG0_WDTCONFIG0_REG, 0);
    mmio.write_u32(TIMG0_WDTWPROTECT_REG, 0);

    // 2. Arm RTC Watchdog for ~9 second timeout (system reset on expiry).
    // Disable first and feed before enabling so a stale counter or stage from
    // ROM flash-boot or a prior CPU-only reset cannot trigger an immediate
    // reset between WDTCONFIG0 and WDTFEED.
    mmio.write_u32(RTC_CNTL_WDTWPROTECT_REG, RTC_WDT_WKEY);
    mmio.write_u32(RTC_CNTL_WDTCONFIG0_REG, 0);
    mmio.write_u32(RTC_CNTL_WDTCONFIG1_REG, RTC_WDT_BOOT_STG0_TICKS);
    mmio.write_u32(RTC_CNTL_WDTFEED_REG, RTC_CNTL_WDT_FEED);
    mmio.write_u32(RTC_CNTL_WDTCONFIG0_REG, RTC_WDT_BOOT_CFG0);
    mmio.write_u32(RTC_CNTL_WDTFEED_REG, RTC_CNTL_WDT_FEED);
    mmio.write_u32(RTC_CNTL_WDTWPROTECT_REG, 0);

    // 3. Isolate and power down Wi-Fi/RF modem domain.
    let iso = mmio.read_u32(RTC_CNTL_DIG_ISO_REG);
    mmio.write_u32(RTC_CNTL_DIG_ISO_REG, (iso & !(1 << 29)) | (1 << 28));

    let pwc = mmio.read_u32(RTC_CNTL_DIG_PWC_REG);
    mmio.write_u32(RTC_CNTL_DIG_PWC_REG, (pwc & !(1 << 18)) | (1 << 17));

    // 4. Configure brownout detector.
    mmio.write_u32(RTC_CNTL_BROWN_OUT_REG, BROWN_OUT_BOOT_CFG);
}

/// Feeds (restarts) the RTC watchdog stage-0 timer.
///
/// Unlocks the RTC WDT write protection, writes `RTC_CNTL_WDT_FEED`, and
/// relocks. Call between candidate image verifications so each candidate gets
/// a full [`RTC_WDT_BOOT_TIMEOUT_MS`] budget.
pub fn rtc_wdt_feed<M: WdtMmio>(mmio: &mut M) {
    mmio.write_u32(RTC_CNTL_WDTWPROTECT_REG, RTC_WDT_WKEY);
    mmio.write_u32(RTC_CNTL_WDTFEED_REG, RTC_CNTL_WDT_FEED);
    mmio.write_u32(RTC_CNTL_WDTWPROTECT_REG, 0);
}

/// Records a boot stage breadcrumb into [`BOOT_BREADCRUMB_REG`]
/// (`RTC_CNTL_STORE0_REG`).
pub fn record_boot_stage<M: WdtMmio>(mmio: &mut M, stage: u32) {
    mmio.write_u32(BOOT_BREADCRUMB_REG, stage);
}

/// Emits an immediate software system reset write to `RTC_CNTL_OPTIONS0_REG`.
///
/// This function returns `()` solely to support unit-testable MMIO register
/// emission. On ESP32 hardware, `RTC_CNTL_SW_SYS_RST` must synchronize from the
/// 80 MHz APB bus into the ~150 kHz RTC slow-clock domain, so the CPU continues
/// executing instructions during the reset latency window. Hardware callers
/// **MUST** diverge immediately after calling this function, or prefer
/// [`sw_reset_and_halt`] to enforce halting automatically.
pub fn trigger_sw_reset<M: WdtMmio>(mmio: &mut M) {
    let opt = mmio.read_u32(RTC_CNTL_OPTIONS0_REG);
    mmio.write_u32(RTC_CNTL_OPTIONS0_REG, opt | RTC_CNTL_SW_SYS_RST);
}

/// Triggers an immediate software system reset via `RTC_CNTL_OPTIONS0_REG` and
/// halts the CPU until the reset latches in the RTC slow-clock domain.
///
/// Prefer this diverging helper over [`trigger_sw_reset`] on hardware so
/// execution cannot fall through fatal boot paths during APB-to-RTC
/// clock-domain synchronization.
pub fn sw_reset_and_halt<M: WdtMmio>(mmio: &mut M) -> ! {
    trigger_sw_reset(mmio);
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    loop {
        core::hint::spin_loop();
    }
}

#[cfg(target_arch = "xtensa")]
/// Real hardware MMIO accessor for Xtensa Wdt and RTC registers.
pub struct XtensaWdtMmio;

#[cfg(target_arch = "xtensa")]
impl WdtMmio for XtensaWdtMmio {
    #[inline]
    fn read_u32(&self, addr: u32) -> u32 {
        // JUSTIFICATION: Reading hardware MMIO registers on physical Xtensa SoC.
        // SAFETY: Address must be a valid 4-byte aligned ESP32 MMIO register.
        unsafe { core::ptr::read_volatile(addr as *const u32) }
    }

    #[inline]
    fn write_u32(&mut self, addr: u32, val: u32) {
        // JUSTIFICATION: Writing hardware MMIO registers on physical Xtensa SoC.
        // SAFETY: Address must be a valid 4-byte aligned ESP32 MMIO register.
        unsafe { core::ptr::write_volatile(addr as *mut u32, val) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ISO_UNRELATED_BITS: u32 = 0x8000_0055;
    const PWC_UNRELATED_BITS: u32 = 0x0010_00AA;
    const OPT_UNRELATED_BITS: u32 = 0x0000_005A;

    struct MockWdtMmio {
        iso_val: u32,
        pwc_val: u32,
        opt_val: u32,
        log: [(u32, u32); 16],
        log_len: usize,
    }

    impl MockWdtMmio {
        const fn new() -> Self {
            Self {
                iso_val: ISO_UNRELATED_BITS | (1 << 29), // WIFI_FORCE_NOISO initially set
                pwc_val: PWC_UNRELATED_BITS | (1 << 18), // WIFI_FORCE_PU initially set
                opt_val: OPT_UNRELATED_BITS,
                log: [(0, 0); 16],
                log_len: 0,
            }
        }
    }

    impl WdtMmio for MockWdtMmio {
        fn read_u32(&self, addr: u32) -> u32 {
            match addr {
                RTC_CNTL_DIG_ISO_REG => self.iso_val,
                RTC_CNTL_DIG_PWC_REG => self.pwc_val,
                RTC_CNTL_OPTIONS0_REG => self.opt_val,
                _ => 0,
            }
        }

        fn write_u32(&mut self, addr: u32, val: u32) {
            assert!(
                self.log_len < self.log.len(),
                "MockWdtMmio write log overflowed capacity ({})",
                self.log.len()
            );
            self.log[self.log_len] = (addr, val);
            self.log_len += 1;
        }
    }

    #[test]
    fn test_wdt_and_isolation_flow() {
        let mut mock = MockWdtMmio::new();
        configure_watchdogs_and_isolation(&mut mock);

        // Verify MWDT unlock, disable, lock.
        assert_eq!(mock.log[0], (TIMG0_WDTWPROTECT_REG, RTC_WDT_WKEY));
        assert_eq!(mock.log[1], (TIMG0_WDTCONFIG0_REG, 0));
        assert_eq!(mock.log[2], (TIMG0_WDTWPROTECT_REG, 0));

        // Verify RTC WDT arming sequence: unlock, disable, configure stage-0
        // timeout, feed stale counter/stage, enable, re-feed, and relock.
        assert_eq!(mock.log[3], (RTC_CNTL_WDTWPROTECT_REG, RTC_WDT_WKEY));
        assert_eq!(mock.log[4], (RTC_CNTL_WDTCONFIG0_REG, 0));
        assert_eq!(
            mock.log[5],
            (RTC_CNTL_WDTCONFIG1_REG, RTC_WDT_BOOT_STG0_TICKS)
        );
        assert_eq!(mock.log[6], (RTC_CNTL_WDTFEED_REG, RTC_CNTL_WDT_FEED));
        assert_eq!(mock.log[7], (RTC_CNTL_WDTCONFIG0_REG, RTC_WDT_BOOT_CFG0));
        assert_eq!(mock.log[8], (RTC_CNTL_WDTFEED_REG, RTC_CNTL_WDT_FEED));
        assert_eq!(mock.log[9], (RTC_CNTL_WDTWPROTECT_REG, 0));

        // Verify Wi-Fi isolation and power down preserve unrelated register bits.
        assert_eq!(
            mock.log[10],
            (RTC_CNTL_DIG_ISO_REG, ISO_UNRELATED_BITS | (1 << 28))
        );
        assert_eq!(
            mock.log[11],
            (RTC_CNTL_DIG_PWC_REG, PWC_UNRELATED_BITS | (1 << 17))
        );

        // Verify Brownout detector.
        assert_eq!(mock.log[12], (RTC_CNTL_BROWN_OUT_REG, BROWN_OUT_BOOT_CFG));
        assert_eq!(mock.log_len, 13);
    }

    #[test]
    fn test_rtc_wdt_disables_and_feeds_before_enabling() {
        /// Stateful mock modeling an RTC WDT left running by ROM flash-boot or
        /// a prior CPU-only reset with a stale counter >= stage-0 hold ticks.
        struct StaleRtcWdtMock {
            unlocked: bool,
            cfg0: u32,
            stg0_hold: u32,
            counter: u32,
            stage: u8,
            spurious_reset: bool,
        }

        impl WdtMmio for StaleRtcWdtMock {
            fn read_u32(&self, _addr: u32) -> u32 {
                0
            }

            fn write_u32(&mut self, addr: u32, val: u32) {
                match addr {
                    RTC_CNTL_WDTWPROTECT_REG => {
                        self.unlocked = val == RTC_WDT_WKEY;
                    }
                    RTC_CNTL_WDTCONFIG0_REG if self.unlocked => {
                        self.cfg0 = val;
                        let enabled = (val & RTC_CNTL_WDT_EN) != 0;
                        let stg0_action = (val >> RTC_CNTL_WDT_STG0_S) & 0x7;
                        if enabled
                            && stg0_action != 0
                            && (self.stage > 0 || self.counter >= self.stg0_hold)
                        {
                            self.spurious_reset = true;
                        }
                    }
                    RTC_CNTL_WDTCONFIG1_REG if self.unlocked => {
                        self.stg0_hold = val;
                        let enabled = (self.cfg0 & (RTC_CNTL_WDT_EN | (1 << 10))) != 0;
                        if enabled && (self.stage > 0 || self.counter >= self.stg0_hold) {
                            self.spurious_reset = true;
                        }
                    }
                    RTC_CNTL_WDTFEED_REG if self.unlocked && (val & RTC_CNTL_WDT_FEED) != 0 => {
                        self.counter = 0;
                        self.stage = 0;
                    }
                    _ => {}
                }
            }
        }

        let mut mock = StaleRtcWdtMock {
            unlocked: false,
            cfg0: RTC_CNTL_WDT_EN | (1 << 10),
            stg0_hold: RTC_WDT_BOOT_STG0_TICKS.saturating_mul(2),
            counter: RTC_WDT_BOOT_STG0_TICKS,
            stage: 1,
            spurious_reset: false,
        };

        configure_watchdogs_and_isolation(&mut mock);

        assert!(!mock.spurious_reset);
        assert!(!mock.unlocked);
        assert_eq!(mock.cfg0, RTC_WDT_BOOT_CFG0);
        assert_eq!(mock.stg0_hold, RTC_WDT_BOOT_STG0_TICKS);
        assert_eq!(mock.counter, 0);
        assert_eq!(mock.stage, 0);
    }

    #[test]
    fn test_boot_stage_and_sw_reset() {
        let mut mock = MockWdtMmio::new();
        record_boot_stage(&mut mock, 0x42);
        assert_eq!(mock.log_len, 1);
        assert_eq!(mock.log[0], (BOOT_BREADCRUMB_REG, 0x42));

        trigger_sw_reset(&mut mock);
        assert_eq!(mock.log_len, 2);
        assert_eq!(
            mock.log[1],
            (
                RTC_CNTL_OPTIONS0_REG,
                OPT_UNRELATED_BITS | RTC_CNTL_SW_SYS_RST
            )
        );

        // Verify the diverging hardware reset helper has the expected `!` signature.
        let _diverging_reset: fn(&mut MockWdtMmio) -> ! = sw_reset_and_halt::<MockWdtMmio>;
    }

    #[test]
    #[should_panic(expected = "MockWdtMmio write log overflowed capacity")]
    fn test_mock_wdt_mmio_panics_on_log_overflow() {
        let mut mock = MockWdtMmio::new();
        for i in 0..=mock.log.len() {
            mock.write_u32(BOOT_BREADCRUMB_REG, i as u32);
        }
    }

    #[test]
    fn test_rtc_wdt_timeout_ticks_computation() {
        // 9000 ms at the 150 kHz RC slow clock = 1,350,000 ticks (~9 s).
        assert_eq!(rtc_wdt_timeout_ticks(9_000, 150_000), Some(1_350_000));
        assert_eq!(rtc_wdt_timeout_ticks(1_000, 32_768), Some(32_768));
        assert_eq!(rtc_wdt_timeout_ticks(0, 150_000), Some(0));
        assert_eq!(rtc_wdt_timeout_ticks(0, 0), Some(0));
        // Small positive timeouts round up via ceiling division instead of
        // silently collapsing to 0 hardware ticks.
        assert_eq!(rtc_wdt_timeout_ticks(1, 500), Some(1));
        assert_eq!(rtc_wdt_timeout_ticks(1, 1), Some(1));
        assert_eq!(rtc_wdt_timeout_ticks(1, 999), Some(1));
        assert_eq!(rtc_wdt_timeout_ticks(1, 1_000), Some(1));
        assert_eq!(rtc_wdt_timeout_ticks(1, 1_001), Some(2));
        assert_eq!(rtc_wdt_timeout_ticks(1, 32_768), Some(33));
        // Positive timeouts with a zero-frequency clock cannot yield a delay.
        assert_eq!(rtc_wdt_timeout_ticks(1, 0), None);
        assert_eq!(rtc_wdt_timeout_ticks(9_000, 0), None);
        // Results that do not fit the 32-bit stage-0 hold register are rejected.
        assert_eq!(rtc_wdt_timeout_ticks(u32::MAX, 1_000), Some(u32::MAX));
        assert_eq!(rtc_wdt_timeout_ticks(u32::MAX, 1_001), None);
        assert_eq!(rtc_wdt_timeout_ticks(u32::MAX, u32::MAX), None);
        assert_eq!(RTC_WDT_BOOT_TIMEOUT_MS, 9_000);
        assert_eq!(RTC_SLOW_CLK_RC_HZ, 150_000);
        assert_eq!(RTC_WDT_BOOT_STG0_TICKS, 1_350_000);
        // The previous 0x0010_0000 hold value only gave ~7 s at 150 kHz.
        assert_ne!(RTC_WDT_BOOT_STG0_TICKS, 0x0010_0000);
    }

    #[test]
    fn test_rtc_wdt_config0_bit_layout() {
        assert_eq!(RTC_WDT_STG_SEL_RESET_CPU, 2);
        assert_eq!(RTC_WDT_STG_SEL_RESET_SYSTEM, 3);
        assert_eq!(RTC_WDT_STG_SEL_RESET_RTC, 4);
        assert_eq!(RTC_WDT_RESET_LENGTH_3_2US, 7);

        let cfg = RTC_WDT_BOOT_CFG0;
        // WDT_EN (bit 31).
        assert_eq!(cfg >> 31, 1);
        // STG0 action (bits 28..=30) = system reset.
        assert_eq!((cfg >> 28) & 0x7, RTC_WDT_STG_SEL_RESET_SYSTEM);
        // STG1..STG3 (bits 19..=27) disabled.
        assert_eq!((cfg >> 19) & 0x1FF, 0);
        // Edge/level interrupts (bits 17, 18) disabled.
        assert_eq!((cfg >> 17) & 0x3, 0);
        // CPU reset length (bits 14..=16) = 3.2 us.
        assert_eq!((cfg >> 14) & 0x7, RTC_WDT_RESET_LENGTH_3_2US);
        // System reset length (bits 11..=13) = 3.2 us.
        assert_eq!((cfg >> 11) & 0x7, RTC_WDT_RESET_LENGTH_3_2US);
        // Flash-boot mode (bit 10) off; PRO/APP CPU reset enable (bits 9, 8) on.
        assert_eq!((cfg >> 10) & 0x1, 0);
        assert_eq!((cfg >> 9) & 0x1, 1);
        assert_eq!((cfg >> 8) & 0x1, 1);
        // Pause-in-sleep and reserved low bits clear.
        assert_eq!(cfg & 0xFF, 0);
        assert_eq!(cfg, 0xB001_FB00);
    }

    #[test]
    fn test_rtc_wdt_feed_sequence() {
        let mut mock = MockWdtMmio::new();
        rtc_wdt_feed(&mut mock);
        assert_eq!(mock.log_len, 3);
        assert_eq!(mock.log[0], (RTC_CNTL_WDTWPROTECT_REG, RTC_WDT_WKEY));
        assert_eq!(mock.log[1], (RTC_CNTL_WDTFEED_REG, RTC_CNTL_WDT_FEED));
        assert_eq!(mock.log[2], (RTC_CNTL_WDTWPROTECT_REG, 0));
    }

    #[test]
    fn test_breadcrumb_register_avoids_rom_and_idf_store_regs() {
        assert_eq!(RTC_CNTL_STORE0_REG, 0x3FF4_804C);
        assert_eq!(BOOT_BREADCRUMB_REG, RTC_CNTL_STORE0_REG);
        // STORE1..STORE7 carry ROM/ESP-IDF state (slow clock cal, boot time,
        // XTAL/APB freq, wake entry / reset cause, RTC memory CRC).
        for reserved in [
            RTC_CNTL_STORE1_REG,
            RTC_CNTL_STORE2_REG,
            RTC_CNTL_STORE3_REG,
            RTC_CNTL_STORE4_REG,
            RTC_CNTL_STORE5_REG,
            RTC_CNTL_STORE6_REG,
            RTC_CNTL_STORE7_REG,
        ] {
            assert_ne!(BOOT_BREADCRUMB_REG, reserved);
        }
    }
}
