//! Pure-Rust 2nd-stage bootloader orchestration for ESP32-WROVER.
//!
//! Coordinates early GPIO 16 PSRAM CS# pull-up, watchdog/isolation setup,
//! system tick configuration, partition table validation, OTADATA slot
//! selection and rollback, image verification, RAM loading, MMU mapping, and
//! final Xtensa entry handoff.
//!
//! # Boot breadcrumbs
//!
//! Progress and failures are recorded in [`BOOT_BREADCRUMB_REG`]
//! (`RTC_CNTL_STORE0`), which survives the software/watchdog reset, so the
//! last value written tells where the previous boot attempt stopped.
//!
//! Encoding (`u32`):
//!
//! | Bits    | Meaning                                                         |
//! |---------|-----------------------------------------------------------------|
//! | `31:16` | Tag `0xB007` ([`BOOT_BREADCRUMB_TAG`])                          |
//! | `15`    | `1` = failure code, `0` = progress ([`BOOT_BREADCRUMB_FAILURE`]) |
//! | `14`    | Non-fatal: an otadata erase/write failed ([`BOOT_FLAG_OTADATA_WRITE_ERROR`]) |
//! | `13`    | Reserved, `0`                                                   |
//! | `12:8`  | Candidate index for per-candidate failures ([`BOOT_CANDIDATE_INDEX_MASK`]) |
//! | `7:0`   | Code                                                            |
//!
//! | Value         | Constant                         | Meaning                                  |
//! |---------------|----------------------------------|------------------------------------------|
//! | `0xB007_0001` | [`BOOT_STAGE_EARLY_HW`]          | GPIO16, watchdogs, isolation configured  |
//! | `0xB007_0002` | [`BOOT_STAGE_PARTITION_OK`]      | Partition table parsed                   |
//! | `0xB007_0003` | [`BOOT_STAGE_OTADATA_OK`]        | otadata evaluated, candidates ready      |
//! | `0xB007_0004` | [`BOOT_STAGE_IMAGE_LOADED`]      | Image verified, loaded and mapped        |
//! | `0xB007_0005` | [`BOOT_STAGE_JUMP_ENTRY`]        | About to jump to the application         |
//! | `0xB007_8001` | [`BOOT_FAIL_HW_INIT`]            | ROM handle/flash attach init failed      |
//! | `0xB007_8002` | [`BOOT_FAIL_PARTITION_TABLE`]    | Partition table read/validation failed   |
//! | `0xB007_8003` | [`BOOT_FAIL_OTADATA`]            | otadata read failed / no candidate       |
//! | `0xB007_8n04` | [`BOOT_FAIL_VERIFY`]             | Candidate `n` failed image verification  |
//! | `0xB007_8n05` | [`BOOT_FAIL_LOAD_MAP`]           | Candidate `n` failed RAM load / MMU map  |
//! | `0xB007_8006` | [`BOOT_FAIL_NO_BOOTABLE_IMAGE`]  | Every candidate failed                   |
//! | `0xB007_8007` | [`BOOT_FAIL_PANIC`]              | Bootloader panic handler invoked         |
//!
//! `n` is the candidate's position in [`crate::otadata::OtaSelection::candidates`] placed in
//! bits `12:8` (see [`candidate_breadcrumb`]). Per-candidate codes are
//! overwritten by the next candidate's progress or by
//! [`BOOT_FAIL_NO_BOOTABLE_IMAGE`]; they remain visible when the RTC watchdog
//! fires while a later candidate is being processed. Bit 14 is OR'd into
//! every breadcrumb recorded after it is first detected, e.g.
//! `0xB007_4004` = image loaded but otadata could not be updated.

use crate::clock_spi_psram::configure_ticks_apb;
use crate::clock_spi_psram::ClockMmio;
#[cfg(target_arch = "xtensa")]
use crate::clock_spi_psram::{attach_flash_4mb_dio, configure_bbpll_240m_apb_80m, XtensaClockMmio};
use crate::gpio16::init_gpio16_psram_cs;
use crate::gpio16::GpioMmio;
#[cfg(target_arch = "xtensa")]
use crate::gpio16::{init_gpio16_xtensa, XtensaGpioMmio};
use crate::image_verify::verify_app_image;
use crate::mmu_jump::load_ram_and_map_mmu;
use crate::mmu_jump::BootJumpError;
use crate::mmu_jump::CacheMaskControl;
use crate::mmu_jump::RamSink;
#[cfg(target_arch = "xtensa")]
use crate::mmu_jump::{jump_to_entry, XtensaDportMask, XtensaRamSink};
use crate::otadata::commit_pending_verify;
use crate::otadata::select_otadata;
use crate::otadata::OtaSelectError;
use crate::partitions::parse_partition_table;
use crate::partitions::PartitionError;
use crate::rom_boundary::CacheControl;
use crate::rom_boundary::FlashIo;
#[cfg(target_arch = "xtensa")]
use crate::rom_boundary::{RomCache, RomFlash};
use crate::wdt::configure_watchdogs_and_isolation;
use crate::wdt::record_boot_stage;
use crate::wdt::rtc_wdt_feed;
use crate::wdt::trigger_sw_reset;
use crate::wdt::WdtMmio;
use crate::wdt::WdtReg;
#[cfg(target_arch = "xtensa")]
use crate::wdt::{configure_brownout_and_isolation, hold_app_cpu_in_reset, XtensaWdtMmio};

/// Breadcrumb recorded in `BOOT_BREADCRUMB_REG` (`RTC_CNTL_STORE0`) after early hardware setup.
pub const BOOT_STAGE_EARLY_HW: u32 = 0xB007_0001;

/// Breadcrumb recorded after partition table parsing succeeds.
pub const BOOT_STAGE_PARTITION_OK: u32 = 0xB007_0002;

/// Breadcrumb recorded after OTADATA candidate selection succeeds.
pub const BOOT_STAGE_OTADATA_OK: u32 = 0xB007_0003;

/// Breadcrumb recorded after RAM loading and MMU mapping succeed.
pub const BOOT_STAGE_IMAGE_LOADED: u32 = 0xB007_0004;

/// Breadcrumb recorded immediately prior to jumping to application entry.
pub const BOOT_STAGE_JUMP_ENTRY: u32 = 0xB007_0005;

/// Tag in bits `31:16` of every boot breadcrumb.
pub const BOOT_BREADCRUMB_TAG: u32 = 0xB007_0000;

/// Bit 15: set on failure breadcrumbs, clear on progress breadcrumbs.
pub const BOOT_BREADCRUMB_FAILURE: u32 = 1 << 15;

/// Bit 14: an otadata erase/write failed during this boot's state
/// transitions (`OtaSelection::write_error` was set or deferred
/// `New -> PendingVerify` commit failed). OR'd into every later breadcrumb;
/// also set on [`BOOT_FAIL_OTADATA`] when the selection failed because such a
/// write failed and no bootable candidate remained.
pub const BOOT_FLAG_OTADATA_WRITE_ERROR: u32 = 1 << 14;

/// Bit position of the candidate index field in per-candidate failures.
pub const BOOT_CANDIDATE_INDEX_SHIFT: u32 = 8;

/// Bits `12:8`: candidate index field in per-candidate failures.
pub const BOOT_CANDIDATE_INDEX_MASK: u32 = 0x1F << BOOT_CANDIDATE_INDEX_SHIFT;

/// Failure: ROM handle acquisition or flash attach failed before
/// [`prepare_boot_image`] ran.
pub const BOOT_FAIL_HW_INIT: u32 = BOOT_BREADCRUMB_TAG | BOOT_BREADCRUMB_FAILURE | 0x01;

/// Failure: partition table read, magic or MD5 validation failed.
pub const BOOT_FAIL_PARTITION_TABLE: u32 = BOOT_BREADCRUMB_TAG | BOOT_BREADCRUMB_FAILURE | 0x02;

/// Failure: otadata could not be read or yielded no boot candidate.
pub const BOOT_FAIL_OTADATA: u32 = BOOT_BREADCRUMB_TAG | BOOT_BREADCRUMB_FAILURE | 0x03;

/// Per-candidate failure: image verification failed (index in bits `12:8`).
pub const BOOT_FAIL_VERIFY: u32 = BOOT_BREADCRUMB_TAG | BOOT_BREADCRUMB_FAILURE | 0x04;

/// Per-candidate failure: RAM load or MMU mapping failed (index in bits
/// `12:8`).
pub const BOOT_FAIL_LOAD_MAP: u32 = BOOT_BREADCRUMB_TAG | BOOT_BREADCRUMB_FAILURE | 0x05;

/// Failure: every boot candidate failed verification or loading.
pub const BOOT_FAIL_NO_BOOTABLE_IMAGE: u32 = BOOT_BREADCRUMB_TAG | BOOT_BREADCRUMB_FAILURE | 0x06;

/// Failure: bootloader panic handler was invoked before reset.
pub const BOOT_FAIL_PANIC: u32 = BOOT_BREADCRUMB_TAG | BOOT_BREADCRUMB_FAILURE | 0x07;

/// Returns `code` with the candidate `index` placed in bits `12:8`.
///
/// Indices above `31` (never produced: at most
/// [`crate::otadata::MAX_BOOT_CANDIDATES`] candidates) saturate to `31`.
#[must_use]
pub const fn candidate_breadcrumb(code: u32, index: usize) -> u32 {
    let max = BOOT_CANDIDATE_INDEX_MASK >> BOOT_CANDIDATE_INDEX_SHIFT;
    let idx = if index > max as usize {
        max
    } else {
        index as u32
    };
    (code & !BOOT_CANDIDATE_INDEX_MASK) | (idx << BOOT_CANDIDATE_INDEX_SHIFT)
}

/// Records [`BOOT_STAGE_JUMP_ENTRY`], preserving the
/// [`BOOT_FLAG_OTADATA_WRITE_ERROR`] flag from the breadcrumb currently in
/// [`crate::wdt::BOOT_BREADCRUMB_REG`] only when the register holds a valid
/// non-failure breadcrumb tagged with [`BOOT_BREADCRUMB_TAG`].
pub fn record_jump_entry_breadcrumb<W: WdtMmio>(wdt: &mut W) {
    let prev = wdt.read_u32(WdtReg::RtcCntlStore0);
    let flags =
        if (prev & 0xFFFF_0000) == BOOT_BREADCRUMB_TAG && (prev & BOOT_BREADCRUMB_FAILURE) == 0 {
            prev & BOOT_FLAG_OTADATA_WRITE_ERROR
        } else {
            0
        };
    record_boot_stage(wdt, BOOT_STAGE_JUMP_ENTRY | flags);
}

/// Total backoff delay in microseconds before triggering a fatal software
/// reset (`500 ms`), throttling persistent boot-failure reset storms.
pub const FATAL_RESET_BACKOFF_US: u32 = 500_000;

/// Per-step delay quantum in microseconds used by [`fatal_reset_with_backoff`].
const FATAL_RESET_BACKOFF_STEP_US: u32 = 50_000;

/// Bounded number of delay steps comprising [`FATAL_RESET_BACKOFF_US`].
const FATAL_RESET_BACKOFF_STEPS: u32 = FATAL_RESET_BACKOFF_US / FATAL_RESET_BACKOFF_STEP_US;

const _: () =
    assert!(FATAL_RESET_BACKOFF_STEPS * FATAL_RESET_BACKOFF_STEP_US == FATAL_RESET_BACKOFF_US);

/// Waits for [`FATAL_RESET_BACKOFF_US`] using the caller-provided microsecond
/// delay function and then triggers a software reset via [`trigger_sw_reset`].
///
/// Accepting a delay callback keeps fatal-error throttling independent of the
/// `RomCache` singleton and testable on host targets.
pub fn fatal_reset_with_backoff<W, D>(wdt: &mut W, mut delay_us: D)
where
    W: WdtMmio,
    D: FnMut(u32),
{
    for _ in 0..FATAL_RESET_BACKOFF_STEPS {
        delay_us(FATAL_RESET_BACKOFF_STEP_US);
    }
    trigger_sw_reset(wdt);
}

/// Errors returned during 2nd-stage bootloader preparation.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootError {
    /// Partition table read, magic check, or MD5 verification failed.
    Partition(PartitionError),
    /// OTADATA evaluation or fallback selection failed.
    OtaSelect(OtaSelectError),
    /// No candidate partition passed image verification and MMU mapping.
    NoBootableImage,
    /// Flash contents changed between verification and RAM load (TOCTOU
    /// integrity fault); requires immediate reset instead of in-place fallback.
    IntegrityFault,
    /// Early clock or flash attach hardware initialization failed.
    HardwareInit,
}

impl From<PartitionError> for BootError {
    #[inline]
    fn from(err: PartitionError) -> Self {
        Self::Partition(err)
    }
}

impl From<OtaSelectError> for BootError {
    #[inline]
    fn from(err: OtaSelectError) -> Self {
        Self::OtaSelect(err)
    }
}

/// Orchestrates the 2nd-stage bootloader sequence and returns the verified
/// application entry point address.
///
/// # Errors
///
/// Returns [`BootError::Partition`] if the partition table is invalid,
/// [`BootError::OtaSelect`] if OTADATA yields no candidate slots, or
/// [`BootError::NoBootableImage`] if every candidate fails verification or
/// MMU mapping. Before returning an error, the matching `BOOT_FAIL_*`
/// breadcrumb (see the [module docs](self)) is recorded.
///
/// The RTC watchdog is fed before each candidate is verified. A candidate
/// that fails verification or loading is recorded in a breadcrumb and the
/// next candidate is tried; otadata is never rewritten for it (ESP-IDF
/// behaviour), so a transient flash error is retried on the next boot.
pub fn prepare_boot_image<G, W, K, F, C, R, D>(
    gpio: &mut G,
    wdt: &mut W,
    clk: &mut K,
    flash: &mut F,
    cache: &mut C,
    ram: &mut R,
    dport: &mut D,
) -> Result<u32, BootError>
where
    G: GpioMmio,
    W: WdtMmio,
    K: ClockMmio,
    F: FlashIo,
    C: CacheControl,
    R: RamSink,
    D: CacheMaskControl,
{
    // On Xtensa, `run_xtensa_boot` and `attach_flash_4mb_dio` already drove
    // GPIO16; re-asserting the same idempotent configuration here keeps this
    // function self-contained for host use and is harmless on hardware.
    init_gpio16_psram_cs(gpio);
    configure_watchdogs_and_isolation(wdt);
    record_boot_stage(wdt, BOOT_STAGE_EARLY_HW);

    configure_ticks_apb(clk, 40, 80, 80);

    let layout = match parse_partition_table(flash) {
        Ok(layout) => layout,
        Err(err) => {
            record_boot_stage(wdt, BOOT_FAIL_PARTITION_TABLE);
            return Err(err.into());
        }
    };
    record_boot_stage(wdt, BOOT_STAGE_PARTITION_OK);

    let sel = match select_otadata(flash, &layout) {
        Ok(sel) => sel,
        Err(err) => {
            // A write/erase error here means a rollback transition failed and
            // left no candidate; read errors are not write failures.
            let flags = if matches!(err, OtaSelectError::WriteFailed(_)) {
                BOOT_FLAG_OTADATA_WRITE_ERROR
            } else {
                0
            };
            record_boot_stage(wdt, BOOT_FAIL_OTADATA | flags);
            return Err(err.into());
        }
    };
    let mut flags = if sel.write_error.is_some() {
        BOOT_FLAG_OTADATA_WRITE_ERROR
    } else {
        0
    };
    record_boot_stage(wdt, BOOT_STAGE_OTADATA_OK | flags);

    for (index, slot) in sel.candidates.iter().enumerate() {
        let Some(cand) = slot else {
            continue;
        };
        // Each candidate gets a full RTC WDT budget for verify + load.
        rtc_wdt_feed(wdt);

        let failure = match verify_app_image(flash, cand.span.offset, cand.span.size) {
            Ok(verified) => match load_ram_and_map_mmu(flash, cache, ram, dport, &verified) {
                Ok(()) => {
                    if let Some(commit) = sel.pending_verify_for(cand) {
                        if commit_pending_verify(flash, &commit).is_err() {
                            flags |= BOOT_FLAG_OTADATA_WRITE_ERROR;
                        }
                    }
                    record_boot_stage(wdt, BOOT_STAGE_IMAGE_LOADED | flags);
                    return Ok(verified.entry_addr());
                }
                Err(BootJumpError::IntegrityMismatch) => {
                    // TOCTOU flash tampering detected after RAM scrubbing:
                    // fail immediately so the caller resets instead of falling
                    // through in-place.
                    record_boot_stage(wdt, candidate_breadcrumb(BOOT_FAIL_LOAD_MAP, index) | flags);
                    return Err(BootError::IntegrityFault);
                }
                Err(_) => BOOT_FAIL_LOAD_MAP,
            },
            Err(_) => BOOT_FAIL_VERIFY,
        };

        // Deliberately no otadata write here: like ESP-IDF, a verify/load
        // failure only falls through to the next candidate. Persisting it
        // (e.g. marking the slot Invalid or committing PendingVerify before
        // verification) would let a single transient flash read error
        // permanently brick or downgrade a valid image. Rollback of
        // unconfirmed updates is handled by PendingVerify -> Aborted in
        // otadata selection, while New -> PendingVerify is persisted only
        // after the matching candidate verifies and loads cleanly.
        record_boot_stage(wdt, candidate_breadcrumb(failure, index) | flags);
    }

    record_boot_stage(wdt, BOOT_FAIL_NO_BOOTABLE_IMAGE | flags);
    Err(BootError::NoBootableImage)
}

#[cfg(target_arch = "xtensa")]
// JUSTIFICATION: Mask ROM busy-wait delay throttles persistent fatal boot
// reset loops without requiring a `RomCache` singleton handle.
// SAFETY: Matches ESP32 Mask ROM `ets_delay_us(uint32_t us)` symbol provided
// by `linkall.x` (`0x40008534`).
extern "C" {
    fn ets_delay_us(us: u32);
}

#[cfg(target_arch = "xtensa")]
fn fatal_reset_xtensa(wdt: &mut XtensaWdtMmio) -> ! {
    fatal_reset_with_backoff(wdt, |us| {
        // JUSTIFICATION: Bounded Mask ROM delay throttles persistent fatal
        // boot-reset storms without requiring a `RomCache` handle.
        // SAFETY: ESP32 Mask ROM `ets_delay_us` accepts any `u32` microsecond
        // count and is linked at `0x40008534`.
        unsafe {
            ets_delay_us(us);
        }
    });
    loop {
        core::hint::spin_loop();
    }
}

/// Executes the full Xtensa hardware 2nd-stage boot sequence and jumps to the
/// verified application image, or triggers a software reset on error.
#[cfg(target_arch = "xtensa")]
pub fn run_xtensa_boot() -> ! {
    // Init ordering (C1S1-INIT-07), do not reorder without hardware testing:
    // 1. GPIO16 (PSRAM CS#) is parked high first, before anything can touch
    //    the SPI bus; self-guarded by eFuse package version.
    // 2. APP CPU (Core 1) is held in reset and clock-gated, and brownout
    //    reset + Wi-Fi/RF isolation are asserted BEFORE the 240 MHz BBPLL
    //    ramp, any DPORT read, or 40 MHz SPI flash attach.
    // 3. BBPLL: CPU 240 MHz / APB 80 MHz. This must precede the UART0
    //    divider update in `prepare_boot_image` (`configure_ticks_apb(.., 80)`
    //    computes the 115200 baud divider for an 80 MHz APB; programming it
    //    while APB still ran from the 40 MHz XTAL would halve the baud rate).
    // 4. Flash attach (40 MHz DIO) runs after the PLL switch because the SPI
    //    clock divider is derived from the 80 MHz APB. It re-asserts GPIO16
    //    before touching SPI1.
    // 5. Watchdogs are (re)armed inside `prepare_boot_image`, after the PLL
    //    switch: the RTC WDT runs from the RTC slow clock (unaffected by the
    //    PLL), and arming it after the PLL/flash-attach delays keeps the full
    //    timeout budget for partition/otadata/image work. It is fed again
    //    before every candidate image.
    // JUSTIFICATION: Claiming the GPIO 16 MMIO singleton first so PSRAM CS#
    // is parked high before any SPI, WDT, or DPORT mutation.
    // SAFETY: Single-core PRO CPU with interrupts masked in `_start`;
    // `init_gpio16_xtensa` gates GPIO 16 writes on `gpio16_is_psram_cs`.
    let mut gpio_opt = unsafe { XtensaGpioMmio::take() };
    if let Some(gpio) = gpio_opt.as_mut() {
        init_gpio16_xtensa(gpio);
    }

    let (mut wdt, wdt_ok) = match XtensaWdtMmio::take() {
        Some(wdt) => (wdt, true),
        None => (
            // JUSTIFICATION: Fault-reset path requires a WDT MMIO handle to
            // record `BOOT_FAIL_HW_INIT` and trigger reset if the singleton
            // was already claimed.
            // SAFETY: Single-core PRO CPU with interrupts masked; when
            // `wdt_ok == false`, execution immediately diverges into
            // `fatal_reset_xtensa`.
            unsafe { XtensaWdtMmio::steal() },
            false,
        ),
    };
    if wdt_ok {
        hold_app_cpu_in_reset(&mut wdt);
        configure_brownout_and_isolation(&mut wdt);
    }

    // JUSTIFICATION: Clock and SPI flash configuration requires exclusive
    // ownership of `XtensaClockMmio`.
    // SAFETY: Single-core PRO CPU executing from IRAM/DRAM with interrupts
    // masked and APP CPU held in reset; SPI0/SPI1 mutations run only inside
    // `attach_flash_4mb_dio` with PRO flash cache disabled via `RomCache`.
    let clk_opt = unsafe { XtensaClockMmio::take() };
    // JUSTIFICATION: Loading verified application RAM/RTC segments requires
    // exclusive ownership of `XtensaRamSink`.
    // SAFETY: `linkall.x` confines bootloader code, stack, `.data`, and `.bss`
    // to `0x4007_8000..0x4008_0000` and `0x3FFF_0030..0x3FFF_7FF0`, strictly
    // disjoint from allowlisted application DRAM0/IRAM0 and RTC load spans,
    // and `hold_app_cpu_in_reset` holds APP CPU in reset.
    let ram_opt = unsafe { XtensaRamSink::take() };
    let (
        true,
        Some(mut gpio),
        Some(mut clk),
        Some(mut flash),
        Some(mut cache),
        Some(mut ram),
        Some(mut dport),
    ) = (
        wdt_ok,
        gpio_opt,
        clk_opt,
        RomFlash::take(),
        RomCache::take(),
        ram_opt,
        XtensaDportMask::take(),
    )
    else {
        record_boot_stage(&mut wdt, BOOT_FAIL_HW_INIT);
        fatal_reset_xtensa(&mut wdt);
    };
    cache.flush_uart0();
    configure_bbpll_240m_apb_80m(&mut clk, &mut wdt);

    if attach_flash_4mb_dio(&mut gpio, &mut clk, &mut flash, &mut cache).is_err() {
        record_boot_stage(&mut wdt, BOOT_FAIL_HW_INIT);
        cache.flush_uart0();
        fatal_reset_xtensa(&mut wdt);
    }

    match prepare_boot_image(
        &mut gpio, &mut wdt, &mut clk, &mut flash, &mut cache, &mut ram, &mut dport,
    ) {
        Ok(entry_addr) => {
            record_jump_entry_breadcrumb(&mut wdt);
            // JUSTIFICATION: Final bootloader handoff requires a direct machine
            // jump to the verified application entry point.
            // SAFETY: `prepare_boot_image` verified the image headers, XOR
            // checksum, SHA-256 digest, RAM load bounds, and MMU mappings.
            unsafe { jump_to_entry(entry_addr) }
        }
        Err(_) => {
            // `prepare_boot_image` already recorded the stage-specific
            // `BOOT_FAIL_*` breadcrumb; it survives the reset in STORE0.
            cache.flush_uart0();
            fatal_reset_xtensa(&mut wdt);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock_spi_psram::{ClockReadReg, ClockWriteReg};
    use crate::gpio16::{Gpio16ReadReg, Gpio16WriteReg};
    use crate::image_verify::Sha256;
    use crate::image_verify::ESP_CHECKSUM_MAGIC;
    use crate::image_verify::ESP_IMAGE_HEADER_MAGIC;
    use crate::mmu_jump::BootJumpError;
    use crate::otadata::OtaImgState;
    use crate::otadata::OtaSelectEntry;
    use crate::partitions::encode_md5_entry;
    use crate::partitions::PARTITION_MAGIC;
    use crate::partitions::PARTITION_TABLE_OFFSET;
    use crate::partitions::PART_SUBTYPE_DATA_OTA;
    use crate::partitions::PART_SUBTYPE_FACTORY;
    use crate::partitions::PART_SUBTYPE_OTA_MIN;
    use crate::partitions::PART_TYPE_APP;
    use crate::partitions::PART_TYPE_DATA;
    use crate::rom_boundary::validate_rom_erase_sector;
    use crate::rom_boundary::validate_rom_read_bounds;
    use crate::rom_boundary::validate_rom_write_bounds;
    use crate::rom_boundary::AlignedBounce64;
    use crate::rom_boundary::FlashError;
    use crate::rom_boundary::MockCache;
    use crate::rom_boundary::FLASH_SECTOR_SIZE;
    use crate::rom_boundary::MIN_WRITABLE_FLASH_OFFSET;
    use crate::rom_boundary::MIN_WRITABLE_FLASH_SECTOR;
    use crate::wdt::WdtReg;
    use crate::wdt::RTC_CNTL_WDT_FEED;

    const OTADATA_OFFSET: u32 = 0x9000;
    const OTADATA_SIZE: u32 = 0x2000;
    const OTA0_OFFSET: u32 = 0x1_0000;
    const OTA0_SIZE: u32 = 0x1_0000;
    const OTA1_OFFSET: u32 = 0x2_0000;
    const OTA1_SIZE: u32 = 0x1_0000;

    #[repr(C, align(4))]
    struct AlignedTestImage {
        bytes: [u8; 512],
    }

    struct MockGpio {
        writes: usize,
        saw_pullup: bool,
        saw_enable: bool,
    }

    impl MockGpio {
        const fn new() -> Self {
            Self {
                writes: 0,
                saw_pullup: false,
                saw_enable: false,
            }
        }
    }

    impl GpioMmio for MockGpio {
        fn read_u32(&self, _reg: Gpio16ReadReg) -> u32 {
            0
        }

        fn write_u32(&mut self, reg: Gpio16WriteReg, val: u32) {
            self.writes += 1;
            if reg == Gpio16WriteReg::IoMuxGpio16 && val == 0x2B00 {
                self.saw_pullup = true;
            }
        }

        fn set_gpio16_out_high(&mut self) {
            self.writes += 1;
        }

        fn set_gpio16_output_enable(&mut self) {
            self.writes += 1;
            self.saw_enable = true;
        }
    }

    struct MockWdt {
        last_stage: u32,
        writes: usize,
        /// Every value written to `BOOT_BREADCRUMB_REG`, in order.
        stages: [u32; 64],
        stages_len: usize,
        /// Number of RTC WDT feeds (writes of `RTC_CNTL_WDT_FEED`).
        feeds: usize,
        /// Number of feeds seen after `BOOT_STAGE_OTADATA_OK` was recorded.
        feeds_after_otadata: usize,
        /// Feeds-after-otadata count when each candidate-failure breadcrumb
        /// was recorded.
        feeds_at_candidate_failure: [usize; 17],
        candidate_failures: usize,
    }

    impl MockWdt {
        const fn new() -> Self {
            Self {
                last_stage: 0,
                writes: 0,
                stages: [0; 64],
                stages_len: 0,
                feeds: 0,
                feeds_after_otadata: 0,
                feeds_at_candidate_failure: [0; 17],
                candidate_failures: 0,
            }
        }

        fn stages(&self) -> &[u32] {
            &self.stages[..self.stages_len]
        }

        fn saw_otadata_ok(&self) -> bool {
            self.stages()
                .iter()
                .any(|&v| v & !BOOT_FLAG_OTADATA_WRITE_ERROR == BOOT_STAGE_OTADATA_OK)
        }
    }

    impl WdtMmio for MockWdt {
        fn read_u32(&self, reg: WdtReg) -> u32 {
            if reg == WdtReg::RtcCntlStore0 {
                self.last_stage
            } else {
                0
            }
        }

        fn write_u32(&mut self, reg: WdtReg, val: u32) {
            self.writes += 1;
            if reg == WdtReg::RtcCntlWdtFeed && val == RTC_CNTL_WDT_FEED {
                self.feeds += 1;
                if self.saw_otadata_ok() {
                    self.feeds_after_otadata += 1;
                }
            }
            if reg == WdtReg::RtcCntlStore0 {
                self.last_stage = val;
                if self.stages_len < self.stages.len() {
                    self.stages[self.stages_len] = val;
                    self.stages_len += 1;
                }
                let kind = val & !(BOOT_FLAG_OTADATA_WRITE_ERROR | BOOT_CANDIDATE_INDEX_MASK);
                if (kind == BOOT_FAIL_VERIFY || kind == BOOT_FAIL_LOAD_MAP)
                    && self.candidate_failures < self.feeds_at_candidate_failure.len()
                {
                    self.feeds_at_candidate_failure[self.candidate_failures] =
                        self.feeds_after_otadata;
                    self.candidate_failures += 1;
                }
            }
        }
    }

    struct MockClock {
        writes: usize,
    }

    impl MockClock {
        const fn new() -> Self {
            Self { writes: 0 }
        }
    }

    impl ClockMmio for MockClock {
        fn read_u32(&self, _reg: ClockReadReg) -> u32 {
            0
        }

        fn write_u32(&mut self, _reg: ClockWriteReg, _val: u32) {
            self.writes += 1;
        }
    }

    #[repr(C, align(4))]
    struct MockRamSink {
        data: [u8; 128],
        written_len: usize,
        last_addr: u32,
        fail: bool,
        chip_rev: Option<u16>,
    }

    impl MockRamSink {
        const fn new() -> Self {
            Self {
                data: [0u8; 128],
                written_len: 0,
                last_addr: 0,
                fail: false,
                chip_rev: None,
            }
        }
    }

    impl RamSink for MockRamSink {
        fn write_ram(&mut self, addr: u32, bytes: &[u8]) -> Result<(), BootJumpError> {
            if self.fail {
                return Err(BootJumpError::InvalidRamWrite);
            }
            self.last_addr = addr;
            for &b in bytes {
                if self.written_len < self.data.len() {
                    self.data[self.written_len] = b;
                    self.written_len += 1;
                }
            }
            Ok(())
        }

        fn chip_revision_full(&self) -> Option<u16> {
            self.chip_rev
        }
    }

    struct MockDportMask {
        unmasked: bool,
    }

    impl MockDportMask {
        const fn new() -> Self {
            Self { unmasked: false }
        }
    }

    impl CacheMaskControl for MockDportMask {
        fn set_app_mmu_ia_clr(&mut self, _enabled: bool) {}

        fn unmask_flash_cache(&mut self) {
            self.unmasked = true;
        }
    }

    fn make_part_entry(ptype: u8, subtype: u8, offset: u32, size: u32) -> [u8; 32] {
        let mut entry = [0xFFu8; 32];
        entry[0..2].copy_from_slice(&PARTITION_MAGIC.to_le_bytes());
        entry[2] = ptype;
        entry[3] = subtype;
        entry[4..8].copy_from_slice(&offset.to_le_bytes());
        entry[8..12].copy_from_slice(&size.to_le_bytes());
        entry
    }

    fn write_standard_partitions<const N: usize>(flash: &mut SparseFlash<N>) {
        let mut raw = [0xFFu8; 128];
        let e_otadata = make_part_entry(
            PART_TYPE_DATA,
            PART_SUBTYPE_DATA_OTA,
            OTADATA_OFFSET,
            OTADATA_SIZE,
        );
        let e_ota0 = make_part_entry(PART_TYPE_APP, PART_SUBTYPE_OTA_MIN, OTA0_OFFSET, OTA0_SIZE);
        let e_ota1 = make_part_entry(
            PART_TYPE_APP,
            PART_SUBTYPE_OTA_MIN + 1,
            OTA1_OFFSET,
            OTA1_SIZE,
        );
        raw[0..32].copy_from_slice(&e_otadata);
        raw[32..64].copy_from_slice(&e_ota0);
        raw[64..96].copy_from_slice(&e_ota1);
        let md5 = encode_md5_entry(&raw[..96]);
        raw[96..128].copy_from_slice(&md5);

        flash.write_raw(PARTITION_TABLE_OFFSET, &raw);
    }

    fn build_app_image(entry_addr: u32, ram_fill: u8) -> (AlignedTestImage, usize) {
        build_app_image_with_min_rev(entry_addr, ram_fill, 0)
    }

    fn build_app_image_with_min_rev(
        entry_addr: u32,
        ram_fill: u8,
        min_chip_rev_full: u16,
    ) -> (AlignedTestImage, usize) {
        let drom_payload = [0x11u8; 32];
        let ram_payload = [ram_fill; 32];
        let segments: [(u32, &[u8]); 2] =
            [(0x3F40_0020, &drom_payload), (entry_addr, &ram_payload)];

        let mut img = AlignedTestImage { bytes: [0u8; 512] };
        img.bytes[0] = ESP_IMAGE_HEADER_MAGIC;
        img.bytes[1] = segments.len() as u8;
        img.bytes[4..8].copy_from_slice(&entry_addr.to_le_bytes());
        img.bytes[15..17].copy_from_slice(&min_chip_rev_full.to_le_bytes());
        img.bytes[23] = 1;

        let mut sha = Sha256::new();
        sha.update(&img.bytes[..24]);
        let mut xor_chk = ESP_CHECKSUM_MAGIC;
        let mut cursor = 24;

        for &(load_addr, payload) in &segments {
            img.bytes[cursor..cursor + 4].copy_from_slice(&load_addr.to_le_bytes());
            img.bytes[cursor + 4..cursor + 8]
                .copy_from_slice(&(payload.len() as u32).to_le_bytes());
            sha.update(&img.bytes[cursor..cursor + 8]);
            cursor += 8;

            img.bytes[cursor..cursor + payload.len()].copy_from_slice(payload);
            for &b in payload {
                xor_chk ^= b;
            }
            sha.update(payload);
            cursor += payload.len();
        }

        let target_end = (cursor + 16) & !15;
        let pad_len = target_end - cursor;
        for b in &mut img.bytes[cursor..cursor + pad_len - 1] {
            *b = 0;
        }
        img.bytes[target_end - 1] = xor_chk;
        sha.update(&img.bytes[cursor..target_end]);
        cursor = target_end;

        let digest = sha.finalize();
        img.bytes[cursor..cursor + 32].copy_from_slice(&digest);
        cursor += 32;

        (img, cursor)
    }

    fn read_otadata_entry<F: FlashIo>(flash: &mut F, offset: u32) -> OtaSelectEntry {
        let mut bounce = AlignedBounce64::new();
        flash
            .read(offset, &mut bounce.bytes[..32])
            .expect("read otadata");
        let mut raw = [0u8; 32];
        raw.copy_from_slice(&bounce.bytes[..32]);
        OtaSelectEntry::from_bytes(raw)
    }

    #[test]
    fn valid_ota0_transitions_new_to_pending_verify_and_returns_entry() {
        let mut flash = SparseFlash::<8>::new();
        write_standard_partitions(&mut flash);

        let entry0 = OtaSelectEntry::new(1, OtaImgState::New);
        flash.write_raw(OTADATA_OFFSET, &entry0.to_bytes());

        let (img0, len0) = build_app_image(0x4008_1000, 0xA1);
        let (img1, len1) = build_app_image(0x4008_2000, 0xB2);
        flash.write_raw(OTA0_OFFSET, &img0.bytes[..len0]);
        flash.write_raw(OTA1_OFFSET, &img1.bytes[..len1]);

        let mut gpio = MockGpio::new();
        let mut wdt = MockWdt::new();
        let mut clk = MockClock::new();
        let mut cache = MockCache::new();
        let mut ram = MockRamSink::new();
        let mut dport = MockDportMask::new();

        let entry = prepare_boot_image(
            &mut gpio, &mut wdt, &mut clk, &mut flash, &mut cache, &mut ram, &mut dport,
        )
        .expect("boot preparation succeeds");

        assert_eq!(entry, 0x4008_1000);
        assert!(gpio.saw_pullup && gpio.saw_enable);
        assert_eq!(clk.writes, 3);
        assert_eq!(wdt.last_stage, BOOT_STAGE_IMAGE_LOADED);
        assert!(dport.unmasked);
        assert_eq!(ram.written_len, 32);
        assert_eq!(&ram.data[..32], &[0xA1; 32]);

        let updated = read_otadata_entry(&mut flash, OTADATA_OFFSET);
        assert_eq!(updated.state(), OtaImgState::PendingVerify);
    }

    #[test]
    fn corrupt_ota0_falls_back_to_valid_ota1() {
        let mut flash = SparseFlash::<8>::new();
        write_standard_partitions(&mut flash);

        let entry0 = OtaSelectEntry::new(1, OtaImgState::Valid);
        flash.write_raw(OTADATA_OFFSET, &entry0.to_bytes());

        let (mut img0, len0) = build_app_image(0x4008_1000, 0xA1);
        img0.bytes[40] ^= 0xFF; // corrupt segment payload
        let (img1, len1) = build_app_image(0x4008_2000, 0xB2);
        flash.write_raw(OTA0_OFFSET, &img0.bytes[..len0]);
        flash.write_raw(OTA1_OFFSET, &img1.bytes[..len1]);

        let mut gpio = MockGpio::new();
        let mut wdt = MockWdt::new();
        let mut clk = MockClock::new();
        let mut cache = MockCache::new();
        let mut ram = MockRamSink::new();
        let mut dport = MockDportMask::new();

        let entry = prepare_boot_image(
            &mut gpio, &mut wdt, &mut clk, &mut flash, &mut cache, &mut ram, &mut dport,
        )
        .expect("fallback to ota1 succeeds");

        assert_eq!(entry, 0x4008_2000);
        assert_eq!(ram.written_len, 32);
        assert_eq!(&ram.data[..32], &[0xB2; 32]);
        assert!(dport.unmasked);
    }

    #[test]
    fn pending_verify_rollback_aborts_ota0_and_selects_ota1() {
        let mut flash = SparseFlash::<8>::new();
        write_standard_partitions(&mut flash);

        // seq=3 maps to ota_0 ((3-1)%2 = 0); seq=2 maps to ota_1 ((2-1)%2 = 1).
        let entry0 = OtaSelectEntry::new(3, OtaImgState::PendingVerify);
        let entry1 = OtaSelectEntry::new(2, OtaImgState::Valid);
        flash.write_raw(OTADATA_OFFSET, &entry0.to_bytes());
        flash.write_raw(OTADATA_OFFSET + 0x1000, &entry1.to_bytes());

        let (img0, len0) = build_app_image(0x4008_1000, 0xA1);
        let (img1, len1) = build_app_image(0x4008_2000, 0xB2);
        flash.write_raw(OTA0_OFFSET, &img0.bytes[..len0]);
        flash.write_raw(OTA1_OFFSET, &img1.bytes[..len1]);

        let mut gpio = MockGpio::new();
        let mut wdt = MockWdt::new();
        let mut clk = MockClock::new();
        let mut cache = MockCache::new();
        let mut ram = MockRamSink::new();
        let mut dport = MockDportMask::new();

        let entry = prepare_boot_image(
            &mut gpio, &mut wdt, &mut clk, &mut flash, &mut cache, &mut ram, &mut dport,
        )
        .expect("rollback selects ota1");

        assert_eq!(entry, 0x4008_2000);
        assert_eq!(&ram.data[..32], &[0xB2; 32]);

        let updated0 = read_otadata_entry(&mut flash, OTADATA_OFFSET);
        assert_eq!(updated0.state(), OtaImgState::Aborted);
    }

    #[test]
    fn all_candidates_corrupt_returns_no_bootable_image() {
        let mut flash = SparseFlash::<8>::new();
        write_standard_partitions(&mut flash);

        let (mut img0, len0) = build_app_image(0x4008_1000, 0xA1);
        let (mut img1, len1) = build_app_image(0x4008_2000, 0xB2);
        img0.bytes[0] = 0x00;
        img1.bytes[0] = 0x00;
        flash.write_raw(OTA0_OFFSET, &img0.bytes[..len0]);
        flash.write_raw(OTA1_OFFSET, &img1.bytes[..len1]);

        let mut gpio = MockGpio::new();
        let mut wdt = MockWdt::new();
        let mut clk = MockClock::new();
        let mut cache = MockCache::new();
        let mut ram = MockRamSink::new();
        let mut dport = MockDportMask::new();

        let err = prepare_boot_image(
            &mut gpio, &mut wdt, &mut clk, &mut flash, &mut cache, &mut ram, &mut dport,
        )
        .expect_err("no valid image must fail");

        assert_eq!(err, BootError::NoBootableImage);
    }

    const REALISTIC_OTADATA_OFFSET: u32 = 0x17000;
    const REALISTIC_OTA0_OFFSET: u32 = 0x20000;
    const REALISTIC_OTA1_OFFSET: u32 = 0x1D0000;

    const DEFAULT_SPARSE_FLASH_CHIP_SIZE: u32 = 4 * 1024 * 1024;

    #[repr(C, align(4))]
    struct SparseSector {
        sector: u32,
        data: [u8; FLASH_SECTOR_SIZE],
    }

    struct SparseFlash<const N: usize> {
        sectors: [SparseSector; N],
        count: usize,
        /// Configured flash chip capacity in bytes (mirrors `g_rom_flashchip.chip_size`).
        chip_size: u32,
        /// Successful `FlashIo::write` calls (offset of the last one).
        writes: usize,
        last_write_offset: u32,
        /// Successful `FlashIo::erase_sector` calls.
        erases: usize,
        /// Reads overlapping `[start, end)` fail with `ReadFailed`.
        fail_reads: Option<(u32, u32)>,
        /// Every write and erase fails.
        fail_writes: bool,
    }

    impl<const N: usize> SparseFlash<N> {
        fn new() -> Self {
            Self::with_chip_size(DEFAULT_SPARSE_FLASH_CHIP_SIZE)
        }

        fn with_chip_size(chip_size: u32) -> Self {
            const EMPTY: SparseSector = SparseSector {
                sector: u32::MAX,
                data: [0xFF; FLASH_SECTOR_SIZE],
            };
            Self {
                sectors: [EMPTY; N],
                count: 0,
                chip_size,
                writes: 0,
                last_write_offset: 0,
                erases: 0,
                fail_reads: None,
                fail_writes: false,
            }
        }

        fn get_or_create_sector(&mut self, sector: u32) -> &mut [u8; FLASH_SECTOR_SIZE] {
            for i in 0..self.count {
                if self.sectors[i].sector == sector {
                    return &mut self.sectors[i].data;
                }
            }
            assert!(self.count < N, "SparseFlash capacity exceeded");
            let idx = self.count;
            self.sectors[idx].sector = sector;
            self.sectors[idx].data = [0xFF; FLASH_SECTOR_SIZE];
            self.count += 1;
            &mut self.sectors[idx].data
        }

        fn find_sector(&self, sector: u32) -> Option<&[u8; FLASH_SECTOR_SIZE]> {
            self.sectors
                .iter()
                .take(self.count)
                .find(|s| s.sector == sector)
                .map(|s| &s.data)
        }

        fn write_raw(&mut self, offset: u32, data: &[u8]) {
            let len_u32 = u32::try_from(data.len()).expect("fixture write_raw length fits u32");
            let end = offset
                .checked_add(len_u32)
                .expect("fixture write_raw offset overflow");
            assert!(
                end <= self.chip_size,
                "fixture write_raw exceeds SparseFlash chip_size"
            );
            for (i, &b) in data.iter().enumerate() {
                let curr = (offset as usize)
                    .checked_add(i)
                    .expect("fixture write_raw index overflow");
                let sec = (curr / FLASH_SECTOR_SIZE) as u32;
                let sec_off = curr % FLASH_SECTOR_SIZE;
                let buf = self.get_or_create_sector(sec);
                buf[sec_off] = b;
            }
        }
    }

    impl<const N: usize> FlashIo for SparseFlash<N> {
        fn capacity_bytes(&self) -> u32 {
            self.chip_size
        }

        fn read(&mut self, offset: u32, buf: &mut [u8]) -> Result<(), FlashError> {
            validate_rom_read_bounds(offset, buf.len(), self.chip_size)?;
            if let Some((start, end)) = self.fail_reads {
                let read_end = (offset as usize)
                    .checked_add(buf.len())
                    .ok_or(FlashError::OutOfBounds)?;
                if (offset as usize) < end as usize && read_end > start as usize {
                    return Err(FlashError::ReadFailed);
                }
            }
            for (i, b) in buf.iter_mut().enumerate() {
                let curr = (offset as usize)
                    .checked_add(i)
                    .ok_or(FlashError::OutOfBounds)?;
                let sec = (curr / FLASH_SECTOR_SIZE) as u32;
                let sec_off = curr % FLASH_SECTOR_SIZE;
                if let Some(s) = self.find_sector(sec) {
                    *b = s[sec_off];
                } else {
                    *b = 0xFF;
                }
            }
            Ok(())
        }

        fn write(&mut self, offset: u32, data: &[u8]) -> Result<(), FlashError> {
            validate_rom_write_bounds(offset, data.len(), self.chip_size)?;
            if self.fail_writes {
                return Err(FlashError::WriteFailed);
            }
            self.writes += 1;
            self.last_write_offset = offset;
            for (i, &b) in data.iter().enumerate() {
                let curr = (offset as usize)
                    .checked_add(i)
                    .ok_or(FlashError::OutOfBounds)?;
                let sec = (curr / FLASH_SECTOR_SIZE) as u32;
                let sec_off = curr % FLASH_SECTOR_SIZE;
                let buf = self.get_or_create_sector(sec);
                buf[sec_off] &= b;
            }
            Ok(())
        }

        fn erase_sector(&mut self, sector: u32) -> Result<(), FlashError> {
            validate_rom_erase_sector(sector, self.chip_size)?;
            if self.fail_writes {
                return Err(FlashError::EraseFailed);
            }
            self.erases += 1;
            let buf = self.get_or_create_sector(sector);
            buf.fill(0xFF);
            Ok(())
        }
    }

    fn write_realistic_5_entry_partitions<const N: usize>(flash: &mut SparseFlash<N>) {
        let mut raw = [0xFFu8; 192];
        let e_nvs = make_part_entry(PART_TYPE_DATA, 0x02, 0x11000, 0x6000);
        let e_otadata = make_part_entry(
            PART_TYPE_DATA,
            PART_SUBTYPE_DATA_OTA,
            REALISTIC_OTADATA_OFFSET,
            0x2000,
        );
        let e_phy = make_part_entry(PART_TYPE_DATA, 0x01, 0x19000, 0x1000);
        let e_ota0 = make_part_entry(
            PART_TYPE_APP,
            PART_SUBTYPE_OTA_MIN,
            REALISTIC_OTA0_OFFSET,
            0x1B0000,
        );
        let e_ota1 = make_part_entry(
            PART_TYPE_APP,
            PART_SUBTYPE_OTA_MIN + 1,
            REALISTIC_OTA1_OFFSET,
            0x1B0000,
        );
        raw[0..32].copy_from_slice(&e_nvs);
        raw[32..64].copy_from_slice(&e_otadata);
        raw[64..96].copy_from_slice(&e_phy);
        raw[96..128].copy_from_slice(&e_ota0);
        raw[128..160].copy_from_slice(&e_ota1);
        let md5 = encode_md5_entry(&raw[..160]);
        raw[160..192].copy_from_slice(&md5);

        flash.write_raw(PARTITION_TABLE_OFFSET, &raw);
    }

    #[test]
    fn realistic_5_entry_partition_table_lifecycle_and_rollback() {
        let mut flash = SparseFlash::<8>::new();
        write_realistic_5_entry_partitions(&mut flash);

        let (img0, len0) = build_app_image(0x4008_1000, 0xA1);
        let (img1, len1) = build_app_image(0x4008_2000, 0xB2);
        flash.write_raw(REALISTIC_OTA0_OFFSET, &img0.bytes[..len0]);
        flash.write_raw(REALISTIC_OTA1_OFFSET, &img1.bytes[..len1]);

        // Phase 1: Blank otadata falls back to ota_0
        let mut gpio = MockGpio::new();
        let mut wdt = MockWdt::new();
        let mut clk = MockClock::new();
        let mut cache = MockCache::new();
        let mut ram = MockRamSink::new();
        let mut dport = MockDportMask::new();

        let entry = prepare_boot_image(
            &mut gpio, &mut wdt, &mut clk, &mut flash, &mut cache, &mut ram, &mut dport,
        )
        .expect("blank otadata boot succeeds");

        assert_eq!(entry, 0x4008_1000);
        assert_eq!(&ram.data[..32], &[0xA1; 32]);
        assert_eq!(wdt.last_stage, BOOT_STAGE_IMAGE_LOADED);

        // Phase 2: seq=2 selects ota_1
        let entry_seq2 = OtaSelectEntry::new(2, OtaImgState::Valid);
        flash.write_raw(REALISTIC_OTADATA_OFFSET, &entry_seq2.to_bytes());

        let mut gpio = MockGpio::new();
        let mut wdt = MockWdt::new();
        let mut clk = MockClock::new();
        let mut cache = MockCache::new();
        let mut ram = MockRamSink::new();
        let mut dport = MockDportMask::new();

        let entry = prepare_boot_image(
            &mut gpio, &mut wdt, &mut clk, &mut flash, &mut cache, &mut ram, &mut dport,
        )
        .expect("seq=2 selects ota_1");

        assert_eq!(entry, 0x4008_2000);
        assert_eq!(&ram.data[..32], &[0xB2; 32]);

        // Phase 3: PendingVerify on seq=3 rolls back to ota_1, aborting ota_0
        // seq=3 -> ota_0 ((3-1)%2 = 0); seq=2 -> ota_1 ((2-1)%2 = 1).
        let entry_pv = OtaSelectEntry::new(3, OtaImgState::PendingVerify);
        let entry_prev = OtaSelectEntry::new(2, OtaImgState::Valid);
        flash.write_raw(REALISTIC_OTADATA_OFFSET, &entry_pv.to_bytes());
        flash.write_raw(REALISTIC_OTADATA_OFFSET + 0x1000, &entry_prev.to_bytes());

        let mut gpio = MockGpio::new();
        let mut wdt = MockWdt::new();
        let mut clk = MockClock::new();
        let mut cache = MockCache::new();
        let mut ram = MockRamSink::new();
        let mut dport = MockDportMask::new();

        let entry = prepare_boot_image(
            &mut gpio, &mut wdt, &mut clk, &mut flash, &mut cache, &mut ram, &mut dport,
        )
        .expect("pending_verify rollback selects ota_1");

        assert_eq!(entry, 0x4008_2000);
        assert_eq!(&ram.data[..32], &[0xB2; 32]);

        let updated0 = read_otadata_entry(&mut flash, REALISTIC_OTADATA_OFFSET);
        assert_eq!(updated0.state(), OtaImgState::Aborted);
    }

    const FACTORY_OFFSET: u32 = 0x3_0000;
    const FACTORY_SIZE: u32 = 0x1_0000;

    /// otadata + ota_0 + factory (single OTA slot).
    fn write_factory_partitions<const N: usize>(flash: &mut SparseFlash<N>) {
        let mut raw = [0xFFu8; 128];
        let e_otadata = make_part_entry(
            PART_TYPE_DATA,
            PART_SUBTYPE_DATA_OTA,
            OTADATA_OFFSET,
            OTADATA_SIZE,
        );
        let e_factory = make_part_entry(
            PART_TYPE_APP,
            PART_SUBTYPE_FACTORY,
            FACTORY_OFFSET,
            FACTORY_SIZE,
        );
        let e_ota0 = make_part_entry(PART_TYPE_APP, PART_SUBTYPE_OTA_MIN, OTA0_OFFSET, OTA0_SIZE);
        raw[0..32].copy_from_slice(&e_otadata);
        raw[32..64].copy_from_slice(&e_factory);
        raw[64..96].copy_from_slice(&e_ota0);
        let md5 = encode_md5_entry(&raw[..96]);
        raw[96..128].copy_from_slice(&md5);
        flash.write_raw(PARTITION_TABLE_OFFSET, &raw);
    }

    struct Mocks {
        gpio: MockGpio,
        wdt: MockWdt,
        clk: MockClock,
        cache: MockCache,
        ram: MockRamSink,
        dport: MockDportMask,
    }

    impl Mocks {
        fn new() -> Self {
            Self {
                gpio: MockGpio::new(),
                wdt: MockWdt::new(),
                clk: MockClock::new(),
                cache: MockCache::new(),
                ram: MockRamSink::new(),
                dport: MockDportMask::new(),
            }
        }

        fn boot<F: FlashIo>(&mut self, flash: &mut F) -> Result<u32, BootError> {
            prepare_boot_image(
                &mut self.gpio,
                &mut self.wdt,
                &mut self.clk,
                flash,
                &mut self.cache,
                &mut self.ram,
                &mut self.dport,
            )
        }
    }

    #[test]
    fn breadcrumb_codes_are_distinct_and_tagged() {
        let codes = [
            BOOT_STAGE_EARLY_HW,
            BOOT_STAGE_PARTITION_OK,
            BOOT_STAGE_OTADATA_OK,
            BOOT_STAGE_IMAGE_LOADED,
            BOOT_STAGE_JUMP_ENTRY,
            BOOT_FAIL_HW_INIT,
            BOOT_FAIL_PARTITION_TABLE,
            BOOT_FAIL_OTADATA,
            BOOT_FAIL_VERIFY,
            BOOT_FAIL_LOAD_MAP,
            BOOT_FAIL_NO_BOOTABLE_IMAGE,
        ];
        for (i, &a) in codes.iter().enumerate() {
            assert_eq!(a & 0xFFFF_0000, BOOT_BREADCRUMB_TAG, "{a:#x}");
            assert_eq!(a & BOOT_FLAG_OTADATA_WRITE_ERROR, 0, "{a:#x}");
            assert_eq!(a & BOOT_CANDIDATE_INDEX_MASK, 0, "{a:#x}");
            let is_fail = a & BOOT_BREADCRUMB_FAILURE != 0;
            assert_eq!(is_fail, i >= 5, "{a:#x}");
            for &b in &codes[i + 1..] {
                assert_ne!(a, b);
            }
        }
        // Progress codes keep their historical values.
        assert_eq!(BOOT_STAGE_EARLY_HW, 0xB007_0001);
        assert_eq!(BOOT_STAGE_JUMP_ENTRY, 0xB007_0005);
        assert_eq!(BOOT_FAIL_HW_INIT, 0xB007_8001);
        assert_eq!(BOOT_FAIL_PARTITION_TABLE, 0xB007_8002);
        assert_eq!(BOOT_FAIL_OTADATA, 0xB007_8003);
        assert_eq!(BOOT_FAIL_VERIFY, 0xB007_8004);
        assert_eq!(BOOT_FAIL_LOAD_MAP, 0xB007_8005);
        assert_eq!(BOOT_FAIL_NO_BOOTABLE_IMAGE, 0xB007_8006);
        assert_eq!(BOOT_FLAG_OTADATA_WRITE_ERROR, 0x4000);

        assert_eq!(candidate_breadcrumb(BOOT_FAIL_VERIFY, 0), 0xB007_8004);
        assert_eq!(candidate_breadcrumb(BOOT_FAIL_VERIFY, 3), 0xB007_8304);
        assert_eq!(candidate_breadcrumb(BOOT_FAIL_LOAD_MAP, 16), 0xB007_9005);
        // Out-of-range indices saturate inside the field.
        assert_eq!(
            candidate_breadcrumb(BOOT_FAIL_LOAD_MAP, usize::MAX),
            BOOT_FAIL_LOAD_MAP | BOOT_CANDIDATE_INDEX_MASK
        );
    }

    #[test]
    fn partition_table_error_records_partition_breadcrumb() {
        let mut flash = SparseFlash::<8>::new(); // blank: no partition table
        let mut m = Mocks::new();
        let err = m.boot(&mut flash).expect_err("blank flash must fail");
        assert!(matches!(err, BootError::Partition(_)));
        assert_eq!(m.wdt.last_stage, BOOT_FAIL_PARTITION_TABLE);
        assert_eq!(m.wdt.feeds_after_otadata, 0);
    }

    #[test]
    fn otadata_read_error_records_otadata_breadcrumb() {
        let mut flash = SparseFlash::<8>::new();
        write_standard_partitions(&mut flash);
        flash.fail_reads = Some((OTADATA_OFFSET, OTADATA_OFFSET + OTADATA_SIZE));
        let mut m = Mocks::new();
        let err = m.boot(&mut flash).expect_err("otadata read failure");
        assert!(matches!(err, BootError::OtaSelect(_)));
        assert_eq!(m.wdt.last_stage, BOOT_FAIL_OTADATA);
        assert!(m.wdt.stages().contains(&BOOT_STAGE_PARTITION_OK));
    }

    #[test]
    fn no_bootable_image_records_per_candidate_and_final_breadcrumbs() {
        let mut flash = SparseFlash::<8>::new();
        write_standard_partitions(&mut flash);
        let (mut img0, len0) = build_app_image(0x4008_1000, 0xA1);
        let (mut img1, len1) = build_app_image(0x4008_2000, 0xB2);
        img0.bytes[0] = 0x00;
        img1.bytes[0] = 0x00;
        flash.write_raw(OTA0_OFFSET, &img0.bytes[..len0]);
        flash.write_raw(OTA1_OFFSET, &img1.bytes[..len1]);

        let mut m = Mocks::new();
        let err = m.boot(&mut flash).expect_err("no valid image");
        assert_eq!(err, BootError::NoBootableImage);
        assert_eq!(m.wdt.last_stage, BOOT_FAIL_NO_BOOTABLE_IMAGE);
        let stages = m.wdt.stages();
        assert!(stages.contains(&candidate_breadcrumb(BOOT_FAIL_VERIFY, 0)));
        assert!(stages.contains(&candidate_breadcrumb(BOOT_FAIL_VERIFY, 1)));
        // Blank otadata: nothing selected, nothing written.
        assert_eq!(flash.writes + flash.erases, 0);
    }

    #[test]
    fn load_failure_records_load_map_breadcrumb() {
        let mut flash = SparseFlash::<8>::new();
        write_standard_partitions(&mut flash);
        let (img0, len0) = build_app_image(0x4008_1000, 0xA1);
        flash.write_raw(OTA0_OFFSET, &img0.bytes[..len0]);

        let mut m = Mocks::new();
        m.ram.fail = true;
        let err = m.boot(&mut flash).expect_err("load must fail");
        assert_eq!(err, BootError::NoBootableImage);
        let stages = m.wdt.stages();
        assert!(stages.contains(&candidate_breadcrumb(BOOT_FAIL_LOAD_MAP, 0)));
        assert!(stages.contains(&candidate_breadcrumb(BOOT_FAIL_VERIFY, 1)));
        assert_eq!(m.wdt.last_stage, BOOT_FAIL_NO_BOOTABLE_IMAGE);
    }

    #[test]
    fn wdt_fed_once_per_candidate_before_verification() {
        // Two candidates attempted (ota_0 corrupt, ota_1 boots).
        let mut flash = SparseFlash::<8>::new();
        write_standard_partitions(&mut flash);
        let (mut img0, len0) = build_app_image(0x4008_1000, 0xA1);
        img0.bytes[40] ^= 0xFF;
        let (img1, len1) = build_app_image(0x4008_2000, 0xB2);
        flash.write_raw(OTA0_OFFSET, &img0.bytes[..len0]);
        flash.write_raw(OTA1_OFFSET, &img1.bytes[..len1]);

        let mut m = Mocks::new();
        assert_eq!(m.boot(&mut flash), Ok(0x4008_2000));
        assert_eq!(m.wdt.feeds_after_otadata, 2);
        // The first candidate's failure was recorded after exactly one feed,
        // i.e. the feed preceded its verification.
        assert_eq!(m.wdt.candidate_failures, 1);
        assert_eq!(m.wdt.feeds_at_candidate_failure[0], 1);

        // One candidate attempted.
        let mut flash = SparseFlash::<8>::new();
        write_standard_partitions(&mut flash);
        let (img0, len0) = build_app_image(0x4008_1000, 0xA1);
        flash.write_raw(OTA0_OFFSET, &img0.bytes[..len0]);
        let mut m = Mocks::new();
        assert_eq!(m.boot(&mut flash), Ok(0x4008_1000));
        assert_eq!(m.wdt.feeds_after_otadata, 1);

        // Neither candidate bootable: both attempted, both fed.
        let mut flash = SparseFlash::<8>::new();
        write_standard_partitions(&mut flash);
        let mut m = Mocks::new();
        assert_eq!(m.boot(&mut flash), Err(BootError::NoBootableImage));
        assert_eq!(m.wdt.feeds_after_otadata, 2);
        assert_eq!(&m.wdt.feeds_at_candidate_failure[..2], &[1, 2]);
    }

    #[test]
    fn selected_ota_slot_failing_falls_back_without_writing_otadata() {
        let mut flash = SparseFlash::<8>::new();
        write_standard_partitions(&mut flash);
        // seq=1 Valid selects ota_0 from otadata sector 0.
        flash.write_raw(
            OTADATA_OFFSET,
            &OtaSelectEntry::new(1, OtaImgState::Valid).to_bytes(),
        );
        let (mut img0, len0) = build_app_image(0x4008_1000, 0xA1);
        img0.bytes[40] ^= 0xFF;
        let (img1, len1) = build_app_image(0x4008_2000, 0xB2);
        flash.write_raw(OTA0_OFFSET, &img0.bytes[..len0]);
        flash.write_raw(OTA1_OFFSET, &img1.bytes[..len1]);

        let mut m = Mocks::new();
        assert_eq!(m.boot(&mut flash), Ok(0x4008_2000));
        assert_eq!(&m.ram.data[..32], &[0xB2; 32]);

        let rec0 = read_otadata_entry(&mut flash, OTADATA_OFFSET);
        assert_eq!(rec0.ota_seq, 1);
        assert_eq!(rec0.state(), OtaImgState::Valid);
        assert_eq!(flash.erases, 0);
        // Sector 1 untouched (still erased).
        let rec1 = read_otadata_entry(&mut flash, OTADATA_OFFSET + 0x1000);
        assert_eq!(rec1.ota_seq, u32::MAX);
        assert_eq!(m.wdt.last_stage, BOOT_STAGE_IMAGE_LOADED);
    }

    #[test]
    fn failing_factory_never_writes_otadata() {
        // Blank otadata: factory is tried first, fails, ota_0 boots.
        let mut flash = SparseFlash::<8>::new();
        write_factory_partitions(&mut flash);
        let (mut fac, fac_len) = build_app_image(0x4008_3000, 0xC3);
        fac.bytes[40] ^= 0xFF;
        let (img0, len0) = build_app_image(0x4008_1000, 0xA1);
        flash.write_raw(FACTORY_OFFSET, &fac.bytes[..fac_len]);
        flash.write_raw(OTA0_OFFSET, &img0.bytes[..len0]);

        let mut m = Mocks::new();
        assert_eq!(m.boot(&mut flash), Ok(0x4008_1000));
        assert_eq!(flash.writes + flash.erases, 0);
        assert!(m
            .wdt
            .stages()
            .contains(&candidate_breadcrumb(BOOT_FAIL_VERIFY, 0)));

        // otadata selects ota_0 (slot 0, same slot_index as factory): both
        // ota_0 and factory fail, and neither failure rewrites otadata.
        let mut flash = SparseFlash::<8>::new();
        write_factory_partitions(&mut flash);
        flash.write_raw(
            OTADATA_OFFSET,
            &OtaSelectEntry::new(1, OtaImgState::Valid).to_bytes(),
        );
        let (mut img0, len0) = build_app_image(0x4008_1000, 0xA1);
        img0.bytes[40] ^= 0xFF;
        flash.write_raw(FACTORY_OFFSET, &fac.bytes[..fac_len]);
        flash.write_raw(OTA0_OFFSET, &img0.bytes[..len0]);

        let mut m = Mocks::new();
        assert_eq!(m.boot(&mut flash), Err(BootError::NoBootableImage));
        assert_eq!(flash.writes + flash.erases, 0);
        let rec0 = read_otadata_entry(&mut flash, OTADATA_OFFSET);
        assert_eq!(rec0.state(), OtaImgState::Valid);
        assert_eq!(m.wdt.feeds_after_otadata, 2);
    }

    #[test]
    fn otadata_write_error_sets_non_fatal_flag_on_breadcrumbs() {
        let mut flash = SparseFlash::<8>::new();
        write_standard_partitions(&mut flash);
        // Deferred New -> PendingVerify commit needs a write after verify/load,
        // which fails; BOOT_STAGE_OTADATA_OK precedes that commit, while
        // BOOT_STAGE_IMAGE_LOADED and BOOT_STAGE_JUMP_ENTRY carry the flag.
        flash.write_raw(
            OTADATA_OFFSET,
            &OtaSelectEntry::new(1, OtaImgState::New).to_bytes(),
        );
        let (img0, len0) = build_app_image(0x4008_1000, 0xA1);
        flash.write_raw(OTA0_OFFSET, &img0.bytes[..len0]);
        flash.fail_writes = true;

        let mut m = Mocks::new();
        assert_eq!(m.boot(&mut flash), Ok(0x4008_1000));
        assert!(m.wdt.stages().contains(&BOOT_STAGE_OTADATA_OK));
        assert_eq!(
            m.wdt.last_stage,
            BOOT_STAGE_IMAGE_LOADED | BOOT_FLAG_OTADATA_WRITE_ERROR
        );

        // The flag survives into the jump-entry breadcrumb.
        record_jump_entry_breadcrumb(&mut m.wdt);
        assert_eq!(
            m.wdt.last_stage,
            BOOT_STAGE_JUMP_ENTRY | BOOT_FLAG_OTADATA_WRITE_ERROR
        );

        // When PendingVerify -> Aborted fails during select_otadata, the flag
        // is already set on BOOT_STAGE_OTADATA_OK and all later breadcrumbs.
        let mut flash_abort = SparseFlash::<8>::new();
        write_standard_partitions(&mut flash_abort);
        flash_abort.write_raw(
            OTADATA_OFFSET,
            &OtaSelectEntry::new(2, OtaImgState::PendingVerify).to_bytes(),
        );
        flash_abort.write_raw(
            OTADATA_OFFSET + 0x1000,
            &OtaSelectEntry::new(1, OtaImgState::Valid).to_bytes(),
        );
        flash_abort.write_raw(OTA0_OFFSET, &img0.bytes[..len0]);
        flash_abort.fail_writes = true;
        let mut m_abort = Mocks::new();
        assert_eq!(m_abort.boot(&mut flash_abort), Ok(0x4008_1000));
        assert!(m_abort
            .wdt
            .stages()
            .contains(&(BOOT_STAGE_OTADATA_OK | BOOT_FLAG_OTADATA_WRITE_ERROR)));
        assert_eq!(
            m_abort.wdt.last_stage,
            BOOT_STAGE_IMAGE_LOADED | BOOT_FLAG_OTADATA_WRITE_ERROR
        );

        // Without a write error the flag stays clear.
        let mut flash = SparseFlash::<8>::new();
        write_standard_partitions(&mut flash);
        flash.write_raw(OTA0_OFFSET, &img0.bytes[..len0]);
        let mut m = Mocks::new();
        assert_eq!(m.boot(&mut flash), Ok(0x4008_1000));
        assert_eq!(m.wdt.last_stage, BOOT_STAGE_IMAGE_LOADED);
        record_jump_entry_breadcrumb(&mut m.wdt);
        assert_eq!(m.wdt.last_stage, BOOT_STAGE_JUMP_ENTRY);
    }

    #[test]
    fn failing_selected_slot_with_broken_writes_still_falls_back_unflagged() {
        // No otadata write is attempted on a candidate failure, so even a
        // flash that rejects all writes neither blocks the fallback nor sets
        // the non-fatal write-error flag.
        let mut flash = SparseFlash::<8>::new();
        write_standard_partitions(&mut flash);
        flash.write_raw(
            OTADATA_OFFSET,
            &OtaSelectEntry::new(1, OtaImgState::Valid).to_bytes(),
        );
        let (mut img0, len0) = build_app_image(0x4008_1000, 0xA1);
        img0.bytes[40] ^= 0xFF;
        let (img1, len1) = build_app_image(0x4008_2000, 0xB2);
        flash.write_raw(OTA0_OFFSET, &img0.bytes[..len0]);
        flash.write_raw(OTA1_OFFSET, &img1.bytes[..len1]);
        flash.fail_writes = true;

        let mut m = Mocks::new();
        assert_eq!(m.boot(&mut flash), Ok(0x4008_2000));
        assert!(m.wdt.stages().contains(&BOOT_STAGE_OTADATA_OK));
        assert!(m
            .wdt
            .stages()
            .contains(&candidate_breadcrumb(BOOT_FAIL_VERIFY, 0)));
        assert_eq!(m.wdt.last_stage, BOOT_STAGE_IMAGE_LOADED);
        let rec0 = read_otadata_entry(&mut flash, OTADATA_OFFSET);
        assert_eq!(rec0.state(), OtaImgState::Valid);
    }

    #[test]
    fn otadata_write_failure_leaving_no_candidate_sets_write_error_flag() {
        // Both records PendingVerify and no factory partition: rollback
        // excludes every slot. The abort writes fail, so the failure
        // breadcrumb must carry the otadata write-error flag.
        let mut flash = SparseFlash::<8>::new();
        write_standard_partitions(&mut flash);
        flash.write_raw(
            OTADATA_OFFSET,
            &OtaSelectEntry::new(2, OtaImgState::PendingVerify).to_bytes(),
        );
        flash.write_raw(
            OTADATA_OFFSET + 0x1000,
            &OtaSelectEntry::new(1, OtaImgState::PendingVerify).to_bytes(),
        );
        flash.fail_writes = true;

        let mut m = Mocks::new();
        assert!(matches!(
            m.boot(&mut flash),
            Err(BootError::OtaSelect(OtaSelectError::WriteFailed(
                FlashError::EraseFailed
            )))
        ));
        assert_eq!(
            m.wdt.last_stage,
            BOOT_FAIL_OTADATA | BOOT_FLAG_OTADATA_WRITE_ERROR
        );
    }

    /// Flash that fails exactly one read inside `[fail_at, fail_at + 0x100)`.
    struct FlakyFlash<'a, const N: usize> {
        inner: &'a mut SparseFlash<N>,
        fail_at: u32,
        armed: bool,
    }

    impl<const N: usize> FlashIo for FlakyFlash<'_, N> {
        fn capacity_bytes(&self) -> u32 {
            self.inner.capacity_bytes()
        }

        fn read(&mut self, offset: u32, buf: &mut [u8]) -> Result<(), FlashError> {
            let in_window = offset >= self.fail_at
                && offset.checked_sub(self.fail_at).is_some_and(|d| d < 0x100);
            if self.armed && in_window {
                self.armed = false;
                return Err(FlashError::ReadFailed);
            }
            self.inner.read(offset, buf)
        }
        fn write(&mut self, offset: u32, data: &[u8]) -> Result<(), FlashError> {
            self.inner.write(offset, data)
        }
        fn erase_sector(&mut self, sector: u32) -> Result<(), FlashError> {
            self.inner.erase_sector(sector)
        }
    }

    /// Regression (adversarial review): a single transient flash read error
    /// while verifying the selected image must not persist anything to
    /// otadata. Like ESP-IDF, the bootloader retries on the next boot; it
    /// never invalidates a slot itself (rollback is PendingVerify -> Aborted).
    #[test]
    fn transient_read_error_does_not_invalidate_valid_image() {
        let mut flash = SparseFlash::<8>::new();
        write_standard_partitions(&mut flash);
        flash.write_raw(
            OTADATA_OFFSET,
            &OtaSelectEntry::new(1, OtaImgState::Valid).to_bytes(),
        );
        let (img0, len0) = build_app_image(0x4008_1000, 0xA1);
        flash.write_raw(OTA0_OFFSET, &img0.bytes[..len0]);
        // ota_1 left erased (never OTA'd yet).
        {
            let mut flaky = FlakyFlash {
                inner: &mut flash,
                fail_at: OTA0_OFFSET + 0x20,
                armed: true,
            };
            let mut m = Mocks::new();
            assert_eq!(m.boot(&mut flaky), Err(BootError::NoBootableImage));
        }
        // Fault gone: a healthy flash with an intact, valid ota_0.
        let rec0 = read_otadata_entry(&mut flash, OTADATA_OFFSET);
        assert_eq!(rec0.state(), OtaImgState::Valid);
        let mut m = Mocks::new();
        assert_eq!(m.boot(&mut flash), Ok(0x4008_1000));
    }

    #[test]
    fn new_candidate_transient_verify_error_preserves_new_and_boots_on_retry() {
        let mut flash = SparseFlash::<8>::new();
        write_standard_partitions(&mut flash);
        // seq=1 -> ota_0 New; seq=2 is not present; ota_1 holds a valid fallback.
        flash.write_raw(
            OTADATA_OFFSET,
            &OtaSelectEntry::new(1, OtaImgState::New).to_bytes(),
        );
        let (img0, len0) = build_app_image(0x4008_1000, 0xA1);
        let (img1, len1) = build_app_image(0x4008_2000, 0xB2);
        flash.write_raw(OTA0_OFFSET, &img0.bytes[..len0]);
        flash.write_raw(OTA1_OFFSET, &img1.bytes[..len1]);

        // Boot 1: single transient flash read error during verify_app_image on ota_0.
        {
            let mut flaky = FlakyFlash {
                inner: &mut flash,
                fail_at: OTA0_OFFSET + 0x20,
                armed: true,
            };
            let mut m = Mocks::new();
            assert_eq!(m.boot(&mut flaky), Ok(0x4008_2000));
            assert_eq!(&m.ram.data[..32], &[0xB2; 32]);
        }

        // ota_0 never booted, so otadata must remain New with zero erases/writes.
        assert_eq!(flash.erases, 0);
        assert_eq!(flash.writes, 0);
        assert_eq!(
            read_otadata_entry(&mut flash, OTADATA_OFFSET).state(),
            OtaImgState::New
        );

        // Boot 2: fault gone -> ota_0 verifies, loads, and transitions to PendingVerify.
        let mut m = Mocks::new();
        assert_eq!(m.boot(&mut flash), Ok(0x4008_1000));
        assert_eq!(&m.ram.data[..32], &[0xA1; 32]);
        assert_eq!(flash.erases, 1);
        assert_eq!(
            read_otadata_entry(&mut flash, OTADATA_OFFSET).state(),
            OtaImgState::PendingVerify
        );
    }

    #[test]
    fn new_candidate_unsupported_chip_rev_falls_back_without_committing_pending_verify() {
        let mut flash = SparseFlash::<8>::new();
        write_standard_partitions(&mut flash);
        flash.write_raw(
            OTADATA_OFFSET,
            &OtaSelectEntry::new(1, OtaImgState::New).to_bytes(),
        );
        // ota_0 requires silicon rev 3.00; ota_1 runs on rev 1.00.
        let (img0, len0) = build_app_image_with_min_rev(0x4008_1000, 0xA1, 300);
        let (img1, len1) = build_app_image_with_min_rev(0x4008_2000, 0xB2, 0);
        flash.write_raw(OTA0_OFFSET, &img0.bytes[..len0]);
        flash.write_raw(OTA1_OFFSET, &img1.bytes[..len1]);

        let mut m = Mocks::new();
        m.ram.chip_rev = Some(100);
        assert_eq!(m.boot(&mut flash), Ok(0x4008_2000));
        assert!(m
            .wdt
            .stages()
            .contains(&candidate_breadcrumb(BOOT_FAIL_LOAD_MAP, 0)));
        assert_eq!(flash.erases, 0);
        assert_eq!(flash.writes, 0);
        assert_eq!(
            read_otadata_entry(&mut flash, OTADATA_OFFSET).state(),
            OtaImgState::New
        );
    }

    #[test]
    fn new_candidate_failing_factory_fallback_never_commits_ota_pending_verify() {
        let mut flash = SparseFlash::<8>::new();
        write_factory_partitions(&mut flash);
        flash.write_raw(
            OTADATA_OFFSET,
            &OtaSelectEntry::new(1, OtaImgState::New).to_bytes(),
        );
        let (mut img0, len0) = build_app_image(0x4008_1000, 0xA1);
        img0.bytes[40] ^= 0xFF; // corrupt ota_0
        let (fac, fac_len) = build_app_image(0x4008_3000, 0xC3);
        flash.write_raw(OTA0_OFFSET, &img0.bytes[..len0]);
        flash.write_raw(FACTORY_OFFSET, &fac.bytes[..fac_len]);

        // Factory also has slot_index == 0 (with is_ota == false), so it must
        // not trigger ota_0's PendingVerify commit.
        let mut m = Mocks::new();
        assert_eq!(m.boot(&mut flash), Ok(0x4008_3000));
        assert_eq!(flash.erases, 0);
        assert_eq!(flash.writes, 0);
        assert_eq!(
            read_otadata_entry(&mut flash, OTADATA_OFFSET).state(),
            OtaImgState::New
        );
    }

    #[test]
    fn pending_verify_rollback_to_new_alt_defers_commit_until_alt_verifies() {
        let mut flash = SparseFlash::<8>::new();
        write_standard_partitions(&mut flash);
        // seq=2 -> ota_1 (PendingVerify, prior unconfirmed boot);
        // seq=1 -> ota_0 (New, alternate candidate).
        flash.write_raw(
            OTADATA_OFFSET,
            &OtaSelectEntry::new(2, OtaImgState::PendingVerify).to_bytes(),
        );
        flash.write_raw(
            OTADATA_OFFSET + 0x1000,
            &OtaSelectEntry::new(1, OtaImgState::New).to_bytes(),
        );
        let (img0, len0) = build_app_image(0x4008_1000, 0xA1);
        flash.write_raw(OTA0_OFFSET, &img0.bytes[..len0]);

        // Boot 1: ota_0 hits a transient read failure during verification.
        {
            let mut flaky = FlakyFlash {
                inner: &mut flash,
                fail_at: OTA0_OFFSET + 0x20,
                armed: true,
            };
            let mut m = Mocks::new();
            assert_eq!(m.boot(&mut flaky), Err(BootError::NoBootableImage));
        }

        // Prior unconfirmed boot (sector 0) is Aborted, while unbooted alt
        // (sector 1) remains New.
        assert_eq!(
            read_otadata_entry(&mut flash, OTADATA_OFFSET).state(),
            OtaImgState::Aborted
        );
        assert_eq!(
            read_otadata_entry(&mut flash, OTADATA_OFFSET + 0x1000).state(),
            OtaImgState::New
        );

        // Boot 2: fault gone -> ota_0 verifies, loads, and commits PendingVerify.
        let mut m = Mocks::new();
        assert_eq!(m.boot(&mut flash), Ok(0x4008_1000));
        assert_eq!(
            read_otadata_entry(&mut flash, OTADATA_OFFSET + 0x1000).state(),
            OtaImgState::PendingVerify
        );
    }

    #[test]
    fn record_jump_entry_breadcrumb_requires_valid_non_failure_tag_for_bit14() {
        // Arbitrary untagged STORE0 values with bit 14 set must not leak into
        // BOOT_STAGE_JUMP_ENTRY.
        for raw_store0 in [0x0000_4000u32, 0xDEAD_4000, 0xFFFF_FFFF] {
            let mut wdt = MockWdt::new();
            wdt.last_stage = raw_store0;
            record_jump_entry_breadcrumb(&mut wdt);
            assert_eq!(wdt.last_stage, BOOT_STAGE_JUMP_ENTRY, "{raw_store0:#x}");
        }

        // A tagged failure breadcrumb carrying bit 14 from a previous boot
        // must not leak into a jump-entry breadcrumb.
        let mut wdt = MockWdt::new();
        wdt.last_stage = BOOT_FAIL_OTADATA | BOOT_FLAG_OTADATA_WRITE_ERROR;
        record_jump_entry_breadcrumb(&mut wdt);
        assert_eq!(wdt.last_stage, BOOT_STAGE_JUMP_ENTRY);

        // A valid non-failure tagged breadcrumb carrying bit 14 preserves it.
        let mut wdt = MockWdt::new();
        wdt.last_stage = BOOT_STAGE_IMAGE_LOADED | BOOT_FLAG_OTADATA_WRITE_ERROR;
        record_jump_entry_breadcrumb(&mut wdt);
        assert_eq!(
            wdt.last_stage,
            BOOT_STAGE_JUMP_ENTRY | BOOT_FLAG_OTADATA_WRITE_ERROR
        );
    }

    #[test]
    fn fatal_reset_with_backoff_delays_500ms_before_sw_reset() {
        use core::cell::Cell;

        struct ResetOrderWdt<'a> {
            options0: u32,
            reset_triggered: &'a Cell<bool>,
        }

        impl WdtMmio for ResetOrderWdt<'_> {
            fn read_u32(&self, reg: WdtReg) -> u32 {
                if reg == WdtReg::RtcCntlOptions0 {
                    self.options0
                } else {
                    0
                }
            }

            fn write_u32(&mut self, reg: WdtReg, val: u32) {
                if reg == WdtReg::RtcCntlOptions0 {
                    self.options0 = val;
                    if (val & (1 << 31)) != 0 {
                        self.reset_triggered.set(true);
                    }
                }
            }
        }

        let reset_triggered = Cell::new(false);
        let mut wdt = ResetOrderWdt {
            options0: 0x0000_005A,
            reset_triggered: &reset_triggered,
        };
        let mut delay_calls = 0u32;
        let mut total_us = 0u32;

        fatal_reset_with_backoff(&mut wdt, |us| {
            assert!(
                !reset_triggered.get(),
                "backoff delay must complete before trigger_sw_reset"
            );
            delay_calls += 1;
            total_us += us;
        });

        assert_eq!(delay_calls, FATAL_RESET_BACKOFF_STEPS);
        assert_eq!(total_us, FATAL_RESET_BACKOFF_US);
        assert_eq!(FATAL_RESET_BACKOFF_US, 500_000);
        assert!(reset_triggered.get());
        assert_eq!(wdt.options0, 0x0000_005A | (1 << 31));

        // Verify all three fatal paths in run_xtensa_boot route through
        // fatal_reset_xtensa instead of invoking trigger_sw_reset directly.
        let prod_src = include_str!("boot.rs")
            .split("#[cfg(test)]")
            .next()
            .expect("boot.rs must have production source before #[cfg(test)]");
        let xtensa_boot = prod_src
            .split("pub fn run_xtensa_boot() -> !")
            .nth(1)
            .expect("run_xtensa_boot must exist in boot.rs");
        assert_eq!(
            xtensa_boot.matches("fatal_reset_xtensa(&mut wdt)").count(),
            3,
            "all three fatal paths in run_xtensa_boot must use fatal_reset_xtensa"
        );
        assert!(
            !xtensa_boot.contains("trigger_sw_reset("),
            "run_xtensa_boot must not bypass fatal_reset_xtensa"
        );
    }

    #[test]
    fn sparse_flash_enforces_rom_alignment_bounds_and_protected_floor() {
        let mut flash = SparseFlash::<8>::with_chip_size(0x4_0000);

        // Fixture setup must not pollute FlashIo write counters.
        write_realistic_5_entry_partitions(&mut flash);
        assert_eq!(flash.writes, 0);
        assert_eq!(flash.last_write_offset, 0);

        // Protected bootloader / partition table floor (< 0x9000 / sector < 9).
        assert_eq!(
            flash.write(PARTITION_TABLE_OFFSET, &[0xAA; 4]),
            Err(FlashError::OutOfBounds)
        );
        assert_eq!(
            flash.write(MIN_WRITABLE_FLASH_OFFSET - 4, &[0xAA; 4]),
            Err(FlashError::OutOfBounds)
        );
        assert_eq!(
            flash.erase_sector(MIN_WRITABLE_FLASH_SECTOR - 1),
            Err(FlashError::OutOfBounds)
        );

        // 4-byte alignment checks on FlashIo::write.
        assert_eq!(
            flash.write(MIN_WRITABLE_FLASH_OFFSET + 1, &[0xAA; 4]),
            Err(FlashError::UnalignedLength)
        );
        assert_eq!(
            flash.write(MIN_WRITABLE_FLASH_OFFSET, &[0xAA; 3]),
            Err(FlashError::UnalignedLength)
        );

        // Out-of-bounds and overflow checks on read, write, and erase_sector.
        let mut buf = [0u8; 4];
        assert_eq!(flash.read(0x4_0000, &mut buf), Err(FlashError::OutOfBounds));
        assert_eq!(
            flash.read(u32::MAX - 1, &mut buf),
            Err(FlashError::OutOfBounds)
        );
        assert_eq!(
            flash.write(0x4_0000, &[0xAA; 4]),
            Err(FlashError::OutOfBounds)
        );
        assert_eq!(
            flash.write(u32::MAX - 3, &[0xAA; 8]),
            Err(FlashError::OutOfBounds)
        );
        assert_eq!(
            flash.erase_sector(0x4_0000 / (FLASH_SECTOR_SIZE as u32)),
            Err(FlashError::OutOfBounds)
        );

        // Valid aligned write and erase at MIN_WRITABLE_FLASH_OFFSET succeed.
        assert_eq!(flash.write(MIN_WRITABLE_FLASH_OFFSET, &[0x55; 4]), Ok(()));
        assert_eq!(flash.erase_sector(MIN_WRITABLE_FLASH_SECTOR), Ok(()));
    }

    #[test]
    fn integrity_mismatch_aborts_boot_instead_of_in_place_fallback() {
        // Flash returns intact bytes during verify_app_image, then mutates one
        // payload byte on the subsequent load_ram_and_map_mmu read (TOCTOU).
        struct TamperOnSecondReadFlash<'a, const N: usize> {
            inner: &'a mut SparseFlash<N>,
            target_offset: u32,
            hits: usize,
        }

        impl<const N: usize> FlashIo for TamperOnSecondReadFlash<'_, N> {
            fn capacity_bytes(&self) -> u32 {
                self.inner.capacity_bytes()
            }

            fn read(&mut self, offset: u32, buf: &mut [u8]) -> Result<(), FlashError> {
                self.inner.read(offset, buf)?;
                let end = offset.saturating_add(buf.len() as u32);
                if self.target_offset >= offset && self.target_offset < end {
                    self.hits += 1;
                    if self.hits >= 2 {
                        let idx = (self.target_offset - offset) as usize;
                        buf[idx] ^= 0xFF;
                    }
                }
                Ok(())
            }

            fn write(&mut self, offset: u32, data: &[u8]) -> Result<(), FlashError> {
                self.inner.write(offset, data)
            }

            fn erase_sector(&mut self, sector: u32) -> Result<(), FlashError> {
                self.inner.erase_sector(sector)
            }
        }

        let mut flash = SparseFlash::<8>::new();
        write_standard_partitions(&mut flash);
        flash.write_raw(
            OTADATA_OFFSET,
            &OtaSelectEntry::new(1, OtaImgState::Valid).to_bytes(),
        );
        let (img0, len0) = build_app_image(0x4008_1000, 0xA1);
        let (img1, len1) = build_app_image(0x4008_2000, 0xB2);
        flash.write_raw(OTA0_OFFSET, &img0.bytes[..len0]);
        flash.write_raw(OTA1_OFFSET, &img1.bytes[..len1]);

        // Segment 0 is DROM (32 B at +24+8), Segment 1 is RAM (32 B at +24+8+32+8 = +72).
        let mut tamper_flash = TamperOnSecondReadFlash {
            inner: &mut flash,
            target_offset: OTA0_OFFSET + 72,
            hits: 0,
        };
        let mut m = Mocks::new();
        assert_eq!(m.boot(&mut tamper_flash), Err(BootError::IntegrityFault));
        assert_eq!(
            m.wdt.last_stage,
            candidate_breadcrumb(BOOT_FAIL_LOAD_MAP, 0)
        );
    }

    #[test]
    fn active_valid_corrupt_guards_pending_verify_and_new_alternate_slots() {
        fn write_two_ota_and_factory<const N: usize>(flash: &mut SparseFlash<N>) {
            let mut raw = [0xFFu8; 160];
            let e_otadata = make_part_entry(
                PART_TYPE_DATA,
                PART_SUBTYPE_DATA_OTA,
                OTADATA_OFFSET,
                OTADATA_SIZE,
            );
            let e_ota0 =
                make_part_entry(PART_TYPE_APP, PART_SUBTYPE_OTA_MIN, OTA0_OFFSET, OTA0_SIZE);
            let e_ota1 = make_part_entry(
                PART_TYPE_APP,
                PART_SUBTYPE_OTA_MIN + 1,
                OTA1_OFFSET,
                OTA1_SIZE,
            );
            let e_factory = make_part_entry(
                PART_TYPE_APP,
                PART_SUBTYPE_FACTORY,
                FACTORY_OFFSET,
                FACTORY_SIZE,
            );
            raw[0..32].copy_from_slice(&e_otadata);
            raw[32..64].copy_from_slice(&e_ota0);
            raw[64..96].copy_from_slice(&e_ota1);
            raw[96..128].copy_from_slice(&e_factory);
            let md5 = encode_md5_entry(&raw[..128]);
            raw[128..160].copy_from_slice(&md5);
            flash.write_raw(PARTITION_TABLE_OFFSET, &raw);
        }

        // Case 1: active slot 1 is Valid (corrupt image), alternate slot 0 is
        // PendingVerify. Boot must skip PendingVerify slot 0 and boot factory.
        let mut flash = SparseFlash::<8>::new();
        write_two_ota_and_factory(&mut flash);
        flash.write_raw(
            OTADATA_OFFSET,
            &OtaSelectEntry::new(2, OtaImgState::Valid).to_bytes(),
        );
        flash.write_raw(
            OTADATA_OFFSET + 0x1000,
            &OtaSelectEntry::new(1, OtaImgState::PendingVerify).to_bytes(),
        );
        let (mut bad1, len1) = build_app_image(0x4008_2000, 0xB2);
        bad1.bytes[40] ^= 0xFF;
        let (good0, len0) = build_app_image(0x4008_1000, 0xA1);
        let (good_factory, len_f) = build_app_image(0x4008_3000, 0xC3);
        flash.write_raw(OTA1_OFFSET, &bad1.bytes[..len1]);
        flash.write_raw(OTA0_OFFSET, &good0.bytes[..len0]);
        flash.write_raw(FACTORY_OFFSET, &good_factory.bytes[..len_f]);

        let mut m = Mocks::new();
        assert_eq!(m.boot(&mut flash), Ok(0x4008_3000));

        // Case 2: active slot 1 is Valid (corrupt image), alternate slot 0 is
        // New. Boot falls through to slot 0 and commits New -> PendingVerify.
        let mut flash2 = SparseFlash::<8>::new();
        write_two_ota_and_factory(&mut flash2);
        flash2.write_raw(
            OTADATA_OFFSET,
            &OtaSelectEntry::new(2, OtaImgState::Valid).to_bytes(),
        );
        flash2.write_raw(
            OTADATA_OFFSET + 0x1000,
            &OtaSelectEntry::new(1, OtaImgState::New).to_bytes(),
        );
        flash2.write_raw(OTA1_OFFSET, &bad1.bytes[..len1]);
        flash2.write_raw(OTA0_OFFSET, &good0.bytes[..len0]);
        flash2.write_raw(FACTORY_OFFSET, &good_factory.bytes[..len_f]);

        let mut m2 = Mocks::new();
        assert_eq!(m2.boot(&mut flash2), Ok(0x4008_1000));
        assert_eq!(
            read_otadata_entry(&mut flash2, OTADATA_OFFSET + 0x1000).state(),
            OtaImgState::PendingVerify
        );
    }

    #[test]
    fn otadata_non_erase_write_error_sets_flag_while_read_oob_does_not() {
        struct OobOnEraseFlash<'a, const N: usize> {
            inner: &'a mut SparseFlash<N>,
        }
        impl<const N: usize> FlashIo for OobOnEraseFlash<'_, N> {
            fn capacity_bytes(&self) -> u32 {
                self.inner.capacity_bytes()
            }
            fn read(&mut self, offset: u32, buf: &mut [u8]) -> Result<(), FlashError> {
                self.inner.read(offset, buf)
            }
            fn write(&mut self, offset: u32, data: &[u8]) -> Result<(), FlashError> {
                self.inner.write(offset, data)
            }
            fn erase_sector(&mut self, _sector: u32) -> Result<(), FlashError> {
                Err(FlashError::OutOfBounds)
            }
        }

        let mut flash = SparseFlash::<8>::new();
        write_standard_partitions(&mut flash);
        flash.write_raw(
            OTADATA_OFFSET,
            &OtaSelectEntry::new(2, OtaImgState::PendingVerify).to_bytes(),
        );
        flash.write_raw(
            OTADATA_OFFSET + 0x1000,
            &OtaSelectEntry::new(1, OtaImgState::PendingVerify).to_bytes(),
        );
        let mut oob_flash = OobOnEraseFlash { inner: &mut flash };
        let mut m = Mocks::new();
        assert_eq!(
            m.boot(&mut oob_flash),
            Err(BootError::OtaSelect(OtaSelectError::WriteFailed(
                FlashError::OutOfBounds
            )))
        );
        assert_eq!(
            m.wdt.last_stage,
            BOOT_FAIL_OTADATA | BOOT_FLAG_OTADATA_WRITE_ERROR
        );
    }

    #[test]
    fn run_xtensa_boot_holds_app_cpu_and_brownout_before_pll_and_flash() {
        assert_eq!(
            BOOT_FAIL_PANIC & 0xFFFF_0000,
            BOOT_BREADCRUMB_TAG,
            "BOOT_FAIL_PANIC must carry BOOT_BREADCRUMB_TAG"
        );
        assert_ne!(BOOT_FAIL_PANIC & BOOT_BREADCRUMB_FAILURE, 0);
        assert_ne!(BOOT_FAIL_PANIC, BOOT_FAIL_NO_BOOTABLE_IMAGE);

        let prod_src = include_str!("boot.rs")
            .split("#[cfg(test)]")
            .next()
            .expect("boot.rs production source");
        let xtensa_boot = prod_src
            .split("pub fn run_xtensa_boot() -> !")
            .nth(1)
            .expect("run_xtensa_boot must exist");
        let app_reset_pos = xtensa_boot
            .find("hold_app_cpu_in_reset(&mut wdt)")
            .expect("hold_app_cpu_in_reset must run in run_xtensa_boot");
        let brownout_pos = xtensa_boot
            .find("configure_brownout_and_isolation(&mut wdt)")
            .expect("configure_brownout_and_isolation must run in run_xtensa_boot");
        let gpio_take_pos = xtensa_boot
            .find("XtensaGpioMmio::take()")
            .expect("XtensaGpioMmio::take must exist");
        let clk_take_pos = xtensa_boot
            .find("XtensaClockMmio::take()")
            .expect("XtensaClockMmio::take must exist");
        let rom_flash_pos = xtensa_boot
            .find("RomFlash::take()")
            .expect("RomFlash::take must exist");
        let bbpll_pos = xtensa_boot
            .find("configure_bbpll_240m_apb_80m(&mut clk, &mut wdt)")
            .expect("configure_bbpll_240m_apb_80m must borrow clk and wdt");
        let attach_pos = xtensa_boot
            .find("attach_flash_4mb_dio(&mut gpio, &mut clk, &mut flash, &mut cache)")
            .expect("attach_flash_4mb_dio must borrow gpio, clk, flash, and cache");
        assert!(gpio_take_pos < app_reset_pos);
        assert!(app_reset_pos < clk_take_pos);
        assert!(app_reset_pos < rom_flash_pos);
        assert!(brownout_pos < bbpll_pos);
        assert!(bbpll_pos < attach_pos);
        assert!(!xtensa_boot.contains("XtensaGpioMmio;"));
        assert!(!xtensa_boot.contains("XtensaClockMmio;"));
    }
}
