//! Timed long-hold GPIO strap sampling and factory-reset partition erase.

use crate::boot::BootError;
use crate::config::{EraseOtaPolicy, PinTriggerLevel};
use crate::gpio16::GpioMmio;
use crate::partitions::{PartitionLayout, PartitionSpan};
use crate::rom_boundary::{FlashError, FlashIo, FLASH_SECTOR_SIZE};

const SECTOR_BYTES: u32 = FLASH_SECTOR_SIZE as u32;
use crate::soc::ensure;
use crate::wdt::{rtc_wdt_feed, WdtMmio};

/// Maximum supported strap hold duration in seconds.
const MAX_HOLD_SEC: u8 = 60;
/// Maximum hold-loop iterations (`60 * 1000` ms) for static loop bounds.
const MAX_HOLD_MS: usize = 60_000;
/// Maximum sectors erased in a single factory-reset pass (`16 MiB / 4 KiB`).
const MAX_ERASE_SECTORS: u32 = 4096;

/// Error returned by GPIO strap configuration or timed hold sampling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StrapError {
    /// Strap GPIO pin is invalid, reserved, or unreadable.
    InvalidPin,
    /// Hold duration is `0` or exceeds `60` seconds.
    InvalidHoldTime,
    /// Underlying flash error during strap-triggered erase.
    Flash(FlashError),
}

impl From<FlashError> for StrapError {
    #[inline]
    fn from(err: FlashError) -> Self {
        Self::Flash(err)
    }
}

/// Internal pull resistor mode configured for a strap GPIO input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StrapPullMode {
    /// Enable internal pull-up (for active-low straps).
    PullUp,
    /// Enable internal pull-down (for active-high straps).
    PullDown,
}

/// Result of sampling a timed GPIO strap hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StrapHoldOutcome {
    /// Pin was not active at boot entry.
    NotHeld,
    /// Pin was active initially but released before `hold_sec` elapsed.
    ShortHold,
    /// Pin remained continuously active for the full `hold_sec` window.
    LongHold,
}

const fn is_level_active(raw_high: bool, level: PinTriggerLevel) -> bool {
    match level {
        PinTriggerLevel::ActiveLow => !raw_high,
        PinTriggerLevel::ActiveHigh => raw_high,
    }
}

/// Configures `pin` as a pulled input and samples it every `1` ms for
/// `hold_sec` seconds while feeding `RTC_WDT` every `256` ms.
///
/// # Errors
/// Returns [`StrapError::InvalidHoldTime`] if `hold_sec` is outside `1..=60`,
/// or [`StrapError::InvalidPin`] if `pin` is invalid or unreadable.
pub fn check_long_hold_gpio<G: GpioMmio, W: WdtMmio>(
    gpio: &mut G,
    wdt: &mut W,
    pin: u8,
    level: PinTriggerLevel,
    hold_sec: u8,
    mut delay_1ms: impl FnMut(),
) -> Result<StrapHoldOutcome, StrapError> {
    ensure(
        (1..=MAX_HOLD_SEC).contains(&hold_sec),
        StrapError::InvalidHoldTime,
    )?;
    ensure(pin <= 39, StrapError::InvalidPin)?;
    let pull = match level {
        PinTriggerLevel::ActiveLow => StrapPullMode::PullUp,
        PinTriggerLevel::ActiveHigh => StrapPullMode::PullDown,
    };
    gpio.configure_strap_input(pin, pull)?;
    let initial = gpio.read_gpio_level(pin).ok_or(StrapError::InvalidPin)?;
    if !is_level_active(initial, level) {
        return Ok(StrapHoldOutcome::NotHeld);
    }
    let total_ms = usize::from(hold_sec).saturating_mul(1000);
    for ms in 0..MAX_HOLD_MS {
        if ms >= total_ms {
            break;
        }
        delay_1ms();
        if ms.is_multiple_of(256) {
            rtc_wdt_feed(wdt);
        }
        let sample = gpio.read_gpio_level(pin).ok_or(StrapError::InvalidPin)?;
        if !is_level_active(sample, level) {
            return Ok(StrapHoldOutcome::ShortHold);
        }
    }
    Ok(StrapHoldOutcome::LongHold)
}

fn erase_span_sectors<F: FlashIo, W: WdtMmio>(
    flash: &mut F,
    wdt: &mut W,
    span: PartitionSpan,
) -> Result<(), BootError> {
    ensure(
        span.offset.is_multiple_of(SECTOR_BYTES) && span.size.is_multiple_of(SECTOR_BYTES),
        BootError::HardwareInit,
    )?;
    let start_sector = span.offset / SECTOR_BYTES;
    let sector_count = span.size / SECTOR_BYTES;
    ensure(sector_count <= MAX_ERASE_SECTORS, BootError::HardwareInit)?;
    for idx in 0..MAX_ERASE_SECTORS {
        if idx >= sector_count {
            break;
        }
        flash
            .erase_sector(start_sector + idx)
            .map_err(|_| BootError::HardwareInit)?;
        if idx.is_multiple_of(16) {
            rtc_wdt_feed(wdt);
        }
    }
    Ok(())
}

fn label_matches_any(entry_label: &[u8; 16], targets: &[[u8; 16]]) -> bool {
    for target in targets {
        if target[0] != 0 && entry_label == target {
            return true;
        }
    }
    false
}

/// Erases `otadata` (when configured) and every `PART_TYPE_DATA` partition
/// whose label matches `labels`, feeding `RTC_WDT` every `16` sectors.
///
/// # Errors
/// Returns [`BootError::HardwareInit`] if any target span is unaligned or flash
/// sector erase fails.
pub fn erase_factory_reset_partitions<F: FlashIo, W: WdtMmio>(
    flash: &mut F,
    wdt: &mut W,
    layout: &PartitionLayout,
    erase_ota: EraseOtaPolicy,
    labels: &[[u8; 16]],
) -> Result<(), BootError> {
    ensure(labels.len() <= 8, BootError::HardwareInit)?;
    ensure(
        layout.data_partitions().len() <= crate::partitions::MAX_DATA_PARTITIONS,
        BootError::HardwareInit,
    )?;
    if matches!(erase_ota, EraseOtaPolicy::EraseOtadata) {
        if let Some(ota_span) = layout.otadata {
            erase_span_sectors(flash, wdt, ota_span)?;
        }
    }
    for entry in layout.data_partitions() {
        if label_matches_any(&entry.label, labels) {
            erase_span_sectors(flash, wdt, entry.span)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gpio16::{Gpio16ReadReg, Gpio16WriteReg};
    use crate::partitions::{
        encode_md5_entry, parse_partition_table, PART_SUBTYPE_DATA_OTA, PART_SUBTYPE_OTA_MIN,
        PART_TYPE_APP, PART_TYPE_DATA,
    };
    use crate::rom_boundary::MockFlash;
    use crate::wdt::WdtReg;

    struct ScriptedGpio {
        pull_configured: Option<(u8, StrapPullMode)>,
        samples: [bool; 6000],
        sample_idx: usize,
        default_level: bool,
    }

    impl ScriptedGpio {
        fn new(default_level: bool) -> Self {
            Self {
                pull_configured: None,
                samples: [default_level; 6000],
                sample_idx: 0,
                default_level,
            }
        }
    }

    impl GpioMmio for ScriptedGpio {
        fn read_u32(&self, _reg: Gpio16ReadReg) -> u32 {
            0
        }
        fn write_u32(&mut self, _reg: Gpio16WriteReg, _val: u32) {}
        fn set_gpio16_out_high(&mut self) {}
        fn set_gpio16_output_enable(&mut self) {}
        fn configure_strap_input(
            &mut self,
            pin: u8,
            pull: StrapPullMode,
        ) -> Result<(), StrapError> {
            self.pull_configured = Some((pin, pull));
            Ok(())
        }
        fn read_gpio_level(&mut self, _pin: u8) -> Option<bool> {
            let val = self
                .samples
                .get(self.sample_idx)
                .copied()
                .unwrap_or(self.default_level);
            self.sample_idx += 1;
            Some(val)
        }
    }

    struct CountingWdt {
        feeds: u32,
    }

    impl WdtMmio for CountingWdt {
        fn read_u32(&self, _reg: WdtReg) -> u32 {
            0
        }
        fn write_u32(&mut self, reg: WdtReg, _val: u32) {
            if matches!(reg, WdtReg::RtcCntlWdtFeed) {
                self.feeds += 1;
            }
        }
    }

    #[test]
    fn long_hold_succeeds_for_active_low_and_active_high() {
        let mut gpio_low = ScriptedGpio::new(false);
        let mut wdt = CountingWdt { feeds: 0 };
        let mut ticks = 0u32;
        let res = check_long_hold_gpio(
            &mut gpio_low,
            &mut wdt,
            0,
            PinTriggerLevel::ActiveLow,
            5,
            || ticks += 1,
        );
        assert_eq!(res, Ok(StrapHoldOutcome::LongHold));
        assert_eq!(gpio_low.pull_configured, Some((0, StrapPullMode::PullUp)));
        assert_eq!(ticks, 5_000);
        assert!(wdt.feeds >= 19);

        let mut gpio_high = ScriptedGpio::new(true);
        let res_high = check_long_hold_gpio(
            &mut gpio_high,
            &mut wdt,
            4,
            PinTriggerLevel::ActiveHigh,
            2,
            || {},
        );
        assert_eq!(res_high, Ok(StrapHoldOutcome::LongHold));
        assert_eq!(
            gpio_high.pull_configured,
            Some((4, StrapPullMode::PullDown))
        );
    }

    #[test]
    fn release_at_4999ms_returns_short_hold() {
        let mut gpio = ScriptedGpio::new(false);
        // Initial read at idx 0 -> false; 4,999th ms sample at idx 4999 -> true.
        gpio.samples[4999] = true;
        let mut wdt = CountingWdt { feeds: 0 };
        let res =
            check_long_hold_gpio(&mut gpio, &mut wdt, 0, PinTriggerLevel::ActiveLow, 5, || {});
        assert_eq!(res, Ok(StrapHoldOutcome::ShortHold));
    }

    #[test]
    fn erase_factory_reset_partitions_erases_otadata_nvs_and_phy() {
        let mut table = [0xFFu8; 160];
        let mut ota = [0u8; 32];
        ota[0..2].copy_from_slice(&0x50AAu16.to_le_bytes());
        ota[2] = PART_TYPE_DATA;
        ota[3] = PART_SUBTYPE_DATA_OTA;
        ota[4..8].copy_from_slice(&0x9000u32.to_le_bytes());
        ota[8..12].copy_from_slice(&0x2000u32.to_le_bytes());
        ota[12..19].copy_from_slice(b"otadata");

        let mut nvs = [0u8; 32];
        nvs[0..2].copy_from_slice(&0x50AAu16.to_le_bytes());
        nvs[2] = PART_TYPE_DATA;
        nvs[3] = 0x02;
        nvs[4..8].copy_from_slice(&0xB000u32.to_le_bytes());
        nvs[8..12].copy_from_slice(&0x2000u32.to_le_bytes());
        nvs[12..15].copy_from_slice(b"nvs");

        let mut phy = [0u8; 32];
        phy[0..2].copy_from_slice(&0x50AAu16.to_le_bytes());
        phy[2] = PART_TYPE_DATA;
        phy[3] = 0x01;
        phy[4..8].copy_from_slice(&0xD000u32.to_le_bytes());
        phy[8..12].copy_from_slice(&0x1000u32.to_le_bytes());
        phy[12..20].copy_from_slice(b"phy_init");

        let mut app = [0u8; 32];
        app[0..2].copy_from_slice(&0x50AAu16.to_le_bytes());
        app[2] = PART_TYPE_APP;
        app[3] = PART_SUBTYPE_OTA_MIN;
        app[4..8].copy_from_slice(&0x1_0000u32.to_le_bytes());
        app[8..12].copy_from_slice(&0x1_0000u32.to_le_bytes());

        table[0..32].copy_from_slice(&ota);
        table[32..64].copy_from_slice(&nvs);
        table[64..96].copy_from_slice(&phy);
        table[96..128].copy_from_slice(&app);
        let md5 = encode_md5_entry(&table[..128]);
        table[128..160].copy_from_slice(&md5);

        let mut flash = MockFlash::<32>::with_capacity_bytes(4 * 1024 * 1024);
        flash.write_raw(0x8000, &table).unwrap();
        flash.write_raw(0x9000, &[0x11; 4]).unwrap();
        flash.write_raw(0xB000, &[0x22; 4]).unwrap();
        flash.write_raw(0xD000, &[0x33; 4]).unwrap();

        let layout = parse_partition_table(&mut flash).unwrap();
        let mut wdt = CountingWdt { feeds: 0 };
        let mut nvs_lbl = [0u8; 16];
        nvs_lbl[..3].copy_from_slice(b"nvs");
        let mut phy_lbl = [0u8; 16];
        phy_lbl[..8].copy_from_slice(b"phy_init");

        erase_factory_reset_partitions(
            &mut flash,
            &mut wdt,
            &layout,
            EraseOtaPolicy::EraseOtadata,
            &[nvs_lbl, phy_lbl],
        )
        .unwrap();

        let mut buf = [0u8; 4];
        flash.read(0x9000, &mut buf).unwrap();
        assert_eq!(buf, [0xFF; 4]);
        flash.read(0xB000, &mut buf).unwrap();
        assert_eq!(buf, [0xFF; 4]);
        flash.read(0xD000, &mut buf).unwrap();
        assert_eq!(buf, [0xFF; 4]);
    }
}
