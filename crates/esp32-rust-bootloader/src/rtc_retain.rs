//! Retained RTC/LP SRAM state for reboot counting and fast deep-sleep wake.

use crate::config::SkipValidatePolicy;
use crate::image_verify::ImageLoadMode;
use crate::otadata::crc32_le;
use crate::partitions::PartitionSpan;
use crate::soc::ensure;

/// Reset reason value for `POWERON_RESET` across ESP32-family Mask ROMs.
pub const RESET_REASON_POWERON: u32 = 1;
/// Reset reason value for `DEEPSLEEP_RESET` across ESP32-family Mask ROMs.
pub const RESET_REASON_DEEPSLEEP: u32 = 5;

/// Error returned when updating or validating `RtcRetainRecord`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RtcRetainError {
    /// Partition span is invalid (zero size or address overflow).
    InvalidPartition,
}

/// Binary-compatible ESP-IDF `rtc_retain_mem_t` layout stored in RTC/LP SRAM.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RtcRetainRecord {
    /// Selected application partition flash offset.
    pub part_offset: u32,
    /// Selected application partition byte size.
    pub part_size: u32,
    /// Saturating warm/WDT/deep-sleep reboot counter (`1..=u16::MAX`).
    pub reboot_counter: u16,
    /// Boot flags reserved for ESP-IDF compatibility.
    pub flags: u16,
    /// User-defined custom retention payload.
    pub custom: [u8; 16],
    /// CRC32 over the preceding `28` bytes (`part_offset..=custom`).
    pub crc: u32,
}

impl RtcRetainRecord {
    /// Zeroed record constant.
    pub const ZERO: Self = Self {
        part_offset: 0,
        part_size: 0,
        reboot_counter: 0,
        flags: 0,
        custom: [0u8; 16],
        crc: 0,
    };
}

/// Hardware or mock backend for `RtcRetainRecord` storage.
pub trait RtcRetainIo {
    /// Returns `false` on `SoC`s without retained RTC/LP SRAM (`ESP32-C2`).
    fn has_storage(&self) -> bool;
    /// Reads the current `RtcRetainRecord`.
    fn read_raw(&self) -> RtcRetainRecord;
    /// Writes an updated `RtcRetainRecord`.
    fn write_raw(&mut self, rec: &RtcRetainRecord);
}

/// No-op `RtcRetainIo` implementation for `SoC`s without RTC RAM (`ESP32-C2`).
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopRtcRetain;

impl RtcRetainIo for NoopRtcRetain {
    fn has_storage(&self) -> bool {
        false
    }

    fn read_raw(&self) -> RtcRetainRecord {
        RtcRetainRecord::ZERO
    }

    fn write_raw(&mut self, _rec: &RtcRetainRecord) {}
}

/// Computes the little-endian CRC32 over the first 28 bytes of `rec`.
#[must_use]
pub fn crc32_rtc_retain(rec: &RtcRetainRecord) -> u32 {
    let mut buf = [0u8; 28];
    buf[0..4].copy_from_slice(&rec.part_offset.to_le_bytes());
    buf[4..8].copy_from_slice(&rec.part_size.to_le_bytes());
    buf[8..10].copy_from_slice(&rec.reboot_counter.to_le_bytes());
    buf[10..12].copy_from_slice(&rec.flags.to_le_bytes());
    buf[12..28].copy_from_slice(&rec.custom);
    crc32_le(u32::MAX, &buf) ^ u32::MAX
}

fn build_record(part: PartitionSpan, reboot_counter: u16, custom: [u8; 16]) -> RtcRetainRecord {
    let mut rec = RtcRetainRecord {
        part_offset: part.offset,
        part_size: part.size,
        reboot_counter,
        flags: 0,
        custom,
        crc: 0,
    };
    rec.crc = crc32_rtc_retain(&rec);
    rec
}

const fn should_skip_validate(
    policy: SkipValidatePolicy,
    reset_reason: u32,
    same_partition: bool,
) -> bool {
    if !same_partition {
        return false;
    }
    match policy {
        SkipValidatePolicy::Never => false,
        SkipValidatePolicy::DeepSleep => reset_reason == RESET_REASON_DEEPSLEEP,
        SkipValidatePolicy::PowerOn => reset_reason == RESET_REASON_POWERON,
        SkipValidatePolicy::Always => true,
    }
}

/// Updates `RtcRetainRecord` for the current boot and returns whether full
/// flash SHA-256 verification may be skipped.
///
/// # Errors
/// Returns [`RtcRetainError::InvalidPartition`] if `part` has zero size or
/// overflows `u32`.
pub fn update_rtc_retain_on_boot<R: RtcRetainIo>(
    io: &mut R,
    reset_reason: u32,
    part: PartitionSpan,
    skip_policy: SkipValidatePolicy,
) -> Result<ImageLoadMode, RtcRetainError> {
    ensure(part.size > 0, RtcRetainError::InvalidPartition)?;
    ensure(
        part.offset.checked_add(part.size).is_some(),
        RtcRetainError::InvalidPartition,
    )?;
    if !io.has_storage() {
        return Ok(ImageLoadMode::FullVerify);
    }
    if reset_reason == RESET_REASON_POWERON {
        let fresh = build_record(part, 1, [0u8; 16]);
        io.write_raw(&fresh);
        return Ok(ImageLoadMode::FullVerify);
    }
    let existing = io.read_raw();
    if existing.crc != crc32_rtc_retain(&existing) {
        let fresh = build_record(part, 1, [0u8; 16]);
        io.write_raw(&fresh);
        return Ok(ImageLoadMode::FullVerify);
    }
    let same_part = existing.part_offset == part.offset && existing.part_size == part.size;
    let skip = should_skip_validate(skip_policy, reset_reason, same_part);
    let next_count = existing.reboot_counter.saturating_add(1);
    let updated = build_record(part, next_count, existing.custom);
    io.write_raw(&updated);
    Ok(if skip {
        ImageLoadMode::SkipHashVerify
    } else {
        ImageLoadMode::FullVerify
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockRtcRetain {
        supported: bool,
        rec: RtcRetainRecord,
        writes: usize,
    }

    impl MockRtcRetain {
        fn new(supported: bool) -> Self {
            Self {
                supported,
                rec: RtcRetainRecord::ZERO,
                writes: 0,
            }
        }
    }

    impl RtcRetainIo for MockRtcRetain {
        fn has_storage(&self) -> bool {
            self.supported
        }
        fn read_raw(&self) -> RtcRetainRecord {
            self.rec
        }
        fn write_raw(&mut self, rec: &RtcRetainRecord) {
            self.rec = *rec;
            self.writes += 1;
        }
    }

    #[test]
    fn poweron_clears_record_and_deep_sleep_skips_with_valid_crc() {
        let part = PartitionSpan {
            offset: 0x1_0000,
            size: 0x10_0000,
        };
        let mut rtc = MockRtcRetain::new(true);

        let mode0 = update_rtc_retain_on_boot(
            &mut rtc,
            RESET_REASON_POWERON,
            part,
            SkipValidatePolicy::DeepSleep,
        )
        .unwrap();
        assert_eq!(mode0, ImageLoadMode::FullVerify);
        assert_eq!(rtc.rec.reboot_counter, 1);

        let mode1 = update_rtc_retain_on_boot(
            &mut rtc,
            RESET_REASON_DEEPSLEEP,
            part,
            SkipValidatePolicy::DeepSleep,
        )
        .unwrap();
        assert_eq!(mode1, ImageLoadMode::SkipHashVerify);
        assert_eq!(rtc.rec.reboot_counter, 2);

        // Corrupt CRC -> falls back to FullVerify and resets reboot_counter to 1.
        rtc.rec.crc ^= 0x1;
        let mode2 = update_rtc_retain_on_boot(
            &mut rtc,
            RESET_REASON_DEEPSLEEP,
            part,
            SkipValidatePolicy::DeepSleep,
        )
        .unwrap();
        assert_eq!(mode2, ImageLoadMode::FullVerify);
        assert_eq!(rtc.rec.reboot_counter, 1);
    }

    #[test]
    fn no_rtc_ram_is_noop_and_reboot_counter_saturates_at_u16_max() {
        let part = PartitionSpan {
            offset: 0x1_0000,
            size: 0x10_0000,
        };
        let mut no_ram = MockRtcRetain::new(false);
        let mode = update_rtc_retain_on_boot(
            &mut no_ram,
            RESET_REASON_DEEPSLEEP,
            part,
            SkipValidatePolicy::DeepSleep,
        )
        .unwrap();
        assert_eq!(mode, ImageLoadMode::FullVerify);
        assert_eq!(no_ram.writes, 0);

        let mut rtc = MockRtcRetain::new(true);
        rtc.rec = build_record(part, u16::MAX, [0u8; 16]);
        let mode_sat = update_rtc_retain_on_boot(
            &mut rtc,
            RESET_REASON_DEEPSLEEP,
            part,
            SkipValidatePolicy::DeepSleep,
        )
        .unwrap();
        assert_eq!(mode_sat, ImageLoadMode::SkipHashVerify);
        assert_eq!(rtc.rec.reboot_counter, u16::MAX);
    }
}
