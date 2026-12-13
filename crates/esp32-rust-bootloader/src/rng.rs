//! Hardware RNG (`BootloaderRng`) backed by SAR-ADC thermal entropy and
//! automatic RAII register restoration before application jump.

use crate::soc::ensure;

/// Maximum single-call random output buffer size in bytes.
pub const MAX_RNG_BYTES: usize = 4096;

/// Number of identical consecutive 32-bit RNG words before failing closed.
const STUCK_WORD_THRESHOLD: u8 = 8;

/// Hardware RNG data register (`wdev_rng` / `RNG_DATA_REG`).
pub const RNG_DATA_REG: u32 = 0x3FF7_5144;

/// SAR-ADC read control register (`SENS_SAR_READ_CTRL_REG`).
pub const SENS_SAR_READ_CTRL_REG: u32 = 0x3FF4_8800;

/// SAR-ADC start force register (`SENS_SAR_START_FORCE_REG`).
pub const SENS_SAR_START_FORCE_REG: u32 = 0x3FF4_882C;

/// Typed error returned by [`BootloaderRng::fill_random`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RngError {
    /// Output buffer exceeds the bounded single-call limit (`4096` bytes).
    BufferTooLarge,
    /// Hardware RNG produced 8 consecutive identical 32-bit words.
    EntropyStuck,
}

/// Abstract MMIO interface for SAR-ADC entropy mixing and `RNG_DATA_REG` reads.
pub trait RngMmio {
    /// Enables SAR-ADC / RC thermal entropy mixing into `RNG_DATA_REG`.
    fn enable_sar_entropy(&mut self);

    /// Reads one 32-bit word from `RNG_DATA_REG`.
    fn read_rng_word(&self) -> u32;

    /// Restores pre-boot SAR-ADC / I2S registers before application handoff.
    fn disable_sar_entropy(&mut self);
}

/// Validates output slice bounds and updates consecutive-word health tracking.
fn check_entropy_step(
    word: u32,
    prev_word: &mut u32,
    same_run: &mut u8,
    has_prev: &mut bool,
) -> Result<(), RngError> {
    ensure(*same_run < STUCK_WORD_THRESHOLD, RngError::EntropyStuck)?;
    if *has_prev && word == *prev_word {
        *same_run = same_run.saturating_add(1);
    } else {
        *prev_word = word;
        *same_run = 1;
        *has_prev = true;
    }
    ensure(*same_run < STUCK_WORD_THRESHOLD, RngError::EntropyStuck)?;
    ensure(*same_run >= 1, RngError::EntropyStuck)?;
    Ok(())
}

/// Validates RNG output buffer capacity and non-overflowing word count.
fn validate_rng_out(out: &[u8]) -> Result<usize, RngError> {
    ensure(out.len() <= MAX_RNG_BYTES, RngError::BufferTooLarge)?;
    let words = out.len().div_ceil(4);
    ensure(words <= MAX_RNG_BYTES / 4, RngError::BufferTooLarge)?;
    ensure(
        words.saturating_mul(4) >= out.len(),
        RngError::BufferTooLarge,
    )?;
    Ok(words)
}

/// RAII bootloader hardware RNG guard that restores SAR-ADC state on drop.
pub struct BootloaderRng<'a, R: RngMmio> {
    mmio: &'a mut R,
}

impl<'a, R: RngMmio> BootloaderRng<'a, R> {
    /// Enables SAR-ADC entropy mixing and returns an RAII guard.
    #[must_use]
    pub fn enable(mmio: &'a mut R) -> Self {
        mmio.enable_sar_entropy();
        Self { mmio }
    }

    /// Fills `out` with hardware-random bytes, spacing reads by `delay_us(10)`
    /// and failing closed if 8 consecutive words are identical.
    ///
    /// # Errors
    /// Returns `RngError::BufferTooLarge` if `out.len() > 4096`, or
    /// `RngError::EntropyStuck` if 8 consecutive words match.
    pub fn fill_random(
        &self,
        out: &mut [u8],
        mut delay_us: impl FnMut(u32),
    ) -> Result<(), RngError> {
        let word_count = validate_rng_out(out)?;
        ensure(word_count <= MAX_RNG_BYTES / 4, RngError::BufferTooLarge)?;
        let mut prev_word = 0u32;
        let mut same_run = 0u8;
        let mut has_prev = false;
        let mut offset = 0usize;
        for _ in 0..(MAX_RNG_BYTES / 4) {
            if offset >= out.len() {
                break;
            }
            delay_us(10);
            let word = self.mmio.read_rng_word();
            check_entropy_step(word, &mut prev_word, &mut same_run, &mut has_prev)?;
            let bytes = word.to_le_bytes();
            for byte in bytes {
                if offset >= out.len() {
                    break;
                }
                if let Some(slot) = out.get_mut(offset) {
                    *slot = byte;
                }
                offset += 1;
            }
        }
        ensure(offset == out.len(), RngError::BufferTooLarge)?;
        ensure(same_run < STUCK_WORD_THRESHOLD, RngError::EntropyStuck)?;
        Ok(())
    }
}

impl<R: RngMmio> Drop for BootloaderRng<'_, R> {
    fn drop(&mut self) {
        self.mmio.disable_sar_entropy();
    }
}

/// Bare-metal ESP32 SAR-ADC + `RNG_DATA_REG` MMIO driver.
#[derive(Debug, Default)]
pub struct TargetRngMmio {
    saved_sar_read_ctrl: u32,
    saved_sar_start_force: u32,
}

impl TargetRngMmio {
    /// Creates a new uninitialized [`TargetRngMmio`] handle.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            saved_sar_read_ctrl: 0,
            saved_sar_start_force: 0,
        }
    }
}

impl RngMmio for TargetRngMmio {
    fn enable_sar_entropy(&mut self) {
        // DEVIATION R9-1: Volatile MMIO access to SENS_SAR registers requires
        // unsafe pointer dereference. Approved by Jose Molina on 2026-12-13.
        // DEVIATION R9-2: Raw pointer cast to fixed ESP32 SAR MMIO addresses.
        // Approved by Jose Molina on 2026-12-13.
        // JUSTIFICATION: Enable SAR-ADC thermal noise mixing for HWRNG while
        // preserving pre-boot values for restoration before app jump.
        // SAFETY: Fixed 4-byte aligned ESP32 MMIO registers; `&mut self`
        // enforces exclusive access during single-core bootloader execution.
        unsafe {
            self.saved_sar_read_ctrl =
                core::ptr::read_volatile(SENS_SAR_READ_CTRL_REG as *const u32);
            self.saved_sar_start_force =
                core::ptr::read_volatile(SENS_SAR_START_FORCE_REG as *const u32);
            core::ptr::write_volatile(
                SENS_SAR_READ_CTRL_REG as *mut u32,
                self.saved_sar_read_ctrl | (1 << 27),
            );
            core::ptr::write_volatile(
                SENS_SAR_START_FORCE_REG as *mut u32,
                self.saved_sar_start_force | 0x3,
            );
        }
    }

    fn read_rng_word(&self) -> u32 {
        // DEVIATION R9-1: Volatile MMIO read of RNG_DATA_REG requires unsafe.
        // Approved by Jose Molina on 2026-12-13.
        // DEVIATION R9-2: Raw pointer cast to fixed ESP32 RNG_DATA_REG address.
        // Approved by Jose Molina on 2026-12-13.
        // JUSTIFICATION: Read 32-bit hardware entropy word from RNG_DATA_REG.
        // SAFETY: `RNG_DATA_REG` (`0x3FF7_5144`) is a fixed 4-byte aligned
        // read-only hardware register.
        unsafe { core::ptr::read_volatile(RNG_DATA_REG as *const u32) }
    }

    fn disable_sar_entropy(&mut self) {
        // DEVIATION R9-1: Volatile MMIO write to restore SENS_SAR registers
        // requires unsafe. Approved by Jose Molina on 2026-12-13.
        // DEVIATION R9-2: Raw pointer cast to fixed ESP32 SAR MMIO addresses.
        // Approved by Jose Molina on 2026-12-13.
        // JUSTIFICATION: Restore pre-boot SAR-ADC registers before app jump so
        // application Wi-Fi/I2S drivers observe clean reset defaults.
        // SAFETY: Fixed 4-byte aligned ESP32 MMIO registers; `&mut self`
        // enforces exclusive access during Drop teardown.
        unsafe {
            core::ptr::write_volatile(SENS_SAR_READ_CTRL_REG as *mut u32, self.saved_sar_read_ctrl);
            core::ptr::write_volatile(
                SENS_SAR_START_FORCE_REG as *mut u32,
                self.saved_sar_start_force,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::Cell;

    struct MockRngMmio<'a> {
        enabled: &'a Cell<bool>,
        restored: &'a Cell<bool>,
        words: &'a [u32],
        idx: Cell<usize>,
    }

    impl RngMmio for MockRngMmio<'_> {
        fn enable_sar_entropy(&mut self) {
            self.enabled.set(true);
            self.restored.set(false);
        }

        fn read_rng_word(&self) -> u32 {
            let i = self.idx.get();
            self.idx.set(i + 1);
            self.words[i % self.words.len()]
        }

        fn disable_sar_entropy(&mut self) {
            self.restored.set(true);
        }
    }

    #[test]
    fn test_bootloader_rng_fill_and_drop_restores() {
        let enabled = Cell::new(false);
        let restored = Cell::new(false);
        let words = [0x1122_3344, 0x5566_7788, 0x99AA_BBCC];
        {
            let mut mmio = MockRngMmio {
                enabled: &enabled,
                restored: &restored,
                words: &words,
                idx: Cell::new(0),
            };
            let rng = BootloaderRng::enable(&mut mmio);
            assert!(enabled.get());
            let mut out = [0u8; 10];
            let mut delays = 0u32;
            assert_eq!(rng.fill_random(&mut out, |us| delays += us), Ok(()));
            assert!(delays > 0);
            assert_eq!(&out[0..4], &0x1122_3344u32.to_le_bytes());
        }
        assert!(restored.get());
    }

    #[test]
    fn test_bootloader_rng_rejects_stuck_entropy_and_restores_on_error() {
        let enabled = Cell::new(false);
        let restored = Cell::new(false);
        let stuck = [0xFFFF_FFFFu32; 8];
        {
            let mut mmio = MockRngMmio {
                enabled: &enabled,
                restored: &restored,
                words: &stuck,
                idx: Cell::new(0),
            };
            let rng = BootloaderRng::enable(&mut mmio);
            let mut out = [0u8; 32];
            assert_eq!(
                rng.fill_random(&mut out, |_| {}),
                Err(RngError::EntropyStuck)
            );
        }
        assert!(restored.get());
    }
}
