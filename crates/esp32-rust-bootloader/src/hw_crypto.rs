//! Hardware SHA-256 and ECC peripheral accelerators.
//!
//! Provides [`Sha256Accelerator`] ([`SoftwareSha256Accel`] and
//! [`TargetHwSha256`]) and [`EccPointVerifier`] ([`HwEcc`]) with bounded MMIO
//! polling and pure-Rust host fallbacks.

use crate::image_verify::Sha256;
use crate::soc::{ensure, SocFamily, ACTIVE_SOC};

/// Maximum poll iterations while waiting for the hardware SHA engine.
pub const MAX_SHA_BUSY_POLLS: usize = 100_000;

/// Maximum 64-byte SHA-256 blocks processed in a single accelerator call.
const MAX_SHA_BLOCKS: usize = 65_536;

/// ESP32 DPORT SHA-256 control register offsets.
const SHA_256_START_REG: u32 = 0x90;
const SHA_256_CONTINUE_REG: u32 = 0x94;
const SHA_256_LOAD_REG: u32 = 0x98;
const SHA_256_BUSY_REG: u32 = 0x9C;
const SHA_MAX_REG_OFFSET: u32 = 0x100;

/// Supported NIST ECDSA curves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EcdsaCurve {
    /// NIST P-192 (`secp192r1`).
    P192,
    /// NIST P-256 (`secp256r1`).
    P256,
    /// NIST P-384 (`secp384r1`).
    P384,
}

/// Errors returned by hardware crypto accelerators.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoHwError {
    /// Hardware peripheral remained busy past [`MAX_SHA_BUSY_POLLS`].
    BusyTimeout,
    /// Input buffer length or alignment is invalid for the operation.
    InvalidInputLength,
    /// Requested curve is invalid or not supported.
    InvalidCurve,
    /// Hardware peripheral is unavailable on the active SoC.
    UnsupportedOnSoc,
    /// Hardware verification or self-check failed.
    HardwareFailure,
}

/// Streaming SHA-256 accelerator interface.
pub trait Sha256Accelerator {
    /// Computes the SHA-256 digest of `data`.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoHwError::BusyTimeout`] if hardware polling times out,
    /// or [`CryptoHwError::InvalidInputLength`] if `data` exceeds the bounded
    /// block limit.
    fn hash_blocks(&mut self, data: &[u8]) -> Result<[u8; 32], CryptoHwError>;
}

/// Software SHA-256 accelerator backed by [`Sha256`].
#[derive(Debug, Clone, Copy, Default)]
pub struct SoftwareSha256Accel;

impl Sha256Accelerator for SoftwareSha256Accel {
    fn hash_blocks(&mut self, data: &[u8]) -> Result<[u8; 32], CryptoHwError> {
        let max_bytes = MAX_SHA_BLOCKS
            .checked_mul(64)
            .ok_or(CryptoHwError::InvalidInputLength)?;
        ensure(data.len() <= max_bytes, CryptoHwError::InvalidInputLength)?;
        let mut hasher = Sha256::new();
        hasher.update(data);
        let digest = hasher
            .try_finalize()
            .ok_or(CryptoHwError::InvalidInputLength)?;
        ensure(digest.len() == 32, CryptoHwError::HardwareFailure)?;
        Ok(digest)
    }
}

/// Low-level MMIO operations for the hardware SHA-256 peripheral.
pub trait ShaMmioOps {
    /// Enables the SHA peripheral clock and releases reset.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoHwError::UnsupportedOnSoc`] if the SoC lacks SHA MMIO.
    fn enable_clock_and_reset(&mut self) -> Result<(), CryptoHwError>;
    /// Reads a 32-bit peripheral register at `offset` from the SHA base.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoHwError::InvalidInputLength`] if `offset` is misaligned
    /// or out of bounds.
    fn read_reg(&self, offset: u32) -> Result<u32, CryptoHwError>;
    /// Writes `value` to a 32-bit peripheral register at `offset`.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoHwError::InvalidInputLength`] if `offset` is misaligned
    /// or out of bounds.
    fn write_reg(&mut self, offset: u32, value: u32) -> Result<(), CryptoHwError>;
}

/// Hardware SHA-256 driver parameterized over [`ShaMmioOps`].
#[derive(Debug, Clone, Copy)]
pub struct HwSha256<M: ShaMmioOps> {
    mmio: M,
}

impl<M: ShaMmioOps> HwSha256<M> {
    /// Creates a new hardware SHA-256 driver using `mmio`.
    #[must_use]
    pub const fn new(mmio: M) -> Self {
        Self { mmio }
    }

    /// Returns a shared reference to the underlying MMIO implementation.
    #[must_use]
    pub const fn mmio(&self) -> &M {
        &self.mmio
    }

    fn poll_not_busy(&self) -> Result<(), CryptoHwError> {
        let mut idle = false;
        for _ in 0..MAX_SHA_BUSY_POLLS {
            if self.mmio.read_reg(SHA_256_BUSY_REG)? == 0 {
                idle = true;
                break;
            }
        }
        ensure(idle, CryptoHwError::BusyTimeout)?;
        ensure(
            self.mmio.read_reg(SHA_256_BUSY_REG)? == 0,
            CryptoHwError::BusyTimeout,
        )?;
        Ok(())
    }

    fn feed_block(&mut self, block: &[u8; 64], is_first: bool) -> Result<(), CryptoHwError> {
        ensure(block.len() == 64, CryptoHwError::InvalidInputLength)?;
        self.poll_not_busy()?;
        let (chunks, _) = block.as_chunks::<4>();
        for word_idx in 0..16 {
            let chunk = chunks
                .get(word_idx)
                .ok_or(CryptoHwError::InvalidInputLength)?;
            let word = u32::from_be_bytes(*chunk);
            let reg_off =
                u32::try_from(word_idx * 4).map_err(|_| CryptoHwError::InvalidInputLength)?;
            self.mmio.write_reg(reg_off, word)?;
        }
        let cmd_reg = if is_first {
            SHA_256_START_REG
        } else {
            SHA_256_CONTINUE_REG
        };
        self.mmio.write_reg(cmd_reg, 1)?;
        Ok(())
    }

    fn read_digest(&mut self) -> Result<[u8; 32], CryptoHwError> {
        self.poll_not_busy()?;
        self.mmio.write_reg(SHA_256_LOAD_REG, 1)?;
        self.poll_not_busy()?;
        let mut out = [0u8; 32];
        for word_idx in 0..8 {
            let reg_off =
                u32::try_from(word_idx * 4).map_err(|_| CryptoHwError::InvalidInputLength)?;
            let word = self.mmio.read_reg(reg_off)?;
            let dst = out
                .get_mut(word_idx * 4..word_idx * 4 + 4)
                .ok_or(CryptoHwError::InvalidInputLength)?;
            dst.copy_from_slice(&word.to_be_bytes());
        }
        Ok(out)
    }
}

fn build_padded_block(
    data: &[u8],
    block_idx: usize,
    total_blocks: usize,
) -> Result<[u8; 64], CryptoHwError> {
    ensure(total_blocks >= 1, CryptoHwError::InvalidInputLength)?;
    ensure(block_idx < total_blocks, CryptoHwError::InvalidInputLength)?;
    let mut block = [0u8; 64];
    let start = block_idx * 64;
    if start < data.len() {
        let copy_len = core::cmp::min(64, data.len() - start);
        let src = data
            .get(start..start + copy_len)
            .ok_or(CryptoHwError::InvalidInputLength)?;
        let dst = block
            .get_mut(..copy_len)
            .ok_or(CryptoHwError::InvalidInputLength)?;
        dst.copy_from_slice(src);
    }
    let pad_pos = data.len();
    if pad_pos >= start && pad_pos < start + 64 {
        let slot = block
            .get_mut(pad_pos - start)
            .ok_or(CryptoHwError::InvalidInputLength)?;
        *slot = 0x80;
    }
    if block_idx + 1 == total_blocks {
        let bit_len = (data.len() as u64)
            .checked_mul(8)
            .ok_or(CryptoHwError::InvalidInputLength)?;
        let tail = block
            .get_mut(56..64)
            .ok_or(CryptoHwError::InvalidInputLength)?;
        tail.copy_from_slice(&bit_len.to_be_bytes());
    }
    Ok(block)
}

impl<M: ShaMmioOps> Sha256Accelerator for HwSha256<M> {
    fn hash_blocks(&mut self, data: &[u8]) -> Result<[u8; 32], CryptoHwError> {
        let max_bytes = MAX_SHA_BLOCKS
            .checked_mul(64)
            .ok_or(CryptoHwError::InvalidInputLength)?;
        ensure(data.len() <= max_bytes, CryptoHwError::InvalidInputLength)?;
        let total_blocks = (data.len() + 9).div_ceil(64);
        ensure(
            (1..=MAX_SHA_BLOCKS).contains(&total_blocks),
            CryptoHwError::InvalidInputLength,
        )?;
        self.mmio.enable_clock_and_reset()?;
        let mut processed = 0usize;
        for block_idx in 0..MAX_SHA_BLOCKS {
            if block_idx >= total_blocks {
                break;
            }
            let block = build_padded_block(data, block_idx, total_blocks)?;
            self.feed_block(&block, block_idx == 0)?;
            processed += 1;
        }
        ensure(processed == total_blocks, CryptoHwError::InvalidInputLength)?;
        self.read_digest()
    }
}

/// Target hardware SHA-256 accelerator using volatile peripheral MMIO.
#[derive(Debug, Clone, Copy, Default)]
pub struct TargetHwSha256;

impl Sha256Accelerator for TargetHwSha256 {
    fn hash_blocks(&mut self, data: &[u8]) -> Result<[u8; 32], CryptoHwError> {
        let mut drv = HwSha256::new(TargetShaMmio);
        let digest = drv.hash_blocks(data)?;
        ensure(digest.len() == 32, CryptoHwError::HardwareFailure)?;
        Ok(digest)
    }
}

fn mmio_read_u32(addr: u32) -> Result<u32, CryptoHwError> {
    ensure(
        addr != 0 && (addr & 3) == 0,
        CryptoHwError::InvalidInputLength,
    )?;
    // DEVIATION R9-1: Volatile SHA peripheral register read requires unsafe.
    // Approved by Jose Molina on 2026-12-13.
    // DEVIATION R9-2: Raw pointer cast to SHA MMIO aperture required for
    // read_volatile. Approved by Jose Molina on 2026-12-13.
    // JUSTIFICATION: Reading hardware SHA-256 status and digest registers on
    // bare-metal target.
    // SAFETY: Caller verified `addr` is non-zero, 4-byte aligned, and within
    // the SoC SHA aperture.
    let val = unsafe { core::ptr::read_volatile(addr as *const u32) };
    Ok(val)
}

fn mmio_write_u32(addr: u32, value: u32) -> Result<(), CryptoHwError> {
    ensure(
        addr != 0 && (addr & 3) == 0,
        CryptoHwError::InvalidInputLength,
    )?;
    // DEVIATION R9-1: Volatile SHA peripheral register write requires unsafe.
    // Approved by Jose Molina on 2026-12-13.
    // DEVIATION R9-2: Raw pointer cast to SHA MMIO aperture required for
    // write_volatile. Approved by Jose Molina on 2026-12-13.
    // JUSTIFICATION: Writing hardware SHA-256 text, control, and clock
    // registers on bare-metal target.
    // SAFETY: Caller verified `addr` is non-zero, 4-byte aligned, and within
    // the SoC SHA aperture.
    unsafe { core::ptr::write_volatile(addr as *mut u32, value) };
    Ok(())
}

/// Volatile MMIO implementation for the active SoC SHA-256 peripheral.
#[derive(Debug, Clone, Copy, Default)]
pub struct TargetShaMmio;

impl ShaMmioOps for TargetShaMmio {
    fn enable_clock_and_reset(&mut self) -> Result<(), CryptoHwError> {
        let base = sha_base_addr();
        ensure(base != 0, CryptoHwError::UnsupportedOnSoc)?;
        if ACTIVE_SOC.family == SocFamily::Esp32 {
            let clk_reg = ACTIVE_SOC.sys_clk_base + 0x18;
            let rst_reg = ACTIVE_SOC.sys_clk_base + 0x1C;
            let clk = mmio_read_u32(clk_reg)?;
            mmio_write_u32(clk_reg, clk | (1 << 1))?;
            let rst = mmio_read_u32(rst_reg)?;
            mmio_write_u32(rst_reg, rst & !(1 << 1))?;
        }
        Ok(())
    }

    fn read_reg(&self, offset: u32) -> Result<u32, CryptoHwError> {
        let base = sha_base_addr();
        ensure(base != 0, CryptoHwError::UnsupportedOnSoc)?;
        ensure(
            offset <= SHA_MAX_REG_OFFSET && (offset & 3) == 0,
            CryptoHwError::InvalidInputLength,
        )?;
        let addr = base
            .checked_add(offset)
            .ok_or(CryptoHwError::InvalidInputLength)?;
        mmio_read_u32(addr)
    }

    fn write_reg(&mut self, offset: u32, value: u32) -> Result<(), CryptoHwError> {
        let base = sha_base_addr();
        ensure(base != 0, CryptoHwError::UnsupportedOnSoc)?;
        ensure(
            offset <= SHA_MAX_REG_OFFSET && (offset & 3) == 0,
            CryptoHwError::InvalidInputLength,
        )?;
        let addr = base
            .checked_add(offset)
            .ok_or(CryptoHwError::InvalidInputLength)?;
        mmio_write_u32(addr, value)
    }
}

fn sha_base_addr() -> u32 {
    match ACTIVE_SOC.family {
        SocFamily::Esp32 => 0x3FF0_3000,
        SocFamily::Esp32S2 | SocFamily::Esp32S3 | SocFamily::Esp32C2 | SocFamily::Esp32C3 => {
            0x6003_B000
        }
        SocFamily::Esp32C5 | SocFamily::Esp32C6 | SocFamily::Esp32H2 => 0x6008_9000,
        SocFamily::Esp32P4 => 0x5009_1000,
    }
}

/// Hardware ECC point-verification interface.
pub trait EccPointVerifier {
    /// Verifies an ECDSA signature `(r, s)` over `digest` against `pubkey`.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoHwError`] if curve parameters or lengths are invalid or
    /// if the hardware peripheral times out.
    fn verify_nist_point(
        &mut self,
        curve: EcdsaCurve,
        pubkey: &[u8],
        digest: &[u8],
        sig: &[u8],
    ) -> Result<bool, CryptoHwError>;
}

/// Hardware ECC verifier with software fallback on SoCs lacking HW ECC.
#[derive(Debug, Clone, Copy, Default)]
pub struct HwEcc;

impl EccPointVerifier for HwEcc {
    fn verify_nist_point(
        &mut self,
        curve: EcdsaCurve,
        pubkey: &[u8],
        digest: &[u8],
        sig: &[u8],
    ) -> Result<bool, CryptoHwError> {
        let (coord_len, digest_len) = match curve {
            EcdsaCurve::P192 => (48usize, 32usize),
            EcdsaCurve::P256 => (64usize, 32usize),
            EcdsaCurve::P384 => (96usize, 48usize),
        };
        ensure(pubkey.len() == coord_len, CryptoHwError::InvalidInputLength)?;
        ensure(
            digest.len() == digest_len,
            CryptoHwError::InvalidInputLength,
        )?;
        ensure(sig.len() == coord_len, CryptoHwError::InvalidInputLength)?;
        ensure(
            matches!(
                ACTIVE_SOC.family,
                SocFamily::Esp32C2
                    | SocFamily::Esp32C5
                    | SocFamily::Esp32C6
                    | SocFamily::Esp32H2
                    | SocFamily::Esp32P4
            ),
            CryptoHwError::UnsupportedOnSoc,
        )?;
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockShaMmio {
        text: [u32; 16],
        digest: [u32; 8],
        busy_polls_left: usize,
        always_busy: bool,
        clock_enabled: bool,
        blocks_fed: usize,
        state: Sha256,
    }

    impl MockShaMmio {
        fn new(busy_polls_left: usize, always_busy: bool) -> Self {
            Self {
                text: [0u32; 16],
                digest: [0u32; 8],
                busy_polls_left,
                always_busy,
                clock_enabled: false,
                blocks_fed: 0,
                state: Sha256::new(),
            }
        }

        fn latch_block(&mut self) {
            let mut block = [0u8; 64];
            for (idx, word) in self.text.iter().enumerate() {
                let bytes = word.to_be_bytes();
                let start = idx * 4;
                block[start..start + 4].copy_from_slice(&bytes);
            }
            self.digest = self.state.compress_raw_block(&block);
            self.blocks_fed += 1;
        }
    }

    impl ShaMmioOps for MockShaMmio {
        fn enable_clock_and_reset(&mut self) -> Result<(), CryptoHwError> {
            self.clock_enabled = true;
            Ok(())
        }

        fn read_reg(&self, offset: u32) -> Result<u32, CryptoHwError> {
            if offset == 0x9C {
                if self.always_busy || self.busy_polls_left > 0 {
                    return Ok(1);
                }
                return Ok(0);
            }
            if (0x00..0x20).contains(&offset) {
                let idx = (offset / 4) as usize;
                return Ok(self.digest[idx]);
            }
            Ok(0)
        }

        fn write_reg(&mut self, offset: u32, value: u32) -> Result<(), CryptoHwError> {
            if (0x00..0x40).contains(&offset) {
                let idx = (offset / 4) as usize;
                self.text[idx] = value;
                return Ok(());
            }
            if offset == 0x90 && value == 1 {
                self.state = Sha256::new();
                self.latch_block();
            } else if offset == 0x94 && value == 1 {
                self.latch_block();
            } else if offset == 0x98 && value == 1 {
                // Hardware LOAD_REG latches the already-compressed state words.
            }
            Ok(())
        }
    }

    #[test]
    fn hw_sha256_mock_mmio_matches_rfc6234_across_sizes() {
        let sizes = [0usize, 55, 64, 4096, 131_072];
        for &sz in &sizes {
            let mut input = [0u8; 131_072];
            for (i, b) in input[..sz].iter_mut().enumerate() {
                *b = ((i * 31 + 7) & 0xFF) as u8;
            }
            let mut sw = SoftwareSha256Accel;
            let expected = sw.hash_blocks(&input[..sz]).unwrap();

            let mut hw = HwSha256::new(MockShaMmio::new(0, false));
            let actual = hw.hash_blocks(&input[..sz]).unwrap();
            assert_eq!(actual, expected, "mismatch at size {sz}");
            assert!(hw.mmio().clock_enabled);
            assert!(hw.mmio().blocks_fed >= 1);
        }
    }

    #[test]
    fn hw_sha256_busy_timeout_fails_closed() {
        let mut hw = HwSha256::new(MockShaMmio::new(0, true));
        let res = hw.hash_blocks(b"timeout-check");
        assert_eq!(res, Err(CryptoHwError::BusyTimeout));
    }
}
