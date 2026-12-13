//! Complete ESP32 Secure Boot v1 provisioning (`0x0` IV + AES-CBC-MAC digest).
//!
//! Implements first-boot `EFUSE_BLK2` key generation (idempotent across power
//! loss prior to `ABS_DONE_0`), `0x0..0xC0` IV + AES-256 digest generation over
//! `0x1000..bootloader_end`, and `BLK2` protection + `ABS_DONE_0` burn.

use crate::rng::{BootloaderRng, RngMmio};
use crate::rom_boundary::{EfuseControl, FlashIo, SecureBootMode};
use crate::secure_boot::SecureBootError;
use crate::soc::ensure;
use crate::wdt::{rtc_wdt_feed, WdtMmio};

/// Flash offset where the 2nd-stage bootloader image begins on ESP32.
const BOOTLOADER_FLASH_OFFSET: u32 = 0x1000;

/// Maximum supported bootloader span for Secure Boot v1 digest (60 KiB).
const MAX_SBV1_BOOTLOADER_BYTES: u32 = 0xF000;

/// Maximum 16-byte AES blocks processed during digest generation.
const MAX_AES_BLOCKS: usize = (MAX_SBV1_BOOTLOADER_BYTES as usize) / 16;

/// AES-256 round key schedule (`15` round keys of `4` `u32` words).
type Aes256RoundKeys = [[u32; 4]; 15];

/// Standard FIPS 197 AES S-Box.
const AES_SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

/// AES round constants for key expansion (`1..=7` used for AES-256).
const RCON: [u32; 8] = [
    0x0000_0000,
    0x0100_0000,
    0x0200_0000,
    0x0400_0000,
    0x0800_0000,
    0x1000_0000,
    0x2000_0000,
    0x4000_0000,
];

/// Flash sector `0x0` Secure Boot v1 IV + AES-CBC-MAC digest record (`192` B).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecureBootV1IvDigest {
    /// Random 128-byte initialization vector (`0x00..0x80`).
    pub iv: [u8; 128],
    /// 64-byte AES-256 digest (`0x80..0xC0`).
    pub digest: [u8; 64],
}

impl SecureBootV1IvDigest {
    /// Serializes the IV and digest into a contiguous 192-byte sector-0 buffer.
    ///
    /// # Errors
    ///
    /// Returns [`SecureBootError::OutOfBounds`] if slice bounds fail.
    pub fn to_bytes(&self) -> Result<[u8; 192], SecureBootError> {
        let mut out = [0u8; 192];
        let iv_dst = out.get_mut(..128).ok_or(SecureBootError::OutOfBounds)?;
        ensure(iv_dst.len() == self.iv.len(), SecureBootError::OutOfBounds)?;
        iv_dst.copy_from_slice(&self.iv);
        let dg_dst = out.get_mut(128..192).ok_or(SecureBootError::OutOfBounds)?;
        ensure(
            dg_dst.len() == self.digest.len(),
            SecureBootError::OutOfBounds,
        )?;
        dg_dst.copy_from_slice(&self.digest);
        Ok(out)
    }
}

fn sub_word(w: u32) -> Result<u32, SecureBootError> {
    let bytes = w.to_be_bytes();
    let b0 = *AES_SBOX
        .get(usize::from(bytes[0]))
        .ok_or(SecureBootError::OutOfBounds)?;
    let b1 = *AES_SBOX
        .get(usize::from(bytes[1]))
        .ok_or(SecureBootError::OutOfBounds)?;
    let b2 = *AES_SBOX
        .get(usize::from(bytes[2]))
        .ok_or(SecureBootError::OutOfBounds)?;
    let b3 = *AES_SBOX
        .get(usize::from(bytes[3]))
        .ok_or(SecureBootError::OutOfBounds)?;
    ensure(AES_SBOX.len() == 256, SecureBootError::SignatureInvalid)?;
    Ok(u32::from_be_bytes([b0, b1, b2, b3]))
}

fn aes256_expand_key(key: &[u8; 32]) -> Result<Aes256RoundKeys, SecureBootError> {
    ensure(key.len() == 32, SecureBootError::OutOfBounds)?;
    let mut words = [0u32; 60];
    let (chunks, _) = key.as_chunks::<4>();
    for idx in 0..8 {
        let c = chunks.get(idx).ok_or(SecureBootError::OutOfBounds)?;
        let slot = words.get_mut(idx).ok_or(SecureBootError::OutOfBounds)?;
        *slot = u32::from_be_bytes(*c);
    }
    for idx in 8..60 {
        let prev = *words.get(idx - 1).ok_or(SecureBootError::OutOfBounds)?;
        let base = *words.get(idx - 8).ok_or(SecureBootError::OutOfBounds)?;
        let temp = if idx % 8 == 0 {
            let r = *RCON.get(idx / 8).ok_or(SecureBootError::OutOfBounds)?;
            sub_word(prev.rotate_left(8))? ^ r
        } else if idx % 8 == 4 {
            sub_word(prev)?
        } else {
            prev
        };
        let slot = words.get_mut(idx).ok_or(SecureBootError::OutOfBounds)?;
        *slot = base ^ temp;
    }
    let mut rks = [[0u32; 4]; 15];
    for (rk_idx, rk) in rks.iter_mut().enumerate() {
        let slice = words
            .get(rk_idx * 4..rk_idx * 4 + 4)
            .ok_or(SecureBootError::OutOfBounds)?;
        rk.copy_from_slice(slice);
    }
    ensure(rks.len() == 15, SecureBootError::OutOfBounds)?;
    Ok(rks)
}

const fn xtime(b: u8) -> u8 {
    let shifted = b << 1;
    if (b & 0x80) != 0 {
        shifted ^ 0x1B
    } else {
        shifted
    }
}

fn aes_round_transform(
    state: &mut [u8; 16],
    rk: &[u32; 4],
    mix_cols: bool,
) -> Result<(), SecureBootError> {
    ensure(
        state.len() == 16 && rk.len() == 4,
        SecureBootError::OutOfBounds,
    )?;
    for b in state.iter_mut() {
        *b = *AES_SBOX
            .get(usize::from(*b))
            .ok_or(SecureBootError::OutOfBounds)?;
    }
    let tmp = *state;
    let perm: [usize; 16] = [0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11];
    for (dst_idx, &src_idx) in perm.iter().enumerate() {
        let src = *tmp.get(src_idx).ok_or(SecureBootError::OutOfBounds)?;
        let dst = state.get_mut(dst_idx).ok_or(SecureBootError::OutOfBounds)?;
        *dst = src;
    }
    if mix_cols {
        for col in 0..4 {
            let base = col * 4;
            let s0 = *state.get(base).ok_or(SecureBootError::OutOfBounds)?;
            let s1 = *state.get(base + 1).ok_or(SecureBootError::OutOfBounds)?;
            let s2 = *state.get(base + 2).ok_or(SecureBootError::OutOfBounds)?;
            let s3 = *state.get(base + 3).ok_or(SecureBootError::OutOfBounds)?;
            let xor_all = s0 ^ s1 ^ s2 ^ s3;
            *state.get_mut(base).ok_or(SecureBootError::OutOfBounds)? =
                s0 ^ xor_all ^ xtime(s0 ^ s1);
            *state
                .get_mut(base + 1)
                .ok_or(SecureBootError::OutOfBounds)? = s1 ^ xor_all ^ xtime(s1 ^ s2);
            *state
                .get_mut(base + 2)
                .ok_or(SecureBootError::OutOfBounds)? = s2 ^ xor_all ^ xtime(s2 ^ s3);
            *state
                .get_mut(base + 3)
                .ok_or(SecureBootError::OutOfBounds)? = s3 ^ xor_all ^ xtime(s3 ^ s0);
        }
    }
    for (col, &word) in rk.iter().enumerate() {
        let kb = word.to_be_bytes();
        let dst = state
            .get_mut(col * 4..col * 4 + 4)
            .ok_or(SecureBootError::OutOfBounds)?;
        for idx in 0..4 {
            let d = dst.get_mut(idx).ok_or(SecureBootError::OutOfBounds)?;
            let k = *kb.get(idx).ok_or(SecureBootError::OutOfBounds)?;
            *d ^= k;
        }
    }
    Ok(())
}

fn aes256_encrypt_block(
    rks: &Aes256RoundKeys,
    block: &[u8; 16],
) -> Result<[u8; 16], SecureBootError> {
    ensure(rks.len() == 15, SecureBootError::OutOfBounds)?;
    let mut state = *block;
    let rk0 = rks.first().ok_or(SecureBootError::OutOfBounds)?;
    for (col, &word) in rk0.iter().enumerate() {
        let kb = word.to_be_bytes();
        let dst = state
            .get_mut(col * 4..col * 4 + 4)
            .ok_or(SecureBootError::OutOfBounds)?;
        for idx in 0..4 {
            let d = dst.get_mut(idx).ok_or(SecureBootError::OutOfBounds)?;
            let k = *kb.get(idx).ok_or(SecureBootError::OutOfBounds)?;
            *d ^= k;
        }
    }
    for round in 1..14 {
        let rk = rks.get(round).ok_or(SecureBootError::OutOfBounds)?;
        aes_round_transform(&mut state, rk, true)?;
    }
    let rk14 = rks.get(14).ok_or(SecureBootError::OutOfBounds)?;
    aes_round_transform(&mut state, rk14, false)?;
    ensure(state.len() == 16, SecureBootError::OutOfBounds)?;
    Ok(state)
}

fn xor_block(acc: &mut [u8; 16], input: &[u8; 16]) -> Result<(), SecureBootError> {
    ensure(
        acc.len() == 16 && input.len() == 16,
        SecureBootError::OutOfBounds,
    )?;
    for idx in 0..16 {
        let a = acc.get_mut(idx).ok_or(SecureBootError::OutOfBounds)?;
        let b = *input.get(idx).ok_or(SecureBootError::OutOfBounds)?;
        *a ^= b;
    }
    Ok(())
}

fn compute_sbv1_digest<F: FlashIo, W: WdtMmio>(
    flash: &mut F,
    wdt: &mut W,
    key: &[u8; 32],
    iv: &[u8; 128],
    bootloader_len: u32,
) -> Result<[u8; 64], SecureBootError> {
    ensure(
        (32..=MAX_SBV1_BOOTLOADER_BYTES).contains(&bootloader_len),
        SecureBootError::OutOfBounds,
    )?;
    let rks = aes256_expand_key(key)?;
    let mut cbc_state = [0u8; 16];
    let (iv_chunks, _) = iv.as_chunks::<16>();
    for chunk in iv_chunks {
        xor_block(&mut cbc_state, chunk)?;
        cbc_state = aes256_encrypt_block(&rks, &cbc_state)?;
    }
    let total_blocks = (bootloader_len as usize).div_ceil(16);
    ensure(
        (1..=MAX_AES_BLOCKS).contains(&total_blocks),
        SecureBootError::OutOfBounds,
    )?;
    let mut processed = 0usize;
    for block_idx in 0..MAX_AES_BLOCKS {
        if block_idx >= total_blocks {
            break;
        }
        if (block_idx % 16) == 0 {
            rtc_wdt_feed(wdt);
        }
        let off = BOOTLOADER_FLASH_OFFSET
            + u32::try_from(block_idx * 16).map_err(|_| SecureBootError::OutOfBounds)?;
        let mut blk = [0xFFu8; 16];
        let rem = (bootloader_len as usize).saturating_sub(block_idx * 16);
        let read_len = core::cmp::min(16, rem);
        let dst = blk
            .get_mut(..read_len)
            .ok_or(SecureBootError::OutOfBounds)?;
        flash.read(off, dst)?;
        xor_block(&mut cbc_state, &blk)?;
        cbc_state = aes256_encrypt_block(&rks, &cbc_state)?;
        processed += 1;
    }
    ensure(processed == total_blocks, SecureBootError::OutOfBounds)?;
    let mut digest = [0u8; 64];
    for slot in 0..4 {
        cbc_state = aes256_encrypt_block(&rks, &cbc_state)?;
        let dst = digest
            .get_mut(slot * 16..slot * 16 + 16)
            .ok_or(SecureBootError::OutOfBounds)?;
        dst.copy_from_slice(&cbc_state);
    }
    Ok(digest)
}

/// Ensures ESP32 Secure Boot v1 is provisioned in flash sector `0x0` and eFuse.
///
/// If power dropped after burning `EFUSE_BLK2` and writing sector `0x0`
/// before `ABS_DONE_0` burned, rebooting recovers cleanly using the existing
/// `BLK2` key without re-burning `EFUSE_BLK2`.
///
/// # Errors
///
/// Returns [`SecureBootError`] if `bootloader_len` is invalid, RNG/flash/eFuse
/// operations fail, or sector-0 write fails.
pub fn ensure_secure_boot_v1_provisioned<F: FlashIo, E: EfuseControl, R: RngMmio, W: WdtMmio>(
    flash: &mut F,
    efuse: &mut E,
    rng: &mut BootloaderRng<'_, R>,
    wdt: &mut W,
    bootloader_len: u32,
) -> Result<(), SecureBootError> {
    ensure(
        (32..=MAX_SBV1_BOOTLOADER_BYTES).contains(&bootloader_len),
        SecureBootError::OutOfBounds,
    )?;
    if efuse.read_secure_boot_mode() == SecureBootMode::V1 {
        return Ok(());
    }
    let mut key = [0u8; 32];
    if efuse.is_secure_boot_v1_key_burned() {
        efuse.read_secure_boot_v1_key(&mut key)?;
    } else {
        rng.fill_random(&mut key, |_| {
            rtc_wdt_feed(wdt);
        })
        .map_err(|_| SecureBootError::SignatureInvalid)?;
        efuse.burn_secure_boot_v1_key(&key)?;
    }
    let mut iv = [0u8; 128];
    rng.fill_random(&mut iv, |_| {
        rtc_wdt_feed(wdt);
    })
    .map_err(|_| SecureBootError::SignatureInvalid)?;
    let digest = compute_sbv1_digest(flash, wdt, &key, &iv, bootloader_len)?;
    let record = SecureBootV1IvDigest { iv, digest };
    let sector0 = record.to_bytes()?;
    flash.write_secboot_v1_digest_sector0(&sector0)?;
    efuse.protect_and_enable_secure_boot_v1()?;
    ensure(
        efuse.read_secure_boot_mode() == SecureBootMode::V1,
        SecureBootError::SignatureInvalid,
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rom_boundary::{FlashError, MockFlash, SecureBootMode};
    use crate::wdt::WdtReg;

    struct MockRngMmio {
        counter: core::cell::Cell<u32>,
    }

    impl MockRngMmio {
        fn new() -> Self {
            Self {
                counter: core::cell::Cell::new(0x1357_2468),
            }
        }
    }

    impl RngMmio for MockRngMmio {
        fn enable_sar_entropy(&mut self) {}
        fn read_rng_word(&self) -> u32 {
            let next = self
                .counter
                .get()
                .wrapping_mul(1_664_525)
                .wrapping_add(1_013_904_223);
            self.counter.set(next);
            next
        }
        fn disable_sar_entropy(&mut self) {}
    }

    struct MockWdt;
    impl WdtMmio for MockWdt {
        fn read_u32(&self, _reg: WdtReg) -> u32 {
            0
        }
        fn write_u32(&mut self, _reg: WdtReg, _val: u32) {}
    }

    struct MockSbv1Efuse {
        mode: SecureBootMode,
        blk2_key: [u8; 32],
        blk2_burned: bool,
        blk2_burn_count: usize,
        abs_done_0_burned: bool,
    }

    impl MockSbv1Efuse {
        fn new() -> Self {
            Self {
                mode: SecureBootMode::Disabled,
                blk2_key: [0u8; 32],
                blk2_burned: false,
                blk2_burn_count: 0,
                abs_done_0_burned: false,
            }
        }
    }

    impl EfuseControl for MockSbv1Efuse {
        fn read_flash_crypt_cnt(&mut self) -> u8 {
            0
        }
        fn read_flash_crypt_config(&mut self) -> u8 {
            0
        }
        fn burn_flash_crypt_config(&mut self, _config: u8) -> Result<(), FlashError> {
            Ok(())
        }
        fn burn_flash_crypt_cnt_bit(&mut self, _bit_mask: u8) -> Result<(), FlashError> {
            Ok(())
        }
        fn read_secure_boot_mode(&mut self) -> SecureBootMode {
            self.mode
        }
        fn is_secure_boot_v1_key_burned(&self) -> bool {
            self.blk2_burned
        }
        fn read_secure_boot_v1_key(&mut self, out: &mut [u8; 32]) -> Result<(), FlashError> {
            *out = self.blk2_key;
            Ok(())
        }
        fn burn_secure_boot_v1_key(&mut self, key: &[u8; 32]) -> Result<(), FlashError> {
            self.blk2_key = *key;
            self.blk2_burned = true;
            self.blk2_burn_count += 1;
            Ok(())
        }
        fn protect_and_enable_secure_boot_v1(&mut self) -> Result<(), FlashError> {
            self.abs_done_0_burned = true;
            self.mode = SecureBootMode::V1;
            Ok(())
        }
    }

    #[test]
    fn fips197_aes256_kat_matches_standard_vector() {
        let key: [u8; 32] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
            0x1c, 0x1d, 0x1e, 0x1f,
        ];
        let pt: [u8; 16] = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        let expected: [u8; 16] = [
            0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf, 0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49,
            0x60, 0x89,
        ];
        let rks = aes256_expand_key(&key).unwrap();
        let ct = aes256_encrypt_block(&rks, &pt).unwrap();
        assert_eq!(ct, expected);
    }

    #[test]
    fn sbv1_first_boot_writes_sector0_and_recovers_without_reburning_blk2() {
        let mut flash = MockFlash::<16>::new();
        flash.write_raw(0x1000, &[0xA5; 256]).unwrap();

        let mut efuse = MockSbv1Efuse::new();
        let mut rng_mmio = MockRngMmio::new();
        let mut rng = BootloaderRng::enable(&mut rng_mmio);
        let mut wdt = MockWdt;

        ensure_secure_boot_v1_provisioned(&mut flash, &mut efuse, &mut rng, &mut wdt, 256).unwrap();
        assert!(efuse.blk2_burned);
        assert_eq!(efuse.blk2_burn_count, 1);
        assert!(efuse.abs_done_0_burned);

        let mut sector0 = [0u8; 192];
        flash.read(0, &mut sector0).unwrap();
        assert!(sector0[..128].iter().any(|&b| b != 0xFF));
        assert!(sector0[128..192].iter().any(|&b| b != 0xFF));

        // Simulate power loss after BLK2 + sector 0 write, before ABS_DONE_0 burn:
        efuse.mode = SecureBootMode::Disabled;
        efuse.abs_done_0_burned = false;
        let saved_key = efuse.blk2_key;

        ensure_secure_boot_v1_provisioned(&mut flash, &mut efuse, &mut rng, &mut wdt, 256).unwrap();
        assert_eq!(efuse.blk2_burn_count, 1);
        assert_eq!(efuse.blk2_key, saved_key);
        assert!(efuse.abs_done_0_burned);
    }
}
