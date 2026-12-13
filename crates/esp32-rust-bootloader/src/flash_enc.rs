//! Brownout-atomic Flash Encryption migration, `4 KiB` journal, and eFuse
//! security lockouts.

use crate::boot::{emit_boot_log, BootError, BootLogLevel, BootLogSink, FlashEncryptionStatus};
use crate::config::FlashEncReleaseMode;
use crate::efuse_ecc::{next_crypt_cnt_bit_for_scheme, FlashCryptScheme};
use crate::partitions::{PartitionLayout, PartitionSpan};
use crate::rom_boundary::{
    is_flash_encryption_enabled, AlignedSectorBuf, EfuseControl, EfuseSecurityLockouts, FlashError,
    FlashIo, BOOTLOADER_FLASH_OFFSET, BOOTLOADER_REGION_SIZE, EFUSE_FLASH_CRYPT_CONFIG_MAX,
    FLASH_SECTOR_SIZE,
};
use crate::soc::ensure;
use crate::wdt::{rtc_wdt_feed, WdtMmio};

fn crc32_le(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// Sector size in bytes as `u32`.
const FLASH_SECTOR_SIZE_U32: u32 = FLASH_SECTOR_SIZE as u32;

/// Magic tag `"ENCJ"` stored in each 16-byte encryption journal slot.
pub const ENC_JOURNAL_MAGIC: u32 = 0x454E_434A;

/// Number of 16-byte journal slots in a single `4 KiB` flash sector.
pub const ENC_JOURNAL_SLOTS_PER_SECTOR: usize = FLASH_SECTOR_SIZE / 16;

/// Maximum sectors permitted per partition span (`4096 * 4 KiB = 16 MiB`).
const MAX_SECTORS_PER_SPAN: u32 = 4096;

/// Append-only `16`-byte journal slot stored in `part_offset - 0x1000`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncJournalEntry {
    /// Magic identifier (`ENC_JOURNAL_MAGIC`).
    pub magic: u32,
    /// Base flash offset of the partition currently being migrated.
    pub part_offset: u32,
    /// Next 0-based sector index to encrypt within `part_offset`.
    pub next_sector_idx: u32,
    /// CRC-32 (`crc32_esp_ota`) over the first 12 bytes.
    pub crc: u32,
}

impl EncJournalEntry {
    /// Constructs a new checksummed journal entry.
    #[must_use]
    pub fn new(part_offset: u32, next_sector_idx: u32) -> Self {
        let mut raw = [0u8; 12];
        raw[0..4].copy_from_slice(&ENC_JOURNAL_MAGIC.to_le_bytes());
        raw[4..8].copy_from_slice(&part_offset.to_le_bytes());
        raw[8..12].copy_from_slice(&next_sector_idx.to_le_bytes());
        let crc = crc32_le(&raw);
        Self {
            magic: ENC_JOURNAL_MAGIC,
            part_offset,
            next_sector_idx,
            crc,
        }
    }

    /// Serializes the entry into 16 little-endian bytes.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[0..4].copy_from_slice(&self.magic.to_le_bytes());
        out[4..8].copy_from_slice(&self.part_offset.to_le_bytes());
        out[8..12].copy_from_slice(&self.next_sector_idx.to_le_bytes());
        out[12..16].copy_from_slice(&self.crc.to_le_bytes());
        out
    }

    /// Parses and validates a 16-byte journal slot.
    #[must_use]
    pub fn from_bytes(raw: &[u8; 16]) -> Option<Self> {
        let magic = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
        if magic != ENC_JOURNAL_MAGIC {
            return None;
        }
        let part_offset = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
        let next_sector_idx = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
        let crc = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]);
        if crc32_le(&raw[0..12]) != crc {
            return None;
        }
        Some(Self {
            magic,
            part_offset,
            next_sector_idx,
            crc,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RegionWriteMode {
    BootRegion,
    AppOrDataRegion,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct JournalCursor {
    journal_offset: u32,
    journal_sector: u32,
    next_slot: usize,
    resume_part_offset: u32,
    resume_next_sector: u32,
}

fn load_journal_cursor<F: FlashIo>(
    flash: &mut F,
    part_offset: u32,
    sector_buf: &mut AlignedSectorBuf,
) -> Result<JournalCursor, BootError> {
    ensure(
        part_offset >= 0x9000 && part_offset.is_multiple_of(FLASH_SECTOR_SIZE_U32),
        BootError::FlashEncryptionFailed,
    )?;
    let journal_offset = part_offset - FLASH_SECTOR_SIZE_U32;
    let journal_sector = journal_offset / FLASH_SECTOR_SIZE_U32;
    ensure(journal_sector >= 1, BootError::FlashEncryptionFailed)?;

    flash
        .read_raw_ciphertext(journal_offset, &mut sector_buf.bytes)
        .map_err(|_| BootError::FlashEncryptionFailed)?;

    let mut last_valid: Option<EncJournalEntry> = None;
    let mut next_slot = 0usize;
    for slot_idx in 0..ENC_JOURNAL_SLOTS_PER_SECTOR {
        let off = slot_idx * 16;
        let mut slot = [0u8; 16];
        let src = sector_buf
            .bytes
            .get(off..off + 16)
            .ok_or(BootError::FlashEncryptionFailed)?;
        slot.copy_from_slice(src);
        if slot.iter().all(|&b| b == 0xFF) {
            break;
        }
        if let Some(entry) = EncJournalEntry::from_bytes(&slot) {
            last_valid = Some(entry);
        }
        next_slot = slot_idx + 1;
    }

    let (resume_part_offset, resume_next_sector) = match last_valid {
        Some(entry) => (entry.part_offset, entry.next_sector_idx),
        None => (0, 0),
    };
    Ok(JournalCursor {
        journal_offset,
        journal_sector,
        next_slot,
        resume_part_offset,
        resume_next_sector,
    })
}

fn append_journal_entry<F: FlashIo>(
    flash: &mut F,
    cursor: &mut JournalCursor,
    part_offset: u32,
    next_sector_idx: u32,
) -> Result<(), BootError> {
    ensure(cursor.journal_sector >= 1, BootError::FlashEncryptionFailed)?;
    ensure(
        part_offset.is_multiple_of(FLASH_SECTOR_SIZE_U32),
        BootError::FlashEncryptionFailed,
    )?;

    if cursor.next_slot >= ENC_JOURNAL_SLOTS_PER_SECTOR {
        flash
            .erase_sector_for_encryption(cursor.journal_sector)
            .map_err(|_| BootError::FlashEncryptionFailed)?;
        cursor.next_slot = 0;
    }

    let entry = EncJournalEntry::new(part_offset, next_sector_idx).to_bytes();
    let slot_off = cursor.journal_offset + (cursor.next_slot as u32) * 16;
    flash
        .write_journal_sector(slot_off, &entry)
        .map_err(|_| BootError::FlashEncryptionFailed)?;
    cursor.next_slot += 1;
    Ok(())
}

fn encrypt_single_sector<F: FlashIo>(
    flash: &mut F,
    sector_addr: u32,
    write_mode: RegionWriteMode,
    sector_buf: &mut AlignedSectorBuf,
) -> Result<(), FlashError> {
    ensure(
        sector_addr.is_multiple_of(FLASH_SECTOR_SIZE_U32),
        FlashError::UnalignedLength,
    )?;
    ensure(
        sector_addr >= BOOTLOADER_FLASH_OFFSET,
        FlashError::OutOfBounds,
    )?;

    flash.read_raw_ciphertext(sector_addr, &mut sector_buf.bytes)?;
    let sector_idx = sector_addr / FLASH_SECTOR_SIZE_U32;
    match write_mode {
        RegionWriteMode::BootRegion => {
            flash.erase_sector_for_encryption(sector_idx)?;
            flash.write_encrypted_boot_region(sector_addr, &sector_buf.bytes)
        }
        RegionWriteMode::AppOrDataRegion => {
            flash.erase_sector(sector_idx)?;
            flash.write_encrypted(sector_addr, &sector_buf.bytes)
        }
    }
}

fn check_magic_plaintext<F: FlashIo>(
    flash: &mut F,
    offset: u32,
    magic: Option<&[u8]>,
) -> Result<bool, BootError> {
    ensure(
        offset >= BOOTLOADER_FLASH_OFFSET,
        BootError::FlashEncryptionFailed,
    )?;
    let Some(expected) = magic else {
        return Ok(true);
    };
    ensure(
        expected.len() <= 16 && !expected.is_empty(),
        BootError::FlashEncryptionFailed,
    )?;
    let mut hdr = [0u8; 16];
    let slice = hdr
        .get_mut(..expected.len())
        .ok_or(BootError::FlashEncryptionFailed)?;
    flash
        .read_raw_ciphertext(offset, slice)
        .map_err(|_| BootError::FlashEncryptionFailed)?;
    Ok(slice == expected)
}

fn encrypt_span_with_cursor<F: FlashIo, W: WdtMmio>(
    flash: &mut F,
    wdt: &mut W,
    span: PartitionSpan,
    magic: Option<&[u8]>,
    cursor: &mut JournalCursor,
    past_resume: &mut bool,
    sector_buf: &mut AlignedSectorBuf,
) -> Result<(), BootError> {
    ensure(
        span.offset.is_multiple_of(FLASH_SECTOR_SIZE_U32),
        BootError::FlashEncryptionFailed,
    )?;
    ensure(
        span.size.is_multiple_of(FLASH_SECTOR_SIZE_U32),
        BootError::FlashEncryptionFailed,
    )?;
    let total_sectors = span.size / FLASH_SECTOR_SIZE_U32;
    ensure(
        total_sectors <= MAX_SECTORS_PER_SPAN,
        BootError::FlashEncryptionFailed,
    )?;

    let start_sector = if *past_resume {
        0
    } else if span.offset == cursor.resume_part_offset {
        *past_resume = true;
        cursor.resume_next_sector
    } else {
        return Ok(());
    };

    if start_sector == 0 && !check_magic_plaintext(flash, span.offset, magic)? {
        return Ok(());
    }

    for sec_idx in 0..MAX_SECTORS_PER_SPAN {
        if sec_idx >= total_sectors {
            break;
        }
        if sec_idx < start_sector {
            continue;
        }
        rtc_wdt_feed(wdt);
        let addr = span.offset + sec_idx * FLASH_SECTOR_SIZE_U32;
        encrypt_single_sector(flash, addr, RegionWriteMode::AppOrDataRegion, sector_buf)
            .map_err(|_| BootError::FlashEncryptionFailed)?;
        append_journal_entry(flash, cursor, span.offset, sec_idx + 1)?;
    }
    Ok(())
}

fn encrypt_boot_and_part_table<F: FlashIo, W: WdtMmio>(
    flash: &mut F,
    wdt: &mut W,
    part_offset: u32,
    sector_buf: &mut AlignedSectorBuf,
) -> Result<(), BootError> {
    ensure(
        part_offset >= 0x9000 && part_offset.is_multiple_of(FLASH_SECTOR_SIZE_U32),
        BootError::FlashEncryptionFailed,
    )?;
    ensure(
        BOOTLOADER_REGION_SIZE.is_multiple_of(FLASH_SECTOR_SIZE_U32),
        BootError::FlashEncryptionFailed,
    )?;

    if check_magic_plaintext(flash, part_offset, Some(&[0xAA, 0x50]))? {
        rtc_wdt_feed(wdt);
        encrypt_single_sector(flash, part_offset, RegionWriteMode::BootRegion, sector_buf)
            .map_err(|_| BootError::FlashEncryptionFailed)?;
    }

    if check_magic_plaintext(flash, BOOTLOADER_FLASH_OFFSET, Some(&[0xE9]))? {
        let boot_sectors = BOOTLOADER_REGION_SIZE / FLASH_SECTOR_SIZE_U32;
        for sec_idx in 0..16u32 {
            if sec_idx >= boot_sectors {
                break;
            }
            rtc_wdt_feed(wdt);
            let addr = BOOTLOADER_FLASH_OFFSET + sec_idx * FLASH_SECTOR_SIZE_U32;
            encrypt_single_sector(flash, addr, RegionWriteMode::BootRegion, sector_buf)
                .map_err(|_| BootError::FlashEncryptionFailed)?;
        }
    }
    Ok(())
}

fn encrypt_layout_partitions<F: FlashIo, W: WdtMmio>(
    flash: &mut F,
    wdt: &mut W,
    layout: &PartitionLayout,
    cursor: &mut JournalCursor,
    sector_buf: &mut AlignedSectorBuf,
) -> Result<(), BootError> {
    ensure(
        usize::from(layout.encrypted_data_count) <= layout.encrypted_data.len(),
        BootError::FlashEncryptionFailed,
    )?;
    ensure(cursor.journal_sector >= 1, BootError::FlashEncryptionFailed)?;

    let mut past_resume = cursor.resume_part_offset == 0;
    if let Some(span) = layout.factory {
        encrypt_span_with_cursor(
            flash,
            wdt,
            span,
            Some(&[0xE9]),
            cursor,
            &mut past_resume,
            sector_buf,
        )?;
    }
    for span in layout.ota_slots.iter().flatten() {
        encrypt_span_with_cursor(
            flash,
            wdt,
            *span,
            Some(&[0xE9]),
            cursor,
            &mut past_resume,
            sector_buf,
        )?;
    }
    for span in layout
        .encrypted_data
        .iter()
        .take(usize::from(layout.encrypted_data_count))
        .flatten()
    {
        encrypt_span_with_cursor(
            flash,
            wdt,
            *span,
            None,
            cursor,
            &mut past_resume,
            sector_buf,
        )?;
    }
    if let Some(otadata) = layout.otadata {
        encrypt_span_with_cursor(
            flash,
            wdt,
            otadata,
            None,
            cursor,
            &mut past_resume,
            sector_buf,
        )?;
    }
    Ok(())
}

/// Performs brownout-idempotent in-place flash encryption using the `4 KiB`
/// journal at `part_offset - 0x1000`, erasing the journal before burning the
/// eFuse counter.
///
/// # Errors
/// Returns [`BootError::FlashEncryptionFailed`] if any flash or eFuse step
/// fails.
pub fn migrate_flash_encryption_idempotent<
    F: FlashIo,
    E: EfuseControl,
    W: WdtMmio,
    L: BootLogSink,
>(
    flash: &mut F,
    efuse: &mut E,
    wdt: &mut W,
    log: &mut L,
    layout: &PartitionLayout,
    part_offset: u32,
    mode: FlashEncReleaseMode,
) -> Result<FlashEncryptionStatus, BootError> {
    let cnt = efuse.read_flash_crypt_cnt();
    if is_flash_encryption_enabled(cnt) {
        emit_boot_log(log, BootLogLevel::Info, "I: boot: flash enc on");
        return Ok(FlashEncryptionStatus::AlreadyEncrypted);
    }
    if matches!(mode, FlashEncReleaseMode::Disabled) {
        return Ok(FlashEncryptionStatus::Disabled);
    }
    ensure(
        part_offset >= 0x9000 && part_offset.is_multiple_of(FLASH_SECTOR_SIZE_U32),
        BootError::FlashEncryptionFailed,
    )?;
    let scheme = efuse.flash_crypt_scheme();
    if matches!(scheme, FlashCryptScheme::KeyManagerXts) {
        efuse
            .deploy_key_manager_flash_key(flash)
            .map_err(|_| BootError::FlashEncryptionFailed)?;
    }
    ensure(
        efuse.has_valid_flash_encryption_key(),
        BootError::FlashEncryptionFailed,
    )?;
    let next_bit =
        next_crypt_cnt_bit_for_scheme(scheme, cnt).map_err(|_| BootError::FlashEncryptionFailed)?;
    ensure(next_bit != 0, BootError::FlashEncryptionFailed)?;

    if matches!(scheme, FlashCryptScheme::Esp32Aes256Cnt7)
        && efuse.read_flash_crypt_config() != EFUSE_FLASH_CRYPT_CONFIG_MAX
    {
        efuse
            .burn_flash_crypt_config(EFUSE_FLASH_CRYPT_CONFIG_MAX)
            .map_err(|_| BootError::FlashEncryptionFailed)?;
    }

    let mut sector_buf = AlignedSectorBuf::new();
    let mut cursor = load_journal_cursor(flash, part_offset, &mut sector_buf)?;
    encrypt_layout_partitions(flash, wdt, layout, &mut cursor, &mut sector_buf)?;
    encrypt_boot_and_part_table(flash, wdt, part_offset, &mut sector_buf)?;

    flash
        .erase_sector_for_encryption(cursor.journal_sector)
        .map_err(|_| BootError::FlashEncryptionFailed)?;
    efuse
        .burn_flash_crypt_cnt_bit(next_bit)
        .map_err(|_| BootError::FlashEncryptionFailed)?;
    apply_flash_encryption_lockouts(efuse, mode)?;
    emit_boot_log(log, BootLogLevel::Info, "I: boot: flash enc done");
    Ok(FlashEncryptionStatus::MigratedAndRebootRequired)
}

/// Applies Development or Release mode eFuse security lockouts.
///
/// In `Release` mode, `DIS_DOWNLOAD_MODE` / `DISABLE_DL_*` in `EFUSE_BLK0` are
/// burned strictly before `write_protect_flash_crypt_cnt` to avoid the ESP32
/// ECO3 shareable write-protect ordering hazard.
///
/// # Errors
/// Returns [`BootError::FlashEncryptionFailed`] if eFuse programming fails or
/// Flash Encryption is not active when applying lockouts.
pub fn apply_flash_encryption_lockouts<E: EfuseControl>(
    efuse: &mut E,
    mode: FlashEncReleaseMode,
) -> Result<(), BootError> {
    if matches!(mode, FlashEncReleaseMode::Disabled) {
        return Ok(());
    }
    ensure(
        is_flash_encryption_enabled(efuse.read_flash_crypt_cnt()),
        BootError::FlashEncryptionFailed,
    )?;
    let lockouts = match mode {
        FlashEncReleaseMode::Disabled => return Ok(()),
        FlashEncReleaseMode::Development => EfuseSecurityLockouts {
            disable_dl_encrypt: false,
            disable_dl_decrypt: true,
            disable_dl_cache: true,
            disable_jtag: false,
            enable_security_download: true,
            disable_rom_dl_mode: false,
            saturate_crypt_cnt: false,
            write_protect_crypt_cnt: false,
        },
        FlashEncReleaseMode::Release => EfuseSecurityLockouts {
            disable_dl_encrypt: true,
            disable_dl_decrypt: true,
            disable_dl_cache: true,
            disable_jtag: true,
            enable_security_download: false,
            disable_rom_dl_mode: true,
            saturate_crypt_cnt: true,
            write_protect_crypt_cnt: false,
        },
    };
    efuse
        .burn_security_lockouts(lockouts)
        .map_err(|_| BootError::FlashEncryptionFailed)?;
    if matches!(mode, FlashEncReleaseMode::Release) {
        efuse
            .write_protect_flash_crypt_cnt()
            .map_err(|_| BootError::FlashEncryptionFailed)?;
    }
    ensure(
        is_flash_encryption_enabled(efuse.read_flash_crypt_cnt()),
        BootError::FlashEncryptionFailed,
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::boot::{BootLogLevel, BootLogSink, FlashEncryptionStatus};
    use crate::config::FlashEncReleaseMode;
    use crate::partitions::{
        parse_partition_table, PartitionError, PartitionLayout, PartitionSpan,
        MAX_ENCRYPTED_DATA_PARTITIONS, PARTITION_TABLE_MAX_BYTES,
    };
    use crate::rom_boundary::{
        EfuseControl, FlashError, FlashIo, MockEfuse, MockFlash, FLASH_SECTOR_SIZE,
    };
    use crate::wdt::{WdtMmio, WdtReg};

    struct NoopLog;
    impl BootLogSink for NoopLog {
        fn log_boot(&mut self, _level: BootLogLevel, _msg: &str) {}
    }

    struct NoopWdt;
    impl WdtMmio for NoopWdt {
        fn read_u32(&self, _reg: WdtReg) -> u32 {
            0
        }
        fn write_u32(&mut self, _reg: WdtReg, _val: u32) {}
    }

    struct FaultInjectFlash<const SLOTS: usize> {
        inner: MockFlash<SLOTS>,
        fail_after_encrypted_writes: Option<usize>,
        encrypted_write_count: usize,
        sector_encrypt_counts: [u32; SLOTS],
    }

    impl<const SLOTS: usize> FaultInjectFlash<SLOTS> {
        fn new(fail_after_encrypted_writes: Option<usize>) -> Self {
            Self {
                inner: MockFlash::new(),
                fail_after_encrypted_writes,
                encrypted_write_count: 0,
                sector_encrypt_counts: [0u32; SLOTS],
            }
        }
    }

    impl<const SLOTS: usize> FlashIo for FaultInjectFlash<SLOTS> {
        fn capacity_bytes(&self) -> u32 {
            self.inner.capacity_bytes()
        }
        fn read(&mut self, offset: u32, buf: &mut [u8]) -> Result<(), FlashError> {
            self.inner.read(offset, buf)
        }
        fn read_raw_ciphertext(&mut self, offset: u32, buf: &mut [u8]) -> Result<(), FlashError> {
            self.inner.read_raw_ciphertext(offset, buf)
        }
        fn write(&mut self, offset: u32, data: &[u8]) -> Result<(), FlashError> {
            self.inner.write(offset, data)
        }
        fn write_journal_sector(&mut self, offset: u32, data: &[u8]) -> Result<(), FlashError> {
            self.inner.write_journal_sector(offset, data)
        }
        fn write_encrypted(&mut self, offset: u32, data: &[u8]) -> Result<(), FlashError> {
            if let Some(limit) = self.fail_after_encrypted_writes {
                if self.encrypted_write_count >= limit {
                    return Err(FlashError::WriteFailed);
                }
            }
            self.encrypted_write_count += 1;
            let sector = (offset as usize) / FLASH_SECTOR_SIZE;
            if (offset as usize).is_multiple_of(FLASH_SECTOR_SIZE) {
                self.sector_encrypt_counts[sector] += 1;
            }
            self.inner.write_encrypted(offset, data)
        }
        fn write_encrypted_boot_region(
            &mut self,
            offset: u32,
            data: &[u8],
        ) -> Result<(), FlashError> {
            self.inner.write_encrypted_boot_region(offset, data)
        }
        fn erase_sector(&mut self, sector: u32) -> Result<(), FlashError> {
            self.inner.erase_sector(sector)
        }
        fn erase_sector_for_encryption(&mut self, sector: u32) -> Result<(), FlashError> {
            self.inner.erase_sector_for_encryption(sector)
        }
    }

    #[test]
    fn brownout_after_3_of_6_nvs_sectors_resumes_without_double_encrypt() {
        const PART_OFFSET: u32 = 0xD000;
        const JOURNAL_OFFSET: u32 = PART_OFFSET - 0x1000;
        const FACTORY_OFFSET: u32 = 0x1_0000;
        const NVS_OFFSET: u32 = 0x1_2000;

        let mut flash = FaultInjectFlash::<64>::new(Some(5));
        flash.inner.write_raw(0x1000, &[0xE9u8; 64]).unwrap();
        flash.inner.write_raw(PART_OFFSET, &[0xAAu8, 0x50]).unwrap();
        flash
            .inner
            .write_raw(FACTORY_OFFSET, &[0xE9u8; 64])
            .unwrap();
        for s in 0..6u32 {
            let off = NVS_OFFSET + s * 0x1000;
            flash.inner.write_raw(off, &[s as u8 + 1; 64]).unwrap();
        }

        let mut layout = PartitionLayout::empty();
        layout.factory = Some(PartitionSpan {
            offset: FACTORY_OFFSET,
            size: 0x2000,
        });
        layout.encrypted_data[0] = Some(PartitionSpan {
            offset: NVS_OFFSET,
            size: 0x6000,
        });
        layout.encrypted_data_count = 1;

        let mut efuse = MockEfuse::new();
        let mut wdt = NoopWdt;
        let mut log = NoopLog;

        let err = migrate_flash_encryption_idempotent(
            &mut flash,
            &mut efuse,
            &mut wdt,
            &mut log,
            &layout,
            PART_OFFSET,
            FlashEncReleaseMode::Development,
        )
        .unwrap_err();
        assert_eq!(efuse.read_flash_crypt_cnt(), 0);
        let _ = err;

        flash.fail_after_encrypted_writes = None;
        let status = migrate_flash_encryption_idempotent(
            &mut flash,
            &mut efuse,
            &mut wdt,
            &mut log,
            &layout,
            PART_OFFSET,
            FlashEncReleaseMode::Development,
        )
        .unwrap();
        assert_eq!(status, FlashEncryptionStatus::MigratedAndRebootRequired);

        for (sec, &count) in flash
            .sector_encrypt_counts
            .iter()
            .enumerate()
            .take(24)
            .skip(16)
        {
            assert_eq!(count, 1, "sector {sec}");
        }
        let mut journal_tail = [0u8; 64];
        flash
            .read_raw_ciphertext(JOURNAL_OFFSET, &mut journal_tail)
            .unwrap();
        assert!(journal_tail.iter().all(|&b| b == 0xFF));
        assert!(crate::rom_boundary::is_flash_encryption_enabled(
            efuse.read_flash_crypt_cnt()
        ));
    }

    fn build_part_table_with_encrypted_data(count: usize) -> [u8; PARTITION_TABLE_MAX_BYTES] {
        let mut table = [0xFFu8; PARTITION_TABLE_MAX_BYTES];
        // Entry 0: factory app at 0x1_0000
        let mut f_entry = [0u8; 32];
        f_entry[0..2].copy_from_slice(&[0xAA, 0x50]);
        f_entry[2] = 0x00; // app
        f_entry[3] = 0x00; // factory
        f_entry[4..8].copy_from_slice(&0x1_0000u32.to_le_bytes());
        f_entry[8..12].copy_from_slice(&0x1_0000u32.to_le_bytes());
        table[0..32].copy_from_slice(&f_entry);

        for i in 0..count {
            let off = (i + 1) * 32;
            let mut d_entry = [0u8; 32];
            d_entry[0..2].copy_from_slice(&[0xAA, 0x50]);
            d_entry[2] = 0x01; // data
            d_entry[3] = 0x02; // nvs
            let p_off = 0x2_0000u32 + (i as u32) * 0x1000;
            d_entry[4..8].copy_from_slice(&p_off.to_le_bytes());
            d_entry[8..12].copy_from_slice(&0x1000u32.to_le_bytes());
            d_entry[28..32].copy_from_slice(&1u32.to_le_bytes()); // PART_FLAG_ENCRYPTED
            table[off..off + 32].copy_from_slice(&d_entry);
        }

        let md5_off = (count + 1) * 32;
        let md5 = crate::partitions::encode_md5_entry(&table[0..md5_off]);
        table[md5_off..md5_off + 32].copy_from_slice(&md5);
        table
    }

    #[test]
    fn partition_table_32_encrypted_data_succeeds_33_fails_closed() {
        assert_eq!(MAX_ENCRYPTED_DATA_PARTITIONS, 32);
        let mut flash32 = MockFlash::<16>::new();
        let table32 = build_part_table_with_encrypted_data(32);
        flash32.write_raw(0x8000, &table32).unwrap();
        let layout = parse_partition_table(&mut flash32).unwrap();
        assert_eq!(layout.encrypted_data_count, 32);

        let mut flash33 = MockFlash::<16>::new();
        let table33 = build_part_table_with_encrypted_data(33);
        flash33.write_raw(0x8000, &table33).unwrap();
        let err = parse_partition_table(&mut flash33).unwrap_err();
        assert_eq!(err, PartitionError::TooManyEncryptedPartitions);
    }

    #[test]
    fn development_lockouts_preserve_uart_download_and_release_orders_wp_last() {
        let mut dev_efuse = MockEfuse::new();
        dev_efuse.flash_crypt_cnt = 0x01;
        apply_flash_encryption_lockouts(&mut dev_efuse, FlashEncReleaseMode::Development).unwrap();
        assert!(dev_efuse.recorded_lockouts.disable_dl_decrypt);
        assert!(dev_efuse.recorded_lockouts.disable_dl_cache);
        assert!(!dev_efuse.recorded_lockouts.disable_dl_encrypt);
        assert!(!dev_efuse.recorded_lockouts.disable_rom_dl_mode);
        assert!(!dev_efuse.recorded_lockouts.write_protect_crypt_cnt);
        assert_eq!(dev_efuse.read_flash_crypt_cnt(), 0x01);

        let mut rel_efuse = MockEfuse::new();
        rel_efuse.flash_crypt_cnt = 0x01;
        apply_flash_encryption_lockouts(&mut rel_efuse, FlashEncReleaseMode::Release).unwrap();
        assert!(rel_efuse.recorded_lockouts.disable_dl_encrypt);
        assert!(rel_efuse.recorded_lockouts.disable_dl_decrypt);
        assert!(rel_efuse.recorded_lockouts.disable_dl_cache);
        assert!(rel_efuse.recorded_lockouts.disable_jtag);
        assert!(rel_efuse.recorded_lockouts.disable_rom_dl_mode);
        assert!(rel_efuse.recorded_lockouts.saturate_crypt_cnt);
        assert!(rel_efuse.recorded_lockouts.write_protect_crypt_cnt);
        assert_eq!(rel_efuse.read_flash_crypt_cnt(), 0x7F);
        assert!(rel_efuse.dl_lockouts_burned_seq < rel_efuse.wp_crypt_cnt_burned_seq);

        let mut xts_efuse = MockEfuse::new();
        xts_efuse.crypt_scheme = FlashCryptScheme::XtsAes128Cnt3;
        xts_efuse.flash_crypt_cnt = 0x01;
        apply_flash_encryption_lockouts(&mut xts_efuse, FlashEncReleaseMode::Release).unwrap();
        assert_eq!(xts_efuse.read_flash_crypt_cnt(), 0x07);
    }
}
