//! Pure-Rust 2nd-stage bootloader for ESP32-WROVER.

#![no_std]
#![cfg_attr(target_arch = "xtensa", feature(asm_experimental_arch))]

pub mod boot;
pub mod clock_spi_psram;
pub mod config;
pub mod console;
pub mod ecdsa_curves;
pub mod efuse_ecc;
pub mod flash_enc;
pub mod flash_mmap;
pub mod flash_vendor;
pub mod gpio16;
pub mod hal_gen1_esp32;
pub mod hal_gen2_extmem;
pub mod hal_gen3_pmu_lp;
pub mod hal_gen4_p4;
pub mod hw_crypto;
pub mod image_verify;
pub mod mem_protect;
pub mod mmu_jump;
pub mod otadata;
pub mod partitions;
pub mod rng;
pub mod rom_boundary;
pub mod rtc_retain;
pub mod secure_boot;
pub mod secure_boot_v1;
pub mod soc;
pub mod strap;
pub mod wdt;

pub use boot::{
    check_efuse_profile_compatibility, ensure_flash_encryption, prepare_boot_image,
    prepare_boot_image_with_config, prepare_boot_image_with_encryption,
    prepare_boot_image_with_hooks, prepare_boot_image_with_log, prepare_boot_image_with_security,
    BoardInitHooks, BootEncryptionPolicy, BootError, BootHw, BootLogSink, BootSecureConfig,
    BootSecurityCtx, BootStrapConfig, FlashEncryptionStatus, NoopBoardHooks, BOOT_FAIL_PANIC,
};
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
pub use boot::{run_bootloader, run_bootloader_with_hooks};
#[cfg(target_arch = "xtensa")]
pub use boot::{run_xtensa_boot, run_xtensa_boot_with_hooks};
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
pub use clock_spi_psram::{attach_flash_4mb_dio, configure_bbpll_240m_apb_80m, XtensaClockMmio};
pub use clock_spi_psram::{
    calibrate_rtc_slow_clk_hz, clamp_target_cpu_freq, configure_system_clocks, configure_ticks,
    estimate_xtal_mhz, uart0_clkdiv_for_115200, ClockError, ClockMmio, ClockReadReg, ClockWriteReg,
    CpuFreqMhz, XtalFreqMhz,
};
pub use config::{
    encode_boot_cfg_note, BootCompileConfig, ConfigError, EraseOtaPolicy, FlashEncReleaseMode,
    Md5Policy, PinTriggerLevel, SkipValidatePolicy, ACTIVE_BOOT_CONFIG, ACTIVE_SBV1_PUBKEY,
    BOOT_CFG_NOTE_MAGIC, MAX_ERASE_LABELS,
};
pub use console::{
    configure_console_uart, fmt_dec_u32, fmt_hex_u32, should_emit_log, write_usb_jtag_bounded,
    BootLogLevel, ConsoleError, ConsoleMmio, ACTIVE_BOOT_LOG_LEVEL, USB_JTAG_MAX_FIFO_POLLS,
};
pub use ecdsa_curves::{SoftwareEcdsaP192, SoftwareEcdsaP384};
pub use efuse_ecc::{
    encode_efuse_esp32_3_4, encode_efuse_rs_44_32, next_spi_boot_crypt_cnt_bit, EfuseError,
    FlashCryptScheme,
};
pub use flash_enc::{
    apply_flash_encryption_lockouts, migrate_flash_encryption_idempotent, EncJournalEntry,
};
pub use flash_mmap::BootMmapScratch;
pub use flash_vendor::{
    configure_qio_wp_pin, detect_flash_capacity_bytes, is_xmc_chip_strict, xmc_startup_flow,
    FlashAddrWidth, FlashVendorError,
};
pub use gpio16::{init_gpio16_psram_cs, Gpio16ReadReg, Gpio16WriteReg, GpioMmio};
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
pub use gpio16::{init_gpio16_xtensa, XtensaGpioMmio};
pub use hw_crypto::{
    CryptoHwError, EccPointVerifier, EcdsaCurve, HwEcc, HwSha256, Sha256Accelerator, ShaMmioOps,
    SoftwareSha256Accel, TargetHwSha256, TargetShaMmio, MAX_SHA_BUSY_POLLS,
};
pub use image_verify::{
    parse_app_image_for_fast_wake, verify_app_image, verify_app_image_for_soc, ImageLoadMode,
    ImageVerifyError, SegmentKind, VerifiedImage, VerifiedSegment,
};
pub use mem_protect::{
    apply_region_protection, validate_region_table, MemProtectOps, MpuRegion, MpuRegionAttr,
    StaticMemProtect, BOOTLOADER_PROTECT_REGIONS,
};
pub use mmu_jump::{
    compute_mmu_mapping, compute_mmu_mapping_for_soc, load_ram_and_map_mmu, BootJumpError,
    CacheMaskControl, MmuMappingPlan, RamSink,
};
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
pub use mmu_jump::{jump_to_entry, XtensaDportMask, XtensaRamSink};
pub use otadata::{
    commit_pending_verify_with_encryption, crc32_esp_ota, select_and_update_otadata,
    select_otadata, select_otadata_with_encryption, BootCandidate, OtaImgState, OtaSelectEntry,
    OtaSelectError, OtaSelection, MAX_BOOT_CANDIDATES,
};
pub use partitions::{
    encode_md5_entry, md5_digest, parse_partition_table, parse_partition_table_with_opts,
    DataPartitionEntry, Md5Hasher, PartitionError, PartitionLayout, PartitionParseOpts,
    PartitionSpan, MAX_DATA_PARTITIONS, MAX_ENCRYPTED_DATA_PARTITIONS, PART_FLAG_ENCRYPTED,
    PART_SUBTYPE_TEST,
};
pub use rng::{BootloaderRng, RngError, RngMmio, TargetRngMmio, MAX_RNG_BYTES};
pub use rom_boundary::{
    is_flash_encryption_enabled, min_writable_flash_offset, next_flash_crypt_cnt_bit,
    AlignedBounce64, AlignedSectorBuf, CacheControl, CpuId, EfuseControl, EfuseSecurityLockouts,
    FlashDecryptState, FlashError, FlashIo, NoopEfuse, RevokePolicy, SecureBootDigestSlot,
    SecureBootMode, FLASH_SECTOR_SIZE,
};
#[cfg(test)]
pub use rom_boundary::{MockCache, MockFlash};
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
pub use rom_boundary::{RomCache, RomFlash};
pub use rtc_retain::{
    crc32_rtc_retain, update_rtc_retain_on_boot, NoopRtcRetain, RtcRetainError, RtcRetainIo,
    RtcRetainRecord, RESET_REASON_DEEPSLEEP, RESET_REASON_POWERON,
};
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
pub use secure_boot::RomRsa;
#[cfg(any(
    not(any(target_arch = "xtensa", target_arch = "riscv32")),
    feature = "secboot-v1"
))]
pub use secure_boot::SoftwareEcdsaP256;
pub use secure_boot::{
    enable_secure_boot_v2_first_boot, enforce_anti_rollback, enforce_anti_rollback_with_bits,
    parse_v2_sig_block, read_app_secure_version, verify_image_secure_boot,
    verify_rsa3072_pss_sha256, verify_v1_signature, verify_v2_signature_block,
    verify_v2_signature_sector, verify_v2_signature_sector_slots, EcdsaP256Verifier,
    RejectEcdsaP256, Rsa3072PubKey, RsaModExp, SecureBootError, SecureBootImageParams,
    SecureBootV2Algo, SecureBootV2Block, SoftwareRsa,
};
pub use secure_boot_v1::{ensure_secure_boot_v1_provisioned, SecureBootV1IvDigest};
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
pub use soc::{
    TargetCache, TargetCacheMask, TargetClockMmio, TargetEfuse, TargetGpioMmio, TargetRamSink,
    TargetWdtMmio,
};
pub use strap::{
    check_long_hold_gpio, erase_factory_reset_partitions, StrapError, StrapHoldOutcome,
    StrapPullMode,
};
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
pub use wdt::XtensaWdtMmio;
pub use wdt::{
    configure_all_watchdogs_and_glitch, configure_brownout_and_isolation, configure_vddsdio_boost,
    configure_watchdogs, configure_watchdogs_and_isolation, hold_app_cpu_in_reset,
    record_boot_stage, rtc_wdt_feed, sw_reset_and_halt, trigger_sw_reset, VddSdioMode, WdtMmio,
    WdtReg, BOOT_BREADCRUMB_REG,
};
