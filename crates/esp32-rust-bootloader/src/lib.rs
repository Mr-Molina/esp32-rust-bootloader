//! Pure-Rust 2nd-stage bootloader for ESP32-WROVER.

#![no_std]
#![cfg_attr(target_arch = "xtensa", feature(asm_experimental_arch))]

pub mod boot;
pub mod clock_spi_psram;
pub mod gpio16;
pub mod image_verify;
pub mod mmu_jump;
pub mod otadata;
pub mod partitions;
pub mod rom_boundary;
pub mod wdt;

#[cfg(target_arch = "xtensa")]
pub use boot::{run_xtensa_boot, run_xtensa_boot_with_hooks};
pub use boot::{
    ensure_flash_encryption, prepare_boot_image, prepare_boot_image_with_config,
    prepare_boot_image_with_encryption, prepare_boot_image_with_hooks,
    prepare_boot_image_with_log, BoardInitHooks, BootEncryptionPolicy, BootError, BootHw,
    BootLogSink, BootStrapConfig, FlashEncryptionStatus, NoopBoardHooks, BOOT_FAIL_PANIC,
};
#[cfg(target_arch = "xtensa")]
pub use clock_spi_psram::{attach_flash_4mb_dio, configure_bbpll_240m_apb_80m, XtensaClockMmio};
pub use clock_spi_psram::{
    configure_ticks, uart0_clkdiv_for_115200, ClockMmio, ClockReadReg, ClockWriteReg,
};
pub use gpio16::{init_gpio16_psram_cs, Gpio16ReadReg, Gpio16WriteReg, GpioMmio};
#[cfg(target_arch = "xtensa")]
pub use gpio16::{init_gpio16_xtensa, XtensaGpioMmio};
pub use image_verify::{
    verify_app_image, ImageVerifyError, SegmentKind, VerifiedImage, VerifiedSegment,
};
pub use mmu_jump::{
    compute_mmu_mapping, load_ram_and_map_mmu, BootJumpError, CacheMaskControl, MmuMappingPlan,
    RamSink,
};
#[cfg(target_arch = "xtensa")]
pub use mmu_jump::{jump_to_entry, XtensaDportMask, XtensaRamSink};
pub use otadata::{
    commit_pending_verify_with_encryption, crc32_esp_ota, select_and_update_otadata,
    select_otadata, select_otadata_with_encryption, BootCandidate, OtaImgState, OtaSelectEntry,
    OtaSelectError, OtaSelection, MAX_BOOT_CANDIDATES,
};
pub use partitions::{
    encode_md5_entry, md5_digest, parse_partition_table, Md5Hasher, PartitionError,
    PartitionLayout, PartitionSpan, PART_FLAG_ENCRYPTED, PART_SUBTYPE_TEST,
};
pub use rom_boundary::{
    is_flash_encryption_enabled, next_flash_crypt_cnt_bit, AlignedBounce64, AlignedSectorBuf,
    CacheControl, CpuId, EfuseControl, FlashError, FlashIo, NoopEfuse, FLASH_SECTOR_SIZE,
};
#[cfg(test)]
pub use rom_boundary::{MockCache, MockFlash};
#[cfg(target_arch = "xtensa")]
pub use rom_boundary::{RomCache, RomFlash};
#[cfg(target_arch = "xtensa")]
pub use wdt::XtensaWdtMmio;
pub use wdt::{
    configure_brownout_and_isolation, configure_watchdogs, configure_watchdogs_and_isolation,
    hold_app_cpu_in_reset, record_boot_stage, rtc_wdt_feed, sw_reset_and_halt, trigger_sw_reset,
    WdtMmio, WdtReg, BOOT_BREADCRUMB_REG,
};
