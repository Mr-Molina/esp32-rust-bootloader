# All-Scenario ESP-IDF v5.5 Bootloader Parity Design Specification

**Date:** 2026-12-13
**Baseline Analysis:** [feature_parity_analysis.md](file:///home/console-admin/.gemini/antigravity/brain/6b6f298c-3769-4083-980c-a8e7c694d68f/feature_parity_analysis.md)
**Repository:** `esp32-rust-bootloader` (commit `2832e69`)

---

## 1. Intent and Purpose

This specification defines the architecture to reach full feature parity between `esp32-rust-bootloader` and the upstream Espressif ESP-IDF v5.5 C second-stage bootloader (`components/bootloader` and `components/bootloader_support`). The design spans every boot scenario, security mode, flash topology, power rail setting, and all nine upstream ESP-IDF v5.5 SoCs while keeping a zero-dependency `#![no_std]` pure-Rust codebase.

---

## 2. Goals, Non-Goals, and Anti-Goals

### 2.1 Goals
- Close every functional, security, peripheral, and `xtask` gap identified in [feature_parity_analysis.md](file:///home/console-admin/.gemini/antigravity/brain/6b6f298c-3769-4083-980c-a8e7c694d68f/feature_parity_analysis.md).
- Support all nine upstream ESP-IDF v5.5 SoCs: `ESP32`, `ESP32-S2`, `ESP32-S3`, `ESP32-C2`, `ESP32-C3`, `ESP32-C5`, `ESP32-C6`, `ESP32-H2`, and `ESP32-P4`.
- Keep drop-in `0x8000` partition-table compatibility (`28,672` B limit at `0x1000`, `32,768` B at `0x0`, `24,576` B at `0x2000`) for default lean builds through compile-time profile flags and IRAM size reduction.
- Support adjustable partition-table offsets (`0x8000..=0x20000`, such as `0xD000` and `0x10000`) across the bootloader and `xtask` for full-security builds.
- Obey all ten NASA/JPL safety-critical Rust rules in [safety-critical-rust.md](file:///home/console-admin/.gemini/config/rules/safety-critical-rust.md) and Google Rust Style checks (`google_rust_audit.py --strict` with zero errors and zero warnings).

### 2.2 Non-Goals
- First-stage Mask ROM emulation or USB-DFU / UART serial download stub replacement.
- Runtime FreeRTOS or heap allocator support inside the bootloader (`alloc` stays unused in non-test firmware).
- Post-v5.5 experimental SoCs outside the ESP-IDF v5.5 release matrix (`ESP32-C61`, `ESP32-H21`, `ESP32-H4`).

### 2.3 Anti-Goals (Failure Conditions)
- Any C, C++, or `.S` external source file, any `GCC:` `.comment` entry in the linked ELF, or any external Cargo crate added to `Cargo.lock`.
- Any unapproved deviation from [safety-critical-rust.md](file:///home/console-admin/.gemini/config/rules/safety-critical-rust.md) (`D-1`..`D-4`).
- Any silent fallback to plaintext SPI1 reads when hardware Flash Encryption is active in eFuse.
- Any silent feature disablement in `run_bootloader_with_hooks` when a compile-time security or strap profile is active (Invariant 69).

---

## 3. Architectural Approaches and User Decisions

### 3.1 Flash Budget and Conditional Compilation (`A1` Selected)
1. **Selected — Compile-Time Profiles + Adjustable Partition Offset**:
   - Reclaim `>= 2,600` B of IRAM in the base build by sharing `Sha256` / CRC32 primitives and table-driven MMIO sequences so default builds fit below `0x8000` on every SoC (including the `24,576` B `0x2000..0x8000` budget on `ESP32-C5` and `ESP32-P4`).
   - Gate optional heavy subsystems (`profile-flash-enc`, `profile-secboot-v1`, `profile-secboot-v2`, `profile-factory-reset`, `profile-fast-deepsleep`, and 6-level `log-*`) behind explicit Cargo features with user-approved `DEVIATION R8-8` and `DEVIATION R8-9` annotations.
   - Read compile-time configuration constants (`ESP_BOOT_PART_OFFSET`, `ESP_BOOT_FACTORY_GPIO`, `ESP_BOOT_TEST_GPIO`, `ESP_BOOT_HOLD_TIME_SEC`, `ESP_BOOT_ERASE_LABELS`, `ESP_BOOT_SKIP_VALIDATE`) in `build.rs` into a generated `boot_cfg.rs` constant table, and enforce `max_bin_bytes = part_offset - soc.bootloader_flash_offset()` in `xtask`.
2. **Rejected — Single All-In Binary (`>= 0x10000` Offset)**: Breaks stock `0x8000` ESP-IDF partition layouts on standard unencrypted boards.
3. **Rejected — Strict `0x8000` Ceiling Across All Profiles**: RSA-3072 PSS + ECDSA P-256/P-384 + XTS-AES migration + XMC/SFDP flash drivers + verbose logs exceed `24,576` B (`C5`/`P4`) and `28,672` B (`ESP32`/`S2`), matching ESP-IDF C which also requires `0xD000` or `0x10000` for combined security builds.

### 3.2 SoC Scope and Plan Decomposition (`A2` Selected)
- Expand `esp32-rust-bootloader` and `xtask` from five scaffolded SoCs to all **nine** upstream ESP-IDF v5.5 SoCs, delivered through **five** modular, independently testable subsystem plans.

---

## 4. Governance and Safety-Critical Constraints

- **Pure-Rust Supply Chain**: `Cargo.lock` stays dependency-free (`0` external crates). `xtask` enforces zero `GCC:` bytes across all ELF sections.
- **Safety-Critical Rust (`G-3`)**:
  - `R1`: Zero recursion; zero `panic!`, `unreachable!`, `todo!`, or `unimplemented!` in non-test code.
  - `R2`: Constant upper bound on every loop (`for _ in 0..BOUND` or `while i < BOUND` with single increment); post-loop `ensure(...)` on data-driven breaks (`R2-8`).
  - `R3`: Zero heap types (`Vec`, `String`, `Box`) in `crates/esp32-rust-bootloader`; `crates/xtask` isolates CLI arg/file setup in initialization functions or fixed buffers where required.
  - `R4`: Default `rustfmt`; every non-test function `<= 60` non-comment, non-blank lines (`R4-2`).
  - `R5`: Average `>= 2.0` `ensure(cond, err)?` assertions per function in every non-test `.rs` file (`R5-1`), zero side effects inside `ensure` conditions (`R5-4`), zero `assert!` in non-test code (`R5-5`).
  - `R6` / `R7`: Narrowest scope/visibility (`pub(crate)` internal defaults), zero variable shadowing (`R6-6`), zero `.unwrap()`/`.expect()` (`R7-3`), and zero opaque `bool` parameters on new APIs (`GRS-011` / `§6.1`).
  - `R8` / `R9`: Every new Cargo feature (`R8-9`), `#[cfg]` gate (`R8-8`), and hardware MMIO / Mask ROM `unsafe` block (`R9-1`, `R9-2`) requires explicit prior user deviation approval (`D-1`..`D-4`) plus dual `// JUSTIFICATION:` and `// SAFETY:` blocks (`GRS-008`).

---

## 5. Authoritative Nine-SoC Hardware Matrix (ESP-IDF v5.5)

| SoC | `chip_id` | Target Triple | Flash Offset | Default `0x8000` Budget | XTAL (MHz) | CPU Clocks (MHz) | MMU Page Granularity | RTC / LP Retain SRAM | Flash Encryption Engine | Secure Boot Engine |
|---|---|---|---|---|---|---|---|---|---|---|
| `ESP32` | `0x0000` | `xtensa-esp32-none-elf` | `0x1000` | `28,672` B | `26`, `40` | `80`, `160`, `240` | `64 KiB` (`DPORT`, `256` pages / `16 MiB`) | `8 KiB` FAST + `8 KiB` SLOW | AES-256 (`FLASH_CRYPT_CNT` 7-bit) | SBv1 (AES-256 `0x0` + ECDSA P-256), SBv2 (RSA-3072 ECO3) |
| `ESP32-S2` | `0x0002` | `xtensa-esp32s2-none-elf` | `0x1000` | `28,672` B | `40` | `80`, `160`, `240` | `64 KiB` (`EXTMEM`, `16 MiB`) | `8 KiB` FAST + `8 KiB` SLOW | XTS-AES-128/256 (`SPI_BOOT_CRYPT_CNT` 3-bit) | SBv2 (RSA-3072, 3 digests + revoke) |
| `ESP32-S3` | `0x0009` | `xtensa-esp32s3-none-elf` | `0x0000` | `32,768` B | `40` | `80`, `160`, `240` | `64 KiB` (`EXTMEM`, Quad/Octal `64 MiB`) | `8 KiB` FAST + `8 KiB` SLOW | XTS-AES-128/256 (`SPI_BOOT_CRYPT_CNT` 3-bit) | SBv2 (RSA-3072, 3 digests + revoke) |
| `ESP32-C2` | `0x000C` | `riscv32imc-unknown-none-elf` | `0x0000` | `32,768` B | `26`, `40` | `80`, `120` | `16`/`32`/`64 KiB` (`4 MiB` max) | **None** (`has_rtc_ram = false`) | XTS-AES-128 (`SPI_BOOT_CRYPT_CNT` 3-bit) | SBv2 (ECDSA P-192 / P-256, 1 digest) |
| `ESP32-C3` | `0x0005` | `riscv32imc-unknown-none-elf` | `0x0000` | `32,768` B | `40` | `80`, `160` | `64 KiB` (`EXTMEM`, `8 MiB`) | `8 KiB` RTC FAST | XTS-AES-128 (`SPI_BOOT_CRYPT_CNT` 3-bit) | SBv2 (RSA-3072, 3 digests + revoke) |
| `ESP32-C5` | `0x0017` | `riscv32imac-unknown-none-elf` | `0x2000` | `24,576` B | `40`, `48` | `80`, `160`, `240` | `64 KiB` (`SPI_MEM_MMU`, `32 MiB`) | `16 KiB` LP SRAM | XTS-AES-128/256 (`SPI_BOOT_CRYPT_CNT` + KeyMgr) | SBv2 (RSA-3072 & ECDSA P-256 / P-384, 3 digests) |
| `ESP32-C6` | `0x000D` | `riscv32imac-unknown-none-elf` | `0x0000` | `32,768` B | `40` | `80`, `160` | `32`/`64 KiB` (`SPI_MEM_MMU`, `16 MiB`) | `16 KiB` LP SRAM | XTS-AES-128 (`SPI_BOOT_CRYPT_CNT` 3-bit) | SBv2 (RSA-3072 & ECDSA P-256, 3 digests) |
| `ESP32-H2` | `0x0010` | `riscv32imac-unknown-none-elf` | `0x0000` | `32,768` B | `32` | `48`, `64`, `96` | `64 KiB` (`SPI_MEM_MMU`, `16 MiB`) | `4 KiB` LP SRAM | XTS-AES-128 (`SPI_BOOT_CRYPT_CNT` 3-bit) | SBv2 (ECDSA P-256 & RSA-3072, 3 digests) |
| `ESP32-P4` | `0x0012` | `riscv32imac-unknown-none-elf` | `0x2000` | `24,576` B | `40` | `90`, `360`, `400` | `64 KiB` (`L1/L2 Cache MMU`, Quad/Octal `64 MiB`) | `32 KiB` LP SRAM | XTS-AES-128/256 (`SPI_BOOT_CRYPT_CNT` + KeyMgr) | SBv2 (RSA-3072 & ECDSA P-256 / P-384, 3 digests) |

*Note on `ESP32-P4` Target Triple*: The bootloader compiles for `riscv32imac-unknown-none-elf` so early boot code executes without touching `mstatus.FS` floating-point registers; `jump_to_entry` hands off cleanly to `riscv32imafc` applications.

---

## 6. Subsystem Architecture and Module Boundaries

```mermaid
flowchart LR
    P1["Plan 1: Boot Config, Offsets, Straps, Hooks & RTC Retain"] --> P2["Plan 2: Clocks, Power, WDT, MPU, HWRNG & Flash/XIP"]
    P1 --> P3["Plan 3: SPI0 bootloader_mmap, XTS-AES & Release Lockouts"]
    P2 --> P3
    P3 --> P4["Plan 4: Secure Boot v1/v2, ECDSA Curves, Revocation & HW Crypto"]
    P2 --> P5["Plan 5: Nine-SoC HAL Drivers & Multi-Arch xtask Packer"]
    P4 --> P5
```

### 6.1 Plan 1 — Boot Config, Offsets, Straps, Hooks, Logs, and RTC Retain
- **Generated Compile-Time Config (`build.rs` -> `$OUT_DIR/boot_cfg.rs` + `src/config.rs`)**:
  - Parses and validates `ESP_BOOT_PART_OFFSET` (4 KiB aligned, `>= soc.bootloader_flash_offset() + 0x2000`, `<= 0x20000`, default `0x8000`), `ESP_BOOT_MD5_POLICY` (`Mandatory` default, `Optional`), `ESP_BOOT_FACTORY_GPIO`, `ESP_BOOT_FACTORY_LEVEL`, `ESP_BOOT_TEST_GPIO`, `ESP_BOOT_TEST_LEVEL`, `ESP_BOOT_HOLD_TIME_SEC` (default `5`), `ESP_BOOT_ERASE_OTA` (`EraseOtaPolicy`), `ESP_BOOT_ERASE_LABELS` (up to `8` 16-byte partition labels such as `"nvs"`, `"phy_init"`), `ESP_BOOT_SKIP_VALIDATE` (`Never`, `DeepSleep`, `PowerOn`, `Always`), and `ESP_BOOT_ENC_RELEASE_MODE` (`Disabled`, `Development`, `Release`).
- **Hook Deduplication & Entry Wiring (`src/boot.rs`)**:
  - Removes the duplicate `hooks.before_init()` call inside `init_early_boot_hw` and duplicate `hooks.after_init()` call inside `prepare_boot_image_with_security` when invoked from `run_bootloader_with_hooks` so each hook runs **at most once** per boot.
  - Wires `ACTIVE_BOOT_CONFIG` into `run_bootloader_with_hooks` (replacing hardcoded `BootStrapConfig::NONE`, `BootEncryptionPolicy::Disabled`, `partition_sig_offset: None`, and `RejectEcdsaP256`).
- **Timed Long-Hold Straps & Data Partition Erase (`src/gpio16.rs`, `src/partitions.rs`, `src/boot.rs`)**:
  - Configures selected strap GPIO as input (`FUN_IE = 1`) with internal pull-up (active-low) or pull-down (active-high), waits `10` us settle time, and samples every `1_000` us across `hold_time_sec * 1_000` iterations while feeding `RTC_WDT` every `256` ms.
  - On factory-reset long hold: erases `otadata` (when configured) and every matching `PART_TYPE_DATA` partition in `erase_labels` in 4 KiB sectors (feeding `RTC_WDT` per 16 sectors), then boots `factory` (or lowest valid OTA slot if no `factory` exists).
- **`RtcRetainMem` & Fast Deep-Sleep Skip (`src/rtc_retain.rs`, `src/mmu_jump.rs`, `src/boot.rs`)**:
  - Binary-compatible ESP-IDF `RtcRetainMem` struct (`#[repr(C)]`: `partition_offset: u32`, `partition_size: u32`, `reboot_counter: u16`, `flags: u16`, `custom: [u8; 16]`, `crc: u32`) stored at top of PRO RTC FAST / LP SRAM (skipped cleanly when `!ACTIVE_SOC.has_rtc_ram`, i.e., `ESP32-C2`).
  - Increments saturating `reboot_counter` (`1..=u16::MAX`) across software/WDT resets and clears on `POWERON_RESET`.
  - Under `SkipValidatePolicy::DeepSleep` on `DEEPSLEEP_RESET` with valid `RtcRetainMem` CRC and matching partition bounds, loads RAM segments and maps MMU directly without re-hashing full flash SHA-256 (`ImageLoadMode::NoValidate`).
- **6-Level UART0 Logging (`src/boot.rs`)**:
  - Extends `BootLogLevel` to `None`, `Error`, `Warn`, `Info`, `Debug`, `Verbose` (`log-warn`, `log-debug`, `log-verbose` features) with compact table-formatted hex helpers (zero `core::fmt` code bloat!).
- **IRAM Footprint Slimming**:
  - Deduplicates software `Sha256` / `Md5` helper loops and centralizes register RMW tables to reclaim `>= 2,600` B, lowering default ESP32 binary size from `28,608` B to `<= 26,000` B (`<= 23,500` B on RISC-V `C5`/`P4`).

### 6.2 Plan 2 — Clocks, Power (`VDDSDIO`), Watchdogs, MPU/PMP, HWRNG, and Full Flash/XIP
- **XTAL Estimation & Rated CPU Clock Tree (`src/clock_spi_psram.rs`)**:
  - Adds `estimate_xtal_mhz` (measuring XTAL cycles against internal RC slow/fast oscillator when eFuse XTAL strap is auto, supporting `26`, `32`, `40`, and `48` MHz) and `clamp_cpu_freq_to_efuse_rating` (`80`, `96`, `120`, `160`, `240`, `360`/`400` MHz) plus slow-clock period calibration for `RTC_WDT` and GPIO hold timers.
- **Power & Analog Safety (`src/wdt.rs`)**:
  - `configure_vddsdio_boost`: reads eFuse/strap `VDDSDIO` voltage mode on `ESP32` (`RTC_CNTL_SDIO_CONF_REG`); when operating at `1.8 V`, programs `DREFH = 3`, `DREFM = 3`, `DREFL = 3`, `SDIO_TIEH = 0` (`1.9 V` boost) and waits `200` us LDO settle delay.
  - Disables both `MWDT0` (`TIMG0`) and `MWDT1` (`TIMG1`), enables Super WDT (`SWD` auto-feed) where present, and enables analog clock-glitch reset (`bootloader_ana_clock_glitch_reset_config`).
- **Memory Region Protection & Hardware RNG (`src/mem_protect.rs`, `src/rng.rs`)**:
  - `configure_region_protection`: programs Xtensa MPU / illegal-region attributes or RISC-V PMP entries to fault on null-pointer (`0x0000_0000`) and unmapped peripheral/ROM writes (`bootloader_init_mem`).
  - `BootloaderRng`: enables SAR ADC / RC thermal entropy mixing into `RNG_DATA_REG` (`enable_entropy`), fills buffers with health-checked non-constant words (`fill_random`), and restores ADC/I2S registers before application jump (`disable_entropy`).
- **Vendor SPI Flash, Octal/32-Bit Addressing & Full MMU XIP (`src/flash_vendor.rs`, `src/clock_spi_psram.rs`, `src/mmu_jump.rs`)**:
  - Adds strict XMC (`XM25QHxxC`, JEDEC `0x20`) startup sequence (`xmc_startup_flow`) with fatal reset on SDPD failure, SFDP capacity fallback, `1 MiB` and `2 MiB` support, `32..=128 MiB` 4-byte SPI commands (`0x13`/`0x0C`/`0xEC`), Octal OPI flash attach (`S3`/`P4`), and eFuse custom QIO `WP` pin programming.
  - Removes the `4 MiB` (`64`-page) `MAX_MMU_FLASH_BYTES` cap in `mmu_jump.rs`, scaling MMU page validation to `ACTIVE_SOC.max_xip_flash_bytes` (`16 MiB` on ESP32/S2/C6/H2, `8 MiB` on C3, `4 MiB` on C2 with `16`/`32`/`64 KiB` pages, `32 MiB` on C5, `64 MiB` on S3/P4).

### 6.3 Plan 3 — Hardware-Decrypted `bootloader_mmap`, XTS-AES Migration, and Release Lockouts
- **SPI0 Cache-Mapped Decrypted Reader (`src/rom_boundary.rs`)**:
  - Introduces `FlashReadMode::{MappedPlaintext, RawSpi1}` and `BootMmapScratch` (reserving the top `2` 64 KiB virtual pages of `DROM0` during boot verification).
  - When Flash Encryption is disabled in eFuse, `FlashIo::read` uses fast `rom_spi1_read` (or `BootMmapScratch`). When Flash Encryption is active in eFuse (`is_flash_encryption_active() == true`), `FlashIo::read` maps the aligned 64 KiB physical window through `BootMmapScratch`, enables `DROM0` read cache, copies the hardware-decrypted plaintext slice into the caller buffer, and disables/flushes the scratch mapping before any SPI1 write/erase or final application MMU programming.
  - Exposes `FlashIo::read_raw_ciphertext` strictly for first-boot migration state inspection.
- **Brownout-Idempotent In-Place Encryption (`src/boot.rs`, `src/partitions.rs`)**:
  - Expands `MAX_ENCRYPTED_DATA_PARTITIONS` from `8` to `32` (returning `PartitionError::TooManyEncryptedPartitions` if exceeded rather than silently dropping entries!).
  - Makes `ensure_flash_encryption` power-loss safe: for magic-bearing regions (`bootloader` `0xE9`, `partition_table` `0xAA 0x50`, `app` `0xE9`), inspects `read_raw_ciphertext` first—if raw bytes lack plaintext magic while `read` (mapped) yields valid magic, that region was already encrypted before an interrupted boot and is skipped cleanly without double encryption! For `otadata` and `nvs`/`encrypted` data regions, tracks a sector-migration bitmap in the unused upper half of the `otadata` / scratch sector or verifies erased vs migrated state.
- **Multi-SoC AES / XTS-AES & Release Mode Hardening (`src/rom_boundary.rs`, `src/boot.rs`)**:
  - Supports both ESP32 `FLASH_CRYPT_CNT` (7-bit odd parity + `FLASH_CRYPT_CONFIG = 0xF`) and newer-SoC `SPI_BOOT_CRYPT_CNT` (3-bit odd parity + XTS-AES-128 / XTS-AES-256 key purpose verification + Key Manager status on `C5`/`P4`).
  - Implements `apply_flash_encryption_lockouts(mode)`:
    - `Development`: leaves UART/USB ROM encrypted download active (`ENABLE_SECURITY_DOWNLOAD` where supported), disables plaintext download decrypt/cache (`DISABLE_DL_DECRYPT`, `DISABLE_DL_CACHE`).
    - `Release`: burns `DISABLE_DL_ENCRYPT`, `DISABLE_DL_DECRYPT`, `DISABLE_DL_CACHE`, `JTAG_DISABLE` / `HARD_DIS_JTAG`, `DIS_DOWNLOAD_MODE` (burning ROM download lockout *before* write-protecting `FLASH_CRYPT_CNT` on ESP32 ECO3), and saturates `FLASH_CRYPT_CNT` (`0x7F`) / `SPI_BOOT_CRYPT_CNT` (`0x7`).

### 6.4 Plan 4 — Complete Secure Boot v1 & v2, ECDSA Curves, Revocation, and HW Crypto
- **Hardware Crypto Accelerators (`src/hw_crypto.rs`)**:
  - Implements `Sha256Engine` with bare-metal hardware SHA-256 peripheral streaming (`ESP32` `DPORT` SHA, `S2`/`S3`/`C2`/`C3`/`C5`/`C6`/`H2`/`P4` DMA/register SHA-256) and `SoftwareSha256` on host, plus `HwEcc` point-verification accelerator support alongside `SoftwareEcdsa`.
- **Complete Secure Boot v1 (`ESP32`, `src/secure_boot_v1.rs`)**:
  - First-boot provisioning when `profile-secboot-v1` is active and `ABS_DONE_0 == 0`: uses `BootloaderRng` to generate a 256-bit hardware key into `EFUSE_BLK2` (if unprogrammed), generates a 128-byte random IV at flash `0x0`, computes the 64-byte hardware AES-CBC-MAC bootloader digest over `0x1000..bootloader_end` into `0x80..0xC0`, write/read-protects `EFUSE_BLK2`, and burns `ABS_DONE_0`.
  - Embeds the 64-byte raw ECDSA P-256 public key via `$OUT_DIR/sbv1_pubkey.bin` (`ESP_BOOT_SBV1_PUBKEY_PATH`) and wires `SoftwareEcdsaP256` into `run_bootloader_with_hooks`.
- **Complete Secure Boot v2 (`RSA-3072 PSS` + `ECDSA P-192 / P-256 / P-384`, Revocation & First-Boot Enable, `src/secure_boot.rs`)**:
  - Extends v2 signature block parser (`magic = 0xE7`, `version = 0x02`) to handle RSA-3072 PSS and ECDSA (`P-192` and `P-256` on `C2`; `P-256` on `C6`/`H2`; `P-256` and `P-384` on `C5`/`P4`).
  - Reads up to 3 public-key digest slots from eFuse (`SecureBootDigestSlots`), skips any slot with `revoke[i] == true`, optionally burns revocation bits for failed non-primary blocks when `AggressiveRevoke` is enabled, and supports first-boot bootloader signature verification + eFuse key-digest / `ABS_DONE_1` / `SECURE_BOOT_EN` burn.
  - Adapts `enforce_anti_rollback` to each SoC's `SECURE_VERSION` eFuse width (`32` bits standard; `16` bits on `ESP32-C2` and `ESP32-H2`).

### 6.5 Plan 5 — Nine-SoC Runtime HAL Drivers and Multi-Arch `xtask` Packer
- **Nine-SoC Profiles & Hardware HAL Dispatch (`src/soc.rs`, `src/hal/*.rs`)**:
  - Fixes `ESP32S2_PROFILE` (`stack_top = 0x3FFE_CB00`, valid SPI flash ROM symbol table) and adds `ESP32C2_PROFILE`, `ESP32C5_PROFILE`, `ESP32H2_PROFILE`, and `ESP32P4_PROFILE` with full `validate_soc_profile` coverage.
  - Replaces hardcoded ESP32 `0x3FFx_xxxx` register enums with 4 hardware-generation backend modules selected by `ACTIVE_SOC.family`:
    - `src/hal/gen1_esp32.rs` (`ESP32`: `DPORT` + `RTC_CNTL` + `GPIO16` WROVER CS#)
    - `src/hal/gen2_extmem.rs` (`ESP32-S2`, `ESP32-S3`, `ESP32-C3`, `ESP32-C2`: `EXTMEM` cache/MMU + `SYSTEM` + `RTC_CNTL`)
    - `src/hal/gen3_pmu_lp.rs` (`ESP32-C6`, `ESP32-H2`, `ESP32-C5`: `PCR` + `PMU` + `LP_WDT` + `SPI_MEM_MMU`)
    - `src/hal/gen4_p4.rs` (`ESP32-P4`: `HP_SYS_CLKRST` + `LP_WDT` + `L1/L2 Cache MMU` + dual-core HP1 reset hold)
  - Parameterizes `image_verify.rs` segment allowlists and `chip_id` checks directly from `ACTIVE_SOC`.
- **Multi-Arch `xtask` Image Packer (`crates/xtask/src/elf_wrap.rs`, `cli.rs`)**:
  - Adds `--chip <esp32|esp32s2|esp32s3|esp32c2|esp32c3|esp32c5|esp32c6|esp32h2|esp32p4>`, `--flash-mode`, `--flash-freq`, `--flash-size`, and `--partition-offset`.
  - Parses both `EM_XTENSA` (`94`) and `EM_RISCV` (`243`) ELF32 outputs, validates per-SoC `iram_seg`/`dram_seg` bounds and `max_bytes = partition_offset - soc.bootloader_flash_offset()`, writes the target `chip_id` and flash parameters into the 24-byte `0xE9` header, runs the Xtensa `GPIO16` instruction decoder on `esp32` builds and RISC-V `_start` stack/`gp`/interrupt-mask verification on RISC-V builds, and adds optional `qemu-system-xtensa` / `qemu-system-riscv32` boot smoke verification.

---

## 7. Builder Review Decisions (Engineer Calls)

1. **Default Cargo Features and Fail-Closed Mismatch Policy**:
   - `default = ["log-none"]` builds unencrypted boot plus read-only eFuse security checks. If on-chip eFuses show active Flash Encryption or Secure Boot while `profile-flash-enc`, `profile-secboot-v1`, or `profile-secboot-v2` is absent, the bootloader records `BOOT_FAIL_FLASH_ENCRYPTION` or `BOOT_FAIL_SECURE_BOOT` and resets immediately.
   - If any `ESP_BOOT_*` environment variable selects a feature whose `profile-*` flag is inactive, `build.rs` aborts compilation with an explicit error.
2. **Backwards-Compatible Public API (`src/lib.rs`)**:
   - Existing `ESP32` exports (`XtensaClockMmio`, `XtensaGpioMmio`, `XtensaWdtMmio`, `XtensaRamSink`, `XtensaDportMask`, `prepare_boot_image*`) and `secboot-v1 = ["profile-secboot-v1"]` remain exported as compatibility aliases so all `278` current unit tests and external callers compile unchanged.
3. **Deviation Checkpoint Protocol (`D-1`..`D-4`) and `build.rs` HAL Inclusion**:
   - No plan self-approves a deviation. Each task that introduces a new Cargo feature (`R8-9`), `#[cfg]` gate (`R8-8`), or `unsafe` block (`R9-1`, `R9-2`) starts with a mandatory user deviation request checkpoint before code edits, and `build.rs` emits `$OUT_DIR/active_hal.rs` to keep per-SoC `#[cfg]` branches minimal.
4. **`xtask` Metadata Handshake, Revocation Policy, and SBv1 Key Input**:
   - `build.rs` emits a non-allocatable `.note.esp_boot_cfg` ELF section (`16` B: `magic = 0x4553_5042`, `chip_id`, `boot_offset`, `part_offset`, `journal_sectors`); `xtask` validates that section against CLI `--chip` and `--partition-offset` flags.
   - `ESP_BOOT_SBV2_REVOKE_POLICY` (`Conservative` default, `Aggressive`) controls eFuse digest revocation; `ESP_BOOT_SBV1_PUBKEY_PATH` accepts either raw 64-byte `(Qx || Qy)` coordinates or 91-byte SPKI DER.
5. **Physical eFuse Encoders (`3/4` and `RS(44, 32)`), `KeyMgr`, and Pure-Rust ECDSA Curves**:
   - Plan 3 adds pure-Rust ESP32 `3/4` block encoding and Gen 2–4 shortened Reed-Solomon `RS(44, 32)` (`GF(2^8)` poly `0x11D`) eFuse key-block programming, plus `ESP32-C5`/`ESP32-P4` Key Manager (`0x0..0x2000` recovery info deployment when `FORCE_USE_KEY_MANAGER_KEY` is set).
   - Plan 4 adds pure-Rust `#![no_std]` Montgomery verifiers (`SoftwareEcdsaP192`, `SoftwareEcdsaP256`, `SoftwareEcdsaP384`) paired with hardware `HwEcc` acceleration on `C2`, `C5`, `C6`, `H2`, and `P4`.
6. **Brownout-Atomic Encryption Journal Without `otadata`**:
   - When `profile-flash-enc` is active, `build.rs` and `xtask` reserve one `4 KiB` scratch journal sector at `part_offset - 0x1000` (lowering `max_bootloader_bytes` by `4,096` B, requiring `part_offset >= 0x9000` such as `0xD000`). That journal records `(partition_offset, sector_index, crc32)` before each `PART_FLAG_ENCRYPTED` data sector migration and erases to `0xFF` before burning `FLASH_CRYPT_CNT` or `SPI_BOOT_CRYPT_CNT`, with zero dependency on `otadata`.
7. **Console Transports and MSPI PSRAM CS# Isolation**:
   - Plan 1 supports default `UART0`, custom `UART0`/`UART1` GPIO matrix pins (`ESP_BOOT_UART_*`), and opt-in `profile-console-usb-jtag` non-blocking FIFO output on `S3`, `C3`, `C5`, `C6`, `H2`, and `P4`.
   - Early PSRAM handling isolates shared MSPI CS# lines (`GPIO16` on `ESP32-WROVER`; `SPI_MEM_CS1_DIS` on `S2`, `S3`, and `P4`); full PSRAM heap mapping stays an application responsibility, matching ESP-IDF C.

---

## 8. Parity Gap Traceability Matrix

| Gap in [feature_parity_analysis.md](file:///home/console-admin/.gemini/antigravity/brain/6b6f298c-3769-4083-980c-a8e7c694d68f/feature_parity_analysis.md) | Owning Plan and Scope |
|---|---|
| `64` B IRAM headroom, double `BoardInitHooks` call, hardcoded `run_bootloader_with_hooks` args | **Plan 1** (Tasks 1–2) |
| Fixed `0x8000` partition offset, mandatory-only MD5, 3-level logs, no USB-JTAG / custom UART | **Plan 1** (Tasks 3, 6) |
| Instant strap read without pull-up / hold timer / NVS & `otadata` erase | **Plan 1** (Task 4) |
| Absent `rtc_retain_mem_t` reboot counter & `SKIP_VALIDATE_IN_DEEP_SLEEP` fast boot | **Plan 1** (Task 5) |
| Fixed `40 MHz` XTAL / `240 MHz` PLL, absent `VDDSDIO` 1.9 V boost, `MWDT1`, `SWD`, clock-glitch reset | **Plan 2** (Tasks 1–2) |
| Absent MPU/PMP region protection & `bootloader_random` SAR-ADC HWRNG entropy | **Plan 2** (Task 3) |
| Absent XMC flash startup, `<4 MiB` / `>16 MiB` / Octal flash, custom WP pin, `4 MiB` MMU XIP cap | **Plan 2** (Tasks 4–5) |
| Raw SPI1 `RomFlash::read` ciphertext bug, 8-partition encrypted cap, non-idempotent brownout migration | **Plan 3** (Tasks 1–2) |
| Absent `SPI_BOOT_CRYPT_CNT` XTS-AES-128/256, `RS(44,32)` eFuse burn, KeyMgr, Dev/Release lockouts | **Plan 3** (Tasks 3–4) |
| Software-only SHA-256, incomplete SBv1 (`0x0` AES digest), absent SBv2 ECDSA (`P-192`/`256`/`384`), revocation & first-boot enable | **Plan 4** (Tasks 1–4) |
| Unconnected non-ESP32 MMIO, `ESP32S2_PROFILE` bug, 4 absent v5.5 SoCs (`C2`,`C5`,`H2`,`P4`), `EM_XTENSA`-only `xtask` | **Plan 5** (Tasks 1–4) |

---

## 9. Builder Decisions Left to Implementation Plans

- Exact leaf sub-module splits inside `crates/esp32-rust-bootloader/src/` to keep every function `<= 60` lines (`R4-2`) and assertion density `>= 2.0` (`R5-1`), while `lib.rs` contains only `mod` and `pub use` items (`GRS-003`).
- Exact internal `const` register table layouts per hardware generation (`gen1..gen4`), matching the ESP-IDF v5.5 Technical Reference Manuals and `soc/*.h` headers.
