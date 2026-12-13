# Plan 1: Boot Config, Adjustable Offsets, Timed Straps, Console, and RTC Retain Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Reclaim `>= 2,600` B of base IRAM headroom, deduplicate `BoardInitHooks`, wire compile-time `ACTIVE_BOOT_CONFIG` into `run_bootloader_with_hooks`, and add adjustable partition-table offsets (`0x8000..=0x20000`), timed GPIO factory-reset / test-app straps with data partition erase, 6-level UART / USB-JTAG logging, and `RtcRetainMem` fast deep-sleep wake.

**Architecture:** `build.rs` validates `ESP_BOOT_*` environment settings and emits `$OUT_DIR/boot_cfg.rs` plus a non-allocatable `.note.esp_boot_cfg` ELF metadata record. New leaf modules `src/config.rs`, `src/strap.rs`, `src/console.rs`, and `src/rtc_retain.rs` integrate with `src/boot.rs`, `src/partitions.rs`, and `src/rom_boundary.rs` while keeping `src/lib.rs` exports backwards-compatible.

**Tech Stack:** Pure `#![no_std]` Rust (`+esp` Xtensa and mainline `riscv32`), host `xtask`, zero external Cargo dependencies (`Cargo.lock` unchanged).

**Spec:** `docs/superpowers/specs/2026-12-13-all-scenario-esp-idf-parity-design.md`

## Global Constraints

- Zero external crates in `Cargo.lock`; zero C or `.S` files; zero `GCC:` `.comment` bytes in linked ELFs.
- Obey `safety-critical-rust.md` (`R1`..`R10`, `D-1`..`D-4`, `C-1`..`C-18`): zero recursion, constant bounds on all loops, zero heap in bootloader, `<= 60` lines per formatted function (`R4-2`), `>= 2.0` `ensure(cond, err)?` assertions per function average per file (`R5-1`), zero `.unwrap()`/`.expect()`, zero opaque `bool` args on new functions (`GRS-011`).
- Request and record explicit user approval (`D-1`..`D-4`) before adding any Cargo feature (`R8-9`), `#[cfg]` attribute (`R8-8`), or `unsafe` block (`R9-1`, `R9-2`), and attach dual `// JUSTIFICATION:` + `// SAFETY:` comments (`GRS-008`).
- Default `ESP32` `log-none` packed binary size (`0x8000` partition offset) must finish at `<= 26,000` B (down from `28,608` B).

## Review Focus

1. **Compile/runtime profile mismatch fail-closed behavior**: if on-chip eFuses report active Flash Encryption or Secure Boot while the matching `profile-*` feature is off, `run_bootloader_with_hooks` must record `BOOT_FAIL_FLASH_ENCRYPTION` or `BOOT_FAIL_SECURE_BOOT` and reset instead of booting unverified bytes (pinned in Task 2).
2. **Write-floor corruption under raised partition offsets**: when `ESP_BOOT_PART_OFFSET=0xD000`, `FlashIo::write` and `FlashIo::erase_sector` must reject offsets `< 0xE000` (`part_offset + 0x1000`) so `otadata` or data erases can never overwrite a large bootloader or moved partition table (pinned in Task 3).
3. **Short-press bounce vs. continuous hold on factory-reset GPIO**: a pin released for `1` ms at `t = 4,999` ms of a `5,000` ms hold window must return `StrapHoldOutcome::ShortHold` and must NOT erase `otadata` or `nvs` (pinned in Task 4).
4. **Factory reset without a `factory` app slot**: when `otadata` and `nvs` erase succeeds on a table that contains only `ota_0` and `ota_1`, boot selection must fall back cleanly to `ota_0` instead of halting with `NoBootableImage` (pinned in Task 4).
5. **`ESP32-C2` zero-RTC-RAM safety and `reboot_counter` saturation**: `RtcRetainMem` must become a safe no-op when `!ACTIVE_SOC.has_rtc_ram` (`ESP32-C2`), and `reboot_counter` at `u16::MAX` (`65,535`) must saturate at `65,535` without wrapping to `0` (pinned in Task 5).

---

### Task 1: Base IRAM Slimming and `BootCompileConfig` Code Generation

**Files:**
- Modify: `crates/esp32-rust-bootloader/Cargo.toml`
- Modify: `crates/esp32-rust-bootloader/build.rs`
- Create: `crates/esp32-rust-bootloader/src/config.rs`
- Modify: `crates/esp32-rust-bootloader/src/image_verify.rs`
- Modify: `crates/esp32-rust-bootloader/src/lib.rs`

**Interfaces:**
- Consumes: `ACTIVE_SOC` (`crate::soc::SocProfile`).
- Produces:
  - Cargo features (after `DEVIATION R8-9` checkpoint): `profile-flash-enc`, `profile-secboot-v1`, `profile-secboot-v2`, `profile-factory-reset`, `profile-fast-deepsleep`, `profile-console-usb-jtag`, `log-warn`, `log-debug`, `log-verbose`, plus `secboot-v1 = ["profile-secboot-v1"]`.
  - `pub enum Md5Policy { Mandatory, Optional }`
  - `pub enum PinTriggerLevel { ActiveLow, ActiveHigh }`
  - `pub enum EraseOtaPolicy { KeepOtadata, EraseOtadata }`
  - `pub enum SkipValidatePolicy { Never, DeepSleep, PowerOn, Always }`
  - `pub enum FlashEncReleaseMode { Disabled, Development, Release }`
  - `pub struct BootCompileConfig { pub part_offset: u32, pub md5_policy: Md5Policy, pub factory_gpio: Option<u8>, pub factory_level: PinTriggerLevel, pub test_gpio: Option<u8>, pub test_level: PinTriggerLevel, pub hold_time_sec: u8, pub erase_ota: EraseOtaPolicy, pub erase_labels: [[u8; 16]; 8], pub erase_label_count: u8, pub skip_validate: SkipValidatePolicy, pub enc_release_mode: FlashEncReleaseMode, pub uart_num: u8, pub uart_tx_gpio: Option<u8>, pub uart_rx_gpio: Option<u8>, pub uart_baud: u32 }`
  - `pub const ACTIVE_BOOT_CONFIG: BootCompileConfig` (included from `$OUT_DIR/boot_cfg.rs`) and `.note.esp_boot_cfg` (`[u8; 16]`).

- [ ] **Step 1: Obtain `D-1..D-4` user deviation approval** for the new `Cargo.toml` `profile-*` and `log-*` features (`R8-9`) and `#[link_section = ".note.esp_boot_cfg"]` / `#[cfg]` feature selectors (`R8-8`).
- [ ] **Step 2: Write failing `build.rs` and `config.rs` unit tests** testing `parse_boot_env` validation (rejecting unaligned `ESP_BOOT_PART_OFFSET=0x8500`, offset `< boot_offset + 0x2000`, offset `> 0x20000`, `> 8` erase labels, or `ESP_BOOT_FACTORY_GPIO=0` when `profile-factory-reset` is inactive).
- [ ] **Step 3: Run `cargo test --workspace -- config`** and verify compilation fails before `config.rs` and `parse_boot_env` exist.
- [ ] **Step 4: Add `parse_boot_env` + `boot_cfg.rs` emission in `build.rs`, `BootCompileConfig` in `src/config.rs`, `.note.esp_boot_cfg` in `build.rs` linker template, and compact `Sha256` round table helpers in `src/image_verify.rs`** to drop base IRAM size below `26,000` B.
- [ ] **Step 5: Run verification gates**: `cargo test --workspace`, `cargo xtask build-bootloader` (assert packed size `<= 26,000` B), `cargo clippy --workspace --all-targets -- -D warnings`, and `python3 ~/.gemini/config/plugins/rust-pro/skills/rust-pro/scripts/google_rust_audit.py crates --strict` (`0` errors, `0` warnings).

---

### Task 2: Single-Invocation `BoardInitHooks` and Fail-Closed `run_bootloader_with_hooks` Wiring

**Files:**
- Modify: `crates/esp32-rust-bootloader/src/boot.rs`

**Interfaces:**
- Consumes: `ACTIVE_BOOT_CONFIG`, `BootCompileConfig` (`Task 1`).
- Produces:
  - `pub fn check_efuse_profile_compatibility<E: EfuseControl>(efuse: &E, cfg: &BootCompileConfig) -> Result<(), BootError>`
  - Deduplicated hook lifecycle: `hooks.before_init()` fires exactly once before hardware acquisition; `hooks.after_init()` fires exactly once immediately before `record_jump_entry_breadcrumb` / return.

- [ ] **Step 1: Write failing unit tests in `boot.rs`** asserting `CountingHooks { before: usize, after: usize }` records `before == 1` and `after == 1` across `prepare_boot_image_with_security` and entry orchestration, plus Review Focus #1 (`check_efuse_profile_compatibility` rejects active `FLASH_CRYPT_CNT` or `ABS_DONE_0`/`1` when the matching profile is disabled).
- [ ] **Step 2: Run `cargo test -p esp32-rust-bootloader -- hook`** and verify the double-call failure (`before == 2` / missing `check_efuse_profile_compatibility`).
- [ ] **Step 3: Split internal `prepare_boot_image_inner` from `run_bootloader_with_hooks` in `src/boot.rs`** so `hooks.before_init()` and `hooks.after_init()` execute once each, and wire `ACTIVE_BOOT_CONFIG` into `run_bootloader_with_hooks`.
- [ ] **Step 4: Run verification gates**: `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo xtask build-bootloader`, and `google_rust_audit.py crates --strict`.

---

### Task 3: Adjustable Partition Table Offset (`0x8000..=0x20000`) and `Md5Policy`

**Files:**
- Modify: `crates/esp32-rust-bootloader/src/partitions.rs`
- Modify: `crates/esp32-rust-bootloader/src/rom_boundary.rs`
- Modify: `crates/esp32-rust-bootloader/src/otadata.rs`
- Modify: `crates/esp32-rust-bootloader/src/boot.rs`
- Modify: `crates/xtask/src/cli.rs`
- Modify: `crates/xtask/src/elf_wrap.rs`

**Interfaces:**
- Consumes: `ACTIVE_BOOT_CONFIG.part_offset`, `Md5Policy` (`Task 1`).
- Produces:
  - `pub struct PartitionParseOpts { pub table_offset: u32, pub md5_policy: Md5Policy, pub journal_sectors: u8 }`
  - `pub fn parse_partition_table_with_opts<F: FlashIo>(flash: &mut F, opts: PartitionParseOpts) -> Result<PartitionLayout, PartitionError>`
  - `PartitionLayout::data_partitions(&self) -> &[DataPartitionEntry]` (`label: [u8; 16]`, `subtype: u8`, `span: PartitionSpan`, `encrypted: bool`, capacity `32`).
  - Dynamic write floor `min_writable_flash_offset(table_offset) = table_offset + 0x1000` in `RomFlash` and `MockFlash`.
  - `xtask build-bootloader --partition-offset <HEX>` validating `.note.esp_boot_cfg` and `max_bytes = part_offset - boot_offset - (journal_sectors * 4096)`.

- [ ] **Step 1: Write failing tests in `partitions.rs`, `rom_boundary.rs`, and `elf_wrap.rs`** covering `table_offset = 0xD000` and `0x10000`, `Md5Policy::Optional` tables without an `0xEBEB` row, `.note.esp_boot_cfg` mismatch rejection in `xtask`, and Review Focus #2 (rejecting writes/erases below `0xE000` when `table_offset = 0xD000`).
- [ ] **Step 2: Run `cargo test --workspace`** and verify new tests fail.
- [ ] **Step 3: Parameterize `partitions.rs`, `otadata.rs`, `rom_boundary.rs`, `boot.rs`, and `xtask` (`cli.rs`, `elf_wrap.rs`)** with `table_offset` and `Md5Policy`, keeping `parse_partition_table(flash)` as a wrapper with `0x8000` and `Md5Policy::Mandatory`.
- [ ] **Step 4: Run verification gates**: `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo xtask build-bootloader`, and `google_rust_audit.py crates --strict`.

---

### Task 4: Timed Long-Hold GPIO Straps and Data Partition Erase

**Files:**
- Create: `crates/esp32-rust-bootloader/src/strap.rs`
- Modify: `crates/esp32-rust-bootloader/src/gpio16.rs`
- Modify: `crates/esp32-rust-bootloader/src/boot.rs`
- Modify: `crates/esp32-rust-bootloader/src/lib.rs`

**Interfaces:**
- Consumes: `BootCompileConfig`, `PinTriggerLevel`, `EraseOtaPolicy`, `PartitionLayout::data_partitions` (`Tasks 1, 3`).
- Produces:
  - `pub enum StrapPullMode { PullUp, PullDown }`
  - `pub enum StrapHoldOutcome { NotHeld, ShortHold, LongHold }`
  - `GpioMmio::configure_strap_input(&mut self, pin: u8, pull: StrapPullMode) -> Result<(), StrapError>`
  - `pub fn check_long_hold_gpio<G: GpioMmio, W: WdtMmio>(gpio: &mut G, wdt: &mut W, pin: u8, level: PinTriggerLevel, hold_sec: u8, delay_1ms: impl FnMut()) -> Result<StrapHoldOutcome, StrapError>`
  - `pub fn erase_factory_reset_partitions<F: FlashIo, W: WdtMmio>(flash: &mut F, wdt: &mut W, layout: &PartitionLayout, erase_ota: EraseOtaPolicy, labels: &[[u8; 16]]) -> Result<(), BootError>`

- [ ] **Step 1: Write failing unit tests in `strap.rs` and `boot.rs`** covering `5`-second active-low and active-high holds, `IO_MUX` `FUN_IE` + pull-up/pull-down setup, `nvs` + `phy_init` + `otadata` sector erase with `RTC_WDT` feeds, Review Focus #3 (1 ms release at `4,999` ms returns `ShortHold` and erases nothing), and Review Focus #4 (factory reset on an OTA-only table erases data and boots `ota_0`).
- [ ] **Step 2: Run `cargo test -p esp32-rust-bootloader -- strap`** and verify compilation fails.
- [ ] **Step 3: Add `configure_strap_input` in `gpio16.rs`, `check_long_hold_gpio` and `erase_factory_reset_partitions` in `strap.rs`, and integrate both into `boot.rs`**.
- [ ] **Step 4: Run verification gates**: `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo xtask build-bootloader`, and `google_rust_audit.py crates --strict`.

---

### Task 5: `RtcRetainMem` Reboot Counter and Fast Deep-Sleep Skip Validation

**Files:**
- Create: `crates/esp32-rust-bootloader/src/rtc_retain.rs`
- Modify: `crates/esp32-rust-bootloader/src/image_verify.rs`
- Modify: `crates/esp32-rust-bootloader/src/mmu_jump.rs`
- Modify: `crates/esp32-rust-bootloader/src/boot.rs`
- Modify: `crates/esp32-rust-bootloader/src/lib.rs`

**Interfaces:**
- Consumes: `SkipValidatePolicy` (`Task 1`), `crc32_esp_ota` (`crate::otadata`).
- Produces:
  - `#[repr(C)] pub struct RtcRetainRecord { pub part_offset: u32, pub part_size: u32, pub reboot_counter: u16, pub flags: u16, pub custom: [u8; 16], pub crc: u32 }`
  - `pub trait RtcRetainIo { fn has_storage(&self) -> bool; fn read_raw(&self) -> RtcRetainRecord; fn write_raw(&mut self, rec: &RtcRetainRecord); }`
  - `pub enum ImageLoadMode { FullVerify, SkipHashVerify }`
  - `pub fn parse_app_image_for_fast_wake<F: FlashIo>(flash: &mut F, part: PartitionSpan) -> Result<VerifiedImage, ImageVerifyError>`

- [ ] **Step 1: Write failing unit tests in `rtc_retain.rs` and `boot.rs`** testing CRC validation, power-on reset clearing, `SkipValidatePolicy::DeepSleep` fast wake from `RtcRetainRecord` with corrupted-CRC fallback to full `verify_app_image`, and Review Focus #5 (`has_storage() == false` no-op on `ESP32-C2` and `u16::MAX` `reboot_counter` saturation).
- [ ] **Step 2: Run `cargo test -p esp32-rust-bootloader -- rtc_retain`** and verify compilation fails.
- [ ] **Step 3: Add `src/rtc_retain.rs`, `parse_app_image_for_fast_wake` in `image_verify.rs` (skipping full flash SHA-256 while preserving header/segment/memory-allowlist checks), and wire `RtcRetainIo` into `boot.rs`**.
- [ ] **Step 4: Run verification gates**: `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo xtask build-bootloader`, and `google_rust_audit.py crates --strict`.

---

### Task 6: Six-Level Boot Console (`None`..`Verbose`), Custom UART Pins, and `USB-Serial-JTAG`

**Files:**
- Create: `crates/esp32-rust-bootloader/src/console.rs`
- Modify: `crates/esp32-rust-bootloader/src/boot.rs`
- Modify: `crates/esp32-rust-bootloader/src/lib.rs`

**Interfaces:**
- Consumes: `ACTIVE_BOOT_CONFIG.{uart_num, uart_tx_gpio, uart_rx_gpio, uart_baud}` (`Task 1`).
- Produces:
  - `pub enum BootLogLevel { None, Error, Warn, Info, Debug, Verbose }`
  - `pub trait ConsoleMmio { fn route_uart_pins(&mut self, uart_num: u8, tx: Option<u8>, rx: Option<u8>, baud: u32); fn write_usb_jtag_nonblocking(&mut self, bytes: &[u8]); }`
  - Table-free fixed-buffer hex/decimal formatter `fmt_hex_u32(val: u32, out: &mut [u8; 10])` for banner, partition summary, and segment addresses (zero `core::fmt` bloat).

- [ ] **Step 1: Write failing unit tests in `console.rs`** covering level filtering across all 6 levels, custom `UART1` GPIO matrix routing, non-blocking `USB-Serial-JTAG` timeout when host is disconnected (zero hang after `64` empty-FIFO polls), and `fmt_hex_u32` boundary values (`0`, `0xDEAD_BEEF`, `u32::MAX`).
- [ ] **Step 2: Run `cargo test -p esp32-rust-bootloader -- console`** and verify compilation fails.
- [ ] **Step 3: Add `src/console.rs` and wire 6-level diagnostic emission into `src/boot.rs`**, verifying `cargo xtask build-bootloader` stays `<= 26,000` B under default `log-none` and `<= 28,672` B under `log-info` and `log-verbose`.
- [ ] **Step 4: Run full Plan 1 verification suite**: `cargo fmt --all -- --check`, `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo xtask build-bootloader`, and `google_rust_audit.py crates --strict`.
