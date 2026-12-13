# Plan 2: Clocks, Power (`VDDSDIO`), Watchdogs, MPU/PMP, HWRNG, and Full SPI Flash / XIP Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add runtime XTAL frequency estimation (`26`/`32`/`40`/`48` MHz), eFuse-rated CPU clock clamping (`80`..`400` MHz), `VDDSDIO` `1.9 V` LDO boost, `MWDT1` / Super-WDT / analog clock-glitch protection, CPU null/region MPU/PMP traps, SAR-ADC hardware RNG entropy, strict XMC / SFDP / `1..=128 MiB` / Octal SPI flash drivers, custom eFuse QIO `WP` pin routing, and full-capacity (`<= 64 MiB`) MMU XIP mapping.

**Architecture:** Extends `clock_spi_psram.rs`, `wdt.rs`, and `mmu_jump.rs`, and introduces focused leaf modules `src/mem_protect.rs`, `src/rng.rs`, and `src/flash_vendor.rs`. All hardware operations stay trait-abstracted (`ClockMmio`, `WdtMmio`, `RngMmio`, `MemProtectMmio`, `CacheControl`) so every timing, vendor-flash, and MMU path runs deterministically under host unit tests.

**Tech Stack:** Pure `#![no_std]` Rust, zero external crates (`Cargo.lock` unchanged).

**Spec:** `docs/superpowers/specs/2026-12-13-all-scenario-esp-idf-parity-design.md`

## Global Constraints

- Zero external crates; zero C or `.S` files; zero `GCC:` `.comment` bytes.
- Obey `safety-critical-rust.md` (`R1`..`R10`, `D-1`..`D-4`, `C-1`..`C-18`): `<= 60` lines per function (`R4-2`), `>= 2.0` `ensure(cond, err)?` assertions per function per file (`R5-1`), constant loop bounds (`R2-1`), zero `.unwrap()`/`.expect()`, and prior user deviation sign-off (`D-1`..`D-4`) + dual `// JUSTIFICATION:` + `// SAFETY:` comments (`GRS-008`) on every `unsafe` MMIO/CSR block.
- Keep default `ESP32` `log-none` binary `<= 27,000` B (`>= 1,672` B free below `0x7000`).

## Review Focus

1. **`26 MHz` XTAL UART baud and PLL divisor miscalculation**: on an `ESP32` or `ESP32-C2` board with a `26 MHz` crystal, assuming `40 MHz` produces garbled `74,880` baud logs and wrong BBPLL multipliers; `estimate_xtal_mhz` must classify noisy RC counts within `±8%` into exact `26`, `32`, `40`, or `48` MHz buckets (pinned in Task 1).
2. **`3.3 V` `VDDSDIO` over-voltage / wrong LDO override**: `configure_vddsdio_boost` must boost `DREFH/M/L = 3` **only** when strap/eFuse selects `1.8 V` `VDDSDIO` (`SDIO_TIEH == 0`) and must leave `3.3 V` `SDIO_TIEH == 1` boards untouched (pinned in Task 2).
3. **Stuck/constant HWRNG output or un-restored SAR ADC breaking app Wi-Fi/I2S**: `BootloaderRng::fill_random` must fail closed if `8` consecutive words are identical (`0x0000_0000` or `0xFFFF_FFFF`), and `disable_entropy` must restore ADC/SAR registers before `jump_to_entry` (pinned in Task 3).
4. **XMC (`XM25QHxxC`) flash brownout lockup**: if `is_xmc_chip_strict` matches JEDEC `0x20` + XMC SFDP/ID range and the SDPD wakeup/reset sequence fails status verification, `xmc_startup_flow` must return `Err(FlashVendorError::XmcStartupFailed)` and trigger a fatal reset rather than continuing with unstable SPI reads (pinned in Task 4).
5. **App partition above `4 MiB` on `8 MiB` / `16 MiB` / `32 MiB` flash**: mapping an `ota_1` partition at physical `0x0042_0000` (`> 4 MiB`) must succeed when `flash.capacity_bytes() >= 8 MiB` and `ACTIVE_SOC.max_xip_flash_bytes >= 8 MiB`, while still rejecting offsets beyond detected flash capacity or `max_xip_flash_bytes` (pinned in Task 5).

---

### Task 1: Runtime XTAL Frequency Estimation, Slow-Clock Calibration, and eFuse CPU Frequency Clamping

**Files:**
- Modify: `crates/esp32-rust-bootloader/src/clock_spi_psram.rs`

**Interfaces:**
- Consumes: `ClockMmio`, `WdtMmio`, `ACTIVE_SOC`.
- Produces:
  - `#[derive(Debug, Clone, Copy, PartialEq, Eq)] pub enum XtalFreqMhz { Mhz26 = 26, Mhz32 = 32, Mhz40 = 40, Mhz48 = 48 }`
  - `#[derive(Debug, Clone, Copy, PartialEq, Eq)] pub enum CpuFreqMhz { Mhz48 = 48, Mhz64 = 64, Mhz80 = 80, Mhz90 = 90, Mhz96 = 96, Mhz120 = 120, Mhz160 = 160, Mhz240 = 240, Mhz360 = 360, Mhz400 = 400 }`
  - `pub fn estimate_xtal_mhz<K: ClockMmio>(clk: &mut K) -> Result<XtalFreqMhz, ClockError>`
  - `pub fn clamp_target_cpu_freq<K: ClockMmio>(clk: &K, requested: CpuFreqMhz) -> CpuFreqMhz`
  - `pub fn calibrate_rtc_slow_clk_hz<K: ClockMmio>(clk: &mut K, xtal: XtalFreqMhz) -> u32`
  - `pub fn configure_system_clocks<K: ClockMmio, W: WdtMmio>(clk: &mut K, wdt: &mut W) -> Result<(XtalFreqMhz, CpuFreqMhz, u32), ClockError>`

- [ ] **Step 1: Write failing unit tests in `clock_spi_psram.rs`** testing `estimate_xtal_mhz` across `26`, `32`, `40`, and `48` MHz with `±8%` RC oscillator tolerance (Review Focus #1), eFuse `CHIP_CPU_FREQ_RATED` clamping (`160 MHz`-rated ESP32 clamped from `240 MHz` to `160 MHz`), `UART0_CLKDIV_REG` divider recalculation for `26`/`32`/`40`/`48` MHz, and `calibrate_rtc_slow_clk_hz`.
- [ ] **Step 2: Run `cargo test -p esp32-rust-bootloader -- clock_spi_psram`** and verify compilation fails.
- [ ] **Step 3: Add XTAL estimation, eFuse rated-frequency clamping, slow-clock calibration, and multi-XTAL BBPLL programming in `clock_spi_psram.rs`**, keeping `configure_bbpll_240m_apb_80m` as a compatibility wrapper.
- [ ] **Step 4: Run verification gates**: `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo xtask build-bootloader`, and `google_rust_audit.py crates --strict`.

---

### Task 2: `VDDSDIO` `1.9 V` LDO Boost, `MWDT1`, Super-WDT (`SWD`), and Analog Clock-Glitch Reset

**Files:**
- Modify: `crates/esp32-rust-bootloader/src/wdt.rs`

**Interfaces:**
- Consumes: `WdtMmio`, calibrated `rtc_slow_clk_hz: u32` (`Task 1`).
- Produces:
  - `#[derive(Debug, Clone, Copy, PartialEq, Eq)] pub enum VddSdioMode { Tieh3v3, Boost1v9, ExternalOverride }`
  - `pub fn configure_vddsdio_boost<W: WdtMmio>(wdt: &mut W, delay_us: impl FnMut(u32)) -> VddSdioMode`
  - `pub fn configure_all_watchdogs_and_glitch<W: WdtMmio>(wdt: &mut W, slow_clk_hz: u32)` (disables `MWDT0` and `MWDT1`, configures `SWD` auto-feed, enables `ANA_CLOCK_GLITCH_RST`, and programs `RTC_WDT` stage 0 timeout to `9_000` ms using calibrated `slow_clk_hz`).

- [ ] **Step 1: Write failing unit tests in `wdt.rs`** covering `1.8 V` -> `1.9 V` `RTC_CNTL_SDIO_CONF_REG` programming + `200` us settle delay, Review Focus #2 (`3.3 V` `SDIO_TIEH == 1` and eFuse force-override left untouched), `TIMG1` `MWDT1` unlock/disable/relock, `SWD` auto-feed unlock/enable, and `ANA_FIB_SEL` clock-glitch reset bit setting.
- [ ] **Step 2: Run `cargo test -p esp32-rust-bootloader -- wdt`** and verify new tests fail.
- [ ] **Step 3: Add `configure_vddsdio_boost` and `configure_all_watchdogs_and_glitch` in `src/wdt.rs`** and call them from `boot.rs` early hardware init.
- [ ] **Step 4: Run verification gates**: `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo xtask build-bootloader`, and `google_rust_audit.py crates --strict`.

---

### Task 3: Bootloader Region Protection (MPU / PMP) and Hardware RNG (`BootloaderRng`)

**Files:**
- Create: `crates/esp32-rust-bootloader/src/mem_protect.rs`
- Create: `crates/esp32-rust-bootloader/src/rng.rs`
- Modify: `crates/esp32-rust-bootloader/src/boot.rs`
- Modify: `crates/esp32-rust-bootloader/src/lib.rs`

**Interfaces:**
- Consumes: `ACTIVE_SOC`.
- Produces:
  - `pub trait MemProtectOps { fn protect_null_and_unmapped_regions(&mut self) -> Result<(), BootError>; }`
  - `pub trait RngMmio { fn enable_sar_entropy(&mut self); fn read_rng_word(&self) -> u32; fn disable_sar_entropy(&mut self); }`
  - `pub struct BootloaderRng<'a, R: RngMmio>` with `enable(mmio: &'a mut R) -> Self`, `fill_random(&self, out: &mut [u8], delay_us: impl FnMut(u32)) -> Result<(), RngError>`, and `Drop` calling `disable_sar_entropy()` so entropy hardware is guaranteed restored before `jump_to_entry`.

- [ ] **Step 1: Obtain `D-1..D-4` user deviation approval** for any new Xtensa `wdtlb`/`witlb` or RISC-V `pmpcfg`/`pmpaddr` CSR `unsafe` blocks (`R9-1`) and `RNG_DATA_REG` / `SENS_SAR_*` MMIO accesses.
- [ ] **Step 2: Write failing unit tests in `mem_protect.rs` and `rng.rs`** testing region table programming, non-zero APB sample spacing in `fill_random`, Review Focus #3 (rejecting `8` stuck identical RNG words with `RngError::EntropyStuck` and asserting `Drop` restores pre-boot SAR ADC registers even on error exit).
- [ ] **Step 3: Run `cargo test -p esp32-rust-bootloader -- rng`** and verify compilation fails.
- [ ] **Step 4: Add `src/mem_protect.rs` and `src/rng.rs`** and invoke `protect_null_and_unmapped_regions` during early init and `BootloaderRng` teardown before `jump_to_entry`.
- [ ] **Step 5: Run verification gates**: `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo xtask build-bootloader`, and `google_rust_audit.py crates --strict`.

---

### Task 4: Strict XMC Flash Startup, `1..=128 MiB` / SFDP / 32-Bit / Octal Flash, and Custom eFuse `WP` Pin

**Files:**
- Create: `crates/esp32-rust-bootloader/src/flash_vendor.rs`
- Modify: `crates/esp32-rust-bootloader/src/clock_spi_psram.rs`
- Modify: `crates/esp32-rust-bootloader/src/gpio16.rs`
- Modify: `crates/esp32-rust-bootloader/src/lib.rs`

**Interfaces:**
- Consumes: `ClockMmio`, `GpioMmio`, `FlashIo`.
- Produces:
  - `#[derive(Debug, Clone, Copy, PartialEq, Eq)] pub enum FlashAddrWidth { Addr24Bit, Addr32Bit, OctalOpi32Bit }`
  - `pub fn is_xmc_chip_strict(mfg_id: u8, chip_id: u16, sfdp_mfg: Option<u8>) -> bool`
  - `pub fn xmc_startup_flow<K: ClockMmio>(clk: &mut K, delay_us: impl FnMut(u32)) -> Result<(), FlashVendorError>`
  - `pub fn detect_flash_capacity_bytes<K: ClockMmio>(clk: &mut K, header_size_nibble: u8) -> Result<(u32, FlashAddrWidth), FlashVendorError>` (`1 MiB..=128 MiB`, RDID + SFDP density fallback, enabling 4-byte addressing `> 16 MiB` and `SPI_MEM_CS1_DIS` PSRAM bus isolation on `S2`/`S3`/`P4`).
  - `pub fn configure_qio_wp_pin<G: GpioMmio, K: ClockMmio>(gpio: &mut G, clk: &K, header_wp_pin: u8)`

- [ ] **Step 1: Write failing unit tests in `flash_vendor.rs`** covering `XM25QH32C`/`XM25QH64C`/`XM25QH128C` strict detection, Review Focus #4 (SDPD wakeup failure returning `Err(FlashVendorError::XmcStartupFailed)`), `1 MiB` (`0x14`), `2 MiB` (`0x15`), `32 MiB` (`0x19` -> `Addr32Bit`), `64 MiB` (`0x1A`), SFDP fallback on non-standard RDID, and custom eFuse `WP` pin muxing in `QIO`/`QOUT` modes.
- [ ] **Step 2: Run `cargo test -p esp32-rust-bootloader -- flash_vendor`** and verify compilation fails.
- [ ] **Step 3: Add `src/flash_vendor.rs` and wire `xmc_startup_flow`, `detect_flash_capacity_bytes`, and `configure_qio_wp_pin` into `clock_spi_psram.rs` flash attach**.
- [ ] **Step 4: Run verification gates**: `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo xtask build-bootloader`, and `google_rust_audit.py crates --strict`.

---

### Task 5: Full-Capacity MMU XIP Mapping (`16/32/64 KiB` Pages, up to `64 MiB` Physical Flash)

**Files:**
- Modify: `crates/esp32-rust-bootloader/src/soc.rs`
- Modify: `crates/esp32-rust-bootloader/src/mmu_jump.rs`
- Modify: `crates/esp32-rust-bootloader/src/rom_boundary.rs`

**Interfaces:**
- Consumes: `ACTIVE_SOC`, `FlashIo::capacity_bytes()`.
- Produces:
  - `SocProfile` fields: `mmu_page_size: u32` (`16_384`, `32_768`, or `65_536`), `max_xip_flash_bytes: u32` (`4 MiB..=64 MiB`).
  - `pub fn compute_mmu_mapping_for_soc(vaddr: u32, paddr: u32, len: u32, page_size: u32, flash_cap: u32, max_xip_bytes: u32) -> Result<MmuMappingPlan, BootJumpError>`

- [ ] **Step 1: Write failing unit tests in `mmu_jump.rs`** testing Review Focus #5 (mapping `ota_1` at `0x0042_0000` and `0x00F0_0000` on `16 MiB` ESP32 flash and `0x0200_0000` on `64 MiB` S3/P4 flash, rejecting offsets `>= min(flash_cap, max_xip_bytes)`, and testing `16 KiB`/`32 KiB` page parity on `ESP32-C2`/`ESP32-C6`).
- [ ] **Step 2: Run `cargo test -p esp32-rust-bootloader -- mmu_jump`** and verify the `4 MiB` cap failure.
- [ ] **Step 3: Replace the hardcoded `MAX_MMU_FLASH_BYTES = 4 MiB` and `MMU_PAGE_SIZE = 64 KiB` limits in `mmu_jump.rs` and `rom_boundary.rs`** with `ACTIVE_SOC.mmu_page_size` and `min(flash.capacity_bytes(), ACTIVE_SOC.max_xip_flash_bytes)`.
- [ ] **Step 4: Run full Plan 2 verification suite**: `cargo fmt --all -- --check`, `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo xtask build-bootloader`, and `google_rust_audit.py crates --strict`.
