# Plan 5: Nine-SoC Runtime HAL Drivers and Multi-Arch `xtask` Image Packer Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Expand `esp32-rust-bootloader` and `xtask` to all nine upstream ESP-IDF v5.5 SoCs (`ESP32`, `ESP32-S2`, `ESP32-S3`, `ESP32-C2`, `ESP32-C3`, `ESP32-C5`, `ESP32-C6`, `ESP32-H2`, and `ESP32-P4`), replace every hardcoded ESP32 `0x3FFx_xxxx` peripheral register layer with real per-generation HAL drivers (`gen1`..`gen4`), parameterize `image_verify.rs` memory maps and `chip_id` checks from `ACTIVE_SOC`, and add `EM_XTENSA` + `EM_RISCV` `.bin` packing and binary verification in `xtask`.

**Architecture:** `src/soc.rs` and `build.rs` define validated hardware profiles, linker scripts, and `$OUT_DIR/active_hal.rs` bindings for all nine SoCs. Four hardware-generation leaf drivers (`src/hal_gen1_esp32.rs`, `src/hal_gen2_extmem.rs`, `src/hal_gen3_pmu_lp.rs`, `src/hal_gen4_p4.rs`) implement `WdtMmio`, `ClockMmio`, `GpioMmio`, `CacheControl`, `CacheMaskControl`, `RamSink`, and `EfuseControl` using each chip's real MMIO bases and Mask ROM entrypoints. `crates/xtask` gains `--chip` support for both `EM_XTENSA` (`94`) and `EM_RISCV` (`243`) ELF32 images.

**Tech Stack:** Pure `#![no_std]` Rust (`+esp` Xtensa for `ESP32`/`S2`/`S3`; mainline `riscv32imc` / `riscv32imac` for `C2`/`C3`/`C5`/`C6`/`H2`/`P4`), pure-Rust host `xtask`, zero external crates (`Cargo.lock` unchanged).

**Spec:** `docs/superpowers/specs/2026-12-13-all-scenario-esp-idf-parity-design.md`

## Global Constraints

- Zero external crates; zero C or `.S` files; zero `GCC:` `.comment` bytes across all 9 target ELFs.
- Obey `safety-critical-rust.md` (`R1`..`R10`, `D-1`..`D-4`, `C-1`..`C-18`): `<= 60` lines per function (`R4-2`), `>= 2.0` `ensure(cond, err)?` assertions per function per file (`R5-1`), constant loop bounds (`R2-1`), `lib.rs` restricted strictly to `mod` and `pub use` (`GRS-003` — place generation HALs as flat leaf modules `src/hal_gen*.rs` so zero `mod.rs` files exist!), and prior user deviation sign-off (`D-1`..`D-4`) + dual `// JUSTIFICATION:` + `// SAFETY:` comments (`GRS-008`).
- Every one of the 9 SoCs must pass `validate_soc_profile(&profile) == Ok(())` (fixing the `ESP32S2_PROFILE` `stack_top` and `rom_spiflash_read` defect), compile cleanly with `-D warnings`, and pack a valid `0xE9` `.bin` within its `0x8000` default budget (`28,672` B at `0x1000`, `32,768` B at `0x0`, `24,576` B at `0x2000`).

## Review Focus

1. **`ESP32-C5` and `ESP32-P4` `0x2000` bootloader offset budget overflow**: because `C5` and `P4` boot from `0x2000`, a `0x8000` partition table leaves only `24,576` B (`0x6000` B), `4,096` B tighter than `ESP32`; `xtask` must enforce `24,576` B on `C5`/`P4` (`32,768` B on `S3`/`C2`/`C3`/`C6`/`H2`, `28,672` B on `ESP32`/`S2`) (pinned in Tasks 1 & 4).
2. **`ESP32-S2` linker / profile stack collision**: `ESP32S2_PROFILE.stack_top` (`0x3FFE_CB00`) must stay `0x2000` B above `dram_seg_origin + dram_seg_len` (`0x3FFE_5000 + 0x5B00 = 0x3FFE_AB00`) identically in both `soc.rs` and `build.rs` (pinned in Task 1).
3. **Cross-chip application image spoofing (`chip_id` and RAM allowlists)**: an `ESP32-S3` (`chip_id = 0x0009`) or `ESP32-C6` (`chip_id = 0x000D`) bootloader must reject an `ESP32` (`chip_id = 0x0000`) application image and must validate segment addresses against that SoC's own `DRAM`/`IRAM`/`LP_RAM`/`DROM`/`IROM` windows instead of `0x3FFB_0000..0x3FFF_0000` (pinned in Task 2).
4. **Dual-core vs. single-core reset/MMU faults**: single-core SoCs (`S2`, `C2`, `C3`, `C5`, `C6`, `H2`) must never touch `CpuId::App` MMU registers or dual-core stall bits, whereas dual-core SoCs (`ESP32` `APP_CPU`, `ESP32-S3` `CORE1`, `ESP32-P4` `HP_CORE1`) must hold Core 1 in reset and map/share cache windows symmetrically (pinned in Task 3).
5. **RISC-V `gp` / interrupt / compressed-entry hazards (`EM_RISCV = 243`)**: RISC-V `_start` and `jump_to_entry` must accept `2`-byte aligned (`RVC` compressed) entrypoints, mask `mie` and `mstatus.MIE`, execute `fence rw, rw; fence.i`, and `xtask` must decode the RISC-V `_start` prologue to verify interrupt masking and stack load before packing (pinned in Task 4).

---

### Task 1: Expand `SocProfile` and `build.rs` Linker Scripts to All Nine ESP-IDF v5.5 SoCs

**Files:**
- Modify: `crates/esp32-rust-bootloader/Cargo.toml`
- Modify: `crates/esp32-rust-bootloader/build.rs`
- Modify: `crates/esp32-rust-bootloader/src/soc.rs`

**Interfaces:**
- Consumes: ESP-IDF v5.5 nine-SoC table (`Spec §5`).
- Produces:
  - Cargo features (after `DEVIATION R8-9` checkpoint): `esp32c2`, `esp32c5`, `esp32h2`, `esp32p4` (with 9-way mutual-exclusion `compile_error!` guard).
  - `SocFamily::{Esp32, Esp32S2, Esp32S3, Esp32C2, Esp32C3, Esp32C5, Esp32C6, Esp32H2, Esp32P4}`
  - `#[derive(Debug, Clone, Copy, PartialEq, Eq)] pub enum HalGeneration { Gen1Esp32, Gen2Extmem, Gen3PmuLp, Gen4P4 }`
  - Expanded `SocProfile` fields: `chip_id: u16`, `hal_gen: HalGeneration`, `bootloader_flash_offset: u32` (`0x0`, `0x1000`, `0x2000`), `is_dual_core: bool`, `has_rtc_ram: bool`, `app_dram: (u32, u32)`, `app_iram: (u32, u32)`, `rtc_fast_iram: Option<(u32, u32)>`, `rtc_slow_ram: Option<(u32, u32)>`.
  - `pub const ALL_SOC_PROFILES: [SocProfile; 9]` + `$OUT_DIR/active_hal.rs` binding `TargetHal` to the active generation driver.

- [ ] **Step 1: Obtain `D-1..D-4` user deviation approval** for the 4 new SoC Cargo features (`R8-9`) and `soc.rs` feature-selection `#[cfg]` blocks (`R8-8`).
- [ ] **Step 2: Write failing unit tests in `soc.rs` and `build.rs`** asserting `ALL_SOC_PROFILES.len() == 9`, `validate_soc_profile` passes on **all 9** profiles (catching Review Focus #2 on `ESP32S2_PROFILE`), `build.rs` emits valid non-overlapping `linkall.x` scripts for all 9 SoCs, and `0x8000 - profile.bootloader_flash_offset` matches Review Focus #1 (`28,672`, `32,768`, and `24,576` B).
- [ ] **Step 3: Run `cargo test -p esp32-rust-bootloader -- soc`** and verify failure on `ESP32S2_PROFILE` and missing profiles.
- [ ] **Step 4: Fix `ESP32S2_PROFILE` and add `ESP32C2_PROFILE`, `ESP32C5_PROFILE`, `ESP32H2_PROFILE`, and `ESP32P4_PROFILE` in `src/soc.rs` and `build.rs`**.
- [ ] **Step 5: Run verification gates**: `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, and `google_rust_audit.py crates --strict`.

---

### Task 2: Parameterize `image_verify.rs` and `mmu_jump.rs` Segment & `chip_id` Rules from `SocProfile`

**Files:**
- Modify: `crates/esp32-rust-bootloader/src/image_verify.rs`
- Modify: `crates/esp32-rust-bootloader/src/mmu_jump.rs`

**Interfaces:**
- Consumes: `SocProfile` (`Task 1`).
- Produces:
  - `pub fn verify_app_image_for_soc<F: FlashIo>(flash: &mut F, part: PartitionSpan, soc: &SocProfile) -> Result<VerifiedImage, ImageVerifyError>`
  - Architecture-aware entrypoint alignment & minimum prologue check (`3` B on `ArchKind::Xtensa`, `2` B `RVC`-aligned on `ArchKind::RiscV`).

- [ ] **Step 1: Write failing unit tests in `image_verify.rs` and `mmu_jump.rs`** testing Review Focus #3 (each of the 9 `SocProfile`s accepts its own `chip_id` and valid SRAM/LP_RAM/XIP segments while rejecting foreign `chip_id` values, bootloader `iram_seg`/`dram_seg`/stack overlap, or `RtcLoad` segments on `ESP32-C2`) and `2`-byte aligned RISC-V entrypoints.
- [ ] **Step 2: Run `cargo test -p esp32-rust-bootloader -- image_verify`** and verify compilation fails.
- [ ] **Step 3: Replace hardcoded `ESP_CHIP_ID_ESP32` and `0x3FFB_0000..` bounds in `image_verify.rs` and `mmu_jump.rs` with `soc: &SocProfile` lookups (`verify_app_image` delegates to `&ACTIVE_SOC`)**.
- [ ] **Step 4: Run verification gates**: `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo xtask build-bootloader`, and `google_rust_audit.py crates --strict`.

---

### Task 3: Per-Generation Hardware HAL Backends (`Gen1Esp32`, `Gen2Extmem`, `Gen3PmuLp`, `Gen4P4`)

**Files:**
- Create: `crates/esp32-rust-bootloader/src/hal_gen1_esp32.rs`
- Create: `crates/esp32-rust-bootloader/src/hal_gen2_extmem.rs`
- Create: `crates/esp32-rust-bootloader/src/hal_gen3_pmu_lp.rs`
- Create: `crates/esp32-rust-bootloader/src/hal_gen4_p4.rs`
- Modify: `crates/esp32-rust-bootloader/src/boot.rs`
- Modify: `crates/esp32-rust-bootloader/src/main.rs`
- Modify: `crates/esp32-rust-bootloader/src/lib.rs`

**Interfaces:**
- Consumes: `ACTIVE_SOC` (`Task 1`), hardware traits (`WdtMmio`, `ClockMmio`, `GpioMmio`, `CacheControl`, `CacheMaskControl`, `RamSink`, `EfuseControl`, `RngMmio`, `MemProtectOps`).
- Produces:
  - `Gen1Esp32Hal` (`ESP32` `0x3FFx_xxxx` DPORT + `RTC_CNTL` + `GPIO16` WROVER CS#).
  - `Gen2ExtmemHal` (`ESP32-S2`, `ESP32-S3`, `ESP32-C3`, `ESP32-C2`: `EXTMEM` `ICache`/`DCache` MMU, `RTC_CNTL`/`SWD`, `SYSTEM_CORE_1_CONTROL` on dual-core `S3`, `SPI_MEM_CS1_DIS`).
  - `Gen3PmuLpHal` (`ESP32-C6`, `ESP32-H2`, `ESP32-C5`: `PCR` clocks, `PMU` + `LP_WDT`/`SWD`, `LP_AON_STORE0` breadcrumbs, `SPI_MEM_MMU` `32`/`64 KiB` pages).
  - `Gen4P4Hal` (`ESP32-P4`: `HP_SYS_CLKRST` dual-core HP1 reset hold, `LP_WDT`, `L1/L2 Cache MMU`, `SPI_MEM_CS1_DIS`).
  - `$OUT_DIR/active_hal.rs` aliases `TargetWdtMmio`, `TargetClockMmio`, `TargetGpioMmio`, `TargetCache`, `TargetCacheMask`, `TargetRamSink`, `TargetEfuse` to the active generation backend (`run_bootloader_with_hooks` and `#[panic_handler]` use `Target*` instead of `Xtensa*`!).

- [ ] **Step 1: Obtain `D-1..D-4` user deviation approval** for the `unsafe` volatile MMIO & Mask ROM bindings in `src/hal_gen2_extmem.rs`, `src/hal_gen3_pmu_lp.rs`, and `src/hal_gen4_p4.rs` (`R9-1`, `R9-2`).
- [ ] **Step 2: Write failing register-trace unit tests for all 4 HAL backends** using mock MMIO buses to verify exact register addresses, unlock keys (`0x50D8_3AA1`), `SWD` auto-feed bits, MMU entry encoding, and Review Focus #4 (single-core `S2`/`C2`/`C3`/`C5`/`C6`/`H2` never write Core 1 MMU/reset registers; dual-core `ESP32`/`S3`/`P4` hold Core 1 in reset and map both cores).
- [ ] **Step 3: Run `cargo test -p esp32-rust-bootloader -- hal_gen`** and verify compilation fails.
- [ ] **Step 4: Implement `src/hal_gen1_esp32.rs`..`src/hal_gen4_p4.rs` and switch `boot.rs` and `main.rs` from hardcoded `Xtensa*` structs to `Target*` aliases** (preserving `Xtensa*` exports in `lib.rs` for backwards compatibility).
- [ ] **Step 5: Run cross-target Clippy & build checks across all 9 SoC feature/triple pairs** (`xtensa-esp32-none-elf`, `xtensa-esp32s2-none-elf`, `xtensa-esp32s3-none-elf`, `riscv32imc-unknown-none-elf` for `esp32c2`/`esp32c3`, `riscv32imac-unknown-none-elf` for `esp32c5`/`esp32c6`/`esp32h2`/`esp32p4`) plus `google_rust_audit.py crates --strict`.

---

### Task 4: Multi-Arch (`EM_XTENSA` + `EM_RISCV`), Nine-SoC `xtask` Packer and Binary Invariant Decoders

**Files:**
- Modify: `crates/xtask/src/cli.rs`
- Modify: `crates/xtask/src/elf_wrap.rs`

**Interfaces:**
- Consumes: `.note.esp_boot_cfg` (`Plan 1 Task 1`), nine-SoC parameters (`Task 1`).
- Produces:
  - `cargo xtask build-bootloader [--chip <esp32|esp32s2|esp32s3|esp32c2|esp32c3|esp32c5|esp32c6|esp32h2|esp32p4>] [--flash-mode <qio|qout|dio|dout>] [--flash-freq <80m|40m|26m|20m>] [--flash-size <1m|2m|4m|8m|16m|32m|64m|128m>] [--partition-offset <HEX>] [--elf <PATH>] [--out <PATH>]`
  - `pub const EM_RISCV: u16 = 243;`
  - `pub fn verify_riscv_start_invariants_in_elf(elf_bytes: &[u8], expected_stack_top: u32) -> Result<RiscvStartEvidence, String>` (decodes RV32IMC/RV32IMAC `_start` machine code to prove `csrw mie, zero`, `csrci mstatus, 8`, and `sp` initialization to `expected_stack_top`).

- [ ] **Step 1: Write failing unit tests in `crates/xtask/src/cli.rs` and `elf_wrap.rs`** covering all 9 `--chip` flags, `EM_RISCV` (`243`) ELF32 packing, `chip_id` header encoding (`0x0000`, `0x0002`, `0x0005`, `0x0009`, `0x000C`, `0x000D`, `0x0010`, `0x0012`, `0x0017`), Review Focus #1 (`24,576` B ceiling enforced on `esp32c5`/`esp32p4` at `0x8000` partition offset), and Review Focus #5 (`verify_riscv_start_invariants_in_elf` rejecting an `EM_RISCV` ELF missing interrupt mask or stack setup).
- [ ] **Step 2: Run `cargo test -p xtask`** and verify new tests fail.
- [ ] **Step 3: Implement 9-chip CLI flags, `EM_RISCV` ELF32 layout validation, per-SoC `0xE9` header emission, and `verify_riscv_start_invariants_in_elf` in `crates/xtask`**.
- [ ] **Step 4: Build and pack release `.bin` bootloader images for all 9 SoCs** (`for chip in esp32 esp32s2 esp32s3 esp32c2 esp32c3 esp32c5 esp32c6 esp32h2 esp32p4; do cargo xtask build-bootloader --chip "$chip"; done`), confirming every packed `.bin` passes zero-`GCC:`, start/GPIO invariants, SHA-256 verification, and its default `0x8000` flash budget, plus optional QEMU (`esp32`, `esp32s3`, `esp32c3`) boot smoke tests where `qemu-system-*` is installed.
- [ ] **Step 5: Run full workspace verification**: `cargo fmt --all -- --check`, `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo deny check`, and `google_rust_audit.py crates --strict` (`0` errors, `0` warnings).
