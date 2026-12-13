# Plan 3: Hardware-Decrypted `bootloader_mmap`, XTS-AES Migration, and Release Lockouts Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace raw-ciphertext SPI1 flash reads under active Flash Encryption with hardware-decrypted SPI0 MMU `BootMmapScratch` (`bootloader_mmap`), make first-boot in-place encryption brownout-atomic across up to `32` encrypted data partitions (even without `otadata`), add `3/4` and `RS(44, 32)` eFuse encoders plus `SPI_BOOT_CRYPT_CNT` XTS-AES-128/256 and `C5`/`P4` Key Manager support, and enforce Development vs. Release Mode download/JTAG eFuse lockouts.

**Architecture:** `src/rom_boundary.rs` separates `FlashIo::read` (SPI0 cache-decrypted when Flash Encryption is active in eFuse) from `FlashIo::read_raw_ciphertext` (SPI1 raw NOR bytes for migration detection). New leaf modules `src/flash_mmap.rs`, `src/efuse_ecc.rs`, and `src/flash_enc.rs` implement scratch MMU window management, `3/4` + `RS(44, 32)` eFuse block encoding, Key Manager recovery (`0x0..0x2000`), a `4 KiB` brownout journal at `part_offset - 0x1000`, and Dev/Release lockout burning.

**Tech Stack:** Pure `#![no_std]` Rust, zero external crates (`Cargo.lock` unchanged).

**Spec:** `docs/superpowers/specs/2026-12-13-all-scenario-esp-idf-parity-design.md`

## Global Constraints

- Zero external crates; zero C or `.S` files; zero `GCC:` `.comment` bytes.
- Obey `safety-critical-rust.md` (`R1`..`R10`, `D-1`..`D-4`, `C-1`..`C-18`): `<= 60` lines per function (`R4-2`), `>= 2.0` `ensure(cond, err)?` assertions per function per file (`R5-1`), constant loop bounds (`R2-1`), zero `.unwrap()`/`.expect()`, and prior user deviation sign-off (`D-1`..`D-4`) + dual `// JUSTIFICATION:` + `// SAFETY:` comments (`GRS-008`) on every `unsafe` MMIO/cache block.
- Never double-encrypt any flash sector after an interrupted mid-migration brownout or reset.

## Review Focus

1. **SPI1 ciphertext vs. SPI0 MMU plaintext divergence on encrypted hardware**: `MockFlash` must model distinct `raw_nor_bytes` (XOR/AES-masked ciphertext written by `write_encrypted*`) vs. `read_mapped_decrypted` (plaintext through SPI0 hardware decryptor when eFuse encryption is active) so `RomFlash::read` regressions fail immediately in host tests (pinned in Task 1).
2. **Stale `BootMmapScratch` DROM cache lines leaking into app XIP**: before `load_ram_and_map_mmu` programs the application's `DROM0`/`IROM0` pages, `BootMmapScratch` must unmap its `2` scratch pages and flush/invalidate the cache so the application never hits stale bootloader MMU entries (pinned in Task 1).
3. **Mid-migration brownout on a `factory`-only + encrypted `nvs` table (zero `otadata`)**: interrupting first-boot migration after encrypting `3` of `6` `nvs` sectors and rebooting must resume from sector `3` via the `part_offset - 0x1000` journal without double-encrypting sectors `0..3` or touching `otadata`, then erase the journal sector to `0xFF` before burning the eFuse counter (pinned in Task 2).
4. **Silent truncation past `8` `PART_FLAG_ENCRYPTED` data partitions**: a partition table with `9..=32` encrypted data partitions must migrate all of them, and `33` encrypted data partitions must fail closed with `PartitionError::TooManyEncryptedPartitions` rather than leaving partition `#33` unencrypted (pinned in Task 2).
5. **ESP32 ECO3 write-protect lockout ordering bug**: in `FlashEncReleaseMode::Release`, `DIS_DOWNLOAD_MODE` / `DISABLE_DL_*` in `EFUSE_BLK0` must be burned **before** write-protecting `FLASH_CRYPT_CNT` where shareable write-protect bits overlap on ESP32 V3 (pinned in Task 4).

---

### Task 1: SPI0 Cache-Mapped Decrypted Reader (`BootMmapScratch`) and Ciphertext-Aware `MockFlash`

**Files:**
- Create: `crates/esp32-rust-bootloader/src/flash_mmap.rs`
- Modify: `crates/esp32-rust-bootloader/src/rom_boundary.rs`
- Modify: `crates/esp32-rust-bootloader/src/mmu_jump.rs`
- Modify: `crates/esp32-rust-bootloader/src/lib.rs`

**Interfaces:**
- Consumes: `CacheControl`, `EfuseControl`, `ACTIVE_SOC`.
- Produces:
  - `FlashIo::read_raw_ciphertext(&mut self, offset: u32, buf: &mut [u8]) -> Result<(), FlashError>`
  - `FlashIo::set_hardware_decryption_active(&mut self, state: FlashDecryptState)` (`FlashDecryptState::{PlaintextSpi1, HardwareMmapDecrypt}`)
  - `pub struct BootMmapScratch` mapping `[ACTIVE_SOC.drom0_end - 2 * page_size .. ACTIVE_SOC.drom0_end)` across arbitrary cross-page reads, with `teardown(&mut self, cache: &mut impl CacheControl)`.

- [ ] **Step 1: Obtain `D-1..D-4` user deviation approval** for `unsafe` volatile slice reads from the mapped `DROM0` scratch virtual window in `src/flash_mmap.rs` (`R9-1`, `R9-2`).
- [ ] **Step 2: Write failing unit tests in `flash_mmap.rs` and `rom_boundary.rs`** upgrading `MockFlash` to store simulated ciphertext on `write_encrypted*`, asserting `read_raw_ciphertext` returns ciphertext while `read` under `HardwareMmapDecrypt` returns decrypted plaintext across `64 KiB` page boundaries (Review Focus #1), and asserting `BootMmapScratch::teardown` unmaps scratch pages before app MMU setup (Review Focus #2).
- [ ] **Step 3: Run `cargo test -p esp32-rust-bootloader -- flash_mmap`** and verify compilation fails.
- [ ] **Step 4: Add `src/flash_mmap.rs`, update `RomFlash::read` and `MockFlash` in `src/rom_boundary.rs`, and call `teardown` before `program_mmu_plans` in `src/mmu_jump.rs`**.
- [ ] **Step 5: Run verification gates**: `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo xtask build-bootloader`, and `google_rust_audit.py crates --strict`.

---

### Task 2: Brownout-Atomic `4 KiB` Journal Migration and `32`-Partition Encrypted Data Capacity

**Files:**
- Create: `crates/esp32-rust-bootloader/src/flash_enc.rs`
- Modify: `crates/esp32-rust-bootloader/src/partitions.rs`
- Modify: `crates/esp32-rust-bootloader/src/boot.rs`
- Modify: `crates/esp32-rust-bootloader/src/lib.rs`

**Interfaces:**
- Consumes: `FlashIo::{read, read_raw_ciphertext}`, `ACTIVE_BOOT_CONFIG.part_offset` (`Plan 1 Task 1`, `Plan 3 Task 1`).
- Produces:
  - `pub const MAX_ENCRYPTED_DATA_PARTITIONS: usize = 32;`
  - `PartitionError::TooManyEncryptedPartitions`
  - `#[repr(C)] pub struct EncJournalEntry { pub magic: u32, pub part_offset: u32, pub next_sector_idx: u32, pub crc: u32 }` (append-only `16`-byte slots inside the `4 KiB` journal sector at `part_offset - 0x1000`, `256` slots per sector before compaction).
  - `pub fn migrate_flash_encryption_idempotent<F: FlashIo, E: EfuseControl, W: WdtMmio, L: BootLogSink>(flash: &mut F, efuse: &mut E, wdt: &mut W, log: &mut L, layout: &PartitionLayout, part_offset: u32, mode: FlashEncReleaseMode) -> Result<FlashEncryptionStatus, BootError>`

- [ ] **Step 1: Write failing unit tests in `flash_enc.rs` and `partitions.rs`** covering Review Focus #3 (simulated brownout fault injection at every sector step on a `factory` + encrypted `nvs` table with zero `otadata`, verifying resumption, single encryption per sector, and final `0xFF` journal erase) and Review Focus #4 (`32` encrypted data partitions succeeding, `33` returning `Err(PartitionError::TooManyEncryptedPartitions)`).
- [ ] **Step 2: Run `cargo test -p esp32-rust-bootloader -- flash_enc`** and verify compilation fails.
- [ ] **Step 3: Expand `MAX_ENCRYPTED_DATA_PARTITIONS` to `32` in `partitions.rs`, implement `migrate_flash_encryption_idempotent` in `src/flash_enc.rs`, and wire it into `src/boot.rs`**.
- [ ] **Step 4: Run verification gates**: `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, `ESP_BOOT_PART_OFFSET=0xD000 cargo xtask build-bootloader --partition-offset 0xD000`, and `google_rust_audit.py crates --strict`.

---

### Task 3: Pure-Rust `3/4` & `RS(44, 32)` eFuse Encoders, `SPI_BOOT_CRYPT_CNT` XTS-AES, and `C5`/`P4` Key Manager

**Files:**
- Create: `crates/esp32-rust-bootloader/src/efuse_ecc.rs`
- Modify: `crates/esp32-rust-bootloader/src/rom_boundary.rs`
- Modify: `crates/esp32-rust-bootloader/src/flash_enc.rs`
- Modify: `crates/esp32-rust-bootloader/src/lib.rs`

**Interfaces:**
- Consumes: `EfuseControl`, `ACTIVE_SOC`.
- Produces:
  - `pub fn encode_efuse_esp32_3_4(data_24b: &[u8; 24], out_32b: &mut [u8; 32]) -> Result<(), EfuseError>`
  - `pub fn encode_efuse_rs_44_32(data_32b: &[u8; 32], parity_12b: &mut [u8; 12])` (`GF(2^8)` primitive poly `0x11D`, matching ESP-IDF hardware RS eFuse controller).
  - `#[derive(Debug, Clone, Copy, PartialEq, Eq)] pub enum FlashCryptScheme { Esp32Aes256Cnt7, XtsAes128Cnt3, XtsAes256Cnt3, KeyManagerXts }`
  - `EfuseControl` methods: `flash_crypt_scheme(&self) -> FlashCryptScheme`, `has_valid_flash_encryption_key(&self) -> bool`, `deploy_key_manager_flash_key<F: FlashIo>(&mut self, flash: &mut F) -> Result<(), EfuseError>` (reads `0x0..0x2000` recovery header on `C5`/`P4`).

- [ ] **Step 1: Write failing KAT unit tests in `efuse_ecc.rs`** comparing `encode_efuse_esp32_3_4` and `encode_efuse_rs_44_32` against known ESP-IDF `espefuse.py` test vectors, plus state-machine tests for `SPI_BOOT_CRYPT_CNT` (`0b000 -> 0b001`, saturated `0b111` rejection unless `Release` lockout) and `KeyManagerXts` recovery deployment.
- [ ] **Step 2: Run `cargo test -p esp32-rust-bootloader -- efuse_ecc`** and verify compilation fails.
- [ ] **Step 3: Add `src/efuse_ecc.rs` and extend `EfuseControl` / `RomEfuse` / `flash_enc.rs` to handle `Esp32Aes256Cnt7`, `XtsAes128Cnt3`, `XtsAes256Cnt3`, and `KeyManagerXts`**.
- [ ] **Step 4: Run verification gates**: `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo xtask build-bootloader`, and `google_rust_audit.py crates --strict`.

---

### Task 4: Development vs. Release Mode eFuse Security Lockouts

**Files:**
- Modify: `crates/esp32-rust-bootloader/src/rom_boundary.rs`
- Modify: `crates/esp32-rust-bootloader/src/flash_enc.rs`

**Interfaces:**
- Consumes: `FlashEncReleaseMode` (`Plan 1 Task 1`), `EfuseControl` (`Task 3`).
- Produces:
  - `#[derive(Debug, Clone, Copy, PartialEq, Eq)] pub struct EfuseSecurityLockouts { pub disable_dl_encrypt: bool, pub disable_dl_decrypt: bool, pub disable_dl_cache: bool, pub disable_jtag: bool, pub enable_security_download: bool, pub disable_rom_dl_mode: bool, pub saturate_crypt_cnt: bool, pub write_protect_crypt_cnt: bool }`
  - `pub fn apply_flash_encryption_lockouts<E: EfuseControl>(efuse: &mut E, mode: FlashEncReleaseMode) -> Result<(), BootError>`

- [ ] **Step 1: Write failing unit tests in `flash_enc.rs`** verifying `Development` burns `DISABLE_DL_DECRYPT` + `DISABLE_DL_CACHE` while preserving encrypted UART download, `Release` burns all lockouts + saturates `FLASH_CRYPT_CNT` (`0x7F`) / `SPI_BOOT_CRYPT_CNT` (`0x7`), and Review Focus #5 (exact burn call sequence burns `DIS_DOWNLOAD_MODE` / `DISABLE_DL_*` **before** `write_protect_crypt_cnt`).
- [ ] **Step 2: Run `cargo test -p esp32-rust-bootloader -- lockouts`** and verify compilation fails.
- [ ] **Step 3: Implement `apply_flash_encryption_lockouts` in `src/flash_enc.rs` and `EfuseControl::burn_security_lockouts` in `src/rom_boundary.rs`**.
- [ ] **Step 4: Run full Plan 3 verification suite**: `cargo fmt --all -- --check`, `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo xtask build-bootloader`, and `google_rust_audit.py crates --strict`.
