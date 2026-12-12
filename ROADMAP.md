# Work Roadmap

This roadmap lists the remaining ESP-IDF C bootloader parity gaps and code-polish items for `esp32-rust-bootloader`, ordered from lowest to highest effort.

Current baseline: `23,600` B packed bootloader image (`28,672` B ESP32 ceiling; `5,072` B remaining headroom).

## Phase 1: Low Effort (Single-Module Changes)

1. **Strict Indexing and Comment-Width Polish**
   - **Scope**: `Cargo.toml`, `crates/esp32-rust-bootloader/src/*.rs`, `crates/xtask/src/*.rs`
   - **Work**: Replace the remaining `228` non-test slice-indexing sites with `.get()` so `Cargo.toml` can enforce `indexing_slicing = "deny"`, and wrap the `40` standalone comments wider than `80` characters.
   - **Done When**: `cargo clippy --workspace --all-targets -- -D warnings`, Xtensa `clippy`, and `google_rust_audit.py --strict` pass with `0` errors and `0` warnings.

2. **Compile-Time UART0 Boot Log Levels**
   - **Scope**: `crates/esp32-rust-bootloader/Cargo.toml`, `crates/esp32-rust-bootloader/src/boot.rs`
   - **Work**: Add Cargo features (`log-none`, `log-error`, `log-info`) to toggle UART0 ROM boot-status output at compile time without increasing release image size when disabled.
   - **Done When**: Host tests and `cargo xtask build-bootloader` pass under each feature flag within the `28,672` B ceiling.

3. **GPIO Factory-Reset and Test-App Boot Triggers**
   - **Scope**: `crates/esp32-rust-bootloader/src/boot.rs`, `crates/esp32-rust-bootloader/src/gpio16.rs`
   - **Work**: Sample a configurable strap GPIO pin before `select_otadata` to force a `Factory` or `Test` partition boot when held low.
   - **Done When**: Host unit tests verify strap-pin selection and fallback behavior when no `Factory` or `Test` slot exists.

4. **QIO / QOUT / DOUT and 80 MHz Flash Modes**
   - **Scope**: `crates/esp32-rust-bootloader/src/clock_spi_psram.rs`
   - **Work**: Read `spi_mode` and `spi_speed` from the `0xE9` header and program QIO/QOUT/DOUT dummy cycles, quad-enable (QE) status bit handling, and `80 MHz` `SPI_CLK_EQU_SYSCLK` settings.
   - **Done When**: Unit tests verify `DIO`/`DOUT`/`QIO`/`QOUT` and `40`/`80 MHz` register programming, including GPIO-matrix vs direct-IOMUX dummy-cycle rules.

## Phase 2: Medium Effort (Cross-Module State & ROM Checks)

5. **Deep-Sleep Wakeup Stub Handoff**
   - **Scope**: `crates/esp32-rust-bootloader/src/boot.rs`, `wdt.rs`, `image_verify.rs`, `mmu_jump.rs`
   - **Work**: Detect `DEEPSLEEP_RESET` via `RTC_CNTL_RESET_STATE_REG`, validate the RTC FAST/SLOW wake stub CRC and memory bounds, and jump to the wake stub before normal flash boot.
   - **Done When**: Host tests cover valid wake-stub handoff, corrupted-stub fallback to flash boot, and RTC memory bounds.

6. **Board Early-Init Extension Hooks**
   - **Scope**: `crates/esp32-rust-bootloader/src/boot.rs`, `lib.rs`
   - **Work**: Expose `before_init` and `after_init` traits so downstream board crates can run custom PMIC or pin setup without forking the bootloader.
   - **Done When**: A default no-op hook compiles with zero size overhead and unit tests verify hook invocation order.

## Phase 3: High Effort (Cryptography, eFuses, and Multi-SoC)

7. **Flash Encryption (`FLASH_CRYPT_CNT`)**
   - **Scope**: `crates/esp32-rust-bootloader/src/rom_boundary.rs`, `otadata.rs`, `partitions.rs`, `boot.rs`
   - **Work**: Add eFuse `FLASH_CRYPT_CNT` and `FLASH_CRYPT_CONFIG` checks, hardware AES-flash-encryption setup, and first-boot in-place encryption of bootloader, partition table, `otadata`, and app slots.
   - **Done When**: Host state-machine tests verify plaintext-to-encrypted migration and power-loss safety within the `28,672` B ceiling.

8. **Secure Boot v1 / v2 & Anti-Rollback**
   - **Scope**: `crates/esp32-rust-bootloader/src/image_verify.rs`, `partitions.rs`, `boot.rs`
   - **Work**: Implement RSA-3072 PSS / ECDSA signature verification (via Mask ROM / RSA bignum peripheral) for app images and partition tables, plus eFuse `SECURE_VERSION` anti-rollback checks.
   - **Done When**: Cryptographic KATs pass on host, tampered signatures fail closed, and the packed image remains under `28,672` B.

9. **Multi-SoC Target Support (`ESP32-S2`, `ESP32-S3`, `ESP32-C3`, `ESP32-C6`)**
   - **Scope**: `crates/esp32-rust-bootloader/build.rs`, `main.rs`, `rom_boundary.rs`, `mmu_jump.rs`, `clock_spi_psram.rs`, `wdt.rs`
   - **Work**: Parameterize Mask ROM addresses, MMU/cache registers, clock trees, and Xtensa vs RISC-V `_start` / `jump_to_entry` assembly behind target/feature modules.
   - **Done When**: CI builds and passes `clippy -D warnings` and host tests across all supported ESP32 family targets.
