# esp32-rust-bootloader

A zero-dependency, pure-Rust 2nd-stage bootloader for ESP32 (ESP32-WROVER), extracted from [`esp32-camera`](https://github.com/Mr-Molina/esp32-camera) at commit `79f4f03`.

## Features

- **Zero C / assembly sources**: Compiles with `rustc` (`+esp` toolchain, `xtensa-esp32-none-elf`) directly to an `EM_XTENSA` ELF32 with zero `GCC:` `.comment` entries.
- **ESP32 `0xE9` image packing**: `cargo xtask build-bootloader` builds the release ELF, verifies zero `GCC:` comments, packs the `0xE9` bootloader image with XOR checksum and appended SHA-256 digest, enforces the `28,672` B (`0x7000`) ESP32 bootloader size ceiling, and verifies the GPIO 16 PSRAM CS pull-up (`0x3FF4_904C` & `0x2B00`).
- **Complete 2nd-stage boot flow**:
  - Watchdog configuration and RTC/digital pad isolation (`wdt`)
  - Early GPIO 16 PSRAM CS pull-up (`0x2B00` to `IO_MUX_GPIO16_REG` `0x3FF4_904C`) (`gpio16`)
  - CPU/tick clock configuration, UART0 115200 baud divider, and 4 MB DIO SPI flash attach (`clock_spi_psram`)
  - Partition table parsing & MD5 verification (`partitions`)
  - `otadata` CRC32 selection, rollback/pending-verify state machine (`otadata`)
  - Application `0xE9` image header/segment/XOR/SHA-256 verification (`image_verify`)
  - RAM segment loading, flash cache MMU mapping, and entry jump (`mmu_jump`)
- **Host-testable hardware abstraction**: All MMIO, flash, cache, and RAM boundaries are trait-abstracted with full host unit tests.

## Building & Verification

### Host checks & unit tests

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo deny check
```

### Build & pack the ESP32 bootloader `.bin`

Requires the Rust `esp` Xtensa toolchain (`espup install --targets esp32`):

```bash
cargo xtask build-bootloader
```

Output image:

```text
target/xtensa-esp32-none-elf/release/esp32-rust-bootloader.bin
```

## Flashing

Flash to offset `0x1000` on an ESP32 (4 MB DIO 40 MHz):

```bash
espflash write-bin 0x1000 target/xtensa-esp32-none-elf/release/esp32-rust-bootloader.bin
```

## License

Dual-licensed under `Apache-2.0 OR MIT`.
