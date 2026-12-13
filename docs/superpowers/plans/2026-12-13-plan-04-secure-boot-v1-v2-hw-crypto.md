# Plan 4: Complete Secure Boot v1/v2, ECDSA (`P-192`/`P-256`/`P-384`), Multi-Key Revocation, and HW Crypto Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add hardware SHA-256 and ECC/RSA peripheral streaming acceleration, finish ESP32 Secure Boot v1 (`0x0` 192-byte IV + AES-CBC-MAC digest provisioning + embedded ECDSA P-256 key verification), add Secure Boot v2 ECDSA (`P-192`, `P-256`, `P-384`) alongside RSA-3072 PSS, and add 3-slot key revocation, first-boot eFuse activation, and SoC-width `SECURE_VERSION` (`16`/`32`-bit) anti-rollback.

**Architecture:** Introduces `src/hw_crypto.rs` (`Sha256Engine` + `HwEcc`), `src/secure_boot_v1.rs` (first-boot `0x0` AES digest generator + SPKI/raw key loader from `build.rs`), and `src/ecdsa_curves.rs` (fixed-limb `#![no_std]` `SoftwareEcdsaP192` and `SoftwareEcdsaP384` complementing `SoftwareEcdsaP256`). Extends `src/secure_boot.rs` for multi-slot v2 digest lookup, `Conservative`/`Aggressive` key revocation, and first-boot `ABS_DONE_1` / `SECURE_BOOT_EN` provisioning.

**Tech Stack:** Pure `#![no_std]` Rust, zero external crates (`Cargo.lock` unchanged).

**Spec:** `docs/superpowers/specs/2026-12-13-all-scenario-esp-idf-parity-design.md`

## Global Constraints

- Zero external crates; zero C or `.S` files; zero `GCC:` `.comment` bytes.
- Obey `safety-critical-rust.md` (`R1`..`R10`, `D-1`..`D-4`, `C-1`..`C-18`): `<= 60` lines per function (`R4-2`), `>= 2.0` `ensure(cond, err)?` assertions per function per file (`R5-1`), constant loop bounds on all big-int/curve iterations (`R2-1`), zero `.unwrap()`/`.expect()`, and prior user deviation sign-off (`D-1`..`D-4`) + dual `// JUSTIFICATION:` + `// SAFETY:` comments (`GRS-008`) on every `unsafe` crypto peripheral MMIO block.
- Every cryptographic primitive must pass NIST FIPS 186-4 / RFC 6979 / ESP-IDF `espsecure.py` Known-Answer Tests (KATs) and fail closed on point-at-infinity, non-canonical field elements (`r == 0`, `s == 0`, `r >= n`, `s >= n`, `x >= p`, `y >= p`), and curve off-point attacks.

## Review Focus

1. **Revoked key slot acceptance in Secure Boot v2**: if signature block `#0` matches eFuse digest slot `0` **and** `SECURE_BOOT_KEY_REVOKE0 == 1`, `verify_v2_signature_sector` must reject block `#0` and continue checking blocks `#1..=2` against unrevoked slots `1..=2` (failing closed if all 3 slots are revoked) (pinned in Task 4).
2. **Premature `Aggressive` key revocation bricking a device**: under `RevokePolicy::Aggressive`, an uncorrupted key digest slot must ONLY be revoked in eFuse **after** another valid signature block in the same sector verifies against a separate unrevoked eFuse slot—never revoking the last remaining valid key on flash read noise (pinned in Task 4).
3. **Non-canonical ECDSA (`P-192` / `P-256` / `P-384`) malleability & invalid-curve points**: signatures with `r >= n`, `s >= n`, `r == 0`, `s == 0`, or public keys `(Qx, Qy)` failing `y^2 == x^3 - 3x + b (mod p)` must return `Err(SecureBootError::InvalidSignature)` without panicking or looping past bound (pinned in Task 3).
4. **Secure Boot v1 first-boot power loss before `ABS_DONE_0`**: if power drops after writing `0x0..0xC0` bootloader IV+digest before `ABS_DONE_0` burns, rebooting must re-generate the IV+digest over `0x1000..bootloader_end` cleanly using the existing `EFUSE_BLK2` key (without re-burning `EFUSE_BLK2` if already non-zero) before write/read-protecting `BLK2` and burning `ABS_DONE_0` (pinned in Task 2).
5. **`16`-bit `SECURE_VERSION` overflow on `ESP32-C2` and `ESP32-H2`**: on `16`-bit anti-rollback SoCs (`ACTIVE_SOC.secure_version_bits == 16`), an app image claiming `secure_version = 17` must fail closed with `SecureBootError::AntiRollbackViolation` instead of attempting an out-of-range eFuse bit burn (pinned in Task 4).

---

### Task 1: Hardware SHA-256 and ECC Peripheral Accelerators (`src/hw_crypto.rs`)

**Files:**
- Create: `crates/esp32-rust-bootloader/src/hw_crypto.rs`
- Modify: `crates/esp32-rust-bootloader/src/image_verify.rs`
- Modify: `crates/esp32-rust-bootloader/src/secure_boot.rs`
- Modify: `crates/esp32-rust-bootloader/src/lib.rs`

**Interfaces:**
- Consumes: `ACTIVE_SOC`, `Sha256` (`crate::image_verify`).
- Produces:
  - `pub trait Sha256Accelerator { fn hash_blocks(&mut self, data: &[u8]) -> Result<[u8; 32], CryptoHwError>; }`
  - `pub struct SoftwareSha256Accel` (host + fallback) and `pub struct TargetHwSha256` (peripheral MMIO streaming with bounded poll timeout `MAX_SHA_BUSY_POLLS = 100_000`).
  - `pub trait EccPointVerifier { fn verify_nist_point(&mut self, curve: EcdsaCurve, pubkey: &[u8], digest: &[u8], sig: &[u8]) -> Result<bool, CryptoHwError>; }`

- [ ] **Step 1: Obtain `D-1..D-4` user deviation approval** for `unsafe` volatile SHA/ECC peripheral register reads and writes in `src/hw_crypto.rs` (`R9-1`).
- [ ] **Step 2: Write failing unit tests in `hw_crypto.rs`** comparing streaming multi-block `Sha256Accelerator` mock-MMIO register sequences (empty, `55` B, `64` B, `4,096` B, `131,072` B) bit-for-bit against RFC 6234 `Sha256`, plus busy-timeout fail-closed handling.
- [ ] **Step 3: Run `cargo test -p esp32-rust-bootloader -- hw_crypto`** and verify compilation fails.
- [ ] **Step 4: Add `src/hw_crypto.rs` and wire `Sha256Accelerator` into `image_verify.rs` and `secure_boot.rs`**.
- [ ] **Step 5: Run verification gates**: `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo xtask build-bootloader`, and `google_rust_audit.py crates --strict`.

---

### Task 2: Complete `ESP32` Secure Boot v1 (`0x0` AES-CBC-MAC Digest + Embedded SPKI/Raw P-256 Key)

**Files:**
- Create: `crates/esp32-rust-bootloader/src/secure_boot_v1.rs`
- Modify: `crates/esp32-rust-bootloader/build.rs`
- Modify: `crates/esp32-rust-bootloader/src/rom_boundary.rs`
- Modify: `crates/esp32-rust-bootloader/src/boot.rs`
- Modify: `crates/esp32-rust-bootloader/src/lib.rs`

**Interfaces:**
- Consumes: `BootloaderRng` (`Plan 2 Task 3`), `EfuseControl` (`Plan 3 Task 3`), `SoftwareEcdsaP256` (`crate::secure_boot`).
- Produces:
  - `build.rs` parser for `ESP_BOOT_SBV1_PUBKEY_PATH` accepting raw `64`-byte `(Qx || Qy)` or `91`-byte P-256 SPKI DER (`0x30 0x59 ... 0x03 0x42 0x00 0x04`), emitting `ACTIVE_SBV1_PUBKEY: Option<[u8; 64]>` in `$OUT_DIR/boot_cfg.rs`.
  - `#[repr(C)] pub struct SecureBootV1IvDigest { pub iv: [u8; 128], pub digest: [u8; 64] }` (written at flash sector `0x0` via dedicated `FlashIo::write_secboot_v1_digest_sector0`).
  - `pub fn ensure_secure_boot_v1_provisioned<F: FlashIo, E: EfuseControl, R: RngMmio, W: WdtMmio>(flash: &mut F, efuse: &mut E, rng: &mut BootloaderRng<'_, R>, wdt: &mut W, bootloader_len: u32) -> Result<(), SecureBootError>`

- [ ] **Step 1: Write failing unit tests in `secure_boot_v1.rs` and `build.rs`** testing `64`-byte raw and `91`-byte SPKI DER parsing, malformed DER rejection, `0x0` `192`-byte IV+digest generation, Review Focus #4 (idempotent recovery after power loss prior to `ABS_DONE_0` burn without corrupting an already-burned `EFUSE_BLK2` key), and `run_bootloader_with_hooks` wiring of `ACTIVE_SBV1_PUBKEY`.
- [ ] **Step 2: Run `cargo test --workspace -- secure_boot_v1`** and verify compilation fails.
- [ ] **Step 3: Add SPKI/raw key parsing in `build.rs`, `src/secure_boot_v1.rs`, sector-0 write gate in `rom_boundary.rs`, and `profile-secboot-v1` entry wiring in `boot.rs`**.
- [ ] **Step 4: Run verification gates**: `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo xtask build-bootloader`, and `google_rust_audit.py crates --strict`.

---

### Task 3: Secure Boot v2 ECDSA (`P-192`, `P-256`, `P-384`) Alongside RSA-3072 PSS

**Files:**
- Create: `crates/esp32-rust-bootloader/src/ecdsa_curves.rs`
- Modify: `crates/esp32-rust-bootloader/src/secure_boot.rs`
- Modify: `crates/esp32-rust-bootloader/src/lib.rs`

**Interfaces:**
- Consumes: `EccPointVerifier` (`Task 1`).
- Produces:
  - `#[derive(Debug, Clone, Copy, PartialEq, Eq)] pub enum EcdsaCurve { P192, P256, P384 }`
  - `pub struct SoftwareEcdsaP192` (`6` x `32`-bit limbs), `pub struct SoftwareEcdsaP384` (`12` x `32`-bit limbs).
  - `#[derive(Debug, Clone, Copy, PartialEq, Eq)] pub enum SecureBootV2Algo { Rsa3072Pss, EcdsaP192, EcdsaP256, EcdsaP384 }`
  - Extended `parse_v2_sig_block` parsing both ESP-IDF RSA-3072 v2 blocks (`1,216` B, `magic = 0xE7`, `version = 0x02`) and ESP-IDF ECDSA v2 blocks (`magic = 0xE7`, `version = 0x02`, curve ID `1 = P192`, `2 = P256`, `3 = P384`, uncompressed `Qx || Qy`, `r || s`, and IEEE CRC32).

- [ ] **Step 1: Write failing NIST FIPS 186-4 / `espsecure.py --version 2` KAT tests in `ecdsa_curves.rs` and `secure_boot.rs`** covering valid `P-192`, `P-256`, and `P-384` v2 signature blocks, tampered digest/CRC rejection, and Review Focus #3 (`r == 0`, `s == 0`, `r >= n`, `s >= n`, and off-curve public-key rejection).
- [ ] **Step 2: Run `cargo test -p esp32-rust-bootloader -- ecdsa_curves`** and verify compilation fails.
- [ ] **Step 3: Implement `src/ecdsa_curves.rs` (bounded-loop fixed-limb Montgomery math, `<= 60` lines per function) and extend `src/secure_boot.rs` v2 block verification**.
- [ ] **Step 4: Run verification gates**: `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo xtask build-bootloader`, and `google_rust_audit.py crates --strict`.

---

### Task 4: Three-Slot Key Digest Lookup, Key Revocation, First-Boot SBv2 Enable, and SoC-Width Anti-Rollback

**Files:**
- Modify: `crates/esp32-rust-bootloader/src/soc.rs`
- Modify: `crates/esp32-rust-bootloader/src/rom_boundary.rs`
- Modify: `crates/esp32-rust-bootloader/src/secure_boot.rs`
- Modify: `crates/esp32-rust-bootloader/src/boot.rs`

**Interfaces:**
- Consumes: `EfuseControl`, `ACTIVE_BOOT_CONFIG`, `ACTIVE_SOC`.
- Produces:
  - `#[derive(Debug, Clone, Copy, PartialEq, Eq)] pub enum RevokePolicy { Conservative, Aggressive }`
  - `#[derive(Debug, Clone, Copy, PartialEq, Eq)] pub struct SecureBootDigestSlot { pub digest: [u8; 32], pub active: bool, pub revoked: bool }`
  - `EfuseControl`: `read_secure_boot_v2_slots(&self) -> [SecureBootDigestSlot; 3]`, `revoke_secure_boot_v2_slot(&mut self, slot_idx: u8) -> Result<(), EfuseError>`, `enable_secure_boot_v2(&mut self, digests: &[[u8; 32]]) -> Result<(), EfuseError>`
  - `SocProfile::secure_version_bits: u8` (`32` standard; `16` on `ESP32-C2` and `ESP32-H2`).

- [ ] **Step 1: Write failing unit tests in `secure_boot.rs`** covering Review Focus #1 (revoked slot `0` skipped, valid slot `1` accepted; all 3 revoked rejected), Review Focus #2 (`Aggressive` revokes failed slot `0` **only after** slot `1` validates), first-boot bootloader self-signature check + `ABS_DONE_1`/`SECURE_BOOT_EN` burn, partition-table signature verification at `part_offset + 0x1000` when configured, and Review Focus #5 (`16`-bit `SECURE_VERSION` bound check).
- [ ] **Step 2: Run `cargo test -p esp32-rust-bootloader -- secure_boot`** and verify new tests fail.
- [ ] **Step 3: Update `soc.rs`, `rom_boundary.rs`, `secure_boot.rs`, and `boot.rs` with 3-slot digest verification, revocation, first-boot activation, and `secure_version_bits` enforcement**.
- [ ] **Step 4: Run full Plan 4 verification suite**: `cargo fmt --all -- --check`, `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo xtask build-bootloader`, and `google_rust_audit.py crates --strict`.
