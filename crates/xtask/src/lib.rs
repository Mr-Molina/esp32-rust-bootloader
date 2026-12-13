//! Host build, packing, and verification tasks for `esp32-rust-bootloader`.

#![cfg_attr(target_arch = "xtensa", no_std)]

#[cfg(not(target_arch = "xtensa"))]
mod cli;
#[cfg(not(target_arch = "xtensa"))]
pub mod elf_wrap;
#[cfg(not(target_arch = "xtensa"))]
pub mod sha256;

#[cfg(not(target_arch = "xtensa"))]
pub use cli::run;
