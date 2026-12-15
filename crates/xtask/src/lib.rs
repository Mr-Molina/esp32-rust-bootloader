//! Host build, packing, and verification tasks for `esp32-rust-bootloader`.

mod cli;
mod elf_wrap;
mod sha256;

pub use cli::run;
