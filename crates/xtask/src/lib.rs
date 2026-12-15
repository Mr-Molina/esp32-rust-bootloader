//! Host build, packing, and verification tasks for `esp32-rust-bootloader`.

mod cli;
pub mod elf_wrap;
pub mod sha256;

pub use cli::run;
