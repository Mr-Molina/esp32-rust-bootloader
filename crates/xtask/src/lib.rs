//! Host build, packing, and verification tasks for `esp32-rust-bootloader`.

#![cfg_attr(target_arch = "xtensa", no_std)]

#[cfg(not(target_arch = "xtensa"))]
pub mod elf_wrap;
#[cfg(not(target_arch = "xtensa"))]
pub mod sha256;

#[cfg(not(target_arch = "xtensa"))]
/// Dispatches `cargo xtask <subcommand>` invocations.
///
/// # Errors
/// Returns an error if the subcommand is unknown or fails.
pub fn run(args: &[String]) -> Result<(), String> {
    let Some((cmd, rest)) = args.split_first() else {
        print_usage();
        return Ok(());
    };

    match cmd.as_str() {
        "build-bootloader" => elf_wrap::run_build_bootloader(rest),
        "wrap-esp-image-elf" => elf_wrap::run(rest),
        "--help" | "-h" | "help" => {
            print_usage();
            Ok(())
        }
        other => Err(format!("Unknown xtask subcommand '{other}'")),
    }
}

#[cfg(not(target_arch = "xtensa"))]
fn print_usage() {
    println!(
        "Usage: cargo xtask <subcommand> [args...]\n\
         \n\
         Subcommands:\n\
         \x20 build-bootloader [--out <PATH>]                 Build, pack, and verify esp32-rust-bootloader.bin\n\
         \x20 build-bootloader --elf <PATH> [--out <PATH>]    Pack and verify a prebuilt ELF (no cargo build)\n\
         \x20 wrap-esp-image-elf --input <BIN> --output <ELF>  Wrap a 0xE9 ESP32 image into an EM_XTENSA ELF32"
    );
}
