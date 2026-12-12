//! Host build, packing, and verification tasks for `esp32-rust-bootloader`.

#![cfg_attr(target_arch = "xtensa", no_std)]

#[cfg(not(target_arch = "xtensa"))]
pub mod elf_wrap;
#[cfg(not(target_arch = "xtensa"))]
pub mod sha256;

#[cfg(not(target_arch = "xtensa"))]
const USAGE: &str = "Usage: cargo xtask <subcommand> [args...]\n\
 \n\
 Subcommands:\n\
 \x20 build-bootloader [--out <PATH>]                 Build, pack, and verify esp32-rust-bootloader.bin\n\
 \x20 build-bootloader --elf <PATH> [--out <PATH>]    Pack and verify a prebuilt ELF (no cargo build)\n\
 \x20 wrap-esp-image-elf --input <BIN> --output <ELF>  Wrap a 0xE9 ESP32 image into an EM_XTENSA ELF32";

#[cfg(not(target_arch = "xtensa"))]
/// Dispatches `cargo xtask <subcommand>` invocations.
///
/// # Errors
/// Returns an error if no subcommand is given, the subcommand is unknown, or
/// the subcommand fails.
pub fn run(args: &[String]) -> Result<(), String> {
    let Some((cmd, rest)) = args.split_first() else {
        eprintln!("{USAGE}");
        return Err("Missing xtask subcommand (run with --help for usage)".to_string());
    };

    match cmd.as_str() {
        "build-bootloader" => elf_wrap::run_build_bootloader(rest),
        "wrap-esp-image-elf" => elf_wrap::run(rest),
        "--help" | "-h" | "help" => {
            println!("{USAGE}");
            Ok(())
        }
        other => Err(format!("Unknown xtask subcommand '{other}'")),
    }
}

#[cfg(all(test, not(target_arch = "xtensa")))]
mod tests {
    use super::run;

    #[test]
    fn empty_args_fails_closed() {
        let err = run(&[]).expect_err("empty invocation must fail closed");
        assert!(err.contains("Missing xtask subcommand"), "{err}");
    }

    #[test]
    fn help_subcommands_succeed() {
        for flag in ["--help", "-h", "help"] {
            assert!(run(&[flag.to_string()]).is_ok(), "flag {flag}");
        }
    }

    #[test]
    fn unknown_subcommand_fails() {
        let err = run(&["bogus-cmd".to_string()]).expect_err("unknown subcommand must fail");
        assert!(err.contains("bogus-cmd"), "{err}");
    }
}
