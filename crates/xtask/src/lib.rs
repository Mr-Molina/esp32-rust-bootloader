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
 \x20 build-bootloader [--out <PATH>]                                    Build, pack, and verify esp32-rust-bootloader.bin\n\
 \x20 build-bootloader --elf <PATH> [--out <PATH>]                       Pack and verify a prebuilt ELF (no cargo build)\n\
 \x20 wrap-esp-image-elf --input <BIN> --output <ELF> [--entry <HEX>]    Wrap a 0xE9 ESP32 image into an EM_XTENSA ELF32";

#[cfg(not(target_arch = "xtensa"))]
fn run_help(args: &[String]) -> Result<(), String> {
    match args {
        [] => {
            println!("{USAGE}");
            Ok(())
        }
        [sub] => match sub.as_str() {
            "build-bootloader" => elf_wrap::run_build_bootloader(&["--help".to_string()]),
            "wrap-esp-image-elf" => elf_wrap::run(&["--help".to_string()]),
            "help" => {
                println!("{USAGE}");
                Ok(())
            }
            other => Err(format!("Unknown xtask subcommand '{other}'")),
        },
        [_, extra, ..] => Err(format!("Unexpected extra argument '{extra}' for 'help'")),
    }
}

#[cfg(not(target_arch = "xtensa"))]
/// Dispatches `cargo xtask <subcommand>` invocations.
///
/// # Errors
/// Returns an error if no subcommand is given, the subcommand is unknown,
/// unexpected trailing arguments follow `--help`/`-h`/`help`, or the
/// subcommand fails.
pub fn run(args: &[String]) -> Result<(), String> {
    let Some((cmd, rest)) = args.split_first() else {
        eprintln!("{USAGE}");
        return Err("Missing xtask subcommand (run with --help for usage)".to_string());
    };

    match cmd.as_str() {
        "build-bootloader" => elf_wrap::run_build_bootloader(rest),
        "wrap-esp-image-elf" => elf_wrap::run(rest),
        "--help" | "-h" => {
            if let Some(extra) = rest.first() {
                return Err(format!("Unexpected argument '{extra}' after '{cmd}'"));
            }
            println!("{USAGE}");
            Ok(())
        }
        "help" => run_help(rest),
        other => Err(format!("Unknown xtask subcommand '{other}'")),
    }
}

#[cfg(all(test, not(target_arch = "xtensa")))]
mod tests {
    use super::{run, USAGE};

    #[test]
    fn empty_args_fails_closed() {
        let err = run(&[]).expect_err("empty invocation must fail closed");
        assert!(err.contains("Missing xtask subcommand"), "{err}");
    }

    #[test]
    fn usage_documents_wrap_entry_option() {
        assert!(
            USAGE.contains("--entry <HEX>"),
            "USAGE must document --entry <HEX>: {USAGE}"
        );
    }

    #[test]
    fn help_subcommands_succeed() {
        for flag in ["--help", "-h", "help"] {
            assert!(run(&[flag.to_string()]).is_ok(), "flag {flag}");
        }
    }

    #[test]
    fn help_dispatches_to_known_subcommands() {
        for sub in ["build-bootloader", "wrap-esp-image-elf", "help"] {
            assert!(
                run(&["help".to_string(), sub.to_string()]).is_ok(),
                "help {sub}"
            );
        }
    }

    #[test]
    fn help_flags_reject_trailing_args() {
        let err_long = run(&["--help".to_string(), "--bogus".to_string()])
            .expect_err("--help with trailing arg must fail");
        assert!(err_long.contains("--bogus"), "{err_long}");

        let err_short = run(&["-h".to_string(), "build-bootloader".to_string()])
            .expect_err("-h with trailing arg must fail");
        assert!(err_short.contains("build-bootloader"), "{err_short}");
    }

    #[test]
    fn help_subcommand_rejects_unknown_target_and_extra_args() {
        let err_unknown = run(&["help".to_string(), "bogus-cmd".to_string()])
            .expect_err("help for unknown subcommand must fail");
        assert!(err_unknown.contains("bogus-cmd"), "{err_unknown}");

        let err_extra = run(&[
            "help".to_string(),
            "build-bootloader".to_string(),
            "--bogus".to_string(),
        ])
        .expect_err("help with extra trailing arg must fail");
        assert!(err_extra.contains("--bogus"), "{err_extra}");
    }

    #[test]
    fn unknown_subcommand_fails() {
        let err = run(&["bogus-cmd".to_string()]).expect_err("unknown subcommand must fail");
        assert!(err.contains("bogus-cmd"), "{err}");
    }
}
