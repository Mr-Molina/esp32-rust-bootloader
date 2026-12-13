//! Command-line dispatch for `cargo xtask`.

use std::ffi::OsString;

use crate::elf_wrap;

const USAGE: &str = concat!(
    "Usage: cargo xtask <subcommand> [args...]\n\n",
    "Subcommands:\n",
    "  build-bootloader [--chip <SOC>] [--flash-mode <M>] [--flash-freq <F>] ",
    "[--flash-size <S>] [--part-offset <HEX|DEC>] [--features <CSV>] [--out <PATH>]\n",
    "  build-bootloader --elf <PATH> [--chip <SOC>] [--part-offset <HEX|DEC>] [--out <PATH>] ",
    "Pack and verify a prebuilt ELF (no cargo build)\n",
    "  wrap-esp-image-elf --input <BIN> --output <ELF> [--entry <HEX>]    ",
    "Wrap a 0xE9 ESP32 image into an EM_XTENSA ELF32",
);

fn ensure(condition: bool, err: impl Into<String>) -> Result<(), String> {
    if condition {
        Ok(())
    } else {
        Err(err.into())
    }
}

fn run_help(args: &[OsString]) -> Result<(), String> {
    ensure(
        args.len() <= 1,
        format!(
            "Unexpected extra argument '{}' for 'help'",
            args.get(1)
                .map_or_else(String::new, |extra| extra.to_string_lossy().into_owned())
        ),
    )?;
    match args {
        [] => {
            println!("{USAGE}");
            Ok(())
        }
        [sub] => {
            ensure(
                sub.to_str().is_some(),
                format!(
                    "Invalid non-UTF-8 xtask subcommand '{}'",
                    sub.to_string_lossy()
                ),
            )?;
            match sub.to_str() {
                Some("build-bootloader") => {
                    elf_wrap::run_build_bootloader(&[OsString::from("--help")])
                }
                Some("wrap-esp-image-elf") => elf_wrap::run(&[OsString::from("--help")]),
                Some("help") => {
                    println!("{USAGE}");
                    Ok(())
                }
                Some(other) => Err(format!("Unknown xtask subcommand '{other}'")),
                None => Err(format!(
                    "Invalid non-UTF-8 xtask subcommand '{}'",
                    sub.to_string_lossy()
                )),
            }
        }
        [_, extra, ..] => Err(format!(
            "Unexpected extra argument '{}' for 'help'",
            extra.to_string_lossy()
        )),
    }
}

/// Dispatches `cargo xtask <subcommand>` invocations.
///
/// # Errors
/// Returns an error if no subcommand is given, the subcommand is unknown or
/// non-UTF-8, unexpected trailing arguments follow `--help`/`-h`/`help`, or
/// the subcommand fails.
pub fn run(args: &[OsString]) -> Result<(), String> {
    if args.is_empty() {
        eprintln!("{USAGE}");
    }
    ensure(
        !args.is_empty(),
        "Missing xtask subcommand (run with --help for usage)",
    )?;
    let Some((cmd, rest)) = args.split_first() else {
        return Err("Missing xtask subcommand (run with --help for usage)".to_string());
    };

    ensure(
        cmd.to_str().is_some(),
        format!(
            "Invalid non-UTF-8 xtask subcommand '{}'",
            cmd.to_string_lossy()
        ),
    )?;
    let Some(cmd_str) = cmd.to_str() else {
        return Err(format!(
            "Invalid non-UTF-8 xtask subcommand '{}'",
            cmd.to_string_lossy()
        ));
    };
    ensure(!cmd_str.is_empty(), "Unknown xtask subcommand ''")?;

    match cmd_str {
        "build-bootloader" => elf_wrap::run_build_bootloader(rest),
        "wrap-esp-image-elf" => elf_wrap::run(rest),
        "--help" | "-h" => {
            ensure(
                rest.is_empty(),
                format!(
                    "Unexpected argument '{}' after '{cmd_str}'",
                    rest.first()
                        .map_or_else(String::new, |extra| extra.to_string_lossy().into_owned())
                ),
            )?;
            println!("{USAGE}");
            Ok(())
        }
        "help" => run_help(rest),
        other => Err(format!("Unknown xtask subcommand '{other}'")),
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;

    use super::{run, USAGE};

    fn os_args(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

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
        assert!(
            USAGE.contains("--features <CSV>"),
            "USAGE must document --features <CSV>: {USAGE}"
        );
        assert!(
            USAGE.contains("--part-offset <HEX|DEC>"),
            "USAGE must document --part-offset <HEX|DEC>: {USAGE}"
        );
    }

    #[test]
    fn help_subcommands_succeed() {
        for flag in ["--help", "-h", "help"] {
            assert!(run(&os_args(&[flag])).is_ok(), "flag {flag}");
        }
    }

    #[test]
    fn help_dispatches_to_known_subcommands() {
        for sub in ["build-bootloader", "wrap-esp-image-elf", "help"] {
            assert!(run(&os_args(&["help", sub])).is_ok(), "help {sub}");
        }
    }

    #[test]
    fn help_flags_reject_trailing_args() {
        let err_long =
            run(&os_args(&["--help", "--bogus"])).expect_err("--help with trailing arg must fail");
        assert!(err_long.contains("--bogus"), "{err_long}");

        let err_short =
            run(&os_args(&["-h", "build-bootloader"])).expect_err("-h with trailing arg must fail");
        assert!(err_short.contains("build-bootloader"), "{err_short}");
    }

    #[test]
    fn help_subcommand_rejects_unknown_target_and_extra_args() {
        let err_unknown = run(&os_args(&["help", "bogus-cmd"]))
            .expect_err("help for unknown subcommand must fail");
        assert!(err_unknown.contains("bogus-cmd"), "{err_unknown}");

        let err_extra = run(&os_args(&["help", "build-bootloader", "--bogus"]))
            .expect_err("help with extra trailing arg must fail");
        assert!(err_extra.contains("--bogus"), "{err_extra}");
    }

    #[test]
    fn unknown_subcommand_fails() {
        let err = run(&os_args(&["bogus-cmd"])).expect_err("unknown subcommand must fail");
        assert!(err.contains("bogus-cmd"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_subcommand_and_help_args_fail_cleanly() {
        use std::os::unix::ffi::OsStringExt;

        let bad = OsString::from_vec(vec![b'b', b'a', b'd', 0xFF]);
        let err_cmd = run(std::slice::from_ref(&bad)).expect_err("non-UTF-8 subcommand must fail");
        assert!(err_cmd.contains("non-UTF-8"), "{err_cmd}");

        let err_help = run(&[OsString::from("help"), bad.clone()])
            .expect_err("help with non-UTF-8 subcommand must fail");
        assert!(err_help.contains("non-UTF-8"), "{err_help}");

        let err_trailing = run(&[OsString::from("--help"), bad])
            .expect_err("--help with non-UTF-8 trailing arg must fail");
        assert!(
            err_trailing.contains("Unexpected argument"),
            "{err_trailing}"
        );
    }
}
