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

fn ensure(condition: bool, make_err: impl FnOnce() -> String) -> Result<(), String> {
    if condition {
        Ok(())
    } else {
        Err(make_err())
    }
}

fn bounded_err_msg(prefix: &str, arg: &str, suffix: &str) -> String {
    const MAX_ERR_ARG_BYTES: usize = 64;
    let mut end = 0usize;
    for (idx, ch) in arg.char_indices().take(MAX_ERR_ARG_BYTES) {
        let next = idx + ch.len_utf8();
        if next <= MAX_ERR_ARG_BYTES {
            end = next;
        } else {
            break;
        }
    }
    let clipped = arg.get(..end).unwrap_or("");
    let mut msg = String::with_capacity(prefix.len() + clipped.len() + suffix.len());
    msg.push_str(prefix);
    msg.push_str(clipped);
    msg.push_str(suffix);
    msg
}

fn run_help(args: &[OsString]) -> Result<(), String> {
    ensure(args.len() <= 1, || {
        let extra = args
            .get(1)
            .and_then(|item| item.to_str())
            .unwrap_or("<non-UTF-8>");
        bounded_err_msg("Unexpected extra argument '", extra, "' for 'help'")
    })?;
    let [sub] = args else {
        println!("{USAGE}");
        return Ok(());
    };
    ensure(sub.to_str().is_some(), || {
        String::from("Invalid non-UTF-8 xtask subcommand")
    })?;
    let Some(sub_str) = sub.to_str() else {
        return Err(String::from("Invalid non-UTF-8 xtask subcommand"));
    };
    ensure(!sub_str.is_empty(), || {
        String::from("Unknown xtask subcommand ''")
    })?;
    match sub_str {
        "build-bootloader" => {
            elf_wrap::print_build_bootloader_help();
            Ok(())
        }
        "wrap-esp-image-elf" => {
            elf_wrap::print_wrap_help();
            Ok(())
        }
        "help" => {
            println!("{USAGE}");
            Ok(())
        }
        other => Err(bounded_err_msg("Unknown xtask subcommand '", other, "'")),
    }
}

/// Dispatches `cargo xtask <subcommand>` invocations.
///
/// # Errors
/// Returns an error if no subcommand is given, the subcommand is unknown or
/// non-UTF-8, unexpected trailing arguments follow `--help`/`-h`/`help`, or
/// the subcommand fails.
pub fn run(args: &[OsString]) -> Result<(), String> {
    const MAX_XTASK_ARGS: usize = 32;
    if args.is_empty() {
        eprintln!("{USAGE}");
    }
    ensure(!args.is_empty(), || {
        String::from("Missing xtask subcommand (run with --help for usage)")
    })?;
    ensure(args.len() <= MAX_XTASK_ARGS, || {
        String::from("Too many arguments for cargo xtask")
    })?;
    let Some((cmd, rest)) = args.split_first() else {
        return Err(String::from(
            "Missing xtask subcommand (run with --help for usage)",
        ));
    };

    ensure(cmd.to_str().is_some(), || {
        String::from("Invalid non-UTF-8 xtask subcommand")
    })?;
    let Some(cmd_str) = cmd.to_str() else {
        return Err(String::from("Invalid non-UTF-8 xtask subcommand"));
    };
    ensure(!cmd_str.is_empty(), || {
        String::from("Unknown xtask subcommand ''")
    })?;

    match cmd_str {
        "build-bootloader" => elf_wrap::run_build_bootloader(rest),
        "wrap-esp-image-elf" => elf_wrap::run(rest),
        "--help" | "-h" => {
            let suffix = if cmd_str == "-h" {
                "' after '-h'"
            } else {
                "' after '--help'"
            };
            ensure(rest.is_empty(), || {
                let extra = rest
                    .first()
                    .and_then(|item| item.to_str())
                    .unwrap_or("<non-UTF-8>");
                bounded_err_msg("Unexpected argument '", extra, suffix)
            })?;
            println!("{USAGE}");
            Ok(())
        }
        "help" => run_help(rest),
        other => Err(bounded_err_msg("Unknown xtask subcommand '", other, "'")),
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

    #[test]
    fn excessive_arg_count_fails_closed() {
        let args = vec![OsString::from("--help"); 33];
        let err = run(&args).expect_err("more than 32 args must fail closed");
        assert!(err.contains("Too many arguments"), "{err}");
    }

    #[test]
    fn oversized_unknown_subcommand_error_is_bounded() {
        let long_cmd = "x".repeat(256);
        let err = run(&[OsString::from(long_cmd)]).expect_err("oversized subcommand must fail");
        assert!(
            err.len() <= 100,
            "error length {} was not bounded",
            err.len()
        );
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
