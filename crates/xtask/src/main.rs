//! Entrypoint for repository xtask tooling.

const MAX_CLI_ARGS: usize = 32;
const MAX_ARG_BYTES: usize = 4096;

fn main() -> std::process::ExitCode {
    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    run_cli(&args)
}

fn run_cli(args: &[std::ffi::OsString]) -> std::process::ExitCode {
    if let Err(err) = dispatch_cli(args) {
        eprintln!("[FAIL] {err}");
        return std::process::ExitCode::FAILURE;
    }
    std::process::ExitCode::SUCCESS
}

fn ensure(condition: bool, err: &'static str) -> Result<(), String> {
    if condition {
        Ok(())
    } else {
        Err(String::from(err))
    }
}

fn dispatch_cli(args: &[std::ffi::OsString]) -> Result<(), String> {
    ensure(!args.is_empty(), "Missing xtask subcommand")?;
    ensure(args.len() <= MAX_CLI_ARGS, "Too many CLI arguments")?;

    let first = args
        .first()
        .ok_or_else(|| String::from("Missing xtask subcommand"))?;
    ensure(!first.is_empty(), "Subcommand must not be empty")?;

    let cmd = first
        .to_str()
        .ok_or_else(|| String::from("Subcommand must be valid UTF-8"))?;
    ensure(!cmd.trim().is_empty(), "Subcommand must not be whitespace")?;
    ensure(!cmd.contains('\0'), "Subcommand must not contain NUL")?;
    ensure(
        cmd.len() <= MAX_ARG_BYTES,
        "Subcommand exceeds maximum byte length",
    )?;

    let mut checked = 0usize;
    for idx in 0..MAX_CLI_ARGS {
        let Some(arg) = args.get(idx) else {
            break;
        };
        ensure(!arg.is_empty(), "CLI argument must not be empty")?;
        ensure(
            arg.len() <= MAX_ARG_BYTES,
            "CLI argument exceeds maximum byte length",
        )?;
        checked += 1;
    }
    ensure(
        checked == args.len(),
        "Argument validation did not cover all arguments",
    )?;

    xtask::run(args)
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::process::ExitCode;

    use super::run_cli;

    #[test]
    fn run_cli_returns_success_on_help() {
        let code = run_cli(&[OsString::from("--help")]);
        assert_eq!(format!("{code:?}"), format!("{:?}", ExitCode::SUCCESS));
    }

    #[test]
    fn run_cli_returns_failure_on_error() {
        let empty = run_cli(&[]);
        assert_eq!(format!("{empty:?}"), format!("{:?}", ExitCode::FAILURE));

        let unknown = run_cli(&[OsString::from("no-such-subcommand")]);
        assert_eq!(format!("{unknown:?}"), format!("{:?}", ExitCode::FAILURE));
    }

    #[cfg(unix)]
    #[test]
    fn run_cli_handles_non_utf8_args_without_panicking() {
        use std::os::unix::ffi::OsStringExt;

        let bad = OsString::from_vec(vec![b'b', b'a', b'd', 0xFF]);
        let code = run_cli(&[bad]);
        assert_eq!(format!("{code:?}"), format!("{:?}", ExitCode::FAILURE));
    }
}
