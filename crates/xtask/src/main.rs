//! Entrypoint for repository xtask tooling.

#![cfg_attr(target_arch = "xtensa", no_std)]
#![cfg_attr(target_arch = "xtensa", no_main)]

#[cfg(not(target_arch = "xtensa"))]
fn main() -> std::process::ExitCode {
    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    run_cli(&args)
}

#[cfg(not(target_arch = "xtensa"))]
fn run_cli(args: &[std::ffi::OsString]) -> std::process::ExitCode {
    if let Err(err) = xtask::run(args) {
        eprintln!("[FAIL] {err}");
        return std::process::ExitCode::FAILURE;
    }
    std::process::ExitCode::SUCCESS
}

#[cfg(all(test, not(target_arch = "xtensa")))]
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

#[cfg(target_arch = "xtensa")]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
