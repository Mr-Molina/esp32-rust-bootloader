//! Entrypoint for repository xtask tooling.

#![cfg_attr(target_arch = "xtensa", no_std)]
#![cfg_attr(target_arch = "xtensa", no_main)]

#[cfg(not(target_arch = "xtensa"))]
fn main() -> std::process::ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    run_cli(&args)
}

#[cfg(not(target_arch = "xtensa"))]
fn run_cli(args: &[String]) -> std::process::ExitCode {
    if let Err(err) = xtask::run(args) {
        eprintln!("[FAIL] {err}");
        return std::process::ExitCode::FAILURE;
    }
    std::process::ExitCode::SUCCESS
}

#[cfg(all(test, not(target_arch = "xtensa")))]
mod tests {
    use std::process::ExitCode;

    use super::run_cli;

    #[test]
    fn run_cli_returns_success_on_help() {
        let code = run_cli(&["--help".to_string()]);
        assert_eq!(format!("{code:?}"), format!("{:?}", ExitCode::SUCCESS));
    }

    #[test]
    fn run_cli_returns_failure_on_error() {
        let empty = run_cli(&[]);
        assert_eq!(format!("{empty:?}"), format!("{:?}", ExitCode::FAILURE));

        let unknown = run_cli(&["no-such-subcommand".to_string()]);
        assert_eq!(format!("{unknown:?}"), format!("{:?}", ExitCode::FAILURE));
    }
}

#[cfg(target_arch = "xtensa")]
#[allow(clippy::empty_loop)]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
