//! Six-level boot console, custom UART routing, and non-blocking USB-JTAG.

use crate::soc::ensure;

/// Maximum empty-FIFO polls before USB-Serial-JTAG TX drops bytes.
pub const USB_JTAG_MAX_FIFO_POLLS: usize = 64;

/// Error returned by console routing or formatting helpers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsoleError {
    /// UART controller index is unsupported (`> 1`).
    InvalidUartNum,
    /// GPIO pin number exceeds `48`.
    InvalidGpioPin,
    /// Baud rate is outside `9_600..=5_000_000`.
    InvalidBaudRate,
}

/// Six-level compile-time boot console verbosity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum BootLogLevel {
    /// No console output (`log-none`).
    None = 0,
    /// Fatal/error messages only (`log-error`).
    Error = 1,
    /// Warnings and errors (`log-warn`).
    Warn = 2,
    /// Informational progress, warnings, and errors (`log-info`).
    Info = 3,
    /// Debug diagnostics and above (`log-debug`).
    Debug = 4,
    /// Verbose trace diagnostics and above (`log-verbose`).
    Verbose = 5,
}

/// Active compile-time boot log level selected via Cargo features.
// DEVIATION R8-8: Compile-time log-level selection for IRAM budgeting.
// Approved by Jose Molina on 2026-12-13.
pub const ACTIVE_BOOT_LOG_LEVEL: BootLogLevel = if cfg!(feature = "log-verbose") {
    BootLogLevel::Verbose
} else if cfg!(feature = "log-debug") {
    BootLogLevel::Debug
} else if cfg!(feature = "log-info") {
    BootLogLevel::Info
} else if cfg!(feature = "log-warn") {
    BootLogLevel::Warn
} else if cfg!(feature = "log-error") {
    BootLogLevel::Error
} else {
    BootLogLevel::None
};

/// Returns `true` when `msg_level` should be emitted under `configured`.
#[must_use]
#[inline]
pub const fn should_emit_log(configured: BootLogLevel, msg_level: BootLogLevel) -> bool {
    let cfg_rank = configured as u8;
    let msg_rank = msg_level as u8;
    cfg_rank > 0 && msg_rank > 0 && msg_rank <= cfg_rank
}

/// Hardware or mock backend for UART pin routing and USB-Serial-JTAG TX.
pub trait ConsoleMmio {
    /// Routes UART `uart_num` TX/RX pins and configures `baud`.
    fn route_uart_pins(&mut self, uart_num: u8, tx: Option<u8>, rx: Option<u8>, baud: u32);
    /// Writes `bytes` to USB-Serial-JTAG without blocking when host is absent.
    fn write_usb_jtag_nonblocking(&mut self, bytes: &[u8]);
}

/// Validates UART routing parameters before calling [`ConsoleMmio::route_uart_pins`].
///
/// # Errors
/// Returns [`ConsoleError`] if `uart_num > 1`, any GPIO pin `> 48`, or `baud`
/// is outside `9_600..=5_000_000`.
pub fn configure_console_uart<C: ConsoleMmio>(
    console: &mut C,
    uart_num: u8,
    tx: Option<u8>,
    rx: Option<u8>,
    baud: u32,
) -> Result<(), ConsoleError> {
    ensure(uart_num <= 1, ConsoleError::InvalidUartNum)?;
    ensure(
        tx.is_none_or(|p| p <= 48) && rx.is_none_or(|p| p <= 48),
        ConsoleError::InvalidGpioPin,
    )?;
    ensure(
        (9_600..=5_000_000).contains(&baud),
        ConsoleError::InvalidBaudRate,
    )?;
    console.route_uart_pins(uart_num, tx, rx, baud);
    Ok(())
}

/// Formats `val` as `"0xXXXXXXXX"` into `out` without `core::fmt` overhead.
#[must_use]
pub fn fmt_hex_u32(val: u32, out: &mut [u8; 10]) -> &str {
    out[0] = b'0';
    out[1] = b'x';
    for idx in 0..8 {
        let shift = (7 - idx) * 4;
        let nibble = ((val >> shift) & 0xF) as u8;
        let ch = if nibble < 10 {
            b'0' + nibble
        } else {
            b'A' + (nibble - 10)
        };
        if let Some(slot) = out.get_mut(2 + idx) {
            *slot = ch;
        }
    }
    core::str::from_utf8(out).unwrap_or("0x00000000")
}

/// Formats `val` as decimal ASCII into `out` without `core::fmt` overhead.
#[must_use]
pub fn fmt_dec_u32(mut val: u32, out: &mut [u8; 10]) -> &str {
    if val == 0 {
        out[9] = b'0';
        return core::str::from_utf8(&out[9..]).unwrap_or("0");
    }
    let mut pos = 10usize;
    for _ in 0..10 {
        if val == 0 || pos == 0 {
            break;
        }
        pos -= 1;
        let digit = (val % 10) as u8;
        if let Some(slot) = out.get_mut(pos) {
            *slot = b'0' + digit;
        }
        val /= 10;
    }
    let slice = out.get(pos..).unwrap_or(&[]);
    core::str::from_utf8(slice).unwrap_or("0")
}

/// Non-blocking USB-Serial-JTAG byte writer bounded by
/// [`USB_JTAG_MAX_FIFO_POLLS`] when the host is disconnected.
pub fn write_usb_jtag_bounded(
    bytes: &[u8],
    mut fifo_ready: impl FnMut() -> bool,
    mut push_byte: impl FnMut(u8),
) -> usize {
    let mut written = 0usize;
    for &b in bytes.iter().take(256) {
        let mut ready = false;
        for _ in 0..USB_JTAG_MAX_FIFO_POLLS {
            if fifo_ready() {
                ready = true;
                break;
            }
        }
        if !ready {
            break;
        }
        push_byte(b);
        written += 1;
    }
    written
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockConsole {
        routed: Option<(u8, Option<u8>, Option<u8>, u32)>,
        fifo_polls: usize,
        fifo_ready: bool,
        usb_written: usize,
    }

    impl ConsoleMmio for MockConsole {
        fn route_uart_pins(&mut self, uart_num: u8, tx: Option<u8>, rx: Option<u8>, baud: u32) {
            self.routed = Some((uart_num, tx, rx, baud));
        }

        fn write_usb_jtag_nonblocking(&mut self, bytes: &[u8]) {
            let polls = &mut self.fifo_polls;
            let ready = self.fifo_ready;
            let mut count = 0usize;
            let n = write_usb_jtag_bounded(
                bytes,
                || {
                    *polls += 1;
                    ready
                },
                |_| count += 1,
            );
            self.usb_written += n;
        }
    }

    #[test]
    fn level_filtering_across_all_six_levels() {
        let all = [
            BootLogLevel::None,
            BootLogLevel::Error,
            BootLogLevel::Warn,
            BootLogLevel::Info,
            BootLogLevel::Debug,
            BootLogLevel::Verbose,
        ];
        for &msg in &all {
            assert!(!should_emit_log(BootLogLevel::None, msg));
        }
        assert!(should_emit_log(BootLogLevel::Error, BootLogLevel::Error));
        assert!(!should_emit_log(BootLogLevel::Error, BootLogLevel::Warn));
        assert!(should_emit_log(BootLogLevel::Warn, BootLogLevel::Error));
        assert!(should_emit_log(BootLogLevel::Warn, BootLogLevel::Warn));
        assert!(!should_emit_log(BootLogLevel::Warn, BootLogLevel::Info));
        assert!(should_emit_log(BootLogLevel::Info, BootLogLevel::Info));
        assert!(!should_emit_log(BootLogLevel::Info, BootLogLevel::Debug));
        assert!(should_emit_log(BootLogLevel::Debug, BootLogLevel::Debug));
        assert!(!should_emit_log(BootLogLevel::Debug, BootLogLevel::Verbose));
        for &msg in &all[1..] {
            assert!(should_emit_log(BootLogLevel::Verbose, msg));
        }
    }

    #[test]
    fn uart1_custom_gpio_routing_and_usb_jtag_disconnected_timeout() {
        let mut console = MockConsole {
            routed: None,
            fifo_polls: 0,
            fifo_ready: false,
            usb_written: 0,
        };
        configure_console_uart(&mut console, 1, Some(17), Some(18), 115_200).unwrap();
        assert_eq!(console.routed, Some((1, Some(17), Some(18), 115_200)));

        assert_eq!(
            configure_console_uart(&mut console, 2, None, None, 115_200),
            Err(ConsoleError::InvalidUartNum)
        );

        console.write_usb_jtag_nonblocking(b"hello usb");
        assert_eq!(console.fifo_polls, USB_JTAG_MAX_FIFO_POLLS);
        assert_eq!(console.usb_written, 0);
    }

    #[test]
    fn fmt_hex_u32_and_dec_u32_boundary_values() {
        let mut buf = [0u8; 10];
        assert_eq!(fmt_hex_u32(0, &mut buf), "0x00000000");
        assert_eq!(fmt_hex_u32(0xDEAD_BEEF, &mut buf), "0xDEADBEEF");
        assert_eq!(fmt_hex_u32(u32::MAX, &mut buf), "0xFFFFFFFF");

        assert_eq!(fmt_dec_u32(0, &mut buf), "0");
        assert_eq!(fmt_dec_u32(115_200, &mut buf), "115200");
        assert_eq!(fmt_dec_u32(u32::MAX, &mut buf), "4294967295");
    }
}
