//! Binary entrypoint for `esp32-rust-bootloader`.

#![cfg_attr(target_arch = "xtensa", no_std)]
#![cfg_attr(target_arch = "xtensa", no_main)]
#![cfg_attr(target_arch = "xtensa", feature(asm_experimental_arch))]

/// Reset entry called by the 1st-stage Mask ROM.
///
/// The ROM enters on its own stack (around `0x3FFE_0000..0x3FFE_4000`),
/// which lies inside the application DRAM load window. Before any Rust code
/// runs, this switches `a1` (SP) to `_stack_top` in bootloader-reserved DRAM
/// and discards the ROM's register-window frames so a later window overflow
/// can never spill into memory that application segments are copied over.
#[cfg(target_arch = "xtensa")]
#[no_mangle]
pub extern "C" fn _start() -> ! {
    // JUSTIFICATION: Linker script `linkall.x` exports the 16-byte aligned
    // stack top inside bootloader-reserved DRAM.
    extern "C" {
        static _stack_top: u8;
    }

    // JUSTIFICATION: The stack pointer must be moved before any Rust code
    // (including `.bss` zeroing) uses the stack; this needs inline assembly.
    // SAFETY: Runs as the very first action of the reset entry, before any
    // value lives on the stack. `_stack_top` (0x3FFF_7FF0) is 16-byte aligned
    // and lies in bootloader DRAM, with at least 0x2000 bytes free below it
    // (linker ASSERTs in `linkall.x`). WINDOWSTART is reduced to the current
    // window so the ROM caller frames are never spilled; `a0 = 0` marks the
    // bottom of the call stack. `callx4` then enters `start_rust`, whose
    // `entry` derives its SP from the new `a1`. The target is staged in `a8`
    // (not clobbered by `callx4`, which writes `a4`) after both operands
    // have been consumed. The block never returns (`noreturn`), so the
    // modified `a0`/`a1`/`a8` are never observed by compiled code.
    unsafe {
        core::arch::asm!(
            "rsr.windowbase a0",
            "ssl a0",
            "movi a0, 1",
            "sll a0, a0",
            "wsr.windowstart a0",
            "rsync",
            "movi a0, 0",
            "mov a1, {stack}",
            "mov a8, {entry}",
            "callx4 a8",
            stack = in(reg) core::ptr::addr_of!(_stack_top),
            entry = in(reg) start_rust as extern "C" fn() -> !,
            options(noreturn),
        );
    }
}

/// Rust-side reset continuation running on the bootloader stack.
#[cfg(target_arch = "xtensa")]
#[inline(never)]
extern "C" fn start_rust() -> ! {
    // JUSTIFICATION: Linker script `linkall.x` exports `.bss` boundary symbols
    // via FFI static declarations.
    extern "C" {
        static mut _bss_start: u32;
        static mut _bss_end: u32;
    }

    // JUSTIFICATION: Bare-metal Xtensa entry point must zero `.bss` before
    // executing Rust code that accesses static storage.
    // SAFETY: `_bss_start` and `_bss_end` are 4-byte aligned linker symbols
    // bounding `.bss` in `dram_seg` (`linkall.x`), below the stack region.
    unsafe {
        let mut cursor = core::ptr::addr_of_mut!(_bss_start);
        let end = core::ptr::addr_of_mut!(_bss_end);
        while (cursor as usize) < (end as usize) {
            core::ptr::write_volatile(cursor, 0);
            cursor = cursor.add(1);
        }
    }

    esp32_rust_bootloader::run_xtensa_boot()
}

#[cfg(target_arch = "xtensa")]
#[allow(clippy::empty_loop)]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    let mut wdt = esp32_rust_bootloader::XtensaWdtMmio;
    esp32_rust_bootloader::trigger_sw_reset(&mut wdt);
    loop {}
}

#[cfg(not(target_arch = "xtensa"))]
fn main() {
    // Host executable placeholder for workspace compilation verification.
}
