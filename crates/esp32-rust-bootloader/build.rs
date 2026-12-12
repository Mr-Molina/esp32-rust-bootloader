//! Build script for `esp32-rust-bootloader`.
//!
//! Generates `linkall.x` with SRAM-only memory geometry and Mask ROM symbols
//! when targeting `xtensa-esp32-none-elf`.

use std::env;
use std::fs;
use std::path::PathBuf;

const ORPHAN_HANDLING_LINK_ARG: &str = "-Wl,--orphan-handling=error";

const LINKER_SCRIPT: &str = r#"MEMORY
{
  iram_seg (RWX) : ORIGIN = 0x40078000, LENGTH = 0x8000
  dram_seg (RW)  : ORIGIN = 0x3FFF0000, LENGTH = 0x5FF0
}
ENTRY(_start)
PROVIDE(Cache_Read_Disable_rom = 0x40009ab8);
PROVIDE(Cache_Flush_rom = 0x40009a14);
PROVIDE(Cache_Read_Init_rom = 0x40009950);
PROVIDE(mmu_init = 0x400095a4);
PROVIDE(cache_flash_mmu_set_rom = 0x400095e0);
PROVIDE(Cache_Read_Enable_rom = 0x40009a84);
PROVIDE(uart_tx_flush = 0x40009258);
PROVIDE(ets_printf = 0x40007d54);
PROVIDE(ets_delay_us = 0x40008534);
PROVIDE(esp_rom_spiflash_attach = 0x40062a6c);
PROVIDE(esp_rom_spiflash_config_readmode = 0x40062b64);
PROVIDE(esp_rom_spiflash_config_clk = 0x40062bc8);
PROVIDE(esp_rom_spiflash_config_param = 0x40063238);
PROVIDE(esp_rom_spiflash_read = 0x40062ed8);
PROVIDE(esp_rom_spiflash_write = 0x40062d50);
PROVIDE(esp_rom_spiflash_erase_sector = 0x40062ccc);
PROVIDE(esp_rom_spiflash_read_status = 0x4006226c);
PROVIDE(esp_rom_spiflash_write_status = 0x400622f0);
PROVIDE(esp_rom_spiflash_wait_idle = 0x400622c0);
PROVIDE(esp_rom_spiflash_read_user_cmd = 0x400621b0);
PROVIDE(rom_i2c_writeReg = 0x400041a4);
PROVIDE(ets_update_cpu_frequency_rom = 0x40008550);
PROVIDE(ets_efuse_get_spiconfig = 0x40008658);
PROVIDE(gpio_matrix_in = 0x40009edc);
PROVIDE(gpio_matrix_out = 0x40009f0c);
PROVIDE(g_rom_flashchip = 0x3ffae270);
PROVIDE(g_rom_spiflash_dummy_len_plus = 0x3ffae290);
PROVIDE(rtc_get_reset_reason = 0x400081d4);
SECTIONS
{
  .iram.text : ALIGN(4)
  {
    _iram_start = ABSOLUTE(.);
    *(.literal .text .literal.* .text.*)
    . = ALIGN(4);
    _iram_end = ABSOLUTE(.);
  } > iram_seg
  .bss (NOLOAD) : ALIGN(8)
  {
    _bss_start = ABSOLUTE(.);
    *(.bss .bss.* COMMON)
    . = ALIGN(8);
    _bss_end = ABSOLUTE(.);
  } > dram_seg
  . = MAX(., 0x3FFF0030);
  .dram.data : ALIGN(16)
  {
    _data_start = ABSOLUTE(.);
    *(.rodata .rodata.* .data .data.*)
    . = ALIGN(4);
    _data_end = ABSOLUTE(.);
  } > dram_seg
  /* Bootloader stack: grows down from _stack_top inside bootloader-reserved
     DRAM (0x3FFF0000..0x3FFF8000). dram_seg ends at _stack_bottom (0x3FFF5FF0)
     so MEMORY overflow catches any section encroaching on the stack.
     _start loads _stack_top into a1 before any Rust code runs and discards
     the ROM register-window frames, so nothing is ever written to the ROM
     stack once app segments are being copied. At least _stack_size bytes
     are guaranteed free below _stack_top. */
  _stack_top = 0x3FFF7FF0;
  _stack_size = 0x2000;
  _stack_bottom = _stack_top - _stack_size;
  ASSERT((_stack_top & 0xF) == 0, "_stack_top must be 16-byte aligned")
  ASSERT(_stack_top <= 0x3FFF8000, "_stack_top must stay inside bootloader DRAM")
  ASSERT(ORIGIN(dram_seg) + LENGTH(dram_seg) <= _stack_bottom, "dram_seg overlaps the bootloader stack")
  ASSERT(_bss_end <= _stack_bottom, ".bss collides with the bootloader stack")
  ASSERT(_data_end <= _stack_bottom, ".dram.data collides with the bootloader stack")
  /* Non-allocatable compiler metadata and DWARF sections mapped explicitly
     so --orphan-handling=error rejects any unexpected allocatable section. */
  .comment 0 : { KEEP(*(.comment)) }
  .xtensa.info 0 : { *(.xtensa.info) }
  .xt.lit 0 : { *(.xt.lit .xt.lit.* .gnu.linkonce.p.*) }
  .xt.prop 0 : { *(.xt.prop .xt.prop.* .gnu.linkonce.prop.*) }
  .debug_abbrev 0 : { *(.debug_abbrev) }
  .debug_addr 0 : { *(.debug_addr) }
  .debug_aranges 0 : { *(.debug_aranges) }
  .debug_frame 0 : { *(.debug_frame) }
  .debug_info 0 : { *(.debug_info .gnu.linkonce.wi.*) }
  .debug_line 0 : { *(.debug_line .debug_line.* .debug_line_end) }
  .debug_line_str 0 : { *(.debug_line_str) }
  .debug_loc 0 : { *(.debug_loc) }
  .debug_loclists 0 : { *(.debug_loclists) }
  .debug_macinfo 0 : { *(.debug_macinfo) }
  .debug_macro 0 : { *(.debug_macro) }
  .debug_pubnames 0 : { *(.debug_pubnames) }
  .debug_pubtypes 0 : { *(.debug_pubtypes) }
  .debug_ranges 0 : { *(.debug_ranges) }
  .debug_rnglists 0 : { *(.debug_rnglists) }
  .debug_str 0 : { *(.debug_str) }
  .debug_str_offsets 0 : { *(.debug_str_offsets) }
  .debug_types 0 : { *(.debug_types) }
  /DISCARD/ :
  {
    *(.eh_frame*)
    *(.note*)
  }
}
"#;

#[derive(Debug, PartialEq, Eq)]
enum BuildError {
    MissingOutDir,
    InvalidOutDir,
    UnboundedDramSeg,
    MissingStackBoundAssert,
    MissingCommentSection,
    WriteLinkerScript,
}

fn ensure(condition: bool, error: BuildError) -> Result<(), BuildError> {
    if condition {
        Ok(())
    } else {
        Err(error)
    }
}

fn validate_linker_script(script: &str) -> Result<(), BuildError> {
    ensure(
        script.contains("dram_seg (RW)  : ORIGIN = 0x3FFF0000, LENGTH = 0x5FF0"),
        BuildError::UnboundedDramSeg,
    )?;
    ensure(
        !script.contains("dram_seg (RW)  : ORIGIN = 0x3FFF0000, LENGTH = 0x8000"),
        BuildError::UnboundedDramSeg,
    )?;
    ensure(
        script.contains("ASSERT(ORIGIN(dram_seg) + LENGTH(dram_seg) <= _stack_bottom"),
        BuildError::MissingStackBoundAssert,
    )?;
    ensure(
        script.contains("ASSERT(_bss_end <= _stack_bottom")
            && script.contains("ASSERT(_data_end <= _stack_bottom"),
        BuildError::MissingStackBoundAssert,
    )?;
    ensure(
        script.contains(".comment 0 : { KEEP(*(.comment)) }"),
        BuildError::MissingCommentSection,
    )?;
    Ok(())
}

fn main() -> Result<(), BuildError> {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=CARGO_CFG_TARGET_ARCH");

    let target_arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    if target_arch == "xtensa" {
        let out_dir_raw = env::var("OUT_DIR").map_err(|_| BuildError::MissingOutDir)?;
        ensure(!out_dir_raw.is_empty(), BuildError::InvalidOutDir)?;
        ensure(
            !out_dir_raw.contains('\n') && !out_dir_raw.contains('\r'),
            BuildError::InvalidOutDir,
        )?;
        validate_linker_script(LINKER_SCRIPT)?;

        let out_dir = PathBuf::from(out_dir_raw);
        let linkall_path = out_dir.join("linkall.x");
        fs::write(&linkall_path, LINKER_SCRIPT).map_err(|_| BuildError::WriteLinkerScript)?;
        println!("cargo:rustc-link-search={}", out_dir.display());
        println!("cargo:rustc-link-arg={ORPHAN_HANDLING_LINK_ARG}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linker_script_bounds_dram_seg_to_stack_bottom() {
        assert_eq!(validate_linker_script(LINKER_SCRIPT), Ok(()));
        assert!(LINKER_SCRIPT.contains("LENGTH = 0x5FF0"));
        assert!(LINKER_SCRIPT.contains("_stack_top = 0x3FFF7FF0;"));
        assert!(LINKER_SCRIPT.contains("_stack_size = 0x2000;"));
        assert!(LINKER_SCRIPT.contains("_stack_bottom = _stack_top - _stack_size;"));
    }

    #[test]
    fn validate_linker_script_rejects_unbounded_dram_seg() {
        let unbounded = LINKER_SCRIPT.replace("LENGTH = 0x5FF0", "LENGTH = 0x8000");
        assert_eq!(
            validate_linker_script(&unbounded),
            Err(BuildError::UnboundedDramSeg)
        );
    }

    #[test]
    fn validate_linker_script_rejects_missing_stack_assert() {
        let without_assert = LINKER_SCRIPT.replace(
            "ASSERT(ORIGIN(dram_seg) + LENGTH(dram_seg) <= _stack_bottom",
            "/* removed */",
        );
        assert_eq!(
            validate_linker_script(&without_assert),
            Err(BuildError::MissingStackBoundAssert)
        );
    }

    #[test]
    fn orphan_handling_flag_errors_on_unplaced_sections() {
        assert_eq!(ORPHAN_HANDLING_LINK_ARG, "-Wl,--orphan-handling=error");
        assert!(LINKER_SCRIPT.contains(".comment 0 : { KEEP(*(.comment)) }"));
        assert!(LINKER_SCRIPT.contains(".debug_info 0 :"));
        assert!(LINKER_SCRIPT.contains("/DISCARD/ :"));
    }
}
