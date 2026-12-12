//! Build script for `esp32-rust-bootloader`.
//!
//! Generates `linkall.x` with SRAM-only memory geometry and Mask ROM symbols
//! when targeting `xtensa-esp32-none-elf`.

use std::env;
use std::error::Error;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

const SUPPORTED_XTENSA_TARGET: &str = "xtensa-esp32-none-elf";
const LINK_SEARCH_KIND: &str = "native";
const BOOTLOADER_BIN_NAME: &str = "esp32-rust-bootloader";
const NOSTARTFILES_LINK_ARG: &str = "-nostartfiles";
const LINKER_SCRIPT_LINK_ARG: &str = "-Tlinkall.x";
const ORPHAN_HANDLING_LINK_ARG: &str = "-Wl,--orphan-handling=error";

const LINKER_SCRIPT: &str = r#"MEMORY
{
  iram_seg (RX)  : ORIGIN = 0x40078000, LENGTH = 0x8000
  dram_seg (RW)  : ORIGIN = 0x3FFF0030, LENGTH = 0x5FC0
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
PROVIDE(esp_rom_spiflash_write_encrypted = 0x40062e78);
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
PROVIDE(calc_rtc_memory_crc = 0x40008170);
SECTIONS
{
  .iram.text : ALIGN(4)
  {
    _iram_start = ABSOLUTE(.);
    *(.literal .text .literal.* .text.*)
    . = ALIGN(4);
    _iram_end = ABSOLUTE(.);
  } > iram_seg
  .dram.data : ALIGN(16)
  {
    _data_start = ABSOLUTE(.);
    *(.rodata .rodata.* .data .data.*)
    . = ALIGN(4);
    _data_end = ABSOLUTE(.);
  } > dram_seg
  .bss (NOLOAD) : ALIGN(8)
  {
    _bss_start = ABSOLUTE(.);
    *(.bss .bss.* COMMON)
    . = ALIGN(8);
    _bss_end = ABSOLUTE(.);
  } > dram_seg
  /* Bootloader stack: grows down from _stack_top inside bootloader-reserved
     DRAM (0x3FFF0000..0x3FFF8000). dram_seg starts at 0x3FFF0030 (reserving
     the lower 0x30 bytes) and ends at _stack_bottom (0x3FFF5FF0) so MEMORY
     overflow catches any section encroaching on the stack.
     _start loads _stack_top into a1 before any Rust code runs and discards
     the ROM register-window frames, so nothing is ever written to the ROM
     stack once app segments are being copied. At least _stack_size bytes
     are guaranteed free below _stack_top. */
  _stack_top = 0x3FFF7FF0;
  _stack_size = 0x2000;
  _stack_bottom = _stack_top - _stack_size;
  ASSERT((_stack_top & 0xF) == 0, "_stack_top must be 16-byte aligned")
  ASSERT(_stack_top <= 0x3FFF8000, "_stack_top must stay inside bootloader DRAM")
  ASSERT(_data_start >= 0x3FFF0030, ".dram.data starts below reserved DRAM floor")
  ASSERT(_data_end <= _bss_start, ".dram.data overlaps .bss")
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
enum TargetAction {
    SkipHost,
    EmitEsp32LinkerScript,
}

#[derive(Debug, PartialEq, Eq)]
enum BuildError {
    MissingTarget,
    UnsupportedXtensaTarget(String),
    MissingOutDir,
    InvalidOutDir,
    WritableIramSeg,
    UnboundedDramSeg,
    InvalidDramSectionOrder,
    MissingDramFloorAssert,
    MissingStackBoundAssert,
    MissingCommentSection,
    WriteLinkerScript { path: PathBuf, detail: String },
}

impl fmt::Display for BuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingTarget => write!(f, "TARGET environment variable is not set"),
            Self::UnsupportedXtensaTarget(triple) => write!(
                f,
                "unsupported Xtensa target '{triple}'; ESP32 Mask ROM linker script only \
                 supports '{SUPPORTED_XTENSA_TARGET}'"
            ),
            Self::MissingOutDir => write!(f, "OUT_DIR environment variable is not set"),
            Self::InvalidOutDir => write!(
                f,
                "OUT_DIR is empty, non-UTF-8, or contains forbidden control characters"
            ),
            Self::WritableIramSeg => write!(f, "iram_seg must be read/execute-only (RX), not RWX"),
            Self::UnboundedDramSeg => write!(
                f,
                "dram_seg must start at 0x3FFF0030 with LENGTH = 0x5FC0 bounded below _stack_bottom"
            ),
            Self::InvalidDramSectionOrder => write!(
                f,
                ".dram.data must precede .bss (NOLOAD) without a top-level MAX location assignment"
            ),
            Self::MissingDramFloorAssert => write!(
                f,
                "linker script must assert _data_start >= 0x3FFF0030 and _data_end <= _bss_start"
            ),
            Self::MissingStackBoundAssert => {
                write!(f, "linker script is missing bootloader stack bound asserts")
            }
            Self::MissingCommentSection => write!(f, "linker script is missing .comment mapping"),
            Self::WriteLinkerScript { path, detail } => {
                write!(
                    f,
                    "failed to write linker script to '{}': {detail}",
                    path.display()
                )
            }
        }
    }
}

impl Error for BuildError {}

fn ensure(condition: bool, error: BuildError) -> Result<(), BuildError> {
    if condition {
        Ok(())
    } else {
        Err(error)
    }
}

fn resolve_target_action(
    target_arch: &str,
    target_triple: Option<&str>,
) -> Result<TargetAction, BuildError> {
    if target_arch != "xtensa" {
        return Ok(TargetAction::SkipHost);
    }

    let Some(triple) = target_triple else {
        return Err(BuildError::MissingTarget);
    };

    if triple == SUPPORTED_XTENSA_TARGET {
        Ok(TargetAction::EmitEsp32LinkerScript)
    } else {
        Err(BuildError::UnsupportedXtensaTarget(triple.to_owned()))
    }
}

fn validate_out_dir(out_dir_raw: &str) -> Result<PathBuf, BuildError> {
    ensure(!out_dir_raw.is_empty(), BuildError::InvalidOutDir)?;
    ensure(
        !out_dir_raw.contains('\n') && !out_dir_raw.contains('\r') && !out_dir_raw.contains('\0'),
        BuildError::InvalidOutDir,
    )?;
    Ok(PathBuf::from(out_dir_raw))
}

fn format_link_search_directive(out_dir: &Path) -> Result<String, BuildError> {
    let out_dir_str = out_dir.to_str().ok_or(BuildError::InvalidOutDir)?;
    let _ = validate_out_dir(out_dir_str)?;
    Ok(format!(
        "cargo:rustc-link-search={LINK_SEARCH_KIND}={out_dir_str}"
    ))
}

fn bootloader_bin_link_arg_directives() -> [String; 2] {
    [
        format!("cargo:rustc-link-arg-bin={BOOTLOADER_BIN_NAME}={NOSTARTFILES_LINK_ARG}"),
        format!("cargo:rustc-link-arg-bin={BOOTLOADER_BIN_NAME}={LINKER_SCRIPT_LINK_ARG}"),
    ]
}

fn write_linker_script(out_dir: &Path, script: &str) -> Result<PathBuf, BuildError> {
    let linkall_path = out_dir.join("linkall.x");
    fs::write(&linkall_path, script).map_err(|err| BuildError::WriteLinkerScript {
        path: linkall_path.clone(),
        detail: err.to_string(),
    })?;
    Ok(linkall_path)
}

fn validate_linker_script(script: &str) -> Result<(), BuildError> {
    ensure(
        script.contains("iram_seg (RX)  : ORIGIN = 0x40078000, LENGTH = 0x8000")
            && !script.contains("iram_seg (RWX)"),
        BuildError::WritableIramSeg,
    )?;
    ensure(
        script.contains("dram_seg (RW)  : ORIGIN = 0x3FFF0030, LENGTH = 0x5FC0")
            && !script.contains("dram_seg (RW)  : ORIGIN = 0x3FFF0000"),
        BuildError::UnboundedDramSeg,
    )?;
    ensure(
        !script.contains("LENGTH = 0x8000\n}\nENTRY")
            && !script.contains("dram_seg (RW)  : ORIGIN = 0x3FFF0030, LENGTH = 0x8000"),
        BuildError::UnboundedDramSeg,
    )?;
    let data_pos = script.find(".dram.data : ALIGN(16)");
    let bss_pos = script.find(".bss (NOLOAD) : ALIGN(8)");
    let ordered = match (data_pos, bss_pos) {
        (Some(d), Some(b)) => d < b,
        _ => false,
    };
    ensure(
        ordered && !script.contains(". = MAX(., 0x3FFF0030);"),
        BuildError::InvalidDramSectionOrder,
    )?;
    ensure(
        script.contains("ASSERT(_data_start >= 0x3FFF0030")
            && script.contains("ASSERT(_data_end <= _bss_start"),
        BuildError::MissingDramFloorAssert,
    )?;
    ensure(
        script.contains("_stack_top = 0x3FFF7FF0;")
            && script.contains("_stack_size = 0x2000;")
            && script.contains("_stack_bottom = _stack_top - _stack_size;"),
        BuildError::MissingStackBoundAssert,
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

fn run() -> Result<(), BuildError> {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=CARGO_CFG_TARGET_ARCH");
    println!("cargo:rerun-if-env-changed=TARGET");

    let target_arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let target_triple = env::var("TARGET").ok();
    match resolve_target_action(&target_arch, target_triple.as_deref())? {
        TargetAction::SkipHost => {}
        TargetAction::EmitEsp32LinkerScript => {
            let out_dir_raw = env::var("OUT_DIR").map_err(|_| BuildError::MissingOutDir)?;
            let out_dir = validate_out_dir(&out_dir_raw)?;
            validate_linker_script(LINKER_SCRIPT)?;

            let _linkall_path = write_linker_script(&out_dir, LINKER_SCRIPT)?;
            let search_directive = format_link_search_directive(&out_dir)?;
            println!("{search_directive}");
            for directive in bootloader_bin_link_arg_directives() {
                println!("{directive}");
            }
            println!("cargo:rustc-link-arg={ORPHAN_HANDLING_LINK_ARG}");
        }
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    run()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linker_script_bounds_dram_seg_to_stack_bottom() {
        assert_eq!(validate_linker_script(LINKER_SCRIPT), Ok(()));
        assert!(LINKER_SCRIPT.contains("iram_seg (RX)  : ORIGIN = 0x40078000, LENGTH = 0x8000"));
        assert!(LINKER_SCRIPT.contains("dram_seg (RW)  : ORIGIN = 0x3FFF0030, LENGTH = 0x5FC0"));
        assert!(LINKER_SCRIPT.contains("_stack_top = 0x3FFF7FF0;"));
        assert!(LINKER_SCRIPT.contains("_stack_size = 0x2000;"));
        assert!(LINKER_SCRIPT.contains("_stack_bottom = _stack_top - _stack_size;"));
        assert!(LINKER_SCRIPT.contains("ASSERT(_data_start >= 0x3FFF0030"));
        assert!(LINKER_SCRIPT.contains("ASSERT(_data_end <= _bss_start"));
        assert!(!LINKER_SCRIPT.contains(". = MAX(., 0x3FFF0030);"));
        let data_pos = LINKER_SCRIPT.find(".dram.data : ALIGN(16)");
        let bss_pos = LINKER_SCRIPT.find(".bss (NOLOAD) : ALIGN(8)");
        assert!(data_pos.is_some());
        assert!(bss_pos.is_some());
        assert!(data_pos < bss_pos);
    }

    #[test]
    fn validate_linker_script_rejects_writable_iram_seg() {
        let rwx = LINKER_SCRIPT.replace("iram_seg (RX) ", "iram_seg (RWX)");
        assert_eq!(
            validate_linker_script(&rwx),
            Err(BuildError::WritableIramSeg)
        );
    }

    #[test]
    fn validate_linker_script_rejects_unbounded_dram_seg() {
        let unbounded = LINKER_SCRIPT.replace("LENGTH = 0x5FC0", "LENGTH = 0x8000");
        assert_eq!(
            validate_linker_script(&unbounded),
            Err(BuildError::UnboundedDramSeg)
        );
        let unreserved = LINKER_SCRIPT.replace(
            "ORIGIN = 0x3FFF0030, LENGTH = 0x5FC0",
            "ORIGIN = 0x3FFF0000, LENGTH = 0x5FF0",
        );
        assert_eq!(
            validate_linker_script(&unreserved),
            Err(BuildError::UnboundedDramSeg)
        );
    }

    #[test]
    fn validate_linker_script_rejects_bss_before_data_or_top_level_max() {
        let with_top_level_max = LINKER_SCRIPT.replace(
            "  .dram.data : ALIGN(16)",
            "  . = MAX(., 0x3FFF0030);\n  .dram.data : ALIGN(16)",
        );
        assert_eq!(
            validate_linker_script(&with_top_level_max),
            Err(BuildError::InvalidDramSectionOrder)
        );

        let swapped = LINKER_SCRIPT
            .replace(".dram.data : ALIGN(16)", "__TMP_DATA__")
            .replace(".bss (NOLOAD) : ALIGN(8)", ".dram.data : ALIGN(16)")
            .replace("__TMP_DATA__", ".bss (NOLOAD) : ALIGN(8)");
        assert_eq!(
            validate_linker_script(&swapped),
            Err(BuildError::InvalidDramSectionOrder)
        );
    }

    #[test]
    fn validate_linker_script_rejects_missing_asserts() {
        let without_floor =
            LINKER_SCRIPT.replace("ASSERT(_data_start >= 0x3FFF0030", "/* removed */");
        assert_eq!(
            validate_linker_script(&without_floor),
            Err(BuildError::MissingDramFloorAssert)
        );

        let without_stack = LINKER_SCRIPT.replace(
            "ASSERT(ORIGIN(dram_seg) + LENGTH(dram_seg) <= _stack_bottom",
            "/* removed */",
        );
        assert_eq!(
            validate_linker_script(&without_stack),
            Err(BuildError::MissingStackBoundAssert)
        );

        let altered_stack = LINKER_SCRIPT.replace("_stack_size = 0x2000;", "_stack_size = 0x1000;");
        assert_eq!(
            validate_linker_script(&altered_stack),
            Err(BuildError::MissingStackBoundAssert)
        );
    }

    #[test]
    fn resolve_target_action_guards_xtensa_triples() {
        assert_eq!(
            resolve_target_action("xtensa", Some("xtensa-esp32-none-elf")),
            Ok(TargetAction::EmitEsp32LinkerScript)
        );
        assert_eq!(
            resolve_target_action("xtensa", Some("xtensa-esp32s3-none-elf")),
            Err(BuildError::UnsupportedXtensaTarget(
                "xtensa-esp32s3-none-elf".to_owned()
            ))
        );
        assert_eq!(
            resolve_target_action("xtensa", None),
            Err(BuildError::MissingTarget)
        );
        assert_eq!(
            resolve_target_action("x86_64", Some("x86_64-unknown-linux-gnu")),
            Ok(TargetAction::SkipHost)
        );
    }

    #[test]
    fn out_dir_validation_and_native_link_search_directive() {
        assert_eq!(validate_out_dir(""), Err(BuildError::InvalidOutDir));
        assert_eq!(
            validate_out_dir("/tmp/out\ncargo:rustc-link-arg=-foo"),
            Err(BuildError::InvalidOutDir)
        );
        assert_eq!(
            validate_out_dir("/tmp/out\rcargo:rustc-link-arg=-foo"),
            Err(BuildError::InvalidOutDir)
        );
        assert_eq!(
            validate_out_dir("/tmp/out\0dir"),
            Err(BuildError::InvalidOutDir)
        );

        let valid = validate_out_dir("/tmp/esp32-out");
        assert_eq!(valid, Ok(PathBuf::from("/tmp/esp32-out")));
        let directive = format_link_search_directive(Path::new("/tmp/esp32-out"));
        assert_eq!(
            directive,
            Ok("cargo:rustc-link-search=native=/tmp/esp32-out".to_owned())
        );
    }

    #[test]
    fn write_linker_script_error_includes_path_context() {
        let missing_dir = Path::new("/nonexistent/esp32-rust-bootloader-test-dir");
        let err = write_linker_script(missing_dir, LINKER_SCRIPT);
        match err {
            Err(BuildError::WriteLinkerScript { path, detail }) => {
                assert_eq!(path, missing_dir.join("linkall.x"));
                assert!(!detail.is_empty());
                let rendered = BuildError::WriteLinkerScript { path, detail }.to_string();
                assert!(rendered.contains("linkall.x"));
                assert!(rendered.contains("esp32-rust-bootloader-test-dir"));
            }
            other => panic!("expected WriteLinkerScript error, got {other:?}"),
        }
    }

    #[test]
    fn orphan_handling_flag_errors_on_unplaced_sections() {
        assert_eq!(ORPHAN_HANDLING_LINK_ARG, "-Wl,--orphan-handling=error");
        assert!(LINKER_SCRIPT.contains(".comment 0 : { KEEP(*(.comment)) }"));
        assert!(LINKER_SCRIPT.contains(".debug_info 0 :"));
        assert!(LINKER_SCRIPT.contains("/DISCARD/ :"));
    }

    #[test]
    fn bin_link_arg_directives_pass_nostartfiles_and_linkall() {
        assert_eq!(
            bootloader_bin_link_arg_directives(),
            [
                "cargo:rustc-link-arg-bin=esp32-rust-bootloader=-nostartfiles".to_owned(),
                "cargo:rustc-link-arg-bin=esp32-rust-bootloader=-Tlinkall.x".to_owned(),
            ]
        );
    }
}
