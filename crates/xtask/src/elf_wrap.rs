//! Pure-Rust ESP32 firmware image and ELF32 bootloader utilities.
//!
//! Converts a raw ESP32 `0xE9` image binary into an `EM_XTENSA` ELF32
//! executable with `PT_LOAD` program headers, Progbits section headers, and
//! entry symbol `_entry`. Also packs pure-Rust `EM_XTENSA` bootloader ELFs
//! into `0xE9` `.bin` flash images, validates their memory layout, and
//! statically verifies that machine code stores the GPIO 16 PSRAM CS pull-up
//! (`0x2B00` to `0x3FF4_904C`); see [`verify_gpio16_pullup_in_elf`] for exactly
//! what that check does and does not prove.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime};

use crate::sha256::Sha256;

/// ESP32 application image header magic byte (`0xE9`).
pub const ESP_IMAGE_HEADER_MAGIC: u8 = 0xE9;
/// Length of standard ESP32 image header in bytes.
pub const ESP_IMAGE_HEADER_LEN: usize = 24;
/// Length of standard ESP32 segment header in bytes.
pub const ESP_SEGMENT_HEADER_LEN: usize = 8;

/// ELF machine code for Tensilica Xtensa (`EM_XTENSA`).
pub const EM_XTENSA: u16 = 94;
/// ELF object file type for an executable (`ET_EXEC`).
pub const ET_EXEC: u16 = 2;
/// ELF class for 32-bit architecture (`ELFCLASS32`).
pub const ELFCLASS32: u8 = 1;
/// ELF data encoding for 2's complement little-endian (`ELFDATA2LSB`).
pub const ELFDATA2LSB: u8 = 1;
/// ELF version (`EV_CURRENT`).
pub const EV_CURRENT: u8 = 1;

/// ELF segment type for loadable program segment (`PT_LOAD`).
pub const PT_LOAD: u32 = 1;
/// Segment flag: executable (`PF_X`).
pub const PF_X: u32 = 1;
/// Segment flag: writable (`PF_W`).
pub const PF_W: u32 = 2;
/// Segment flag: readable (`PF_R`).
pub const PF_R: u32 = 4;

/// Section header type for progbits (`SHT_PROGBITS`).
pub const SHT_PROGBITS: u32 = 1;
/// Section header type for symbol table (`SHT_SYMTAB`).
pub const SHT_SYMTAB: u32 = 2;
/// Section header type for string table (`SHT_STRTAB`).
pub const SHT_STRTAB: u32 = 3;
/// Section header type for nobits (`SHT_NOBITS`).
pub const SHT_NOBITS: u32 = 8;

/// Minimum allowed ESP32 2nd-stage bootloader `.bin` size in bytes.
pub const BOOTLOADER_MIN_BYTES: usize = 2_048;
/// Maximum allowed ESP32 2nd-stage bootloader `.bin` size (`0x7000` bytes).
pub const BOOTLOADER_MAX_BYTES: usize = 28_672;

const ELF_EHDR_SIZE: usize = 52;
const ELF_PHDR_SIZE: usize = 32;
const ELF_SHDR_SIZE: usize = 40;
const ESP_FLASH_MODE_DIO: u8 = 0x02;
const ESP_FLASH_SPI_40MHZ_4MB: u8 = 0x20;
const ESP_WP_PIN_DISABLED: u8 = 0xEE;
const ESP_MAX_CHIP_REV_V3_99: u16 = 399;
const ESP_CHECKSUM_SEED: u8 = 0xEF;

/// Section flag: writable (`SHF_WRITE`).
pub const SHF_WRITE: u32 = 1;
/// Section flag: occupies memory during execution (`SHF_ALLOC`).
pub const SHF_ALLOC: u32 = 2;
/// Section flag: executable machine instructions (`SHF_EXECINSTR`).
pub const SHF_EXECINSTR: u32 = 4;

/// Special section index: absolute symbol (`SHN_ABS`).
pub const SHN_ABS: u16 = 0xFFF1;

/// Symbol binding: Global (`STB_GLOBAL`).
pub const STB_GLOBAL: u8 = 1;
/// Symbol type: Function (`STT_FUNC`).
pub const STT_FUNC: u8 = 2;

/// Segment metadata parsed from an ESP32 firmware image.
#[derive(Debug, Clone)]
struct EspSegment<'a> {
    load_addr: u32,
    data: &'a [u8],
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

/// `IO_MUX_GPIO16_REG` MMIO address (`soc/io_mux_reg.h`).
pub const IO_MUX_GPIO16_REG_ADDR: u32 = 0x3FF4_904C;
/// GPIO 16 IO_MUX pull-up configuration word (`FUN_PU | FUN_IE | DRV=2 | MCU_SEL=2`).
pub const GPIO16_PULLUP_CFG_VALUE: u32 = 0x0000_2B00;
/// Substring of the (mangled) function symbol(s) expected to perform the
/// GPIO 16 initialization (`init_gpio16_xtensa` / `init_gpio16_psram_cs`).
pub const GPIO16_INIT_SYMBOL_FRAGMENT: &str = "init_gpio16";

/// Evidence that the GPIO 16 pull-up store exists as machine code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Gpio16StoreEvidence {
    /// Symbol name of the function containing the store.
    pub function: String,
    /// Start address of that function.
    pub function_addr: u32,
    /// Address of the `S32I`/`S32I.N`/`S32RI` instruction performing the store.
    pub store_pc: u32,
    /// `true` if the function's name contains [`GPIO16_INIT_SYMBOL_FRAGMENT`];
    /// `false` if the store was found in another function (the init function
    /// was inlined by LTO and no symbol for it survived).
    pub named_symbol: bool,
}

/// Verifies, from the final ELF, that machine code stores the GPIO 16 pull-up
/// configuration `0x2B00` to `IO_MUX_GPIO16_REG` (`0x3FF4_904C`).
///
/// # What this proves
/// Within the byte range `[st_value, st_value + st_size)` of an `STT_FUNC`
/// symbol that lies entirely inside an executable (`PF_X`) `PT_LOAD` segment,
/// a linear-sweep decode of Xtensa LX6 (density option, no `LITBASE`) code
/// contains a 32-bit store (`S32I`, `S32I.N` or `S32RI`) whose effective
/// address and stored value are both compile-time constants equal to
/// `0x3FF4_904C` and `0x2B00`. Constants are tracked through `L32R` literal
/// loads (read from the loaded segment bytes), `MOVI`/`MOVI.N`, `ADDI`/
/// `ADDMI`/`ADDI.N`, `ADD`/`ADD.N`, `OR`/`MOV.N` and `SLLI`. Register knowledge
/// is discarded at every in-function branch/loop target, after unconditional
/// jumps/returns, for `a(N)..a15` after `CALLN`/`CALLXN` (all registers after
/// `CALL0`/`CALLX0`), and conservatively for every instruction not modelled
/// precisely. A static data table in `.rodata` holding these words
/// cannot satisfy the check because it is not code; `L32R` cannot reach DRAM
/// from bootloader IRAM (its range is 256 KiB backwards).
///
/// If any function symbol containing `init_gpio16` exists in an executable
/// segment, the store must be in one of those functions. Otherwise (the init
/// function was fully inlined under LTO) any function may hold it, and the
/// returned evidence reports `named_symbol == false`.
///
/// # What this does NOT prove
/// That the function is reachable or called on the boot path, that it runs
/// before PSRAM/flash access, that no later store overwrites the register,
/// that the hardware accepts the value, or that a hand-crafted function with
/// embedded data decodes the same as the CPU would execute it.
///
/// # Errors
/// Returns an error if the ELF is malformed, has no section headers or no
/// `.symtab`, a named init function cannot be decoded, or no such store is found.
pub fn verify_gpio16_pullup_in_elf(elf_bytes: &[u8]) -> Result<Gpio16StoreEvidence, String> {
    let hdr = parse_elf32_header(elf_bytes)?;
    if hdr.e_machine != EM_XTENSA {
        return Err(format!(
            "Unsupported ELF machine {} (expected EM_XTENSA={EM_XTENSA})",
            hdr.e_machine
        ));
    }
    validate_phdr_table(&hdr, elf_bytes.len())?;
    let shdrs = read_section_headers(elf_bytes, &hdr)?;
    let segments = collect_pt_load_segments(elf_bytes, &hdr)?;
    let funcs = collect_function_symbols(elf_bytes, &shdrs)?;

    let exec_funcs: Vec<(&FuncSymbol, &[u8])> = funcs
        .iter()
        .filter_map(|f| executable_bytes(&segments, f.value, f.size).map(|code| (f, code)))
        .collect();

    let wanted = |store: &ConstStore| {
        store.addr == IO_MUX_GPIO16_REG_ADDR && store.value == GPIO16_PULLUP_CFG_VALUE
    };
    let evidence = |f: &FuncSymbol, store: &ConstStore, named: bool| Gpio16StoreEvidence {
        function: f.name.clone(),
        function_addr: f.value,
        store_pc: store.pc,
        named_symbol: named,
    };

    let named: Vec<&(&FuncSymbol, &[u8])> = exec_funcs
        .iter()
        .filter(|(f, _)| f.name.contains(GPIO16_INIT_SYMBOL_FRAGMENT))
        .collect();

    if !named.is_empty() {
        for (f, code) in &named {
            let stores = find_constant_stores(code, f.value, &segments)
                .map_err(|e| format!("Cannot decode GPIO 16 init function '{}': {e}", f.name))?;
            if let Some(store) = stores.iter().find(|s| wanted(s)) {
                return Ok(evidence(f, store, true));
            }
        }
        let names: Vec<&str> = named.iter().map(|(f, _)| f.name.as_str()).collect();
        return Err(format!(
            "GPIO 16 init function(s) {names:?} contain no provable 32-bit store of \
             {GPIO16_PULLUP_CFG_VALUE:#x} to IO_MUX_GPIO16_REG {IO_MUX_GPIO16_REG_ADDR:#x}"
        ));
    }

    let mut undecodable = 0usize;
    for (f, code) in &exec_funcs {
        match find_constant_stores(code, f.value, &segments) {
            Ok(stores) => {
                if let Some(store) = stores.iter().find(|s| wanted(s)) {
                    return Ok(evidence(f, store, false));
                }
            }
            Err(_) => undecodable += 1,
        }
    }
    Err(format!(
        "No function symbol containing '{GPIO16_INIT_SYMBOL_FRAGMENT}' in an executable segment, \
         and none of {} executable function(s) ({undecodable} undecodable) contains a provable \
         32-bit store of {GPIO16_PULLUP_CFG_VALUE:#x} to IO_MUX_GPIO16_REG \
         {IO_MUX_GPIO16_REG_ADDR:#x}",
        exec_funcs.len()
    ))
}

/// A function symbol (`STT_FUNC`, non-zero size) from `.symtab`.
#[derive(Debug, Clone)]
struct FuncSymbol {
    name: String,
    value: u32,
    size: u32,
}

fn collect_function_symbols(
    elf_bytes: &[u8],
    shdrs: &[SectionHeader],
) -> Result<Vec<FuncSymbol>, String> {
    let symtab = shdrs
        .iter()
        .find(|s| s.sh_type == SHT_SYMTAB)
        .ok_or_else(|| {
            "ELF has no .symtab (stripped); GPIO 16 code verification needs function symbols"
                .to_string()
        })?;
    let strtab_hdr = shdrs
        .get(symtab.link)
        .ok_or_else(|| format!(".symtab sh_link {} is out of range", symtab.link))?;
    let syms = section_data(elf_bytes, symtab, ".symtab")?;
    let strs = section_data(elf_bytes, strtab_hdr, ".strtab")?;
    let entsize = if symtab.entsize == 0 {
        16
    } else {
        symtab.entsize
    };
    if entsize < 16 {
        return Err(format!(".symtab sh_entsize {entsize} is smaller than 16"));
    }

    let mut out = Vec::new();
    for idx in 0..syms.len() / entsize {
        let base = idx * entsize;
        let st_name = read_u32_le(syms, base)? as usize;
        let st_value = read_u32_le(syms, base + 4)?;
        let st_size = read_u32_le(syms, base + 8)?;
        let st_info = syms[base + 12];
        if st_info & 0xF != STT_FUNC || st_size == 0 {
            continue;
        }
        let name = String::from_utf8_lossy(cstr_at(strs, st_name)?).into_owned();
        out.push(FuncSymbol {
            name,
            value: st_value,
            size: st_size,
        });
    }
    Ok(out)
}

/// Returns the bytes of `[addr, addr + size)` if they lie entirely inside the
/// file-backed part of one executable (`PF_X`) `PT_LOAD` segment.
fn executable_bytes<'a>(segments: &[PtLoad<'a>], addr: u32, size: u32) -> Option<&'a [u8]> {
    segments
        .iter()
        .filter(|s| s.flags & PF_X != 0)
        .find_map(|s| segment_slice(s, addr, size))
}

fn segment_slice<'a>(seg: &PtLoad<'a>, addr: u32, size: u32) -> Option<&'a [u8]> {
    let addr_end = u64::from(addr).checked_add(u64::from(size))?;
    if addr_end > u64::from(u32::MAX) + 1 {
        return None;
    }
    let start = u64::from(addr).checked_sub(u64::from(seg.vaddr))?;
    let end = start.checked_add(u64::from(size))?;
    if end > seg.data.len() as u64 {
        return None;
    }
    seg.data
        .get(usize::try_from(start).ok()?..usize::try_from(end).ok()?)
}

fn read_loaded_u32(segments: &[PtLoad<'_>], addr: u32) -> Option<u32> {
    segments.iter().find_map(|s| {
        let b = segment_slice(s, addr, 4)?;
        Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    })
}

/// A 32-bit store whose address and value are both known constants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ConstStore {
    pc: u32,
    addr: u32,
    value: u32,
}

/// Decoded Xtensa instruction, reduced to its effect on constant tracking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum XtInsn {
    L32r {
        t: usize,
        literal_addr: u32,
    },
    Movi {
        t: usize,
        imm: u32,
    },
    AddImm {
        dst: usize,
        src: usize,
        imm: u32,
    },
    Add {
        dst: usize,
        a: usize,
        b: usize,
    },
    Or {
        dst: usize,
        a: usize,
        b: usize,
    },
    Slli {
        dst: usize,
        src: usize,
        shift: u32,
    },
    Mov {
        dst: usize,
        src: usize,
    },
    Store32 {
        base: usize,
        value: usize,
        offset: u32,
    },
    /// Writes register `.0` with an untracked value.
    Write(usize),
    /// Does not write any address register.
    NoWrite,
    /// Windowed call: registers `a0..preserved` survive (`preserved == 0`
    /// for `CALL0`/`CALLX0`, which clobbers everything).
    Call {
        preserved: usize,
    },
    Branch {
        target: u32,
    },
    Jump {
        target: u32,
    },
    Loop {
        lbeg: u32,
        lend: u32,
    },
    /// Return / indirect jump / illegal: control does not fall through.
    EndOfFlow,
    /// Not modelled precisely: forget every register.
    ClobberAll,
}

const fn sign_extend(value: u32, bits: u32) -> u32 {
    let shift = 32 - bits;
    (((value << shift) as i32) >> shift) as u32
}

/// Decodes one Xtensa LX6 instruction at `code[off..]` located at `pc`.
fn decode_xtensa(code: &[u8], off: usize, pc: u32) -> Result<(usize, XtInsn), String> {
    let b0 = *code
        .get(off)
        .ok_or_else(|| format!("decode past end at {pc:#010x}"))?;
    let op0 = u32::from(b0 & 0xF);
    if op0 >= 0xE {
        return Err(format!(
            "unsupported/reserved opcode op0={op0:#x} at {pc:#010x}"
        ));
    }
    let len = if op0 >= 8 { 2 } else { 3 };
    let bytes = code
        .get(off..off + len)
        .ok_or_else(|| format!("truncated instruction at {pc:#010x}"))?;
    let word = if len == 2 {
        u32::from(bytes[0]) | (u32::from(bytes[1]) << 8)
    } else {
        u32::from(bytes[0]) | (u32::from(bytes[1]) << 8) | (u32::from(bytes[2]) << 16)
    };
    let t = ((word >> 4) & 0xF) as usize;
    let s = ((word >> 8) & 0xF) as usize;
    let r = ((word >> 12) & 0xF) as usize;
    let op1 = (word >> 16) & 0xF;
    let op2 = (word >> 20) & 0xF;
    let imm8 = word >> 16;
    let rel8 = pc.wrapping_add(4).wrapping_add(sign_extend(imm8, 8));

    let insn = match op0 {
        0 => decode_qrst(word, t, s, r, op1, op2),
        1 => {
            let imm16 = word >> 8;
            let base = pc.wrapping_add(3) & !3;
            let offset = 0xFFFC_0000 | (imm16 << 2);
            XtInsn::L32r {
                t,
                literal_addr: base.wrapping_add(offset),
            }
        }
        2 => match r {
            0 | 1 | 2 | 9 | 0xB | 0xE => XtInsn::Write(t),
            4 | 5 => XtInsn::NoWrite,
            6 | 0xF => XtInsn::Store32 {
                base: s,
                value: t,
                offset: imm8 << 2,
            },
            0xA => XtInsn::Movi {
                t,
                imm: sign_extend(((s as u32) << 8) | imm8, 12),
            },
            0xC => XtInsn::AddImm {
                dst: t,
                src: s,
                imm: sign_extend(imm8, 8),
            },
            0xD => XtInsn::AddImm {
                dst: t,
                src: s,
                imm: sign_extend(imm8, 8) << 8,
            },
            _ => XtInsn::ClobberAll,
        },
        5 => {
            let n = ((word >> 4) & 3) as usize;
            XtInsn::Call { preserved: n * 4 }
        }
        6 => decode_si(word, pc, r, rel8),
        7 => XtInsn::Branch { target: rel8 },
        8 => XtInsn::Write(t),
        9 => XtInsn::Store32 {
            base: s,
            value: t,
            offset: (r as u32) << 2,
        },
        0xA => XtInsn::Add { dst: r, a: s, b: t },
        0xB => XtInsn::AddImm {
            dst: r,
            src: s,
            imm: if t == 0 { u32::MAX } else { t as u32 },
        },
        0xC => {
            if word & 0x80 == 0 {
                let raw = ((((word >> 4) & 7) << 4) | ((word >> 12) & 0xF)) as i32;
                let imm = if raw >= 96 { raw - 128 } else { raw };
                XtInsn::Movi {
                    t: s,
                    imm: imm as u32,
                }
            } else {
                let imm6 = (((word >> 4) & 3) << 4) | ((word >> 12) & 0xF);
                XtInsn::Branch {
                    target: pc.wrapping_add(4).wrapping_add(imm6),
                }
            }
        }
        0xD => match (r, t) {
            (0, _) => XtInsn::Mov { dst: t, src: s },
            (0xF, 0 | 1 | 6) => XtInsn::EndOfFlow,
            (0xF, 2 | 3) => XtInsn::NoWrite,
            _ => XtInsn::ClobberAll,
        },
        // op0 3 (LSCI) and 4 (MAC16) may update address registers
        // (post-increment forms); not modelled.
        _ => XtInsn::ClobberAll,
    };
    Ok((len, insn))
}

fn decode_qrst(word: u32, t: usize, s: usize, r: usize, op1: u32, op2: u32) -> XtInsn {
    match op1 {
        0 => match op2 {
            0 => match r {
                0 => {
                    let m = (word >> 6) & 3;
                    let n = ((word >> 4) & 3) as usize;
                    match m {
                        2 => XtInsn::EndOfFlow,
                        3 => XtInsn::Call { preserved: n * 4 },
                        _ => XtInsn::ClobberAll,
                    }
                }
                2 => XtInsn::NoWrite,
                _ => XtInsn::ClobberAll,
            },
            2 => XtInsn::Or { dst: r, a: s, b: t },
            8 => XtInsn::Add { dst: r, a: s, b: t },
            1 | 3 | 6 | 9..=15 => XtInsn::Write(r),
            _ => XtInsn::ClobberAll,
        },
        1 => match op2 {
            0 | 1 => XtInsn::Slli {
                dst: r,
                src: s,
                shift: 32 - (((op2 & 1) << 4) | t as u32),
            },
            2 | 3 | 4 | 8..=13 => XtInsn::Write(r),
            _ => XtInsn::ClobberAll,
        },
        2 | 4 | 5 => XtInsn::Write(r),
        _ => XtInsn::ClobberAll,
    }
}

fn decode_si(word: u32, pc: u32, r: usize, rel8: u32) -> XtInsn {
    let n = (word >> 4) & 3;
    let m = (word >> 6) & 3;
    match n {
        0 => XtInsn::Jump {
            target: pc.wrapping_add(4).wrapping_add(sign_extend(word >> 6, 18)),
        },
        1 => XtInsn::Branch {
            target: pc.wrapping_add(4).wrapping_add(sign_extend(word >> 12, 12)),
        },
        2 => XtInsn::Branch { target: rel8 },
        _ => match m {
            1 => match r {
                0 | 1 => XtInsn::Branch { target: rel8 },
                8..=10 => XtInsn::Loop {
                    lbeg: pc.wrapping_add(3),
                    lend: pc.wrapping_add(4).wrapping_add(word >> 16),
                },
                _ => XtInsn::ClobberAll,
            },
            2 | 3 => XtInsn::Branch { target: rel8 },
            // ENTRY rotates the register window and adjusts the stack.
            _ => XtInsn::ClobberAll,
        },
    }
}

/// Linear-sweep decodes `code` (located at `base_pc`) and returns every
/// 32-bit store whose address and value are provably constant.
fn find_constant_stores(
    code: &[u8],
    base_pc: u32,
    segments: &[PtLoad<'_>],
) -> Result<Vec<ConstStore>, String> {
    let end_pc = u64::from(base_pc) + code.len() as u64;
    let mut insns = Vec::new();
    let mut off = 0usize;
    while off < code.len() {
        let pc = base_pc.wrapping_add(off as u32);
        let (len, insn) = decode_xtensa(code, off, pc)?;
        insns.push((pc, insn));
        off += len;
    }

    let boundaries: BTreeSet<u32> = insns.iter().map(|&(pc, _)| pc).collect();
    let mut targets = BTreeSet::new();
    let in_func = |a: u32| u64::from(a) >= u64::from(base_pc) && u64::from(a) < end_pc;
    for &(pc, insn) in &insns {
        let tgts: Vec<u32> = match insn {
            XtInsn::Branch { target } | XtInsn::Jump { target } => vec![target],
            XtInsn::Loop { lbeg, lend } => vec![lbeg, lend],
            _ => Vec::new(),
        };
        for tgt in tgts {
            if in_func(tgt) {
                if !boundaries.contains(&tgt) {
                    return Err(format!(
                        "branch at {pc:#010x} targets {tgt:#010x}, which is not an \
                         instruction boundary of the linear decode"
                    ));
                }
                targets.insert(tgt);
            }
        }
    }

    let mut regs: [Option<u32>; 16] = [None; 16];
    let mut stores = Vec::new();
    for &(pc, insn) in &insns {
        if targets.contains(&pc) {
            regs = [None; 16];
        }
        match insn {
            XtInsn::L32r { t, literal_addr } => regs[t] = read_loaded_u32(segments, literal_addr),
            XtInsn::Movi { t, imm } => regs[t] = Some(imm),
            XtInsn::AddImm { dst, src, imm } => regs[dst] = regs[src].map(|v| v.wrapping_add(imm)),
            XtInsn::Add { dst, a, b } => {
                regs[dst] = regs[a].zip(regs[b]).map(|(x, y)| x.wrapping_add(y));
            }
            XtInsn::Or { dst, a, b } => regs[dst] = regs[a].zip(regs[b]).map(|(x, y)| x | y),
            XtInsn::Slli { dst, src, shift } => {
                regs[dst] = regs[src].map(|v| v.checked_shl(shift).unwrap_or(0));
            }
            XtInsn::Mov { dst, src } => regs[dst] = regs[src],
            XtInsn::Store32 {
                base,
                value,
                offset,
            } => {
                if let (Some(b), Some(v)) = (regs[base], regs[value]) {
                    stores.push(ConstStore {
                        pc,
                        addr: b.wrapping_add(offset),
                        value: v,
                    });
                }
            }
            XtInsn::Write(reg) => regs[reg] = None,
            XtInsn::NoWrite | XtInsn::Branch { .. } | XtInsn::Loop { .. } => {}
            XtInsn::Call { preserved } => {
                for reg in regs.iter_mut().skip(preserved) {
                    *reg = None;
                }
            }
            XtInsn::Jump { .. } | XtInsn::EndOfFlow | XtInsn::ClobberAll => regs = [None; 16],
        }
    }
    Ok(stores)
}

/// Wraps a raw ESP32 `0xE9` image into a valid little-endian `EM_XTENSA` ELF32.
///
/// # Errors
/// Returns an error message if:
/// - The image length is less than 24 bytes.
/// - The magic byte is not `0xE9`.
/// - The segment count is not within `1..=16`.
/// - Segment headers or data exceed image boundaries.
/// - The segment XOR checksum does not match.
/// - The appended SHA-256 hash does not match (if enabled).
pub fn wrap_esp_image_to_elf(image: &[u8], entry_override: Option<u32>) -> Result<Vec<u8>, String> {
    if image.len() < ESP_IMAGE_HEADER_LEN {
        return Err(format!(
            "Image length {} is too short (minimum {} bytes)",
            image.len(),
            ESP_IMAGE_HEADER_LEN
        ));
    }

    let magic = image[0];
    if magic != ESP_IMAGE_HEADER_MAGIC {
        return Err(format!(
            "Invalid image magic {magic:#04x} (expected {ESP_IMAGE_HEADER_MAGIC:#04x})"
        ));
    }

    let segment_count = image[1];
    if !(1..=16).contains(&segment_count) {
        return Err(format!(
            "Invalid segment count {segment_count} (must be 1..=16)"
        ));
    }

    let header_entry = u32::from_le_bytes([image[4], image[5], image[6], image[7]]);
    let entry_addr = entry_override.unwrap_or(header_entry);
    let hash_appended = (image[23] & 1) != 0;

    let mut segments = Vec::with_capacity(segment_count as usize);
    let mut offset = ESP_IMAGE_HEADER_LEN;
    let mut xor_chk = ESP_CHECKSUM_SEED;

    for seg_idx in 0..segment_count {
        if offset
            .checked_add(ESP_SEGMENT_HEADER_LEN)
            .is_none_or(|end| end > image.len())
        {
            return Err(format!(
                "Truncated segment {seg_idx} header at offset {offset}"
            ));
        }
        let load_addr = u32::from_le_bytes([
            image[offset],
            image[offset + 1],
            image[offset + 2],
            image[offset + 3],
        ]);
        let data_len = u32::from_le_bytes([
            image[offset + 4],
            image[offset + 5],
            image[offset + 6],
            image[offset + 7],
        ]) as usize;

        offset += ESP_SEGMENT_HEADER_LEN;
        let seg_data = offset
            .checked_add(data_len)
            .and_then(|end| image.get(offset..end))
            .ok_or_else(|| {
                format!("Truncated segment {seg_idx} payload (len {data_len}) at offset {offset}")
            })?;
        for &b in seg_data {
            xor_chk ^= b;
        }

        segments.push(EspSegment {
            load_addr,
            data: seg_data,
        });

        offset += data_len;
    }

    let pad_len = 16 - (offset % 16);
    let chk_offset = offset + pad_len - 1;

    if chk_offset >= image.len() {
        return Err(format!(
            "Image truncated before checksum byte at offset {chk_offset}"
        ));
    }

    let actual_chk = image[chk_offset];
    if actual_chk != xor_chk {
        return Err(format!(
            "Checksum mismatch: computed {xor_chk:#04x}, image has {actual_chk:#04x}"
        ));
    }

    if hash_appended {
        let hash_start = chk_offset + 1;
        if hash_start + 32 > image.len() {
            return Err(format!(
                "Image truncated before 32-byte SHA-256 digest at offset {hash_start}"
            ));
        }
        let expected_hash = &image[hash_start..hash_start + 32];
        let computed_hash = Sha256::digest(&image[..=chk_offset]);
        if computed_hash != expected_hash {
            return Err("Appended SHA-256 digest mismatch".to_string());
        }
    }

    let phnum = segments.len();
    let ehdr_size = ELF_EHDR_SIZE;
    let phdr_size = ELF_PHDR_SIZE;
    let shdr_size = ELF_SHDR_SIZE;
    let sym_size = 16usize;

    let mut current_offset = ehdr_size + phnum * phdr_size;
    let mut seg_offsets = Vec::with_capacity(phnum);
    for seg in &segments {
        current_offset = (current_offset + 3) & !3;
        seg_offsets.push(current_offset);
        current_offset += seg.data.len();
    }

    let mut strtab = Vec::new();
    strtab.push(0u8);
    let entry_name_off = strtab.len() as u32;
    strtab.extend_from_slice(b"_entry\0");

    let mut entry_shndx = SHN_ABS;
    for (i, seg) in segments.iter().enumerate() {
        let start = seg.load_addr;
        let end = start.saturating_add(seg.data.len() as u32);
        if (start..end).contains(&entry_addr) {
            entry_shndx = (i + 1) as u16;
            break;
        }
    }

    let mut symtab_bytes = Vec::new();
    symtab_bytes.extend_from_slice(&[0u8; 16]);
    symtab_bytes.extend_from_slice(&entry_name_off.to_le_bytes());
    symtab_bytes.extend_from_slice(&entry_addr.to_le_bytes());
    symtab_bytes.extend_from_slice(&0u32.to_le_bytes());
    let entry_info = (STB_GLOBAL << 4) | (STT_FUNC & 0xF);
    symtab_bytes.push(entry_info);
    symtab_bytes.push(0);
    symtab_bytes.extend_from_slice(&entry_shndx.to_le_bytes());

    let mut shstrtab = Vec::new();
    shstrtab.push(0u8);

    let mut seg_sh_names = Vec::with_capacity(phnum);
    let mut dram_count = 0;
    let mut iram_count = 0;

    for (i, seg) in segments.iter().enumerate() {
        let name_off = shstrtab.len() as u32;
        let sec_name = if (0x3FF8_0000..0x4000_0000).contains(&seg.load_addr) {
            let n = format!(".dram{dram_count}");
            dram_count += 1;
            n
        } else if (0x4000_0000..0x400C_0000).contains(&seg.load_addr) {
            let n = format!(".iram{iram_count}");
            iram_count += 1;
            n
        } else {
            format!(".seg{i}")
        };
        shstrtab.extend_from_slice(sec_name.as_bytes());
        shstrtab.push(0u8);
        seg_sh_names.push(name_off);
    }

    let symtab_name_off = shstrtab.len() as u32;
    shstrtab.extend_from_slice(b".symtab\0");

    let strtab_name_off = shstrtab.len() as u32;
    shstrtab.extend_from_slice(b".strtab\0");

    let shstrtab_name_off = shstrtab.len() as u32;
    shstrtab.extend_from_slice(b".shstrtab\0");

    let strtab_sec_idx = (phnum + 2) as u32;
    let shstrtab_sec_idx = (phnum + 3) as u16;
    let total_sections = phnum + 4;

    current_offset = (current_offset + 3) & !3;
    let symtab_offset = current_offset;
    current_offset += symtab_bytes.len();

    current_offset = (current_offset + 3) & !3;
    let strtab_offset = current_offset;
    current_offset += strtab.len();

    current_offset = (current_offset + 3) & !3;
    let shstrtab_offset = current_offset;
    current_offset += shstrtab.len();

    current_offset = (current_offset + 3) & !3;
    let shoff = current_offset;

    let mut elf = Vec::with_capacity(shoff + total_sections * shdr_size);

    elf.extend_from_slice(&[0x7F, b'E', b'L', b'F']);
    elf.push(ELFCLASS32);
    elf.push(ELFDATA2LSB);
    elf.push(EV_CURRENT);
    elf.push(0);
    elf.extend_from_slice(&[0u8; 8]);

    elf.extend_from_slice(&ET_EXEC.to_le_bytes());
    elf.extend_from_slice(&EM_XTENSA.to_le_bytes());
    elf.extend_from_slice(&1u32.to_le_bytes());
    elf.extend_from_slice(&entry_addr.to_le_bytes());
    elf.extend_from_slice(&(ehdr_size as u32).to_le_bytes());
    elf.extend_from_slice(&(shoff as u32).to_le_bytes());
    elf.extend_from_slice(&0x300u32.to_le_bytes());
    elf.extend_from_slice(&(ehdr_size as u16).to_le_bytes());
    elf.extend_from_slice(&(phdr_size as u16).to_le_bytes());
    elf.extend_from_slice(&(phnum as u16).to_le_bytes());
    elf.extend_from_slice(&(shdr_size as u16).to_le_bytes());
    elf.extend_from_slice(&(total_sections as u16).to_le_bytes());
    elf.extend_from_slice(&shstrtab_sec_idx.to_le_bytes());

    for (i, seg) in segments.iter().enumerate() {
        let seg_flags = if (0x4000_0000..0x400C_0000).contains(&seg.load_addr) {
            PF_R | PF_X
        } else if (0x3FF8_0000..0x4000_0000).contains(&seg.load_addr) {
            PF_R | PF_W
        } else {
            PF_R
        };

        elf.extend_from_slice(&PT_LOAD.to_le_bytes());
        elf.extend_from_slice(&(seg_offsets[i] as u32).to_le_bytes());
        elf.extend_from_slice(&seg.load_addr.to_le_bytes());
        elf.extend_from_slice(&seg.load_addr.to_le_bytes());
        elf.extend_from_slice(&(seg.data.len() as u32).to_le_bytes());
        elf.extend_from_slice(&(seg.data.len() as u32).to_le_bytes());
        elf.extend_from_slice(&seg_flags.to_le_bytes());
        elf.extend_from_slice(&4u32.to_le_bytes());
    }

    for (i, seg) in segments.iter().enumerate() {
        let target_off = seg_offsets[i];
        while elf.len() < target_off {
            elf.push(0);
        }
        elf.extend_from_slice(seg.data);
    }

    while elf.len() < symtab_offset {
        elf.push(0);
    }
    elf.extend_from_slice(&symtab_bytes);

    while elf.len() < strtab_offset {
        elf.push(0);
    }
    elf.extend_from_slice(&strtab);

    while elf.len() < shstrtab_offset {
        elf.push(0);
    }
    elf.extend_from_slice(&shstrtab);

    while elf.len() < shoff {
        elf.push(0);
    }

    elf.extend_from_slice(&[0u8; 40]);

    for (i, seg) in segments.iter().enumerate() {
        let sec_flags = if (0x4000_0000..0x400C_0000).contains(&seg.load_addr) {
            SHF_ALLOC | SHF_EXECINSTR
        } else if (0x3FF8_0000..0x4000_0000).contains(&seg.load_addr) {
            SHF_ALLOC | SHF_WRITE
        } else {
            SHF_ALLOC
        };

        elf.extend_from_slice(&seg_sh_names[i].to_le_bytes());
        elf.extend_from_slice(&SHT_PROGBITS.to_le_bytes());
        elf.extend_from_slice(&sec_flags.to_le_bytes());
        elf.extend_from_slice(&seg.load_addr.to_le_bytes());
        elf.extend_from_slice(&(seg_offsets[i] as u32).to_le_bytes());
        elf.extend_from_slice(&(seg.data.len() as u32).to_le_bytes());
        elf.extend_from_slice(&0u32.to_le_bytes());
        elf.extend_from_slice(&0u32.to_le_bytes());
        elf.extend_from_slice(&4u32.to_le_bytes());
        elf.extend_from_slice(&0u32.to_le_bytes());
    }

    elf.extend_from_slice(&symtab_name_off.to_le_bytes());
    elf.extend_from_slice(&SHT_SYMTAB.to_le_bytes());
    elf.extend_from_slice(&0u32.to_le_bytes());
    elf.extend_from_slice(&0u32.to_le_bytes());
    elf.extend_from_slice(&(symtab_offset as u32).to_le_bytes());
    elf.extend_from_slice(&(symtab_bytes.len() as u32).to_le_bytes());
    elf.extend_from_slice(&strtab_sec_idx.to_le_bytes());
    elf.extend_from_slice(&1u32.to_le_bytes());
    elf.extend_from_slice(&4u32.to_le_bytes());
    elf.extend_from_slice(&(sym_size as u32).to_le_bytes());

    elf.extend_from_slice(&strtab_name_off.to_le_bytes());
    elf.extend_from_slice(&SHT_STRTAB.to_le_bytes());
    elf.extend_from_slice(&0u32.to_le_bytes());
    elf.extend_from_slice(&0u32.to_le_bytes());
    elf.extend_from_slice(&(strtab_offset as u32).to_le_bytes());
    elf.extend_from_slice(&(strtab.len() as u32).to_le_bytes());
    elf.extend_from_slice(&0u32.to_le_bytes());
    elf.extend_from_slice(&0u32.to_le_bytes());
    elf.extend_from_slice(&1u32.to_le_bytes());
    elf.extend_from_slice(&0u32.to_le_bytes());

    elf.extend_from_slice(&shstrtab_name_off.to_le_bytes());
    elf.extend_from_slice(&SHT_STRTAB.to_le_bytes());
    elf.extend_from_slice(&0u32.to_le_bytes());
    elf.extend_from_slice(&0u32.to_le_bytes());
    elf.extend_from_slice(&(shstrtab_offset as u32).to_le_bytes());
    elf.extend_from_slice(&(shstrtab.len() as u32).to_le_bytes());
    elf.extend_from_slice(&0u32.to_le_bytes());
    elf.extend_from_slice(&0u32.to_le_bytes());
    elf.extend_from_slice(&1u32.to_le_bytes());
    elf.extend_from_slice(&0u32.to_le_bytes());

    Ok(elf)
}

/// Runs the `wrap-esp-image-elf` CLI subcommand.
///
/// # Errors
/// Returns an error message if parsing fails, input file cannot be read,
/// ELF conversion fails, or output file cannot be written.
pub fn run(args: &[String]) -> Result<(), String> {
    let mut input_path: Option<String> = None;
    let mut output_path: Option<String> = None;
    let mut entry_override: Option<u32> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--input" | "-i" => {
                i += 1;
                if i < args.len() {
                    input_path = Some(args[i].clone());
                } else {
                    return Err("Missing argument for --input".to_string());
                }
            }
            "--output" | "-o" => {
                i += 1;
                if i < args.len() {
                    output_path = Some(args[i].clone());
                } else {
                    return Err("Missing argument for --output".to_string());
                }
            }
            "--entry" | "-e" => {
                i += 1;
                if i < args.len() {
                    let hex_str = args[i].trim();
                    let clean = hex_str
                        .strip_prefix("0x")
                        .or_else(|| hex_str.strip_prefix("0X"))
                        .unwrap_or(hex_str);
                    let val = u32::from_str_radix(clean, 16)
                        .map_err(|e| format!("Invalid hex entry address '{hex_str}': {e}"))?;
                    entry_override = Some(val);
                } else {
                    return Err("Missing argument for --entry".to_string());
                }
            }
            "--help" | "-h" => {
                println!(
                    "Usage: cargo xtask wrap-esp-image-elf \
                     --input <BIN> --output <ELF> [--entry <HEX>]"
                );
                return Ok(());
            }
            other => {
                return Err(format!("Unknown option '{other}' for wrap-esp-image-elf"));
            }
        }
        i += 1;
    }

    let input = input_path.ok_or_else(|| "Missing required --input <BIN> argument".to_string())?;
    let output =
        output_path.ok_or_else(|| "Missing required --output <ELF> argument".to_string())?;

    let image_bytes =
        fs::read(&input).map_err(|e| format!("Failed to read input image '{input}': {e}"))?;

    let elf_bytes = wrap_esp_image_to_elf(&image_bytes, entry_override)?;

    fs::write(&output, &elf_bytes)
        .map_err(|e| format!("Failed to write output ELF '{output}': {e}"))?;

    println!(
        "Successfully wrapped '{}' into '{}' ({} bytes, entry {:#010x})",
        input,
        output,
        elf_bytes.len(),
        entry_override.unwrap_or_else(|| {
            if image_bytes.len() >= 8 {
                u32::from_le_bytes([
                    image_bytes[4],
                    image_bytes[5],
                    image_bytes[6],
                    image_bytes[7],
                ])
            } else {
                0
            }
        })
    );

    Ok(())
}

/// Parsed fields from an ELF32 little-endian file header.
struct Elf32Header {
    e_machine: u16,
    e_entry: u32,
    e_phoff: usize,
    e_shoff: usize,
    e_phentsize: usize,
    e_phnum: usize,
    e_shentsize: usize,
    e_shnum: usize,
    e_shstrndx: usize,
}

fn read_u16_le(bytes: &[u8], off: usize) -> Result<u16, String> {
    let slice = bytes
        .get(off..off + 2)
        .ok_or_else(|| format!("Unexpected EOF reading u16 at offset {off}"))?;
    let arr: [u8; 2] = slice
        .try_into()
        .map_err(|_| format!("Failed to decode u16 at offset {off}"))?;
    Ok(u16::from_le_bytes(arr))
}

fn read_u32_le(bytes: &[u8], off: usize) -> Result<u32, String> {
    let slice = bytes
        .get(off..off + 4)
        .ok_or_else(|| format!("Unexpected EOF reading u32 at offset {off}"))?;
    let arr: [u8; 4] = slice
        .try_into()
        .map_err(|_| format!("Failed to decode u32 at offset {off}"))?;
    Ok(u32::from_le_bytes(arr))
}

fn parse_elf32_header(elf_bytes: &[u8]) -> Result<Elf32Header, String> {
    if elf_bytes.len() < ELF_EHDR_SIZE {
        return Err(format!(
            "ELF length {} is shorter than 52-byte ELF32 header",
            elf_bytes.len()
        ));
    }
    if &elf_bytes[0..4] != b"\x7fELF" {
        return Err("Invalid ELF magic (expected \\x7fELF)".to_string());
    }
    if elf_bytes[4] != ELFCLASS32 {
        return Err(format!(
            "Unsupported ELF class {} (expected ELFCLASS32={ELFCLASS32})",
            elf_bytes[4]
        ));
    }
    if elf_bytes[5] != ELFDATA2LSB {
        return Err(format!(
            "Unsupported ELF endianness {} (expected ELFDATA2LSB={ELFDATA2LSB})",
            elf_bytes[5]
        ));
    }

    Ok(Elf32Header {
        e_machine: read_u16_le(elf_bytes, 18)?,
        e_entry: read_u32_le(elf_bytes, 24)?,
        e_phoff: read_u32_le(elf_bytes, 28)? as usize,
        e_shoff: read_u32_le(elf_bytes, 32)? as usize,
        e_phentsize: read_u16_le(elf_bytes, 42)? as usize,
        e_phnum: read_u16_le(elf_bytes, 44)? as usize,
        e_shentsize: read_u16_le(elf_bytes, 46)? as usize,
        e_shnum: read_u16_le(elf_bytes, 48)? as usize,
        e_shstrndx: read_u16_le(elf_bytes, 50)? as usize,
    })
}

fn validate_phdr_table(hdr: &Elf32Header, file_len: usize) -> Result<(), String> {
    if hdr.e_phnum == 0 {
        return Err("ELF contains no program headers (e_phnum == 0)".to_string());
    }
    if hdr.e_phentsize < ELF_PHDR_SIZE {
        return Err(format!(
            "Invalid e_phentsize {} (expected >= {ELF_PHDR_SIZE})",
            hdr.e_phentsize
        ));
    }
    let table_bytes = hdr
        .e_phnum
        .checked_mul(hdr.e_phentsize)
        .ok_or_else(|| "Program header table size overflow".to_string())?;
    let table_end = hdr
        .e_phoff
        .checked_add(table_bytes)
        .ok_or_else(|| "Program header table offset overflow".to_string())?;
    if table_end > file_len {
        return Err(format!(
            "Program header table [{}..{table_end}] exceeds ELF length {file_len}",
            hdr.e_phoff
        ));
    }
    Ok(())
}

fn validate_shdr_table(hdr: &Elf32Header, file_len: usize) -> Result<(), String> {
    if hdr.e_shnum == 0 {
        if hdr.e_shoff > file_len {
            return Err(format!(
                "e_shoff {} exceeds ELF length {file_len}",
                hdr.e_shoff
            ));
        }
        return Ok(());
    }
    if hdr.e_shentsize < ELF_SHDR_SIZE {
        return Err(format!(
            "Invalid e_shentsize {} (expected >= {ELF_SHDR_SIZE})",
            hdr.e_shentsize
        ));
    }
    let table_bytes = hdr
        .e_shnum
        .checked_mul(hdr.e_shentsize)
        .ok_or_else(|| "Section header table size overflow".to_string())?;
    let table_end = hdr
        .e_shoff
        .checked_add(table_bytes)
        .ok_or_else(|| "Section header table offset overflow".to_string())?;
    if table_end > file_len {
        return Err(format!(
            "Section header table [{}..{table_end}] exceeds ELF length {file_len}",
            hdr.e_shoff
        ));
    }
    Ok(())
}

/// A file-backed `PT_LOAD` segment of an ELF32 executable.
#[derive(Debug, Clone, Copy)]
struct PtLoad<'a> {
    index: usize,
    vaddr: u32,
    memsz: u32,
    flags: u32,
    data: &'a [u8],
}

fn collect_pt_load_segments<'a>(
    elf_bytes: &'a [u8],
    hdr: &Elf32Header,
) -> Result<Vec<PtLoad<'a>>, String> {
    let mut segments = Vec::new();
    for idx in 0..hdr.e_phnum {
        let ph = hdr.e_phoff + idx * hdr.e_phentsize;
        let p_type = read_u32_le(elf_bytes, ph)?;
        let p_offset = read_u32_le(elf_bytes, ph + 4)? as usize;
        let p_vaddr = read_u32_le(elf_bytes, ph + 8)?;
        let p_filesz = read_u32_le(elf_bytes, ph + 16)? as usize;
        let p_memsz = read_u32_le(elf_bytes, ph + 20)?;
        let p_flags = read_u32_le(elf_bytes, ph + 24)?;

        if p_type != PT_LOAD {
            continue;
        }
        if p_filesz > p_memsz as usize {
            return Err(format!(
                "PT_LOAD[{idx}] corrupt: p_filesz ({p_filesz}) > p_memsz ({p_memsz})"
            ));
        }
        if p_filesz == 0 {
            continue;
        }
        let seg_end = p_offset
            .checked_add(p_filesz)
            .ok_or_else(|| format!("PT_LOAD[{idx}] offset+filesz overflow"))?;
        let data = elf_bytes.get(p_offset..seg_end).ok_or_else(|| {
            format!(
                "PT_LOAD[{idx}] slice [{p_offset}..{seg_end}] exceeds ELF len {}",
                elf_bytes.len()
            )
        })?;
        segments.push(PtLoad {
            index: idx,
            vaddr: p_vaddr,
            memsz: p_memsz,
            flags: p_flags,
            data,
        });
    }
    Ok(segments)
}

/// ESP32 2nd-stage bootloader IRAM window (`iram_seg` in the crate's `build.rs`).
pub const BOOTLOADER_IRAM: std::ops::Range<u32> = 0x4007_8000..0x4008_0000;
/// ESP32 2nd-stage bootloader DRAM window (`dram_seg` in the crate's `build.rs`).
pub const BOOTLOADER_DRAM: std::ops::Range<u32> = 0x3FFF_0000..0x3FFF_8000;

const fn padded_len(len: usize) -> usize {
    (len + 3) & !3
}

/// Validates that every packed segment can be written by the ROM loader into
/// the bootloader's own IRAM/DRAM windows without clobbering anything else.
///
/// Each segment's span is `max(filesz rounded up to 4, memsz)`: the ROM writes
/// the padded payload, and the program owns `memsz` bytes at run time.
fn validate_bootloader_layout(e_entry: u32, segments: &[PtLoad<'_>]) -> Result<(), String> {
    let mut spans: Vec<(u64, u64, usize)> = Vec::with_capacity(segments.len());
    for seg in segments {
        let idx = seg.index;
        if seg.vaddr % 4 != 0 {
            return Err(format!(
                "PT_LOAD[{idx}] load address {:#010x} is not 4-byte aligned",
                seg.vaddr
            ));
        }
        let span = (padded_len(seg.data.len()) as u64).max(u64::from(seg.memsz));
        let start = u64::from(seg.vaddr);
        let end = start + span;
        let inside =
            |r: &std::ops::Range<u32>| start >= u64::from(r.start) && end <= u64::from(r.end);
        if !inside(&BOOTLOADER_IRAM) && !inside(&BOOTLOADER_DRAM) {
            return Err(format!(
                "PT_LOAD[{idx}] [{start:#010x}..{end:#010x}) lies outside bootloader IRAM \
                 [{:#010x}..{:#010x}) and DRAM [{:#010x}..{:#010x})",
                BOOTLOADER_IRAM.start,
                BOOTLOADER_IRAM.end,
                BOOTLOADER_DRAM.start,
                BOOTLOADER_DRAM.end
            ));
        }
        spans.push((start, end, idx));
    }

    spans.sort_unstable();
    for pair in spans.windows(2) {
        let (a_start, a_end, a_idx) = pair[0];
        let (b_start, b_end, b_idx) = pair[1];
        if a_end > b_start {
            return Err(format!(
                "PT_LOAD[{a_idx}] [{a_start:#010x}..{a_end:#010x}) and PT_LOAD[{b_idx}] \
                 [{b_start:#010x}..{b_end:#010x}) overlap (including 4-byte padding)"
            ));
        }
    }

    let entry_ok = segments.iter().any(|s| {
        s.flags & PF_X != 0
            && BOOTLOADER_IRAM.contains(&e_entry)
            && u64::from(e_entry) >= u64::from(s.vaddr)
            && u64::from(e_entry) < u64::from(s.vaddr) + s.data.len() as u64
    });
    if !entry_ok {
        return Err(format!(
            "ELF entry point {e_entry:#010x} is not inside an executable (PF_X) segment in \
             bootloader IRAM"
        ));
    }
    Ok(())
}

fn emit_esp_bootloader_image(e_entry: u32, segments: &[PtLoad<'_>]) -> Result<Vec<u8>, String> {
    if segments.is_empty() || segments.len() > 16 {
        return Err(format!(
            "Invalid PT_LOAD segment count {} (must be 1..=16)",
            segments.len()
        ));
    }
    let seg_count_u8 =
        u8::try_from(segments.len()).map_err(|_| "Segment count overflow".to_string())?;

    let mut out = vec![
        ESP_IMAGE_HEADER_MAGIC,
        seg_count_u8,
        ESP_FLASH_MODE_DIO,
        ESP_FLASH_SPI_40MHZ_4MB,
    ];
    out.extend_from_slice(&e_entry.to_le_bytes());
    out.push(ESP_WP_PIN_DISABLED);
    out.extend_from_slice(&[0u8; 3]); // spi_pin_drv
    out.extend_from_slice(&0u16.to_le_bytes()); // chip_id = 0
    out.push(0); // min_chip_rev = 0
    out.extend_from_slice(&0u16.to_le_bytes()); // min_chip_rev_full = 0
    out.extend_from_slice(&ESP_MAX_CHIP_REV_V3_99.to_le_bytes()); // max_chip_rev_full
    out.extend_from_slice(&[0u8; 4]); // reserved
    out.push(1); // hash_appended = 1

    let mut xor_chk = ESP_CHECKSUM_SEED;
    for seg in segments {
        let pad = padded_len(seg.data.len()) - seg.data.len();
        let padded = u32::try_from(seg.data.len() + pad)
            .map_err(|_| "Segment payload exceeds u32 length".to_string())?;
        out.extend_from_slice(&seg.vaddr.to_le_bytes());
        out.extend_from_slice(&padded.to_le_bytes());
        for &b in seg.data {
            xor_chk ^= b;
        }
        out.extend_from_slice(seg.data);
        out.resize(out.len() + pad, 0u8);
    }

    let offset = out.len();
    let pad_len = 16 - (offset % 16);
    out.resize(offset + pad_len - 1, 0u8);
    out.push(xor_chk);

    let digest = Sha256::digest(&out);
    out.extend_from_slice(&digest);
    Ok(out)
}

/// Packs an `EM_XTENSA` ELF32 executable into an ESP32 `0xE9` image.
///
/// # Errors
/// Returns an error if the ELF header, program headers, or section headers
/// are malformed, `e_machine != EM_XTENSA`, any `PT_LOAD` segment has corrupt
/// or out-of-bounds slices, the segment count is not in `1..=16`, a segment is
/// unaligned, outside the bootloader IRAM/DRAM windows, or overlaps another
/// (after 4-byte padding), or the entry point is not in an executable IRAM
/// segment.
pub fn pack_esp_bootloader_bin(elf_bytes: &[u8]) -> Result<Vec<u8>, String> {
    let hdr = parse_elf32_header(elf_bytes)?;
    if hdr.e_machine != EM_XTENSA {
        return Err(format!(
            "Unsupported ELF machine {} (expected EM_XTENSA={EM_XTENSA})",
            hdr.e_machine
        ));
    }
    validate_phdr_table(&hdr, elf_bytes.len())?;
    validate_shdr_table(&hdr, elf_bytes.len())?;

    let segments = collect_pt_load_segments(elf_bytes, &hdr)?;
    if segments.is_empty() || segments.len() > 16 {
        return Err(format!(
            "Invalid PT_LOAD segment count {} (must be 1..=16)",
            segments.len()
        ));
    }
    validate_bootloader_layout(hdr.e_entry, &segments)?;
    emit_esp_bootloader_image(hdr.e_entry, &segments)
}

fn cstr_at(table: &[u8], off: usize) -> Result<&[u8], String> {
    let tail = table
        .get(off..)
        .ok_or_else(|| format!("String table offset {off} out of bounds ({})", table.len()))?;
    let end = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
    Ok(&tail[..end])
}

/// Parsed ELF32 section header (fields used by xtask).
#[derive(Debug, Clone)]
struct SectionHeader {
    name: usize,
    sh_type: u32,
    flags: u32,
    offset: usize,
    size: usize,
    link: usize,
    entsize: usize,
}

/// Reads all section headers. Fails closed when there are none: the
/// bootloader ELF always has them, and `e_shnum == 0` is either a stripped
/// file or extended section numbering, neither of which is accepted.
fn read_section_headers(elf_bytes: &[u8], hdr: &Elf32Header) -> Result<Vec<SectionHeader>, String> {
    validate_shdr_table(hdr, elf_bytes.len())?;
    if hdr.e_shnum == 0 {
        return Err(
            "ELF has no section headers (e_shnum == 0); stripped or extended-numbering ELFs \
             cannot be verified"
                .to_string(),
        );
    }
    let mut out = Vec::with_capacity(hdr.e_shnum);
    for idx in 0..hdr.e_shnum {
        let sh = hdr.e_shoff + idx * hdr.e_shentsize;
        out.push(SectionHeader {
            name: read_u32_le(elf_bytes, sh)? as usize,
            sh_type: read_u32_le(elf_bytes, sh + 4)?,
            flags: read_u32_le(elf_bytes, sh + 8)?,
            offset: read_u32_le(elf_bytes, sh + 16)? as usize,
            size: read_u32_le(elf_bytes, sh + 20)? as usize,
            link: read_u32_le(elf_bytes, sh + 24)? as usize,
            entsize: read_u32_le(elf_bytes, sh + 36)? as usize,
        });
    }
    Ok(out)
}

fn section_data<'a>(
    elf_bytes: &'a [u8],
    sh: &SectionHeader,
    what: &str,
) -> Result<&'a [u8], String> {
    if sh.sh_type == SHT_NOBITS {
        return Ok(&[]);
    }
    let end = sh
        .offset
        .checked_add(sh.size)
        .ok_or_else(|| format!("{what} offset+size overflow"))?;
    elf_bytes.get(sh.offset..end).ok_or_else(|| {
        format!(
            "{what} [{}..{end}] exceeds ELF length {}",
            sh.offset,
            elf_bytes.len()
        )
    })
}

/// Verifies that no `GCC:` toolchain tag appears anywhere in the ELF.
///
/// Every non-`SHF_ALLOC` section (`.comment`, `.debug_*`, notes, symbol and
/// string tables, whatever their name) is scanned and named in the error;
/// then the whole file is scanned, which also covers allocated sections,
/// headers, and bytes not described by any section.
///
/// # Errors
/// Returns an error if the ELF header or section headers are malformed, the
/// ELF has no section headers (fail closed), or `b"GCC:"` occurs anywhere.
pub fn verify_elf_no_gcc_comment(elf_bytes: &[u8]) -> Result<(), String> {
    let hdr = parse_elf32_header(elf_bytes)?;
    let shdrs = read_section_headers(elf_bytes, &hdr)?;
    if hdr.e_shstrndx >= shdrs.len() {
        return Err(format!(
            "Invalid e_shstrndx {} for {} sections",
            hdr.e_shstrndx,
            shdrs.len()
        ));
    }
    let shstrtab = section_data(elf_bytes, &shdrs[hdr.e_shstrndx], ".shstrtab")?;

    for sh in &shdrs {
        if sh.flags & SHF_ALLOC != 0 {
            continue;
        }
        let data = section_data(elf_bytes, sh, "section")?;
        if contains_subslice(data, b"GCC:") {
            let name = String::from_utf8_lossy(cstr_at(shstrtab, sh.name)?).into_owned();
            return Err(format!(
                "ELF section '{name}' contains forbidden 'GCC:' toolchain entry"
            ));
        }
    }
    if contains_subslice(elf_bytes, b"GCC:") {
        return Err(
            "ELF file contains forbidden 'GCC:' toolchain entry outside non-alloc sections"
                .to_string(),
        );
    }
    Ok(())
}

fn has_xtensa_gcc(dir: &Path) -> bool {
    dir.join("xtensa-esp32-elf-gcc").is_file() || dir.join("xtensa-esp32-elf-gcc.exe").is_file()
}

/// Resolves the rustup home: `RUSTUP_HOME` if set and non-empty, else
/// `<home>/.rustup` (`HOME` on Unix, `USERPROFILE` on Windows).
fn rustup_home_dir(rustup_home: Option<OsString>, home: Option<OsString>) -> Option<PathBuf> {
    if let Some(dir) = rustup_home.filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(dir));
    }
    home.filter(|v| !v.is_empty())
        .map(|h| PathBuf::from(h).join(".rustup"))
}

/// Numeric sort key for toolchain directory names such as
/// `esp-14.2.0_20240906`: every run of ASCII digits, in order, as integers.
fn toolchain_version_key(name: &str) -> Vec<u64> {
    name.split(|c: char| !c.is_ascii_digit())
        .filter(|part| !part.is_empty())
        .map(|part| part.parse::<u64>().unwrap_or(u64::MAX))
        .collect()
}

/// Lists `<rustup_home>/toolchains/esp/xtensa-esp-elf/<ver>/xtensa-esp-elf/bin`
/// directories holding `xtensa-esp32-elf-gcc`, newest version first.
fn find_xtensa_gcc_bin_dirs_under(rustup_home: &Path) -> Vec<PathBuf> {
    let root = rustup_home
        .join("toolchains")
        .join("esp")
        .join("xtensa-esp-elf");
    let Ok(entries) = fs::read_dir(&root) else {
        return Vec::new();
    };
    let mut found: Vec<(Vec<u64>, String, PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let candidate = entry.path().join("xtensa-esp-elf").join("bin");
        if has_xtensa_gcc(&candidate) {
            let name = entry.file_name().to_string_lossy().into_owned();
            found.push((toolchain_version_key(&name), name, candidate));
        }
    }
    found.sort_by(|a, b| (&b.0, &b.1).cmp(&(&a.0, &a.1)));
    found.into_iter().map(|(_, _, dir)| dir).collect()
}

fn find_xtensa_gcc_bin_dirs() -> Vec<PathBuf> {
    let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"));
    rustup_home_dir(std::env::var_os("RUSTUP_HOME"), home)
        .map(|dir| find_xtensa_gcc_bin_dirs_under(&dir))
        .unwrap_or_default()
}

fn build_xtensa_child_path() -> Option<OsString> {
    let current = std::env::var_os("PATH").unwrap_or_default();
    let existing: Vec<PathBuf> = std::env::split_paths(&current).collect();
    if existing.iter().any(|dir| has_xtensa_gcc(dir)) {
        return None;
    }

    let discovered = find_xtensa_gcc_bin_dirs();
    if discovered.is_empty() {
        return None;
    }
    let mut combined = discovered;
    combined.extend(existing);
    std::env::join_paths(combined).ok()
}

fn workspace_root() -> Result<PathBuf, String> {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    if let Some(root) = manifest_dir.parent().and_then(Path::parent) {
        return Ok(root.to_path_buf());
    }
    std::env::current_dir().map_err(|e| format!("Failed to resolve workspace root: {e}"))
}

struct BuildBootloaderArgs {
    elf_override: Option<PathBuf>,
    out_override: Option<PathBuf>,
}

fn parse_build_bootloader_args(args: &[String]) -> Result<Option<BuildBootloaderArgs>, String> {
    let mut elf_override: Option<PathBuf> = None;
    let mut out_override: Option<PathBuf> = None;
    let mut i = 0;

    while i < args.len() {
        match args[i].as_str() {
            "--elf" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| "Missing argument for --elf".to_string())?;
                elf_override = Some(PathBuf::from(val));
            }
            "--out" | "-o" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| "Missing argument for --out".to_string())?;
                out_override = Some(PathBuf::from(val));
            }
            "--help" | "-h" => {
                println!(
                    "Usage: cargo xtask build-bootloader [--elf <PATH>] [--out <PATH>]\n\
                     \x20 --elf <PATH>  pack and verify a prebuilt ELF; skips `cargo +esp build`\n\
                     \x20 --out <PATH>  output .bin (default: next to the ELF)"
                );
                return Ok(None);
            }
            other => {
                return Err(format!("Unknown option '{other}' for build-bootloader"));
            }
        }
        i += 1;
    }

    Ok(Some(BuildBootloaderArgs {
        elf_override,
        out_override,
    }))
}

/// Package / binary target name of the bootloader crate.
const BOOTLOADER_PACKAGE: &str = "esp32-rust-bootloader";

/// Environment variables removed from the child `cargo +esp build`.
///
/// `RUSTFLAGS` / `CARGO_ENCODED_RUSTFLAGS` are cleared deliberately rather
/// than inherited: when either is set, Cargo ignores
/// `[target.xtensa-esp32-none-elf].rustflags` from `.cargo/config.toml`,
/// silently dropping `-Tlinkall.x` and `-nostartfiles` (the bootloader memory
/// map and the no-GCC-startfiles guarantee). Host-oriented flags in a
/// developer's shell must never leak into the firmware build. Per-target
/// overrides (`CARGO_TARGET_XTENSA_ESP32_NONE_ELF_RUSTFLAGS`) remain honored.
/// `RUSTUP_TOOLCHAIN` / `RUSTC` are cleared so `+esp` selects the toolchain.
const CLEARED_BUILD_ENV: [&str; 4] = [
    "RUSTUP_TOOLCHAIN",
    "RUSTC",
    "RUSTFLAGS",
    "CARGO_ENCODED_RUSTFLAGS",
];

fn bootloader_build_command(root: &Path) -> Command {
    let mut cmd = Command::new("cargo");
    cmd.current_dir(root).args([
        "+esp",
        "build",
        "--target",
        "xtensa-esp32-none-elf",
        "-Zbuild-std=core,alloc",
        "-p",
        BOOTLOADER_PACKAGE,
        "--release",
        "--message-format=json-render-diagnostics",
    ]);
    for key in CLEARED_BUILD_ENV {
        cmd.env_remove(key);
    }
    cmd.stdout(Stdio::piped()).stderr(Stdio::inherit());
    cmd
}

/// The bootloader executable reported by Cargo for one build invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
struct BuiltArtifact {
    path: PathBuf,
    /// Cargo's `fresh` flag: `true` if the artifact was up to date and reused.
    fresh: bool,
}

/// Extracts the single `esp32-rust-bootloader` bin executable from Cargo's
/// `--message-format=json` stdout. The path therefore reflects
/// `CARGO_TARGET_DIR`, `build.target-dir`, and any other target-dir setting.
fn find_bootloader_executable(stdout: &str) -> Result<BuiltArtifact, String> {
    let mut found: Vec<BuiltArtifact> = Vec::new();
    for line in stdout.lines() {
        let line = line.trim();
        if !line.starts_with('{') {
            continue;
        }
        let Ok(msg) = parse_json(line) else {
            continue;
        };
        if msg.get("reason").and_then(JsonValue::as_str) != Some("compiler-artifact") {
            continue;
        }
        let Some(target) = msg.get("target") else {
            continue;
        };
        if target.get("name").and_then(JsonValue::as_str) != Some(BOOTLOADER_PACKAGE) {
            continue;
        }
        let is_bin = matches!(target.get("kind"), Some(JsonValue::Array(kinds))
            if kinds.iter().any(|k| k.as_str() == Some("bin")));
        if !is_bin {
            continue;
        }
        let Some(exe) = msg.get("executable").and_then(JsonValue::as_str) else {
            continue;
        };
        let fresh = matches!(msg.get("fresh"), Some(JsonValue::Bool(true)));
        let artifact = BuiltArtifact {
            path: PathBuf::from(exe),
            fresh,
        };
        if !found.iter().any(|a| a.path == artifact.path) {
            found.push(artifact);
        }
    }
    match found.len() {
        1 => Ok(found.remove(0)),
        0 => Err(format!(
            "cargo build reported no '{BOOTLOADER_PACKAGE}' bin executable artifact"
        )),
        n => Err(format!(
            "cargo build reported {n} distinct '{BOOTLOADER_PACKAGE}' executables: {:?}",
            found
                .iter()
                .map(|a| a.path.display().to_string())
                .collect::<Vec<_>>()
        )),
    }
}

/// A rebuilt (`fresh == false`) artifact must have been written during this
/// build (2 s slack for coarse filesystem timestamps). A `fresh` artifact was
/// judged up to date by Cargo in this same invocation, so its age is fine.
fn check_artifact_freshness(
    fresh: bool,
    modified: SystemTime,
    build_start: SystemTime,
) -> Result<(), String> {
    if fresh {
        return Ok(());
    }
    let threshold = build_start
        .checked_sub(Duration::from_secs(2))
        .unwrap_or(build_start);
    if modified < threshold {
        return Err(
            "cargo reported the bootloader as rebuilt, but the ELF's mtime predates this build"
                .to_string(),
        );
    }
    Ok(())
}

fn build_bootloader_elf() -> Result<(PathBuf, bool), String> {
    let root = workspace_root()?;
    let mut cmd = bootloader_build_command(&root);
    if let Some(child_path) = build_xtensa_child_path() {
        cmd.env("PATH", child_path);
    }
    for key in ["RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS"] {
        if std::env::var_os(key).is_some() {
            println!(
                "Note: {key} is set in the environment and is NOT passed to the Xtensa build \
                 (it would override .cargo/config.toml target rustflags)"
            );
        }
    }

    let build_start = SystemTime::now();
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed to invoke cargo +esp build: {e}"))?;
    let mut stdout = String::new();
    if let Some(mut pipe) = child.stdout.take() {
        pipe.read_to_string(&mut stdout)
            .map_err(|e| format!("Failed to read cargo build output: {e}"))?;
    }
    let status = child
        .wait()
        .map_err(|e| format!("Failed to wait for cargo +esp build: {e}"))?;
    if !status.success() {
        return Err(format!(
            "cargo +esp build for {BOOTLOADER_PACKAGE} failed with {status}"
        ));
    }

    let artifact = find_bootloader_executable(&stdout)?;
    let modified = fs::metadata(&artifact.path)
        .and_then(|m| m.modified())
        .map_err(|e| {
            format!(
                "Cargo-reported bootloader ELF '{}' is unreadable: {e}",
                artifact.path.display()
            )
        })?;
    check_artifact_freshness(artifact.fresh, modified, build_start)?;
    Ok((artifact.path, artifact.fresh))
}

/// Builds `esp32-rust-bootloader` (unless `--elf` names a prebuilt ELF), packs
/// it into an ESP32 `0xE9` `.bin`, and verifies zero `GCC:` tags, the memory
/// layout, size bounds, and the GPIO 16 PSRAM CS pull-up store in code.
///
/// # Errors
/// Returns an error if CLI arguments are invalid, `cargo +esp build` fails or
/// reports no unique artifact, the ELF contains `GCC:`, the GPIO 16 store is
/// not provable, packing/layout validation fails, or the size is out of bounds.
pub fn run_build_bootloader(args: &[String]) -> Result<(), String> {
    let Some(parsed) = parse_build_bootloader_args(args)? else {
        return Ok(());
    };

    let (elf_path, source) = if let Some(elf) = parsed.elf_override {
        println!(
            "--elf given: skipping cargo build; packing prebuilt ELF '{}'",
            elf.display()
        );
        (elf, "prebuilt ELF (cargo build skipped)")
    } else {
        let (path, fresh) = build_bootloader_elf()?;
        let source = if fresh {
            "cargo build (artifact up to date)"
        } else {
            "cargo build (artifact rebuilt)"
        };
        (path, source)
    };
    let out_path = parsed
        .out_override
        .unwrap_or_else(|| elf_path.with_file_name("esp32-rust-bootloader.bin"));

    let elf_bytes = fs::read(&elf_path)
        .map_err(|e| format!("Failed to read {source} '{}': {e}", elf_path.display()))?;
    verify_elf_no_gcc_comment(&elf_bytes)?;
    let gpio16 = verify_gpio16_pullup_in_elf(&elf_bytes)?;

    let bin_bytes = pack_esp_bootloader_bin(&elf_bytes)?;
    if bin_bytes.len() < BOOTLOADER_MIN_BYTES {
        return Err(format!(
            "Packed bootloader size {} bytes is below minimum {BOOTLOADER_MIN_BYTES} bytes",
            bin_bytes.len()
        ));
    }
    if bin_bytes.len() > BOOTLOADER_MAX_BYTES {
        return Err(format!(
            "Packed bootloader size {} bytes exceeds {BOOTLOADER_MAX_BYTES} (0x7000) limit",
            bin_bytes.len()
        ));
    }

    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| {
                format!(
                    "Failed to create output directory '{}': {e}",
                    parent.display()
                )
            })?;
        }
    }
    fs::write(&out_path, &bin_bytes).map_err(|e| {
        format!(
            "Failed to write bootloader image '{}': {e}",
            out_path.display()
        )
    })?;

    let where_found = if gpio16.named_symbol {
        "named init function"
    } else {
        "init symbol not present (inlined); found in another function"
    };
    println!(
        "Packed pure-Rust bootloader: {} <- {} [{source}] ({} B ELF -> {} B / \
         {BOOTLOADER_MAX_BYTES} B max)\n\
         \x20 0 'GCC:' tags in ELF; segments within IRAM/DRAM windows, aligned, non-overlapping\n\
         \x20 GPIO16: s32i of {GPIO16_PULLUP_CFG_VALUE:#06x} to {IO_MUX_GPIO16_REG_ADDR:#010x} \
         found in code at {:#010x} in '{}' ({where_found}).\n\
         \x20 Note: static check only; it does not prove this code is reached on the boot path.",
        out_path.display(),
        elf_path.display(),
        elf_bytes.len(),
        bin_bytes.len(),
        gpio16.store_pc,
        gpio16.function,
    );
    Ok(())
}

/// Minimal JSON value (enough for Cargo's `--message-format=json`).
#[derive(Debug, Clone, PartialEq)]
enum JsonValue {
    Null,
    Bool(bool),
    Number(String),
    Str(String),
    Array(Vec<JsonValue>),
    Object(Vec<(String, JsonValue)>),
}

impl JsonValue {
    fn get(&self, key: &str) -> Option<&JsonValue> {
        match self {
            Self::Object(fields) => fields.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s),
            _ => None,
        }
    }
}

const JSON_MAX_DEPTH: usize = 64;

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl JsonParser<'_> {
    fn err(&self, what: &str) -> String {
        format!("JSON parse error at byte {}: {what}", self.pos)
    }

    fn skip_ws(&mut self) {
        while matches!(self.bytes.get(self.pos), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.pos += 1;
        }
    }

    fn eat(&mut self, b: u8) -> Result<(), String> {
        if self.bytes.get(self.pos) == Some(&b) {
            self.pos += 1;
            Ok(())
        } else {
            Err(self.err(&format!("expected '{}'", b as char)))
        }
    }

    fn value(&mut self, depth: usize) -> Result<JsonValue, String> {
        if depth > JSON_MAX_DEPTH {
            return Err(self.err("nesting too deep"));
        }
        self.skip_ws();
        match self.bytes.get(self.pos) {
            Some(b'{') => self.object(depth),
            Some(b'[') => self.array(depth),
            Some(b'"') => self.string().map(JsonValue::Str),
            Some(b't') => self.literal("true", JsonValue::Bool(true)),
            Some(b'f') => self.literal("false", JsonValue::Bool(false)),
            Some(b'n') => self.literal("null", JsonValue::Null),
            Some(b'-' | b'0'..=b'9') => {
                let start = self.pos;
                while matches!(
                    self.bytes.get(self.pos),
                    Some(b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9')
                ) {
                    self.pos += 1;
                }
                Ok(JsonValue::Number(
                    String::from_utf8_lossy(&self.bytes[start..self.pos]).into_owned(),
                ))
            }
            _ => Err(self.err("unexpected token")),
        }
    }

    fn literal(&mut self, word: &str, val: JsonValue) -> Result<JsonValue, String> {
        if self.bytes[self.pos..].starts_with(word.as_bytes()) {
            self.pos += word.len();
            Ok(val)
        } else {
            Err(self.err("invalid literal"))
        }
    }

    fn array(&mut self, depth: usize) -> Result<JsonValue, String> {
        self.eat(b'[')?;
        let mut items = Vec::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.value(depth + 1)?);
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => return Err(self.err("expected ',' or ']'")),
            }
        }
    }

    fn object(&mut self, depth: usize) -> Result<JsonValue, String> {
        self.eat(b'{')?;
        let mut fields = Vec::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(fields));
        }
        loop {
            self.skip_ws();
            let key = self.string()?;
            self.skip_ws();
            self.eat(b':')?;
            let val = self.value(depth + 1)?;
            fields.push((key, val));
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonValue::Object(fields));
                }
                _ => return Err(self.err("expected ',' or '}'")),
            }
        }
    }

    fn hex4(&mut self) -> Result<u32, String> {
        let digits = self
            .bytes
            .get(self.pos..self.pos + 4)
            .ok_or_else(|| self.err("truncated \\u escape"))?;
        let text = std::str::from_utf8(digits).map_err(|_| self.err("bad \\u escape"))?;
        let val = u32::from_str_radix(text, 16).map_err(|_| self.err("bad \\u escape"))?;
        self.pos += 4;
        Ok(val)
    }

    fn string(&mut self) -> Result<String, String> {
        self.eat(b'"')?;
        let mut out: Vec<u8> = Vec::new();
        loop {
            let b = *self
                .bytes
                .get(self.pos)
                .ok_or_else(|| self.err("unterminated string"))?;
            self.pos += 1;
            match b {
                b'"' => break,
                b'\\' => {
                    let esc = *self
                        .bytes
                        .get(self.pos)
                        .ok_or_else(|| self.err("unterminated escape"))?;
                    self.pos += 1;
                    let ch = match esc {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'b' => '\u{8}',
                        b'f' => '\u{c}',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => {
                            let hi = self.hex4()?;
                            let code = if (0xD800..0xDC00).contains(&hi) {
                                self.eat(b'\\')?;
                                self.eat(b'u')?;
                                let lo = self.hex4()?;
                                if !(0xDC00..0xE000).contains(&lo) {
                                    return Err(self.err("invalid surrogate pair"));
                                }
                                0x1_0000 + ((hi - 0xD800) << 10) + (lo - 0xDC00)
                            } else {
                                hi
                            };
                            char::from_u32(code).ok_or_else(|| self.err("invalid code point"))?
                        }
                        _ => return Err(self.err("invalid escape")),
                    };
                    let mut buf = [0u8; 4];
                    out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                }
                0x00..=0x1F => return Err(self.err("control character in string")),
                _ => out.push(b),
            }
        }
        String::from_utf8(out).map_err(|_| self.err("invalid UTF-8 in string"))
    }
}

fn parse_json(text: &str) -> Result<JsonValue, String> {
    let mut parser = JsonParser {
        bytes: text.as_bytes(),
        pos: 0,
    };
    let val = parser.value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(parser.err("trailing characters"));
    }
    Ok(val)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_synthetic_elf_with_comment(comment: Option<&[u8]>) -> Vec<u8> {
        let mut shstrtab = vec![0u8];
        let shstr_name = shstrtab.len() as u32;
        shstrtab.extend_from_slice(b".shstrtab\0");
        let comment_name = shstrtab.len() as u32;
        if comment.is_some() {
            shstrtab.extend_from_slice(b".comment\0");
        }

        let payload = [0x00u8, 0x00, 0x00, 0x00];
        let mut comment_off = 0usize;
        let mut comment_len = 0usize;
        let mut elf = vec![0u8; ELF_EHDR_SIZE + ELF_PHDR_SIZE];
        let seg_off = elf.len();
        elf.extend_from_slice(&payload);
        if let Some(c) = comment {
            comment_off = elf.len();
            comment_len = c.len();
            elf.extend_from_slice(c);
        }
        let shstr_off = elf.len();
        elf.extend_from_slice(&shstrtab);
        while !elf.len().is_multiple_of(4) {
            elf.push(0);
        }
        let shoff = elf.len();
        let shnum = if comment.is_some() { 3u16 } else { 2u16 };
        let shstrndx = 1u16;

        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = ELFCLASS32;
        elf[5] = ELFDATA2LSB;
        elf[6] = EV_CURRENT;
        elf[16..18].copy_from_slice(&ET_EXEC.to_le_bytes());
        elf[18..20].copy_from_slice(&EM_XTENSA.to_le_bytes());
        elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        elf[24..28].copy_from_slice(&0x4007_8000u32.to_le_bytes());
        elf[28..32].copy_from_slice(&(ELF_EHDR_SIZE as u32).to_le_bytes());
        elf[32..36].copy_from_slice(&(shoff as u32).to_le_bytes());
        elf[40..42].copy_from_slice(&(ELF_EHDR_SIZE as u16).to_le_bytes());
        elf[42..44].copy_from_slice(&(ELF_PHDR_SIZE as u16).to_le_bytes());
        elf[44..46].copy_from_slice(&1u16.to_le_bytes());
        elf[46..48].copy_from_slice(&(ELF_SHDR_SIZE as u16).to_le_bytes());
        elf[48..50].copy_from_slice(&shnum.to_le_bytes());
        elf[50..52].copy_from_slice(&shstrndx.to_le_bytes());

        let ph = ELF_EHDR_SIZE;
        elf[ph..ph + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
        elf[ph + 4..ph + 8].copy_from_slice(&(seg_off as u32).to_le_bytes());
        elf[ph + 8..ph + 12].copy_from_slice(&0x4007_8000u32.to_le_bytes());
        elf[ph + 12..ph + 16].copy_from_slice(&0x4007_8000u32.to_le_bytes());
        elf[ph + 16..ph + 20].copy_from_slice(&4u32.to_le_bytes());
        elf[ph + 20..ph + 24].copy_from_slice(&4u32.to_le_bytes());
        elf[ph + 24..ph + 28].copy_from_slice(&(PF_R | PF_X).to_le_bytes());
        elf[ph + 28..ph + 32].copy_from_slice(&4u32.to_le_bytes());

        elf.extend_from_slice(&[0u8; ELF_SHDR_SIZE]);
        elf.extend_from_slice(&shstr_name.to_le_bytes());
        elf.extend_from_slice(&SHT_STRTAB.to_le_bytes());
        elf.extend_from_slice(&[0u8; 8]);
        elf.extend_from_slice(&(shstr_off as u32).to_le_bytes());
        elf.extend_from_slice(&(shstrtab.len() as u32).to_le_bytes());
        elf.extend_from_slice(&[0u8; 16]);
        if comment.is_some() {
            elf.extend_from_slice(&comment_name.to_le_bytes());
            elf.extend_from_slice(&SHT_PROGBITS.to_le_bytes());
            elf.extend_from_slice(&[0u8; 8]);
            elf.extend_from_slice(&(comment_off as u32).to_le_bytes());
            elf.extend_from_slice(&(comment_len as u32).to_le_bytes());
            elf.extend_from_slice(&[0u8; 16]);
        }
        elf
    }

    fn build_synthetic_multi_segment_elf() -> Vec<u8> {
        let segments: &[(u32, &[u8], u32)] = &[
            (
                0x3FFF_0030,
                &[0x11, 0x22, 0x33, 0x44, 0xAA, 0xBB, 0xCC, 0xDD],
                PF_R | PF_W,
            ),
            (
                0x4007_8000,
                &[
                    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B,
                ],
                PF_R | PF_X,
            ),
            (
                0x4007_8400,
                &[0x36, 0x41, 0x00, 0xF0, 0x00, 0x00, 0x00, 0x00],
                PF_R | PF_X,
            ),
        ];
        let shstrtab = b"\0.shstrtab\0";
        let header_end = ELF_EHDR_SIZE + segments.len() * ELF_PHDR_SIZE;
        let mut elf = vec![0u8; header_end];

        let mut seg_offsets = Vec::with_capacity(segments.len());
        for &(_, payload, _) in segments {
            let off = elf.len();
            seg_offsets.push(off);
            elf.extend_from_slice(payload);
            while !elf.len().is_multiple_of(4) {
                elf.push(0);
            }
        }

        let shstr_off = elf.len();
        elf.extend_from_slice(shstrtab);
        while !elf.len().is_multiple_of(4) {
            elf.push(0);
        }
        let shoff = elf.len();

        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = ELFCLASS32;
        elf[5] = ELFDATA2LSB;
        elf[6] = EV_CURRENT;
        elf[16..18].copy_from_slice(&ET_EXEC.to_le_bytes());
        elf[18..20].copy_from_slice(&EM_XTENSA.to_le_bytes());
        elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        elf[24..28].copy_from_slice(&0x4007_8400u32.to_le_bytes());
        elf[28..32].copy_from_slice(&(ELF_EHDR_SIZE as u32).to_le_bytes());
        elf[32..36].copy_from_slice(&(shoff as u32).to_le_bytes());
        elf[40..42].copy_from_slice(&(ELF_EHDR_SIZE as u16).to_le_bytes());
        elf[42..44].copy_from_slice(&(ELF_PHDR_SIZE as u16).to_le_bytes());
        elf[44..46].copy_from_slice(&(segments.len() as u16).to_le_bytes());
        elf[46..48].copy_from_slice(&(ELF_SHDR_SIZE as u16).to_le_bytes());
        elf[48..50].copy_from_slice(&2u16.to_le_bytes());
        elf[50..52].copy_from_slice(&1u16.to_le_bytes());

        for (idx, &(vaddr, payload, flags)) in segments.iter().enumerate() {
            let ph = ELF_EHDR_SIZE + idx * ELF_PHDR_SIZE;
            let filesz = payload.len() as u32;
            elf[ph..ph + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
            elf[ph + 4..ph + 8].copy_from_slice(&(seg_offsets[idx] as u32).to_le_bytes());
            elf[ph + 8..ph + 12].copy_from_slice(&vaddr.to_le_bytes());
            elf[ph + 12..ph + 16].copy_from_slice(&vaddr.to_le_bytes());
            elf[ph + 16..ph + 20].copy_from_slice(&filesz.to_le_bytes());
            elf[ph + 20..ph + 24].copy_from_slice(&filesz.to_le_bytes());
            elf[ph + 24..ph + 28].copy_from_slice(&flags.to_le_bytes());
            elf[ph + 28..ph + 32].copy_from_slice(&4u32.to_le_bytes());
        }

        elf.extend_from_slice(&[0u8; ELF_SHDR_SIZE]);
        elf.extend_from_slice(&1u32.to_le_bytes());
        elf.extend_from_slice(&SHT_STRTAB.to_le_bytes());
        elf.extend_from_slice(&[0u8; 8]);
        elf.extend_from_slice(&(shstr_off as u32).to_le_bytes());
        elf.extend_from_slice(&(shstrtab.len() as u32).to_le_bytes());
        elf.extend_from_slice(&[0u8; 16]);
        elf
    }

    #[test]
    fn round_trip_synthetic_multi_segment_bootloader_image() {
        let elf = build_synthetic_multi_segment_elf();
        verify_elf_no_gcc_comment(&elf).expect("synthetic ELF has no GCC comment");

        let bin = pack_esp_bootloader_bin(&elf).expect("pack synthetic multi-segment ELF");
        assert_eq!(bin[0], ESP_IMAGE_HEADER_MAGIC);
        assert_eq!(bin[1], 3);
        assert_eq!(
            u32::from_le_bytes([bin[4], bin[5], bin[6], bin[7]]),
            0x4007_8400
        );

        let elf2 = wrap_esp_image_to_elf(&bin, None).expect("wrap multi-segment bin to ELF");
        verify_elf_no_gcc_comment(&elf2).expect("wrapped ELF has no GCC comment");

        let bin2 = pack_esp_bootloader_bin(&elf2).expect("repack wrapped multi-segment ELF");
        assert_eq!(bin2, bin);
    }

    #[test]
    fn verify_elf_no_gcc_comment_rejects_gcc_and_accepts_rustc() {
        let rustc_elf = build_synthetic_elf_with_comment(Some(b"rustc version 1.97.0-nightly\0"));
        assert!(verify_elf_no_gcc_comment(&rustc_elf).is_ok());

        let no_comment_elf = build_synthetic_elf_with_comment(None);
        assert!(verify_elf_no_gcc_comment(&no_comment_elf).is_ok());

        let gcc_elf = build_synthetic_elf_with_comment(Some(
            b"rustc version 1.97.0\0GCC: (crosstool-NG esp-16.2.0) 16.2.0\0",
        ));
        let err = verify_elf_no_gcc_comment(&gcc_elf).expect_err("GCC: must be rejected");
        assert!(err.contains("GCC:"));
    }

    #[test]
    fn pack_esp_bootloader_bin_rejects_corrupt_phdr_and_pads_segments() {
        let mut bad_elf = build_synthetic_elf_with_comment(None);
        let ph = ELF_EHDR_SIZE;
        bad_elf[ph + 16..ph + 20].copy_from_slice(&8u32.to_le_bytes());
        let err = pack_esp_bootloader_bin(&bad_elf).expect_err("p_filesz > p_memsz must fail");
        assert!(err.contains("p_filesz"));

        let mut unaligned_elf = build_synthetic_elf_with_comment(None);
        unaligned_elf[ph + 16..ph + 20].copy_from_slice(&3u32.to_le_bytes());
        unaligned_elf[ph + 20..ph + 24].copy_from_slice(&3u32.to_le_bytes());
        unaligned_elf[ph + 32..ph + 36].copy_from_slice(&[0x11, 0x22, 0x33, 0x99]);
        let bin = pack_esp_bootloader_bin(&unaligned_elf).expect("pack unaligned segment");
        assert_eq!(u32::from_le_bytes([bin[28], bin[29], bin[30], bin[31]]), 4);
        assert_eq!(&bin[32..36], &[0x11, 0x22, 0x33, 0x00]);
        assert!(wrap_esp_image_to_elf(&bin, None).is_ok());
    }

    // ------------------------------------------------------------------
    // Synthetic ELF fixture builder with segments, symbols, and sections.
    // ------------------------------------------------------------------

    struct FixtureSeg {
        vaddr: u32,
        flags: u32,
        data: Vec<u8>,
    }

    struct FixtureSym {
        name: &'static str,
        value: u32,
        size: u32,
    }

    struct FixtureSec {
        name: &'static str,
        sh_type: u32,
        flags: u32,
        data: Vec<u8>,
    }

    struct ElfFixture {
        entry: u32,
        segs: Vec<FixtureSeg>,
        syms: Vec<FixtureSym>,
        extra: Vec<FixtureSec>,
        with_symtab: bool,
    }

    impl ElfFixture {
        fn new(entry: u32) -> Self {
            Self {
                entry,
                segs: Vec::new(),
                syms: Vec::new(),
                extra: Vec::new(),
                with_symtab: true,
            }
        }

        fn align4(buf: &mut Vec<u8>) {
            while !buf.len().is_multiple_of(4) {
                buf.push(0);
            }
        }

        fn push_shdr(elf: &mut Vec<u8>, fields: [u32; 10]) {
            for f in fields {
                elf.extend_from_slice(&f.to_le_bytes());
            }
        }

        fn build(&self) -> Vec<u8> {
            let phnum = self.segs.len();
            let mut elf = vec![0u8; ELF_EHDR_SIZE + phnum * ELF_PHDR_SIZE];

            let mut seg_offs = Vec::new();
            for seg in &self.segs {
                Self::align4(&mut elf);
                seg_offs.push(elf.len());
                elf.extend_from_slice(&seg.data);
            }
            let mut extra_offs = Vec::new();
            for sec in &self.extra {
                Self::align4(&mut elf);
                extra_offs.push(elf.len());
                elf.extend_from_slice(&sec.data);
            }

            let mut strtab = vec![0u8];
            let mut symtab = vec![0u8; 16];
            for sym in &self.syms {
                let name_off = strtab.len() as u32;
                strtab.extend_from_slice(sym.name.as_bytes());
                strtab.push(0);
                symtab.extend_from_slice(&name_off.to_le_bytes());
                symtab.extend_from_slice(&sym.value.to_le_bytes());
                symtab.extend_from_slice(&sym.size.to_le_bytes());
                symtab.push((STB_GLOBAL << 4) | STT_FUNC);
                symtab.push(0);
                symtab.extend_from_slice(&1u16.to_le_bytes());
            }

            let mut shstrtab = vec![0u8];
            let mut name = |n: &str| {
                let off = shstrtab.len() as u32;
                shstrtab.extend_from_slice(n.as_bytes());
                shstrtab.push(0);
                off
            };
            let seg_names: Vec<u32> = (0..phnum).map(|i| name(&format!(".seg{i}"))).collect();
            let extra_names: Vec<u32> = self.extra.iter().map(|s| name(s.name)).collect();
            let symtab_name = name(".symtab");
            let strtab_name = name(".strtab");
            let shstrtab_name = name(".shstrtab");

            let mut symtab_off = 0;
            let mut strtab_off = 0;
            if self.with_symtab {
                Self::align4(&mut elf);
                symtab_off = elf.len();
                elf.extend_from_slice(&symtab);
                strtab_off = elf.len();
                elf.extend_from_slice(&strtab);
            }
            let shstrtab_off = elf.len();
            elf.extend_from_slice(&shstrtab);
            Self::align4(&mut elf);
            let shoff = elf.len();

            let sym_secs = if self.with_symtab { 2 } else { 0 };
            let shnum = 1 + phnum + self.extra.len() + sym_secs + 1;
            let strtab_idx = (1 + phnum + self.extra.len() + 1) as u32;

            elf[0..4].copy_from_slice(b"\x7fELF");
            elf[4] = ELFCLASS32;
            elf[5] = ELFDATA2LSB;
            elf[6] = EV_CURRENT;
            elf[16..18].copy_from_slice(&ET_EXEC.to_le_bytes());
            elf[18..20].copy_from_slice(&EM_XTENSA.to_le_bytes());
            elf[20..24].copy_from_slice(&1u32.to_le_bytes());
            elf[24..28].copy_from_slice(&self.entry.to_le_bytes());
            elf[28..32].copy_from_slice(&(ELF_EHDR_SIZE as u32).to_le_bytes());
            elf[32..36].copy_from_slice(&(shoff as u32).to_le_bytes());
            elf[40..42].copy_from_slice(&(ELF_EHDR_SIZE as u16).to_le_bytes());
            elf[42..44].copy_from_slice(&(ELF_PHDR_SIZE as u16).to_le_bytes());
            elf[44..46].copy_from_slice(&(phnum as u16).to_le_bytes());
            elf[46..48].copy_from_slice(&(ELF_SHDR_SIZE as u16).to_le_bytes());
            elf[48..50].copy_from_slice(&(shnum as u16).to_le_bytes());
            elf[50..52].copy_from_slice(&((shnum - 1) as u16).to_le_bytes());

            for (i, seg) in self.segs.iter().enumerate() {
                let ph = ELF_EHDR_SIZE + i * ELF_PHDR_SIZE;
                let len = seg.data.len() as u32;
                elf[ph..ph + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
                elf[ph + 4..ph + 8].copy_from_slice(&(seg_offs[i] as u32).to_le_bytes());
                elf[ph + 8..ph + 12].copy_from_slice(&seg.vaddr.to_le_bytes());
                elf[ph + 12..ph + 16].copy_from_slice(&seg.vaddr.to_le_bytes());
                elf[ph + 16..ph + 20].copy_from_slice(&len.to_le_bytes());
                elf[ph + 20..ph + 24].copy_from_slice(&len.to_le_bytes());
                elf[ph + 24..ph + 28].copy_from_slice(&seg.flags.to_le_bytes());
                elf[ph + 28..ph + 32].copy_from_slice(&4u32.to_le_bytes());
            }

            elf.extend_from_slice(&[0u8; ELF_SHDR_SIZE]);
            for (i, seg) in self.segs.iter().enumerate() {
                let flags = if seg.flags & PF_X != 0 {
                    SHF_ALLOC | SHF_EXECINSTR
                } else {
                    SHF_ALLOC | SHF_WRITE
                };
                Self::push_shdr(
                    &mut elf,
                    [
                        seg_names[i],
                        SHT_PROGBITS,
                        flags,
                        seg.vaddr,
                        seg_offs[i] as u32,
                        seg.data.len() as u32,
                        0,
                        0,
                        4,
                        0,
                    ],
                );
            }
            for (i, sec) in self.extra.iter().enumerate() {
                Self::push_shdr(
                    &mut elf,
                    [
                        extra_names[i],
                        sec.sh_type,
                        sec.flags,
                        0,
                        extra_offs[i] as u32,
                        sec.data.len() as u32,
                        0,
                        0,
                        1,
                        0,
                    ],
                );
            }
            if self.with_symtab {
                Self::push_shdr(
                    &mut elf,
                    [
                        symtab_name,
                        SHT_SYMTAB,
                        0,
                        0,
                        symtab_off as u32,
                        symtab.len() as u32,
                        strtab_idx,
                        1,
                        4,
                        16,
                    ],
                );
                Self::push_shdr(
                    &mut elf,
                    [
                        strtab_name,
                        SHT_STRTAB,
                        0,
                        0,
                        strtab_off as u32,
                        strtab.len() as u32,
                        0,
                        0,
                        1,
                        0,
                    ],
                );
            }
            Self::push_shdr(
                &mut elf,
                [
                    shstrtab_name,
                    SHT_STRTAB,
                    0,
                    0,
                    shstrtab_off as u32,
                    shstrtab.len() as u32,
                    0,
                    0,
                    1,
                    0,
                ],
            );
            elf
        }
    }

    // ------------------------------------------------------------------
    // Minimal Xtensa (ESP32 LX6, density option) encoders for fixtures.
    // ------------------------------------------------------------------

    fn ins24(word: u32) -> [u8; 3] {
        let b = word.to_le_bytes();
        [b[0], b[1], b[2]]
    }

    fn ins16(word: u32) -> [u8; 2] {
        let b = word.to_le_bytes();
        [b[0], b[1]]
    }

    fn x_entry_a1_32() -> [u8; 3] {
        ins24(6 | (3 << 4) | (1 << 8) | (4 << 12))
    }

    fn x_l32r(t: u32, pc: u32, literal: u32) -> [u8; 3] {
        let base = (pc + 3) & !3;
        let delta = literal.wrapping_sub(base) as i32;
        assert!(delta < 0 && delta % 4 == 0, "l32r literal must precede pc");
        let imm16 = ((delta >> 2) as u32) & 0xFFFF;
        ins24(1 | (t << 4) | (imm16 << 8))
    }

    fn x_s32i(t: u32, s: u32, off: u32) -> [u8; 3] {
        ins24(2 | (t << 4) | (s << 8) | (6 << 12) | ((off / 4) << 16))
    }

    fn x_s32i_n(t: u32, s: u32, off: u32) -> [u8; 2] {
        ins16(9 | (t << 4) | (s << 8) | ((off / 4) << 12))
    }

    fn x_movi_n(s: u32, imm: u32) -> [u8; 2] {
        ins16(0xC | (((imm >> 4) & 7) << 4) | (s << 8) | ((imm & 0xF) << 12))
    }

    fn x_slli(r: u32, s: u32, shift: u32) -> [u8; 3] {
        let sa = 32 - shift;
        ins24(((sa & 0xF) << 4) | (s << 8) | (r << 12) | (1 << 16) | (((sa >> 4) & 1) << 20))
    }

    fn x_memw() -> [u8; 3] {
        ins24(0x20C0)
    }

    fn x_retw_n() -> [u8; 2] {
        ins16(0xF01D)
    }

    fn x_beqz(s: u32, pc: u32, target: u32) -> [u8; 3] {
        let off = target.wrapping_sub(pc + 4) & 0xFFF;
        ins24(6 | (1 << 4) | (s << 8) | (off << 12))
    }

    fn x_j(pc: u32, target: u32) -> [u8; 3] {
        let off = target.wrapping_sub(pc + 4) & 0x3_FFFF;
        ins24(6 | (off << 6))
    }

    fn x_call8(pc: u32, target: u32) -> [u8; 3] {
        let off = (target.wrapping_sub((pc & !3) + 4) >> 2) & 0x3_FFFF;
        ins24(5 | (2 << 4) | (off << 6))
    }

    const IRAM: u32 = 0x4007_8000;
    const DRAM: u32 = 0x3FFF_0030;
    const INIT_SYM: &str =
        "_ZN21esp32_rust_bootloader6gpio1618init_gpio16_xtensa17h0123456789abcdefE";

    /// Assembles an IRAM segment: a literal pool (`literals`) at `IRAM`,
    /// followed by one function whose body is produced by `body(pc_start,
    /// literal_addr)`; returns `(segment bytes, function addr, function len)`.
    fn iram_with_function(
        literals: &[u32],
        body: impl FnOnce(u32, &dyn Fn(usize) -> u32) -> Vec<u8>,
    ) -> (Vec<u8>, u32, u32) {
        let mut seg = Vec::new();
        for lit in literals {
            seg.extend_from_slice(&lit.to_le_bytes());
        }
        let func_addr = IRAM + seg.len() as u32;
        let lit_addr = |i: usize| IRAM + (i as u32) * 4;
        let code = body(func_addr, &lit_addr);
        let len = code.len() as u32;
        seg.extend_from_slice(&code);
        (seg, func_addr, len)
    }

    fn fixture_with_function(
        sym: &'static str,
        literals: &[u32],
        body: impl FnOnce(u32, &dyn Fn(usize) -> u32) -> Vec<u8>,
    ) -> Vec<u8> {
        let (seg, func_addr, len) = iram_with_function(literals, body);
        let mut fx = ElfFixture::new(func_addr);
        fx.segs.push(FixtureSeg {
            vaddr: IRAM,
            flags: PF_R | PF_X,
            data: seg,
        });
        fx.segs.push(FixtureSeg {
            vaddr: DRAM,
            flags: PF_R | PF_W,
            data: vec![0u8; 16],
        });
        fx.syms.push(FixtureSym {
            name: sym,
            value: func_addr,
            size: len,
        });
        fx.build()
    }

    /// The canonical code shape: two literal loads, `memw`, `s32i`, return.
    fn canonical_store_body(pc: u32, lit: &dyn Fn(usize) -> u32) -> Vec<u8> {
        let mut c = Vec::new();
        c.extend_from_slice(&x_entry_a1_32());
        c.extend_from_slice(&x_l32r(8, pc + c.len() as u32, lit(0)));
        c.extend_from_slice(&x_l32r(9, pc + c.len() as u32, lit(1)));
        c.extend_from_slice(&x_memw());
        c.extend_from_slice(&x_s32i(9, 8, 0));
        c.extend_from_slice(&x_retw_n());
        c
    }

    #[test]
    fn gpio16_check_accepts_l32r_literal_store_in_named_function() {
        let elf = fixture_with_function(
            INIT_SYM,
            &[IO_MUX_GPIO16_REG_ADDR, GPIO16_PULLUP_CFG_VALUE],
            canonical_store_body,
        );
        let ev = verify_gpio16_pullup_in_elf(&elf).expect("store must be proven");
        assert!(ev.named_symbol);
        assert_eq!(ev.function, INIT_SYM);
        assert_eq!(ev.store_pc, ev.function_addr + 3 + 3 + 3 + 3);
    }

    #[test]
    fn gpio16_check_rejects_static_table_only_in_rodata() {
        // A data-only table like the former gpio16.rs GPIO16_INVARIANT_WORDS: the words
        // live in a data segment, but no code stores 0x2B00 to the register.
        let table: [u32; 7] = [
            0x3FF4_904C,
            0x0000_2B00,
            0x3FF4_80C8,
            0x3FF4_8474,
            0x3FF4_4008,
            0x3FF4_4570,
            0x3FF4_4024,
        ];
        let mut rodata = Vec::new();
        for w in table {
            rodata.extend_from_slice(&w.to_le_bytes());
        }
        let (code_seg, func_addr, len) = iram_with_function(&[], |_, _| {
            let mut c = Vec::new();
            c.extend_from_slice(&x_entry_a1_32());
            c.extend_from_slice(&x_retw_n());
            c
        });
        let mut fx = ElfFixture::new(func_addr);
        fx.segs.push(FixtureSeg {
            vaddr: IRAM,
            flags: PF_R | PF_X,
            data: code_seg,
        });
        fx.segs.push(FixtureSeg {
            vaddr: DRAM,
            flags: PF_R | PF_W,
            data: rodata,
        });
        fx.syms.push(FixtureSym {
            name: INIT_SYM,
            value: func_addr,
            size: len,
        });
        let elf = fx.build();
        // The table bytes are present in the image, as the old check required ...
        assert!(contains_subslice(&elf, b"\x4c\x90\xf4\x3f"));
        assert!(contains_subslice(&elf, b"\x00\x2b\x00\x00"));
        // ... but there is no store, so the new check must fail.
        let err = verify_gpio16_pullup_in_elf(&elf).expect_err("table alone must not pass");
        assert!(err.contains("0x3ff4904c"), "{err}");

        // Same with no function symbol at all (fallback path).
        let mut fx2 = ElfFixture::new(IRAM);
        fx2.segs.push(FixtureSeg {
            vaddr: IRAM,
            flags: PF_R | PF_X,
            data: vec![0x36, 0x41, 0x00, 0x1D, 0xF0, 0x00, 0x00, 0x00],
        });
        fx2.segs.push(FixtureSeg {
            vaddr: DRAM,
            flags: PF_R | PF_W,
            data: table.iter().flat_map(|w| w.to_le_bytes()).collect(),
        });
        assert!(verify_gpio16_pullup_in_elf(&fx2.build()).is_err());
    }

    #[test]
    fn gpio16_check_rejects_literal_pool_without_store() {
        // Literals for both words are in the code segment (old substring
        // check would pass), but the store instruction was removed.
        let elf = fixture_with_function(
            INIT_SYM,
            &[IO_MUX_GPIO16_REG_ADDR, GPIO16_PULLUP_CFG_VALUE],
            |pc, lit| {
                let mut c = Vec::new();
                c.extend_from_slice(&x_entry_a1_32());
                c.extend_from_slice(&x_l32r(8, pc + c.len() as u32, lit(0)));
                c.extend_from_slice(&x_l32r(9, pc + c.len() as u32, lit(1)));
                c.extend_from_slice(&x_memw());
                c.extend_from_slice(&x_retw_n());
                c
            },
        );
        assert!(contains_subslice(&elf, b"\x4c\x90\xf4\x3f\x00\x2b\x00\x00"));
        assert!(verify_gpio16_pullup_in_elf(&elf).is_err());
    }

    #[test]
    fn gpio16_check_rejects_wrong_value_or_wrong_register() {
        let wrong_val = fixture_with_function(
            INIT_SYM,
            &[IO_MUX_GPIO16_REG_ADDR, 0x0000_0B00],
            canonical_store_body,
        );
        assert!(verify_gpio16_pullup_in_elf(&wrong_val).is_err());

        let wrong_reg = fixture_with_function(
            INIT_SYM,
            &[0x3FF4_9048, GPIO16_PULLUP_CFG_VALUE],
            canonical_store_body,
        );
        assert!(verify_gpio16_pullup_in_elf(&wrong_reg).is_err());
    }

    #[test]
    fn gpio16_check_tracks_base_offset_movi_n_slli_and_narrow_store() {
        let elf = fixture_with_function(INIT_SYM, &[0x3FF4_9000], |pc, lit| {
            let mut c = Vec::new();
            c.extend_from_slice(&x_entry_a1_32());
            c.extend_from_slice(&x_l32r(8, pc + c.len() as u32, lit(0)));
            c.extend_from_slice(&x_movi_n(9, 0x2B));
            c.extend_from_slice(&x_slli(9, 9, 8));
            c.extend_from_slice(&x_memw());
            c.extend_from_slice(&x_s32i(9, 8, 0x4C));
            c.extend_from_slice(&x_retw_n());
            c
        });
        assert!(verify_gpio16_pullup_in_elf(&elf).is_ok());

        let narrow = fixture_with_function(INIT_SYM, &[0x3FF4_9040], |pc, lit| {
            let mut c = Vec::new();
            c.extend_from_slice(&x_entry_a1_32());
            c.extend_from_slice(&x_l32r(8, pc + c.len() as u32, lit(0)));
            c.extend_from_slice(&x_movi_n(9, 0x2B));
            c.extend_from_slice(&x_slli(9, 9, 8));
            c.extend_from_slice(&x_s32i_n(9, 8, 0xC));
            c.extend_from_slice(&x_retw_n());
            c
        });
        assert!(verify_gpio16_pullup_in_elf(&narrow).is_ok());
    }

    #[test]
    fn gpio16_check_resets_register_knowledge_at_branch_targets() {
        // beqz a2, L ; l32r a9, value ; L: s32i a9, a8, 0
        // On the taken path a9 is unknown, so the store is not proven.
        let elf = fixture_with_function(
            INIT_SYM,
            &[IO_MUX_GPIO16_REG_ADDR, GPIO16_PULLUP_CFG_VALUE],
            |pc, lit| {
                let mut c = Vec::new();
                c.extend_from_slice(&x_entry_a1_32());
                c.extend_from_slice(&x_l32r(8, pc + c.len() as u32, lit(0)));
                let beqz_pc = pc + c.len() as u32;
                let target = beqz_pc + 3 + 3;
                c.extend_from_slice(&x_beqz(2, beqz_pc, target));
                c.extend_from_slice(&x_l32r(9, pc + c.len() as u32, lit(1)));
                c.extend_from_slice(&x_s32i(9, 8, 0));
                c.extend_from_slice(&x_retw_n());
                c
            },
        );
        assert!(verify_gpio16_pullup_in_elf(&elf).is_err());

        // A branch into the middle of an instruction makes the linear decode
        // untrustworthy: fail closed.
        let mid = fixture_with_function(
            INIT_SYM,
            &[IO_MUX_GPIO16_REG_ADDR, GPIO16_PULLUP_CFG_VALUE],
            |pc, lit| {
                let mut c = Vec::new();
                c.extend_from_slice(&x_entry_a1_32());
                let j_pc = pc + c.len() as u32;
                c.extend_from_slice(&x_j(j_pc, j_pc + 3 + 1));
                c.extend_from_slice(&x_l32r(8, pc + c.len() as u32, lit(0)));
                c.extend_from_slice(&x_l32r(9, pc + c.len() as u32, lit(1)));
                c.extend_from_slice(&x_s32i(9, 8, 0));
                c.extend_from_slice(&x_retw_n());
                c
            },
        );
        let err = verify_gpio16_pullup_in_elf(&mid).expect_err("mid-instruction target");
        assert!(err.contains("instruction boundary"), "{err}");
    }

    #[test]
    fn gpio16_check_models_windowed_call_clobbers() {
        // call8 clobbers a8..a15 of the caller: values in a8/a9 are lost.
        let clobbered = fixture_with_function(
            INIT_SYM,
            &[IO_MUX_GPIO16_REG_ADDR, GPIO16_PULLUP_CFG_VALUE],
            |pc, lit| {
                let mut c = Vec::new();
                c.extend_from_slice(&x_entry_a1_32());
                c.extend_from_slice(&x_l32r(8, pc + c.len() as u32, lit(0)));
                c.extend_from_slice(&x_l32r(9, pc + c.len() as u32, lit(1)));
                c.extend_from_slice(&x_call8(pc + c.len() as u32, 0x4007_9000));
                c.extend_from_slice(&x_s32i(9, 8, 0));
                c.extend_from_slice(&x_retw_n());
                c
            },
        );
        assert!(verify_gpio16_pullup_in_elf(&clobbered).is_err());

        // ... but a2..a7 survive a call8.
        let preserved = fixture_with_function(
            INIT_SYM,
            &[IO_MUX_GPIO16_REG_ADDR, GPIO16_PULLUP_CFG_VALUE],
            |pc, lit| {
                let mut c = Vec::new();
                c.extend_from_slice(&x_entry_a1_32());
                c.extend_from_slice(&x_l32r(2, pc + c.len() as u32, lit(0)));
                c.extend_from_slice(&x_l32r(3, pc + c.len() as u32, lit(1)));
                c.extend_from_slice(&x_call8(pc + c.len() as u32, 0x4007_9000));
                c.extend_from_slice(&x_s32i(3, 2, 0));
                c.extend_from_slice(&x_retw_n());
                c
            },
        );
        assert!(verify_gpio16_pullup_in_elf(&preserved).is_ok());
    }

    #[test]
    fn gpio16_check_named_symbol_must_hold_the_store_and_fallback_is_reported() {
        // Named init symbol exists but is empty; store lives in `_start`.
        let mut seg = Vec::new();
        seg.extend_from_slice(&IO_MUX_GPIO16_REG_ADDR.to_le_bytes());
        seg.extend_from_slice(&GPIO16_PULLUP_CFG_VALUE.to_le_bytes());
        let start_addr = IRAM + seg.len() as u32;
        let start_body = canonical_store_body(start_addr, &|i| IRAM + (i as u32) * 4);
        seg.extend_from_slice(&start_body);
        let init_addr = IRAM + seg.len() as u32;
        let init_body = [x_entry_a1_32().to_vec(), x_retw_n().to_vec()].concat();
        seg.extend_from_slice(&init_body);

        let build = |with_named: bool| {
            let mut fx = ElfFixture::new(start_addr);
            fx.segs.push(FixtureSeg {
                vaddr: IRAM,
                flags: PF_R | PF_X,
                data: seg.clone(),
            });
            fx.syms.push(FixtureSym {
                name: "_start",
                value: start_addr,
                size: start_body.len() as u32,
            });
            if with_named {
                fx.syms.push(FixtureSym {
                    name: INIT_SYM,
                    value: init_addr,
                    size: init_body.len() as u32,
                });
            }
            fx.build()
        };

        let err = verify_gpio16_pullup_in_elf(&build(true)).expect_err("named fn lacks store");
        assert!(err.contains("init_gpio16"), "{err}");

        let ev = verify_gpio16_pullup_in_elf(&build(false)).expect("fallback finds _start");
        assert!(!ev.named_symbol);
        assert_eq!(ev.function, "_start");
    }

    #[test]
    fn gpio16_check_ignores_functions_outside_executable_segments_and_needs_symtab() {
        // Symbol points into a non-executable segment containing valid code.
        let (code, _, len) = iram_with_function(
            &[IO_MUX_GPIO16_REG_ADDR, GPIO16_PULLUP_CFG_VALUE],
            canonical_store_body,
        );
        let mut fx = ElfFixture::new(IRAM);
        fx.segs.push(FixtureSeg {
            vaddr: IRAM,
            flags: PF_R | PF_W,
            data: code.clone(),
        });
        fx.syms.push(FixtureSym {
            name: INIT_SYM,
            value: IRAM + 8,
            size: len,
        });
        assert!(verify_gpio16_pullup_in_elf(&fx.build()).is_err());

        let mut stripped = ElfFixture::new(IRAM);
        stripped.segs.push(FixtureSeg {
            vaddr: IRAM,
            flags: PF_R | PF_X,
            data: code,
        });
        stripped.with_symtab = false;
        let err = verify_elf_symbols_missing(&stripped.build());
        assert!(err.contains("symtab"), "{err}");
    }

    fn verify_elf_symbols_missing(elf: &[u8]) -> String {
        verify_gpio16_pullup_in_elf(elf).expect_err("stripped symtab must fail")
    }

    // ------------------------------------------------------------------
    // XTASK-023: zero-GCC gate.
    // ------------------------------------------------------------------

    #[test]
    fn gcc_gate_fails_closed_without_section_headers() {
        let mut elf = build_synthetic_elf_with_comment(None);
        elf[48..50].copy_from_slice(&0u16.to_le_bytes());
        let err = verify_elf_no_gcc_comment(&elf).expect_err("e_shnum == 0 must fail");
        assert!(err.contains("section headers"), "{err}");
    }

    #[test]
    fn gcc_gate_scans_all_non_alloc_sections_and_whole_file() {
        let mut fx = ElfFixture::new(IRAM);
        fx.segs.push(FixtureSeg {
            vaddr: IRAM,
            flags: PF_R | PF_X,
            data: vec![0x36, 0x41, 0x00, 0x00],
        });
        fx.extra.push(FixtureSec {
            name: ".debug_str",
            sh_type: SHT_PROGBITS,
            flags: 0,
            data: b"producer GCC: (crosstool-NG) 13.2.0\0".to_vec(),
        });
        let err = verify_elf_no_gcc_comment(&fx.build()).expect_err("renamed section");
        assert!(err.contains(".debug_str"), "{err}");

        let mut alloc = ElfFixture::new(IRAM);
        alloc.segs.push(FixtureSeg {
            vaddr: IRAM,
            flags: PF_R | PF_X,
            data: b"GCC:\0\0\0\0".to_vec(),
        });
        assert!(verify_elf_no_gcc_comment(&alloc.build()).is_err());

        let mut clean = ElfFixture::new(IRAM);
        clean.segs.push(FixtureSeg {
            vaddr: IRAM,
            flags: PF_R | PF_X,
            data: vec![0x36, 0x41, 0x00, 0x00],
        });
        clean.extra.push(FixtureSec {
            name: ".comment",
            sh_type: SHT_PROGBITS,
            flags: 0,
            data: b"rustc version 1.90.0-nightly\0".to_vec(),
        });
        assert!(verify_elf_no_gcc_comment(&clean.build()).is_ok());
    }

    // ------------------------------------------------------------------
    // XTASK-024: packer layout validation.
    // ------------------------------------------------------------------

    fn layout_elf(entry: u32, segs: &[(u32, u32, usize)]) -> Vec<u8> {
        let mut fx = ElfFixture::new(entry);
        for &(vaddr, flags, len) in segs {
            fx.segs.push(FixtureSeg {
                vaddr,
                flags,
                data: vec![0xA5; len],
            });
        }
        fx.build()
    }

    #[test]
    fn packer_accepts_bootloader_memory_map() {
        let elf = layout_elf(
            0x4007_8000,
            &[
                (0x4007_8000, PF_R | PF_X, 64),
                (0x3FFF_0030, PF_R | PF_W, 16),
            ],
        );
        assert!(pack_esp_bootloader_bin(&elf).is_ok());
        let last = layout_elf(0x4007_FFF8, &[(0x4007_FFF8, PF_R | PF_X, 8)]);
        assert!(pack_esp_bootloader_bin(&last).is_ok());
    }

    /// `(description, e_entry, [(vaddr, flags, len)], expected error fragment)`.
    type LayoutCase = (
        &'static str,
        u32,
        &'static [(u32, u32, usize)],
        &'static str,
    );

    #[test]
    fn packer_rejects_bad_load_addresses_alignment_overlap_and_entry() {
        let cases: &[LayoutCase] = &[
            (
                "flash-mapped IROM",
                0x400D_0000,
                &[(0x400D_0000, PF_R | PF_X, 16)],
                "outside",
            ),
            (
                "high IRAM",
                0x4008_0400,
                &[(0x4008_0400, PF_R | PF_X, 16)],
                "outside",
            ),
            (
                "DRAM end crossing",
                0x4007_8000,
                &[
                    (0x4007_8000, PF_R | PF_X, 4),
                    (0x3FFF_7FF8, PF_R | PF_W, 12),
                ],
                "outside",
            ),
            (
                "IRAM end crossing",
                0x4007_FFFC,
                &[(0x4007_FFFC, PF_R | PF_X, 8)],
                "outside",
            ),
            (
                "unaligned",
                0x4007_8000,
                &[(0x4007_8000, PF_R | PF_X, 4), (0x3FFF_0031, PF_R | PF_W, 4)],
                "aligned",
            ),
            (
                "overlap via padding",
                0x4007_8000,
                &[(0x4007_8000, PF_R | PF_X, 6), (0x4007_8004, PF_R | PF_X, 4)],
                "overlap",
            ),
            (
                "entry not in segment",
                0x4007_9000,
                &[(0x4007_8000, PF_R | PF_X, 16)],
                "entry",
            ),
            (
                "entry in data segment",
                0x3FFF_0030,
                &[
                    (0x4007_8000, PF_R | PF_X, 16),
                    (0x3FFF_0030, PF_R | PF_W, 16),
                ],
                "entry",
            ),
        ];
        for (what, entry, segs, needle) in cases {
            let err = pack_esp_bootloader_bin(&layout_elf(*entry, segs)).expect_err(what);
            assert!(err.contains(needle), "{what}: {err}");
        }
    }

    // ------------------------------------------------------------------
    // XTASK-025: checked arithmetic in the image parser.
    // ------------------------------------------------------------------

    #[test]
    fn wrap_rejects_huge_segment_length_without_panicking() {
        let mut img = vec![0u8; 64];
        img[0] = ESP_IMAGE_HEADER_MAGIC;
        img[1] = 1;
        img[24..28].copy_from_slice(&0x4007_8000u32.to_le_bytes());
        img[28..32].copy_from_slice(&u32::MAX.to_le_bytes());
        let err = wrap_esp_image_to_elf(&img, None).expect_err("huge len");
        assert!(err.contains("Truncated segment 0 payload"), "{err}");
    }

    // ------------------------------------------------------------------
    // XTASK-009 / XTASK-026: artifact discovery, env hygiene, --elf.
    // ------------------------------------------------------------------

    #[test]
    fn find_bootloader_executable_uses_cargo_json_artifact() {
        let stdout = concat!(
            "{\"reason\":\"compiler-artifact\",\"package_id\":\"path+file:///w/crates/esp32-rust-bootloader#0.1.0\",",
            "\"target\":{\"kind\":[\"custom-build\"],\"name\":\"build-script-build\"},\"executable\":null,\"fresh\":true}\n",
            "{\"reason\":\"compiler-artifact\",\"package_id\":\"path+file:///w/crates/esp32-rust-bootloader#0.1.0\",",
            "\"target\":{\"kind\":[\"lib\"],\"name\":\"esp32_rust_bootloader\"},\"executable\":null,\"fresh\":false}\n",
            "not json at all\n",
            "{\"reason\":\"compiler-artifact\",\"package_id\":\"path+file:///w/crates/esp32-rust-bootloader#0.1.0\",",
            "\"target\":{\"kind\":[\"bin\"],\"name\":\"esp32-rust-bootloader\"},",
            "\"executable\":\"C:\\\\custom tgt\\\\xtensa-esp32-none-elf\\\\release\\\\esp32-rust-bootloader\",\"fresh\":false}\n",
            "{\"reason\":\"build-finished\",\"success\":true}\n",
        );
        let art = find_bootloader_executable(stdout).expect("artifact");
        assert_eq!(
            art.path,
            PathBuf::from("C:\\custom tgt\\xtensa-esp32-none-elf\\release\\esp32-rust-bootloader")
        );
        assert!(!art.fresh);

        let none = "{\"reason\":\"build-finished\",\"success\":true}\n";
        assert!(find_bootloader_executable(none).is_err());

        let dup = concat!(
            "{\"reason\":\"compiler-artifact\",\"target\":{\"kind\":[\"bin\"],\"name\":\"esp32-rust-bootloader\"},\"executable\":\"/a/x\",\"fresh\":true}\n",
            "{\"reason\":\"compiler-artifact\",\"target\":{\"kind\":[\"bin\"],\"name\":\"esp32-rust-bootloader\"},\"executable\":\"/b/x\",\"fresh\":true}\n",
        );
        assert!(find_bootloader_executable(dup).is_err());
    }

    #[test]
    fn json_parser_handles_escapes_unicode_and_rejects_garbage() {
        let v = parse_json(r#"{"a":[1,-2.5e3,true,false,null],"s":"\u00e9\ud83d\ude00\n\"\/"}"#)
            .expect("valid json");
        assert_eq!(
            v.get("s").and_then(JsonValue::as_str),
            Some("\u{e9}\u{1F600}\n\"/")
        );
        assert!(parse_json("{\"a\":}").is_err());
        assert!(parse_json("{\"a\":1} x").is_err());
        assert!(parse_json(&"[".repeat(1000)).is_err());
    }

    #[test]
    fn build_command_clears_rustflags_and_requests_json() {
        let cmd = bootloader_build_command(Path::new("."));
        let args: Vec<String> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(args
            .iter()
            .any(|a| a == "--message-format=json-render-diagnostics"));
        let removed: Vec<String> = cmd
            .get_envs()
            .filter(|(_, v)| v.is_none())
            .map(|(k, _)| k.to_string_lossy().into_owned())
            .collect();
        for key in [
            "RUSTFLAGS",
            "CARGO_ENCODED_RUSTFLAGS",
            "RUSTUP_TOOLCHAIN",
            "RUSTC",
        ] {
            assert!(removed.iter().any(|k| k == key), "{key} not removed");
        }
    }

    #[test]
    fn artifact_freshness_rule() {
        use std::time::{Duration, SystemTime};
        let start = SystemTime::now();
        let old = start - Duration::from_secs(3600);
        assert!(check_artifact_freshness(true, old, start).is_ok());
        assert!(check_artifact_freshness(false, start, start).is_ok());
        assert!(check_artifact_freshness(false, old, start).is_err());
    }

    #[test]
    fn elf_override_skips_build() {
        let parsed = parse_build_bootloader_args(&["--elf".to_string(), "x.elf".to_string()])
            .expect("parse")
            .expect("args");
        assert_eq!(parsed.elf_override, Some(PathBuf::from("x.elf")));
        // A nonexistent prebuilt ELF must fail at read time, never by running
        // cargo; the message names the prebuilt path.
        let err = run_build_bootloader(&[
            "--elf".to_string(),
            "/nonexistent/definitely-missing.elf".to_string(),
        ])
        .expect_err("missing file");
        assert!(err.contains("prebuilt"), "{err}");
        assert!(err.contains("definitely-missing.elf"), "{err}");
    }

    // ------------------------------------------------------------------
    // C1A7-PROC-07: toolchain discovery.
    // ------------------------------------------------------------------

    #[test]
    fn rustup_home_prefers_env_then_home() {
        use std::ffi::OsString;
        assert_eq!(
            rustup_home_dir(
                Some(OsString::from("/opt/rustup")),
                Some(OsString::from("/h"))
            ),
            Some(PathBuf::from("/opt/rustup"))
        );
        assert_eq!(
            rustup_home_dir(Some(OsString::new()), Some(OsString::from("/h"))),
            Some(PathBuf::from("/h").join(".rustup"))
        );
        assert_eq!(rustup_home_dir(None, None), None);
    }

    #[test]
    fn toolchain_versions_sort_numerically() {
        assert!(
            toolchain_version_key("esp-13.2.0_20230928")
                > toolchain_version_key("esp-9.9.0_20990101")
        );
        assert!(
            toolchain_version_key("esp-14.2.0_20240906")
                > toolchain_version_key("esp-14.2.0_20240101")
        );

        let root = std::env::temp_dir().join(format!("xtask-rustup-test-{}", std::process::id()));
        let base = root.join("toolchains").join("esp").join("xtensa-esp-elf");
        for ver in [
            "esp-9.9.0_20990101",
            "esp-13.2.0_20230928",
            "esp-12.2.0_20230208",
        ] {
            let bin = base.join(ver).join("xtensa-esp-elf").join("bin");
            fs::create_dir_all(&bin).expect("mkdir");
            fs::write(bin.join("xtensa-esp32-elf-gcc"), b"").expect("touch");
        }
        let dirs = find_xtensa_gcc_bin_dirs_under(&root);
        let _ = fs::remove_dir_all(&root);
        assert_eq!(dirs.len(), 3);
        assert!(dirs[0].to_string_lossy().contains("esp-13.2.0"));
        assert!(dirs[2].to_string_lossy().contains("esp-9.9.0"));
    }

    #[test]
    fn segment_slice_rejects_u32_address_wraparound() {
        let data = [0xAAu8; 32];
        let seg = PtLoad {
            index: 0,
            vaddr: 0xFFFF_FFF0,
            memsz: 32,
            flags: PF_R | PF_X,
            data: &data,
        };

        // Exact end of the 32-bit address space [0xFFFF_FFFC..=0xFFFF_FFFF] is valid.
        assert_eq!(segment_slice(&seg, 0xFFFF_FFFC, 4), Some(&data[12..16]));
        assert_eq!(segment_slice(&seg, 0xFFFF_FFFF, 1), Some(&data[15..16]));
        assert_eq!(segment_slice(&seg, 0xFFFF_FFF0, 16), Some(&data[0..16]));

        // Any slice that crosses past u32::MAX must fail closed.
        assert_eq!(segment_slice(&seg, 0xFFFF_FFFD, 4), None);
        assert_eq!(segment_slice(&seg, 0xFFFF_FFFE, 4), None);
        assert_eq!(segment_slice(&seg, 0xFFFF_FFFF, 2), None);
        assert_eq!(segment_slice(&seg, 0xFFFF_FFF0, 17), None);
        assert_eq!(read_loaded_u32(&[seg], 0xFFFF_FFFD), None);
        assert_eq!(read_loaded_u32(&[seg], 0xFFFF_FFFC), Some(0xAAAA_AAAA));
    }
}
