//! OTADATA dual-sector selection and rollback state machine.
//!
//! Evaluates dual-sector OTA selection records, computes IEEE 802.3 CRC32
//! checksums matching ESP-IDF `bootloader_common_ota_select_crc`, and applies
//! the ESP-IDF `CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE` transitions
//! (`New -> PendingVerify`, `PendingVerify -> Aborted`).
//!
//! The active record is the valid, bootable copy with the numerically
//! largest `ota_seq` (ESP-IDF `max(ota_seq)`, sector 0 on a tie). Otadata
//! write failures are non-fatal ([`OtaSelection::write_error`]), and
//! [`mark_selected_image_failed`] records a selected image that later failed
//! verification or loading.

use crate::partitions::{
    PartitionLayout, PartitionSpan, FLASH_SIZE_BYTES, MIN_PARTITION_OFFSET, OTADATA_MIN_SIZE,
};
use crate::rom_boundary::{AlignedBounce64, FlashError, FlashIo, FLASH_SECTOR_SIZE};

/// Reflected polynomial used for ESP32 OTADATA CRC32 calculation.
const CRC32_POLYNOMIAL_REFLECTED: u32 = 0xEDB8_8320;

/// Maximum number of boot candidates returned by OTADATA selection
/// (16 OTA + 1 factory).
pub const MAX_BOOT_CANDIDATES: usize = 17;

const _: () = assert!(MAX_BOOT_CANDIDATES >= 17);

/// Computes the ESP-IDF `bootloader_common_ota_select_crc` over `ota_seq`.
///
/// Uses `init = 0x0000_0000`, reflected polynomial `0xEDB8_8320`, and final
/// bitwise NOT (`!crc`) across the 4 little-endian bytes of `ota_seq`.
#[must_use]
pub const fn crc32_esp_ota(ota_seq: u32) -> u32 {
    let bytes = ota_seq.to_le_bytes();
    let mut crc: u32 = 0x0000_0000;
    let mut i = 0;
    while i < 4 {
        crc ^= bytes[i] as u32;
        let mut bit = 0;
        while bit < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ CRC32_POLYNOMIAL_REFLECTED;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        i += 1;
    }
    !crc
}

/// Lifecycle state of an OTA application image stored in `otadata`.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OtaImgState {
    /// Newly flashed image awaiting initial boot observation (`0x0000_0000`).
    New = 0,
    /// Bootloader transitioned state awaiting runtime confirmation (`0x0000_0001`).
    PendingVerify = 1,
    /// Runtime confirmed operational state (`0x0000_0002`).
    Valid = 2,
    /// Explicitly invalidated image (`0x0000_0003`).
    Invalid = 3,
    /// Image verification failed or aborted on boot (`0x0000_0004`).
    Aborted = 4,
    /// Erased or uninitialized state (`0xFFFF_FFFF`).
    Undefined = 0xFFFF_FFFF,
}

impl OtaImgState {
    /// Converts a raw 32-bit state field into an [`OtaImgState`].
    ///
    /// Unknown values default to [`Self::Undefined`].
    #[inline]
    #[must_use]
    pub const fn from_u32(val: u32) -> Self {
        match val {
            0 => Self::New,
            1 => Self::PendingVerify,
            2 => Self::Valid,
            3 => Self::Invalid,
            4 => Self::Aborted,
            _ => Self::Undefined,
        }
    }
}

/// 32-byte dual-sector OTA selection entry (`esp_ota_select_entry_t`).
#[repr(C, align(4))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OtaSelectEntry {
    /// Monotonically increasing sequence number (`1..=u32::MAX - 1`).
    pub ota_seq: u32,
    /// Label or padding bytes.
    pub seq_label: [u8; 20],
    /// Current image state as raw `u32`.
    pub ota_state: u32,
    /// CRC32 over `ota_seq`.
    pub crc: u32,
}

impl OtaSelectEntry {
    /// Creates a new [`OtaSelectEntry`] with sequence number, state,
    /// and computed CRC32.
    #[must_use]
    pub const fn new(ota_seq: u32, state: OtaImgState) -> Self {
        Self {
            ota_seq,
            seq_label: [0xFFu8; 20],
            ota_state: state as u32,
            crc: crc32_esp_ota(ota_seq),
        }
    }

    /// Deserializes a 32-byte array into an [`OtaSelectEntry`].
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        let ota_seq = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let mut seq_label = [0u8; 20];
        let mut i = 0;
        while i < 20 {
            seq_label[i] = bytes[4 + i];
            i += 1;
        }
        let ota_state = u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let crc = u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        Self {
            ota_seq,
            seq_label,
            ota_state,
            crc,
        }
    }

    /// Serializes this entry into a 32-byte array for flash storage.
    #[must_use]
    pub const fn to_bytes(&self) -> [u8; 32] {
        let mut out = [0xFFu8; 32];
        let seq_b = self.ota_seq.to_le_bytes();
        out[0] = seq_b[0];
        out[1] = seq_b[1];
        out[2] = seq_b[2];
        out[3] = seq_b[3];

        let mut i = 0;
        while i < 20 {
            out[4 + i] = self.seq_label[i];
            i += 1;
        }

        let st_b = self.ota_state.to_le_bytes();
        out[24] = st_b[0];
        out[25] = st_b[1];
        out[26] = st_b[2];
        out[27] = st_b[3];

        let crc_b = self.crc.to_le_bytes();
        out[28] = crc_b[0];
        out[29] = crc_b[1];
        out[30] = crc_b[2];
        out[31] = crc_b[3];
        out
    }

    /// Returns the parsed [`OtaImgState`].
    #[inline]
    #[must_use]
    pub const fn state(&self) -> OtaImgState {
        OtaImgState::from_u32(self.ota_state)
    }

    /// Returns `true` if `ota_seq` is initialized and `crc` matches
    /// `crc32_esp_ota(ota_seq)`.
    #[inline]
    #[must_use]
    pub const fn is_valid(&self) -> bool {
        self.ota_seq != 0 && self.ota_seq != u32::MAX && self.crc == crc32_esp_ota(self.ota_seq)
    }

    /// Returns `true` if this entry has a valid CRC and is not in
    /// `Invalid` or `Aborted` state.
    #[inline]
    #[must_use]
    pub const fn is_bootable(&self) -> bool {
        if !self.is_valid() {
            return false;
        }
        let st = self.state();
        !matches!(st, OtaImgState::Invalid | OtaImgState::Aborted)
    }
}

/// Errors occurring during OTADATA reading, parsing, or state mutation.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OtaSelectError {
    /// Low-level SPI flash failure.
    Flash(FlashError),
    /// Partition table does not contain valid or sufficient bootable partitions.
    InvalidOtaData,
}

impl core::fmt::Display for OtaSelectError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Flash(err) => write!(f, "Flash I/O error: {err:?}"),
            Self::InvalidOtaData => write!(f, "Invalid or missing OTADATA configuration"),
        }
    }
}

impl From<FlashError> for OtaSelectError {
    #[inline]
    fn from(err: FlashError) -> Self {
        Self::Flash(err)
    }
}

/// Boot target candidate describing an application partition to boot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootCandidate {
    /// Slot index (`0..15` for OTA slots, `0` for factory).
    pub slot_index: usize,
    /// Partition offset and size span.
    pub span: PartitionSpan,
    /// `true` if this candidate points to an OTA slot, `false` for factory.
    pub is_ota: bool,
}

#[derive(Clone, Copy)]
enum ActiveCopy {
    Copy0,
    Copy1,
}

/// The otadata record that decided the first OTA boot candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SelectedOtaEntry {
    /// Flash offset of the otadata sector holding this record.
    pub sector_offset: u32,
    /// The record as intended to be stored after this boot's transition
    /// (e.g. already `PendingVerify` for a freshly armed `New` image).
    pub entry: OtaSelectEntry,
    /// OTA slot index (`(ota_seq - 1) % ota_count`) this record selects.
    pub slot_index: usize,
}

/// Result of OTADATA evaluation: ordered boot candidates plus diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OtaSelection {
    /// Ordered boot candidates (first entry is the preferred image).
    pub candidates: [Option<BootCandidate>; MAX_BOOT_CANDIDATES],
    /// Otadata record that selected the preferred OTA slot, if any
    /// (`None` for blank otadata or factory/round-robin fallback).
    pub selected: Option<SelectedOtaEntry>,
    /// First otadata erase/write failure seen during state transitions.
    ///
    /// Non-fatal, matching ESP-IDF which ignores `write_otadata` results in
    /// the bootloader: the candidates still reflect the in-RAM transition
    /// (an image whose `PendingVerify -> Aborted` write failed is excluded).
    pub write_error: Option<OtaSelectError>,
}

/// ESP-IDF `bootloader_common_select_otadata(.., max = true)` ordering:
/// plain numeric comparison, no serial-number wraparound (`u32::MAX` is
/// reserved as the erased value, so `ota_seq` never wraps in ESP-IDF).
#[inline]
const fn is_seq_newer(a: u32, b: u32) -> bool {
    a > b
}

#[inline]
const fn is_seq_newer_or_eq(a: u32, b: u32) -> bool {
    a >= b
}

#[inline]
const fn is_excluded_state(entry: &OtaSelectEntry) -> bool {
    entry.is_valid() && matches!(entry.state(), OtaImgState::Aborted | OtaImgState::Invalid)
}

fn slot_for_seq(ota_seq: u32, ota_count: u8) -> Result<usize, OtaSelectError> {
    if ota_count == 0 || (ota_count as usize) > 16 {
        return Err(OtaSelectError::InvalidOtaData);
    }
    let zero_based = ota_seq
        .checked_sub(1)
        .ok_or(OtaSelectError::InvalidOtaData)?;
    Ok((zero_based % u32::from(ota_count)) as usize)
}

fn push_candidate(
    candidates: &mut [Option<BootCandidate>; MAX_BOOT_CANDIDATES],
    idx: &mut usize,
    cand: BootCandidate,
) {
    if *idx < candidates.len() {
        candidates[*idx] = Some(cand);
        *idx += 1;
    }
}

fn pick_active(e0: &OtaSelectEntry, e1: &OtaSelectEntry) -> Option<ActiveCopy> {
    let b0 = e0.is_bootable();
    let b1 = e1.is_bootable();
    match (b0, b1) {
        (true, true) => {
            if is_seq_newer_or_eq(e0.ota_seq, e1.ota_seq) {
                Some(ActiveCopy::Copy0)
            } else {
                Some(ActiveCopy::Copy1)
            }
        }
        (true, false) => Some(ActiveCopy::Copy0),
        (false, true) => Some(ActiveCopy::Copy1),
        (false, false) => None,
    }
}

fn build_ota_candidates(
    layout: &PartitionLayout,
    ota_seq: u32,
    excluded_mask: u16,
) -> Result<[Option<BootCandidate>; MAX_BOOT_CANDIDATES], OtaSelectError> {
    let mut candidates = [None; MAX_BOOT_CANDIDATES];
    if layout.ota_count == 0 {
        return build_fallback_candidates(layout, excluded_mask);
    }
    let ota_count = layout.ota_count as usize;
    if ota_count > 16 {
        return Err(OtaSelectError::InvalidOtaData);
    }
    let active_slot = slot_for_seq(ota_seq, layout.ota_count)?;
    let mut idx = 0;

    // 1. Active slot (skipped if marked aborted/invalid)
    if (excluded_mask & (1u16 << active_slot)) == 0 {
        if let Some(span) = layout.ota_slots[active_slot] {
            push_candidate(
                &mut candidates,
                &mut idx,
                BootCandidate {
                    slot_index: active_slot,
                    span,
                    is_ota: true,
                },
            );
        }
    }

    // 2. Remaining OTA slots in round-robin order, skipping excluded slots
    let mut step = 1;
    while step < ota_count {
        let slot = (active_slot + step) % ota_count;
        if (excluded_mask & (1u16 << slot)) == 0 {
            if let Some(span) = layout.ota_slots[slot] {
                push_candidate(
                    &mut candidates,
                    &mut idx,
                    BootCandidate {
                        slot_index: slot,
                        span,
                        is_ota: true,
                    },
                );
            }
        }
        step += 1;
    }

    // 3. Factory fallback if present
    if let Some(factory) = layout.factory {
        push_candidate(
            &mut candidates,
            &mut idx,
            BootCandidate {
                slot_index: 0,
                span: factory,
                is_ota: false,
            },
        );
    }

    if idx == 0 {
        return Err(OtaSelectError::InvalidOtaData);
    }

    Ok(candidates)
}

fn build_fallback_candidates(
    layout: &PartitionLayout,
    excluded_mask: u16,
) -> Result<[Option<BootCandidate>; MAX_BOOT_CANDIDATES], OtaSelectError> {
    let mut candidates = [None; MAX_BOOT_CANDIDATES];
    let ota_count = layout.ota_count as usize;
    if ota_count > 16 {
        return Err(OtaSelectError::InvalidOtaData);
    }
    let mut idx = 0;

    if let Some(factory) = layout.factory {
        push_candidate(
            &mut candidates,
            &mut idx,
            BootCandidate {
                slot_index: 0,
                span: factory,
                is_ota: false,
            },
        );
    }

    let mut slot = 0;
    while slot < ota_count {
        if (excluded_mask & (1u16 << slot)) == 0 {
            if let Some(span) = layout.ota_slots[slot] {
                push_candidate(
                    &mut candidates,
                    &mut idx,
                    BootCandidate {
                        slot_index: slot,
                        span,
                        is_ota: true,
                    },
                );
            }
        }
        slot += 1;
    }

    if idx == 0 {
        return Err(OtaSelectError::InvalidOtaData);
    }

    Ok(candidates)
}

fn write_otadata_sector<F: FlashIo>(
    flash: &mut F,
    offset: u32,
    entry: &OtaSelectEntry,
) -> Result<(), OtaSelectError> {
    let sector_size = FLASH_SECTOR_SIZE as u32;
    if offset < MIN_PARTITION_OFFSET || (offset & (sector_size - 1)) != 0 {
        return Err(OtaSelectError::InvalidOtaData);
    }
    let end = offset
        .checked_add(sector_size)
        .ok_or(OtaSelectError::InvalidOtaData)?;
    if end > FLASH_SIZE_BYTES {
        return Err(OtaSelectError::InvalidOtaData);
    }
    let sec_idx = offset / sector_size;
    flash.erase_sector(sec_idx)?;
    flash.write(offset, &entry.to_bytes())?;
    Ok(())
}

/// Records a non-fatal otadata write result; returns `true` on success.
fn note_write(result: Result<(), OtaSelectError>, first_err: &mut Option<OtaSelectError>) -> bool {
    match result {
        Ok(()) => true,
        Err(err) => {
            if first_err.is_none() {
                *first_err = Some(err);
            }
            false
        }
    }
}

fn selected_record(
    sector_offset: u32,
    entry: OtaSelectEntry,
    ota_count: u8,
) -> Option<SelectedOtaEntry> {
    let slot_index = slot_for_seq(entry.ota_seq, ota_count).ok()?;
    Some(SelectedOtaEntry {
        sector_offset,
        entry,
        slot_index,
    })
}

fn collect_excluded_mask(
    entry0: &OtaSelectEntry,
    entry1: &OtaSelectEntry,
    ota_count: u8,
) -> Result<u16, OtaSelectError> {
    let mut mask = 0u16;
    if ota_count == 0 {
        return Ok(0);
    }
    if (ota_count as usize) > 16 {
        return Err(OtaSelectError::InvalidOtaData);
    }
    if is_excluded_state(entry0) {
        let s0 = slot_for_seq(entry0.ota_seq, ota_count)?;
        let superseded = entry1.is_bootable()
            && slot_for_seq(entry1.ota_seq, ota_count).ok() == Some(s0)
            && is_seq_newer(entry1.ota_seq, entry0.ota_seq);
        if !superseded {
            mask |= 1u16 << s0;
        }
    }
    if is_excluded_state(entry1) {
        let s1 = slot_for_seq(entry1.ota_seq, ota_count)?;
        let superseded = entry0.is_bootable()
            && slot_for_seq(entry0.ota_seq, ota_count).ok() == Some(s1)
            && is_seq_newer(entry0.ota_seq, entry1.ota_seq);
        if !superseded {
            mask |= 1u16 << s1;
        }
    }
    Ok(mask)
}

/// Validates the `otadata` span and returns `(sector0, sector1)` offsets.
fn otadata_sector_offsets(otadata: PartitionSpan) -> Result<(u32, u32), OtaSelectError> {
    let sector_size = FLASH_SECTOR_SIZE as u32;
    if otadata.size < OTADATA_MIN_SIZE
        || otadata.offset < MIN_PARTITION_OFFSET
        || (otadata.offset & (sector_size - 1)) != 0
    {
        return Err(OtaSelectError::InvalidOtaData);
    }
    let end = otadata
        .offset
        .checked_add(otadata.size)
        .ok_or(OtaSelectError::InvalidOtaData)?;
    if end > FLASH_SIZE_BYTES {
        return Err(OtaSelectError::InvalidOtaData);
    }
    let sec1_offset = otadata
        .offset
        .checked_add(sector_size)
        .ok_or(OtaSelectError::InvalidOtaData)?;
    let sec1_end = sec1_offset
        .checked_add(sector_size)
        .ok_or(OtaSelectError::InvalidOtaData)?;
    if sec1_end > FLASH_SIZE_BYTES {
        return Err(OtaSelectError::InvalidOtaData);
    }
    Ok((otadata.offset, sec1_offset))
}

fn read_entry<F: FlashIo>(flash: &mut F, offset: u32) -> Result<OtaSelectEntry, OtaSelectError> {
    let mut bounce = AlignedBounce64::new();
    flash.read(offset, &mut bounce.bytes[..32])?;
    let mut raw = [0u8; 32];
    let mut k = 0;
    while k < 32 {
        raw[k] = bounce.bytes[k];
        k += 1;
    }
    Ok(OtaSelectEntry::from_bytes(raw))
}

/// Evaluates dual-sector OTADATA, performs rollback state updates,
/// and returns boot candidates plus non-fatal write diagnostics.
///
/// Sector 0 resides at `otadata.offset`, and Sector 1 resides at
/// `otadata.offset + 0x1000`. Rejects `otadata` offsets below `0x9000`,
/// unaligned to 4 KiB, smaller than `0x2000`, or exceeding 4 MiB flash.
///
/// Active record: the bootable copy with the numerically larger `ota_seq`
/// (sector 0 on a tie), as in ESP-IDF. Transitions
/// (`CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE` semantics):
///
/// * `New` -> `PendingVerify`, then boot that slot.
/// * `PendingVerify` -> `Aborted`, exclude that slot, then re-evaluate the
///   alternate copy; an alternate `New` is armed as `PendingVerify` before it
///   boots, an alternate `PendingVerify` is aborted too.
///
/// Erase/write failures never abort the boot (ESP-IDF ignores them): the
/// first one is reported in [`OtaSelection::write_error`]. The in-RAM
/// exclusion of an image that should have been aborted always applies, so a
/// `PendingVerify` image is never booted a second time. When the abort of
/// the active record fails to persist, the alternate sector is left
/// untouched so at least one intact record survives a power loss.
///
/// Only otadata read failures and layouts with no bootable candidate are
/// returned as errors.
pub fn select_otadata<F: FlashIo>(
    flash: &mut F,
    layout: &PartitionLayout,
) -> Result<OtaSelection, OtaSelectError> {
    let mut write_error = None;
    let Some(otadata) = layout.otadata else {
        return Ok(OtaSelection {
            candidates: build_fallback_candidates(layout, 0)?,
            selected: None,
            write_error,
        });
    };
    let (sec0_offset, sec1_offset) = otadata_sector_offsets(otadata)?;

    let entry0 = read_entry(flash, sec0_offset)?;
    let entry1 = read_entry(flash, sec1_offset)?;

    let mut excluded_mask = collect_excluded_mask(&entry0, &entry1, layout.ota_count)?;

    let (active_entry, active_offset, alt_entry, alt_offset) = match pick_active(&entry0, &entry1) {
        Some(ActiveCopy::Copy0) => (entry0, sec0_offset, entry1, sec1_offset),
        Some(ActiveCopy::Copy1) => (entry1, sec1_offset, entry0, sec0_offset),
        None => {
            return Ok(OtaSelection {
                candidates: build_fallback_candidates(layout, excluded_mask)?,
                selected: None,
                write_error,
            })
        }
    };

    let (candidates, selected) = match active_entry.state() {
        OtaImgState::PendingVerify => {
            // Active image was never confirmed -> mark Aborted. The slot is
            // excluded in RAM whether or not the write persisted.
            let mut aborted_entry = active_entry;
            aborted_entry.ota_state = OtaImgState::Aborted as u32;
            let abort_persisted = note_write(
                write_otadata_sector(flash, active_offset, &aborted_entry),
                &mut write_error,
            );
            if layout.ota_count > 0 {
                let aborted_slot = slot_for_seq(active_entry.ota_seq, layout.ota_count)?;
                excluded_mask |= 1u16 << aborted_slot;
            }

            if alt_entry.is_bootable() {
                match alt_entry.state() {
                    OtaImgState::New => {
                        // Arm rollback for the alternate image before it boots.
                        let mut alt_pv = alt_entry;
                        alt_pv.ota_state = OtaImgState::PendingVerify as u32;
                        if abort_persisted {
                            note_write(
                                write_otadata_sector(flash, alt_offset, &alt_pv),
                                &mut write_error,
                            );
                        }
                        (
                            build_ota_candidates(layout, alt_entry.ota_seq, excluded_mask)?,
                            selected_record(alt_offset, alt_pv, layout.ota_count),
                        )
                    }
                    OtaImgState::PendingVerify => {
                        let mut alt_aborted = alt_entry;
                        alt_aborted.ota_state = OtaImgState::Aborted as u32;
                        if abort_persisted {
                            note_write(
                                write_otadata_sector(flash, alt_offset, &alt_aborted),
                                &mut write_error,
                            );
                        }
                        if layout.ota_count > 0 {
                            let alt_slot = slot_for_seq(alt_entry.ota_seq, layout.ota_count)?;
                            excluded_mask |= 1u16 << alt_slot;
                        }
                        (build_fallback_candidates(layout, excluded_mask)?, None)
                    }
                    _ => (
                        build_ota_candidates(layout, alt_entry.ota_seq, excluded_mask)?,
                        selected_record(alt_offset, alt_entry, layout.ota_count),
                    ),
                }
            } else {
                (build_fallback_candidates(layout, excluded_mask)?, None)
            }
        }
        OtaImgState::New => {
            // First boot of new OTA image -> PendingVerify. Boot it even if
            // the write fails (ESP-IDF behaviour).
            let mut new_pv = active_entry;
            new_pv.ota_state = OtaImgState::PendingVerify as u32;
            note_write(
                write_otadata_sector(flash, active_offset, &new_pv),
                &mut write_error,
            );
            (
                build_ota_candidates(layout, active_entry.ota_seq, excluded_mask)?,
                selected_record(active_offset, new_pv, layout.ota_count),
            )
        }
        _ => (
            build_ota_candidates(layout, active_entry.ota_seq, excluded_mask)?,
            selected_record(active_offset, active_entry, layout.ota_count),
        ),
    };

    Ok(OtaSelection {
        candidates,
        selected,
        write_error,
    })
}

/// Evaluates OTADATA like [`select_otadata`] and returns only the ordered
/// boot candidates.
///
/// Otadata erase/write failures are non-fatal and are not reported here;
/// use [`select_otadata`] to observe them.
pub fn select_and_update_otadata<F: FlashIo>(
    flash: &mut F,
    layout: &PartitionLayout,
) -> Result<[Option<BootCandidate>; MAX_BOOT_CANDIDATES], OtaSelectError> {
    select_otadata(flash, layout).map(|sel| sel.candidates)
}

/// Marks the otadata record that selected `failed` as `Invalid` after that
/// image failed verification or loading.
///
/// Returns `Ok(true)` if the record was rewritten, and `Ok(false)` without
/// touching flash when `failed` is not the OTA slot chosen by otadata (a
/// fallback candidate or factory), when nothing was selected, or when
/// `selection` already recorded a write failure (rewriting a sector while the
/// other copy may be unpersisted could leave no intact record on power loss).
/// Only the selected record's sector is erased and rewritten; the other copy
/// is untouched. Errors are diagnostic only: the caller should still try the
/// next candidate.
pub fn mark_selected_image_failed<F: FlashIo>(
    flash: &mut F,
    layout: &PartitionLayout,
    selection: &OtaSelection,
    failed: &BootCandidate,
) -> Result<bool, OtaSelectError> {
    if selection.write_error.is_some() || !failed.is_ota {
        return Ok(false);
    }
    let Some(record) = selection.selected else {
        return Ok(false);
    };
    if record.slot_index != failed.slot_index {
        return Ok(false);
    }
    let otadata = layout.otadata.ok_or(OtaSelectError::InvalidOtaData)?;
    let (sec0_offset, sec1_offset) = otadata_sector_offsets(otadata)?;
    if record.sector_offset != sec0_offset && record.sector_offset != sec1_offset {
        return Err(OtaSelectError::InvalidOtaData);
    }
    if !record.entry.is_valid() {
        return Err(OtaSelectError::InvalidOtaData);
    }
    let mut invalid = record.entry;
    invalid.ota_state = OtaImgState::Invalid as u32;
    write_otadata_sector(flash, record.sector_offset, &invalid)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rom_boundary::MockFlash;

    #[test]
    fn crc32_esp_ota_matches_expected() {
        let expected = crc32_esp_ota(1);
        let bytes = 1u32.to_le_bytes();
        let mut crc: u32 = 0;
        let mut i = 0;
        while i < 4 {
            crc ^= bytes[i] as u32;
            let mut bit = 0;
            while bit < 8 {
                if (crc & 1) != 0 {
                    crc = (crc >> 1) ^ 0xEDB8_8320;
                } else {
                    crc >>= 1;
                }
                bit += 1;
            }
            i += 1;
        }
        assert_eq!(expected, !crc);
    }

    const TEST_OTADATA_OFFSET: u32 = 0x9000;

    fn test_layout(factory: Option<PartitionSpan>) -> PartitionLayout {
        PartitionLayout {
            otadata: Some(PartitionSpan {
                offset: TEST_OTADATA_OFFSET,
                size: 0x2000,
            }),
            factory,
            ota_slots: {
                let mut s = [None; 16];
                s[0] = Some(PartitionSpan {
                    offset: 0x20000,
                    size: 0x100000,
                });
                s[1] = Some(PartitionSpan {
                    offset: 0x120000,
                    size: 0x100000,
                });
                s
            },
            ota_count: 2,
        }
    }

    struct CountingFlash<const SLOTS: usize> {
        inner: MockFlash<SLOTS>,
        erases: usize,
    }

    impl<const SLOTS: usize> CountingFlash<SLOTS> {
        const fn new() -> Self {
            Self {
                inner: MockFlash::new(),
                erases: 0,
            }
        }
    }

    impl<const SLOTS: usize> FlashIo for CountingFlash<SLOTS> {
        fn read(&mut self, offset: u32, buf: &mut [u8]) -> Result<(), FlashError> {
            self.inner.read(offset, buf)
        }

        fn write(&mut self, offset: u32, data: &[u8]) -> Result<(), FlashError> {
            self.inner.write(offset, data)
        }

        fn erase_sector(&mut self, sector: u32) -> Result<(), FlashError> {
            self.erases += 1;
            self.inner.erase_sector(sector)
        }
    }

    #[test]
    fn empty_otadata_falls_back_to_ota_slots() {
        let mut mock = MockFlash::<12>::new();
        let layout = test_layout(None);

        let candidates = select_and_update_otadata(&mut mock, &layout).expect("select");
        assert_eq!(
            candidates[0],
            Some(BootCandidate {
                slot_index: 0,
                span: PartitionSpan {
                    offset: 0x20000,
                    size: 0x100000,
                },
                is_ota: true,
            })
        );
        assert_eq!(
            candidates[1],
            Some(BootCandidate {
                slot_index: 1,
                span: PartitionSpan {
                    offset: 0x120000,
                    size: 0x100000,
                },
                is_ota: true,
            })
        );
    }

    #[test]
    fn new_transitions_to_pending_verify_in_flash() {
        let mut mock = MockFlash::<12>::new();
        let entry0 = OtaSelectEntry::new(1, OtaImgState::New);
        mock.write_raw(TEST_OTADATA_OFFSET, &entry0.to_bytes())
            .expect("write entry");

        let layout = test_layout(None);

        let candidates = select_and_update_otadata(&mut mock, &layout).expect("select");
        assert_eq!(
            candidates[0],
            Some(BootCandidate {
                slot_index: 0,
                span: PartitionSpan {
                    offset: 0x20000,
                    size: 0x100000,
                },
                is_ota: true,
            })
        );

        // Verify flash state updated to PendingVerify
        let mut bounce = AlignedBounce64::new();
        mock.read(TEST_OTADATA_OFFSET, &mut bounce.bytes[..32])
            .expect("read");
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&bounce.bytes[..32]);
        let readback = OtaSelectEntry::from_bytes(bytes);
        assert_eq!(readback.state(), OtaImgState::PendingVerify);
    }

    #[test]
    fn pending_verify_aborts_and_falls_back_to_alt_copy() {
        let mut mock = MockFlash::<12>::new();
        let entry0 = OtaSelectEntry::new(2, OtaImgState::PendingVerify);
        let entry1 = OtaSelectEntry::new(1, OtaImgState::Valid);
        mock.write_raw(TEST_OTADATA_OFFSET, &entry0.to_bytes())
            .expect("write e0");
        mock.write_raw(TEST_OTADATA_OFFSET + 0x1000, &entry1.to_bytes())
            .expect("write e1");

        let layout = test_layout(None);

        let candidates = select_and_update_otadata(&mut mock, &layout).expect("select");
        // entry0 was slot 1 (seq 2 -> (2-1)%2 = 1); candidate 0 must be slot 0
        assert_eq!(
            candidates[0],
            Some(BootCandidate {
                slot_index: 0,
                span: PartitionSpan {
                    offset: 0x20000,
                    size: 0x100000,
                },
                is_ota: true,
            })
        );
        assert_eq!(candidates[1], None);

        // Verify Sector 0 is marked Aborted
        let mut bounce = AlignedBounce64::new();
        mock.read(TEST_OTADATA_OFFSET, &mut bounce.bytes[..32])
            .expect("read");
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&bounce.bytes[..32]);
        let readback = OtaSelectEntry::from_bytes(bytes);
        assert_eq!(readback.state(), OtaImgState::Aborted);
    }

    #[test]
    fn rejects_otadata_below_0x9000_unaligned_or_overflow_without_erasing() {
        for bad_span in [
            PartitionSpan {
                offset: 0x1000,
                size: 0x2000,
            },
            PartitionSpan {
                offset: 0x8000,
                size: 0x2000,
            },
            PartitionSpan {
                offset: 0x9800,
                size: 0x2000,
            },
            PartitionSpan {
                offset: 0x9000,
                size: 0x1000,
            },
            PartitionSpan {
                offset: 0xFFFF_F000,
                size: 0x2000,
            },
            PartitionSpan {
                offset: 0x3FF000,
                size: 0x2000,
            },
        ] {
            let mut flash = CountingFlash::<12>::new();
            let mut layout = test_layout(None);
            layout.otadata = Some(bad_span);
            assert_eq!(
                select_and_update_otadata(&mut flash, &layout),
                Err(OtaSelectError::InvalidOtaData)
            );
            assert_eq!(flash.erases, 0);
        }
    }

    #[test]
    fn active_slot_excluded_when_aborted_and_zero_candidates_errors() {
        let mut mock = MockFlash::<12>::new();
        // Both records map to slot 0: seq=3 (PendingVerify) aborts, seq=1 (Valid)
        // also maps to slot 0 and must not re-select the just-aborted slot 0.
        let e0 = OtaSelectEntry::new(3, OtaImgState::PendingVerify);
        let e1 = OtaSelectEntry::new(1, OtaImgState::Valid);
        mock.write_raw(TEST_OTADATA_OFFSET, &e0.to_bytes())
            .expect("write e0");
        mock.write_raw(TEST_OTADATA_OFFSET + 0x1000, &e1.to_bytes())
            .expect("write e1");

        let layout = test_layout(None);
        let cands = select_and_update_otadata(&mut mock, &layout).expect("fallback to slot 1");
        assert_eq!(cands[0].map(|c| c.slot_index), Some(1));
        assert_eq!(cands[1], None);

        // Single-slot layout with slot 0 aborted and no factory -> InvalidOtaData
        let mut single_layout = test_layout(None);
        single_layout.ota_slots[1] = None;
        single_layout.ota_count = 1;
        let res = build_ota_candidates(&single_layout, 1, 1u16 << 0);
        assert_eq!(res, Err(OtaSelectError::InvalidOtaData));
    }

    #[test]
    fn both_pending_verify_aborts_and_excludes_both_slots() {
        let mut mock = MockFlash::<12>::new();
        let e0 = OtaSelectEntry::new(2, OtaImgState::PendingVerify);
        let e1 = OtaSelectEntry::new(1, OtaImgState::PendingVerify);
        mock.write_raw(TEST_OTADATA_OFFSET, &e0.to_bytes())
            .expect("write e0");
        mock.write_raw(TEST_OTADATA_OFFSET + 0x1000, &e1.to_bytes())
            .expect("write e1");

        let factory = PartitionSpan {
            offset: 0x10000,
            size: 0x10000,
        };
        let layout = test_layout(Some(factory));
        let cands = select_and_update_otadata(&mut mock, &layout).expect("factory fallback");
        assert_eq!(
            cands[0],
            Some(BootCandidate {
                slot_index: 0,
                span: factory,
                is_ota: false,
            })
        );
        assert_eq!(cands[1], None);

        // Without factory, zero bootable candidates -> InvalidOtaData
        mock.write_raw(TEST_OTADATA_OFFSET, &e0.to_bytes())
            .expect("write e0");
        mock.write_raw(TEST_OTADATA_OFFSET + 0x1000, &e1.to_bytes())
            .expect("write e1");
        let no_factory = test_layout(None);
        assert_eq!(
            select_and_update_otadata(&mut mock, &no_factory),
            Err(OtaSelectError::InvalidOtaData)
        );
    }

    #[test]
    fn both_aborted_and_valid_with_aborted_alt_preserve_exclusions() {
        // Case A: Both sectors Aborted -> neither OTA slot is returned
        let mut mock = MockFlash::<12>::new();
        let a0 = OtaSelectEntry::new(2, OtaImgState::Aborted);
        let a1 = OtaSelectEntry::new(1, OtaImgState::Aborted);
        mock.write_raw(TEST_OTADATA_OFFSET, &a0.to_bytes())
            .expect("write a0");
        mock.write_raw(TEST_OTADATA_OFFSET + 0x1000, &a1.to_bytes())
            .expect("write a1");
        assert_eq!(
            select_and_update_otadata(&mut mock, &test_layout(None)),
            Err(OtaSelectError::InvalidOtaData)
        );

        // Case B: Active Valid (slot 0), Alt Aborted (slot 1) -> slot 1 excluded
        let mut mock = MockFlash::<12>::new();
        let v0 = OtaSelectEntry::new(3, OtaImgState::Valid);
        let a1 = OtaSelectEntry::new(2, OtaImgState::Aborted);
        mock.write_raw(TEST_OTADATA_OFFSET, &v0.to_bytes())
            .expect("write v0");
        mock.write_raw(TEST_OTADATA_OFFSET + 0x1000, &a1.to_bytes())
            .expect("write a1");
        let cands = select_and_update_otadata(&mut mock, &test_layout(None)).expect("slot 0 only");
        assert_eq!(cands[0].map(|c| c.slot_index), Some(0));
        assert_eq!(cands[1], None);
    }

    #[test]
    fn pending_verify_with_new_alt_marks_alt_pending_verify() {
        let mut flash = CountingFlash::<12>::new();
        let e0 = OtaSelectEntry::new(2, OtaImgState::PendingVerify);
        let e1 = OtaSelectEntry::new(1, OtaImgState::New);
        flash
            .inner
            .write_raw(TEST_OTADATA_OFFSET, &e0.to_bytes())
            .expect("write e0");
        flash
            .inner
            .write_raw(TEST_OTADATA_OFFSET + 0x1000, &e1.to_bytes())
            .expect("write e1");

        let cands = select_and_update_otadata(&mut flash, &test_layout(None)).expect("select alt");
        // Aborted sector written first, then the New alt is armed as
        // PendingVerify (ESP-IDF CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE).
        assert_eq!(flash.erases, 2);
        assert_eq!(cands[0].map(|c| c.slot_index), Some(0));
        assert_eq!(cands[1], None);

        let mut bounce = AlignedBounce64::new();
        flash
            .read(TEST_OTADATA_OFFSET, &mut bounce.bytes[..32])
            .expect("read s0");
        let mut raw0 = [0u8; 32];
        raw0.copy_from_slice(&bounce.bytes[..32]);
        assert_eq!(
            OtaSelectEntry::from_bytes(raw0).state(),
            OtaImgState::Aborted
        );

        flash
            .read(TEST_OTADATA_OFFSET + 0x1000, &mut bounce.bytes[..32])
            .expect("read s1");
        let mut raw1 = [0u8; 32];
        raw1.copy_from_slice(&bounce.bytes[..32]);
        assert_eq!(
            OtaSelectEntry::from_bytes(raw1).state(),
            OtaImgState::PendingVerify
        );
    }

    #[test]
    fn pick_active_uses_plain_max_seq_like_esp_idf_and_slot_for_seq_checked() {
        // ESP-IDF selects MAX(ota_seq) with no wraparound semantics.
        let low = OtaSelectEntry::new(1, OtaImgState::Valid);
        let high = OtaSelectEntry::new(u32::MAX - 1, OtaImgState::Valid);
        assert!(matches!(pick_active(&low, &high), Some(ActiveCopy::Copy1)));
        assert!(matches!(pick_active(&high, &low), Some(ActiveCopy::Copy0)));
        assert_eq!(slot_for_seq(0, 2), Err(OtaSelectError::InvalidOtaData));
        assert_eq!(slot_for_seq(1, 0), Err(OtaSelectError::InvalidOtaData));
    }

    const TEST_SEC1_OFFSET: u32 = TEST_OTADATA_OFFSET + 0x1000;
    const TEST_SEC0_INDEX: u32 = TEST_OTADATA_OFFSET / 0x1000;
    const TEST_SEC1_INDEX: u32 = TEST_SEC1_OFFSET / 0x1000;

    /// Flash wrapper injecting erase or write failures on a chosen sector.
    ///
    /// A failed erase leaves the sector untouched. A failed write happens
    /// after a successful erase, leaving the sector blank (`0xFF`).
    struct FaultFlash<const SLOTS: usize> {
        inner: MockFlash<SLOTS>,
        fail_erase_sector: Option<u32>,
        fail_write_sector: Option<u32>,
        erased: [u32; 8],
        erase_count: usize,
    }

    impl<const SLOTS: usize> FaultFlash<SLOTS> {
        const fn new() -> Self {
            Self {
                inner: MockFlash::new(),
                fail_erase_sector: None,
                fail_write_sector: None,
                erased: [u32::MAX; 8],
                erase_count: 0,
            }
        }

        fn seed(&mut self, e0: &OtaSelectEntry, e1: &OtaSelectEntry) {
            self.inner
                .write_raw(TEST_OTADATA_OFFSET, &e0.to_bytes())
                .expect("seed e0");
            self.inner
                .write_raw(TEST_SEC1_OFFSET, &e1.to_bytes())
                .expect("seed e1");
        }

        fn erased_sector(&self, sector: u32) -> bool {
            self.erased[..self.erase_count].contains(&sector)
        }

        fn entry_at(&mut self, offset: u32) -> OtaSelectEntry {
            let mut raw = [0u8; 32];
            self.inner.read(offset, &mut raw).expect("read entry");
            OtaSelectEntry::from_bytes(raw)
        }
    }

    impl<const SLOTS: usize> FlashIo for FaultFlash<SLOTS> {
        fn read(&mut self, offset: u32, buf: &mut [u8]) -> Result<(), FlashError> {
            self.inner.read(offset, buf)
        }

        fn write(&mut self, offset: u32, data: &[u8]) -> Result<(), FlashError> {
            if self.fail_write_sector == Some(offset / 0x1000) {
                return Err(FlashError::WriteFailed);
            }
            self.inner.write(offset, data)
        }

        fn erase_sector(&mut self, sector: u32) -> Result<(), FlashError> {
            if self.erase_count < self.erased.len() {
                self.erased[self.erase_count] = sector;
                self.erase_count += 1;
            }
            if self.fail_erase_sector == Some(sector) {
                return Err(FlashError::EraseFailed);
            }
            self.inner.erase_sector(sector)
        }
    }

    const FACTORY: PartitionSpan = PartitionSpan {
        offset: 0x10000,
        size: 0x10000,
    };

    fn slots_of(
        cands: &[Option<BootCandidate>; MAX_BOOT_CANDIDATES],
    ) -> [Option<(usize, bool)>; 4] {
        let mut out = [None; 4];
        let mut i = 0;
        while i < 4 {
            out[i] = cands[i].map(|c| (c.slot_index, c.is_ota));
            i += 1;
        }
        out
    }

    #[test]
    fn crc32_esp_ota_known_answers_match_esp_idf_rom_crc32_le() {
        // esp_rom_crc32_le(UINT32_MAX, &ota_seq, 4) reference values.
        assert_eq!(crc32_esp_ota(1), 0x4743_989A);
        assert_eq!(crc32_esp_ota(2), 0x55F6_3774);
        assert_eq!(crc32_esp_ota(0x8000_0002), 0xB84E_B454);
    }

    #[test]
    fn seq_zero_and_all_ones_with_matching_crc_are_treated_as_blank() {
        let mut flash = FaultFlash::<12>::new();
        flash.seed(
            &OtaSelectEntry::new(0, OtaImgState::Valid),
            &OtaSelectEntry::new(u32::MAX, OtaImgState::Valid),
        );
        let sel = select_otadata(&mut flash, &test_layout(None)).expect("select");
        assert_eq!(
            slots_of(&sel.candidates),
            [Some((0, true)), Some((1, true)), None, None]
        );
        assert_eq!(sel.selected, None);
        assert_eq!(sel.write_error, None);
        assert_eq!(flash.erase_count, 0);
    }

    #[test]
    fn equal_seqs_prefer_sector_zero_like_esp_idf() {
        let mut flash = FaultFlash::<12>::new();
        flash.seed(
            &OtaSelectEntry::new(2, OtaImgState::Valid),
            &OtaSelectEntry::new(2, OtaImgState::New),
        );
        let sel = select_otadata(&mut flash, &test_layout(None)).expect("select");
        assert_eq!(sel.candidates[0].map(|c| c.slot_index), Some(1));
        assert_eq!(
            flash.erase_count, 0,
            "Valid copy 0 wins; New copy 1 untouched"
        );
        assert_eq!(
            sel.selected.map(|s| (s.sector_offset, s.slot_index)),
            Some((TEST_OTADATA_OFFSET, 1))
        );
    }

    #[test]
    fn seq_selection_is_plain_max_for_1_vs_0x80000002() {
        let mut flash = FaultFlash::<12>::new();
        flash.seed(
            &OtaSelectEntry::new(1, OtaImgState::Valid),
            &OtaSelectEntry::new(0x8000_0002, OtaImgState::Valid),
        );
        let cands = select_and_update_otadata(&mut flash, &test_layout(None)).expect("select");
        // ESP-IDF: active = entry1, slot = (0x8000_0002 - 1) % 2 = 1
        assert_eq!(cands[0].map(|c| c.slot_index), Some(1));
    }

    #[test]
    fn new_to_pending_verify_erase_failure_still_boots_new_slot() {
        let mut flash = FaultFlash::<12>::new();
        flash.seed(
            &OtaSelectEntry::new(2, OtaImgState::New),
            &OtaSelectEntry::new(1, OtaImgState::Valid),
        );
        flash.fail_erase_sector = Some(TEST_SEC0_INDEX);
        let layout = test_layout(Some(FACTORY));
        let sel = select_otadata(&mut flash, &layout).expect("boot proceeds");
        assert_eq!(
            slots_of(&sel.candidates),
            [Some((1, true)), Some((0, true)), Some((0, false)), None]
        );
        assert_eq!(
            sel.write_error,
            Some(OtaSelectError::Flash(FlashError::EraseFailed))
        );
        // Legacy API also proceeds instead of aborting the boot.
        let mut flash2 = FaultFlash::<12>::new();
        flash2.seed(
            &OtaSelectEntry::new(2, OtaImgState::New),
            &OtaSelectEntry::new(1, OtaImgState::Valid),
        );
        flash2.fail_erase_sector = Some(TEST_SEC0_INDEX);
        let cands = select_and_update_otadata(&mut flash2, &layout).expect("non-fatal");
        assert_eq!(cands[0].map(|c| c.slot_index), Some(1));
    }

    #[test]
    fn new_to_pending_verify_write_failure_still_boots_new_slot() {
        let mut flash = FaultFlash::<12>::new();
        flash.seed(
            &OtaSelectEntry::new(1, OtaImgState::New),
            &OtaSelectEntry::new(0xFFFF_FFFF, OtaImgState::Undefined),
        );
        flash.fail_write_sector = Some(TEST_SEC0_INDEX);
        let sel = select_otadata(&mut flash, &test_layout(None)).expect("boot proceeds");
        assert_eq!(sel.candidates[0].map(|c| c.slot_index), Some(0));
        assert_eq!(
            sel.write_error,
            Some(OtaSelectError::Flash(FlashError::WriteFailed))
        );
        assert!(!flash.erased_sector(TEST_SEC1_INDEX));
    }

    #[test]
    fn pending_verify_abort_failure_never_boots_pending_image() {
        for (fail_erase, fail_write) in [(true, false), (false, true)] {
            let mut flash = FaultFlash::<12>::new();
            // seq 2 -> slot 1 PendingVerify, seq 1 -> slot 0 Valid
            flash.seed(
                &OtaSelectEntry::new(2, OtaImgState::PendingVerify),
                &OtaSelectEntry::new(1, OtaImgState::Valid),
            );
            if fail_erase {
                flash.fail_erase_sector = Some(TEST_SEC0_INDEX);
            }
            if fail_write {
                flash.fail_write_sector = Some(TEST_SEC0_INDEX);
            }
            let sel =
                select_otadata(&mut flash, &test_layout(Some(FACTORY))).expect("boot proceeds");
            assert!(sel.write_error.is_some());
            // Rollback target first, then factory; slot 1 (pending) never listed.
            assert_eq!(
                slots_of(&sel.candidates),
                [Some((0, true)), Some((0, false)), None, None]
            );
            assert!(sel
                .candidates
                .iter()
                .flatten()
                .all(|c| !(c.is_ota && c.slot_index == 1)));
            assert_eq!(
                sel.selected.map(|s| (s.sector_offset, s.slot_index)),
                Some((TEST_SEC1_OFFSET, 0))
            );
        }
    }

    #[test]
    fn pending_verify_abort_failure_with_new_alt_boots_alt_without_touching_alt_sector() {
        let mut flash = FaultFlash::<12>::new();
        flash.seed(
            &OtaSelectEntry::new(2, OtaImgState::PendingVerify),
            &OtaSelectEntry::new(1, OtaImgState::New),
        );
        flash.fail_erase_sector = Some(TEST_SEC0_INDEX);
        let sel = select_otadata(&mut flash, &test_layout(None)).expect("boot proceeds");
        assert_eq!(
            slots_of(&sel.candidates),
            [Some((0, true)), None, None, None]
        );
        assert_eq!(
            sel.write_error,
            Some(OtaSelectError::Flash(FlashError::EraseFailed))
        );
        // The alternate copy is the only intact record: it must not be erased
        // while the aborted record failed to persist.
        assert!(!flash.erased_sector(TEST_SEC1_INDEX));
        assert_eq!(flash.entry_at(TEST_SEC1_OFFSET).state(), OtaImgState::New);
    }

    #[test]
    fn pending_verify_abort_then_new_alt_write_failure_still_boots_alt() {
        let mut flash = FaultFlash::<12>::new();
        flash.seed(
            &OtaSelectEntry::new(2, OtaImgState::PendingVerify),
            &OtaSelectEntry::new(1, OtaImgState::New),
        );
        flash.fail_erase_sector = Some(TEST_SEC1_INDEX);
        let sel = select_otadata(&mut flash, &test_layout(None)).expect("boot proceeds");
        assert_eq!(
            slots_of(&sel.candidates),
            [Some((0, true)), None, None, None]
        );
        assert_eq!(
            sel.write_error,
            Some(OtaSelectError::Flash(FlashError::EraseFailed))
        );
        assert_eq!(
            flash.entry_at(TEST_OTADATA_OFFSET).state(),
            OtaImgState::Aborted
        );
    }

    #[test]
    fn pending_verify_abort_then_new_alt_is_selected_as_pending_verify() {
        let mut flash = FaultFlash::<12>::new();
        flash.seed(
            &OtaSelectEntry::new(4, OtaImgState::PendingVerify),
            &OtaSelectEntry::new(3, OtaImgState::New),
        );
        let sel = select_otadata(&mut flash, &test_layout(None)).expect("select");
        assert_eq!(sel.write_error, None);
        assert_eq!(
            slots_of(&sel.candidates),
            [Some((0, true)), None, None, None]
        );
        assert_eq!(
            flash.entry_at(TEST_SEC1_OFFSET).state(),
            OtaImgState::PendingVerify
        );
        let selected = sel.selected.expect("alt selected");
        assert_eq!(selected.sector_offset, TEST_SEC1_OFFSET);
        assert_eq!(selected.entry.state(), OtaImgState::PendingVerify);
    }

    #[test]
    fn both_pending_verify_with_abort_failures_fall_back_to_factory() {
        // First abort fails: alt must not be erased, both slots excluded.
        let mut flash = FaultFlash::<12>::new();
        flash.seed(
            &OtaSelectEntry::new(2, OtaImgState::PendingVerify),
            &OtaSelectEntry::new(1, OtaImgState::PendingVerify),
        );
        flash.fail_erase_sector = Some(TEST_SEC0_INDEX);
        let sel = select_otadata(&mut flash, &test_layout(Some(FACTORY))).expect("factory");
        assert_eq!(
            slots_of(&sel.candidates),
            [Some((0, false)), None, None, None]
        );
        assert!(sel.write_error.is_some());
        assert!(!flash.erased_sector(TEST_SEC1_INDEX));
        assert_eq!(sel.selected, None);

        // Alt abort fails: still factory only.
        let mut flash = FaultFlash::<12>::new();
        flash.seed(
            &OtaSelectEntry::new(2, OtaImgState::PendingVerify),
            &OtaSelectEntry::new(1, OtaImgState::PendingVerify),
        );
        flash.fail_write_sector = Some(TEST_SEC1_INDEX);
        let sel = select_otadata(&mut flash, &test_layout(Some(FACTORY))).expect("factory");
        assert_eq!(
            slots_of(&sel.candidates),
            [Some((0, false)), None, None, None]
        );
        assert_eq!(
            sel.write_error,
            Some(OtaSelectError::Flash(FlashError::WriteFailed))
        );
        assert_eq!(
            flash.entry_at(TEST_OTADATA_OFFSET).state(),
            OtaImgState::Aborted
        );
    }

    #[test]
    fn mark_selected_image_failed_invalidates_selected_entry() {
        let mut flash = FaultFlash::<12>::new();
        flash.seed(
            &OtaSelectEntry::new(2, OtaImgState::New),
            &OtaSelectEntry::new(1, OtaImgState::Valid),
        );
        let layout = test_layout(Some(FACTORY));
        let sel = select_otadata(&mut flash, &layout).expect("select");
        let failed = sel.candidates[0].expect("slot 1 candidate");
        assert_eq!(failed.slot_index, 1);
        assert_eq!(
            mark_selected_image_failed(&mut flash, &layout, &sel, &failed),
            Ok(true)
        );
        let rec = flash.entry_at(TEST_OTADATA_OFFSET);
        assert_eq!(rec.state(), OtaImgState::Invalid);
        assert_eq!(rec.ota_seq, 2);
        assert!(rec.is_valid());

        // Next boot: invalid slot 1 is excluded, Valid copy (slot 0) is active.
        let next = select_otadata(&mut flash, &layout).expect("select");
        assert_eq!(
            slots_of(&next.candidates),
            [Some((0, true)), Some((0, false)), None, None]
        );
    }

    #[test]
    fn mark_selected_image_failed_ignores_non_selected_and_degraded_selections() {
        let layout = test_layout(Some(FACTORY));

        // Failure of a fallback candidate (factory / other slot) is not written.
        let mut flash = FaultFlash::<12>::new();
        flash.seed(
            &OtaSelectEntry::new(2, OtaImgState::Valid),
            &OtaSelectEntry::new(1, OtaImgState::Valid),
        );
        let sel = select_otadata(&mut flash, &layout).expect("select");
        for idx in [1usize, 2] {
            let cand = sel.candidates[idx].expect("fallback candidate");
            assert_eq!(
                mark_selected_image_failed(&mut flash, &layout, &sel, &cand),
                Ok(false)
            );
        }
        assert_eq!(flash.erase_count, 0);

        // A selection that already saw a write failure is never rewritten.
        let mut flash = FaultFlash::<12>::new();
        flash.seed(
            &OtaSelectEntry::new(2, OtaImgState::PendingVerify),
            &OtaSelectEntry::new(1, OtaImgState::New),
        );
        flash.fail_erase_sector = Some(TEST_SEC0_INDEX);
        let sel = select_otadata(&mut flash, &layout).expect("select");
        let erases_before = flash.erase_count;
        let cand = sel.candidates[0].expect("alt candidate");
        assert_eq!(
            mark_selected_image_failed(&mut flash, &layout, &sel, &cand),
            Ok(false)
        );
        assert_eq!(flash.erase_count, erases_before);

        // Blank otadata: nothing selected, nothing written.
        let mut flash = FaultFlash::<12>::new();
        let sel = select_otadata(&mut flash, &layout).expect("select");
        let cand = sel.candidates[0].expect("factory");
        assert_eq!(
            mark_selected_image_failed(&mut flash, &layout, &sel, &cand),
            Ok(false)
        );
        assert_eq!(flash.erase_count, 0);
    }

    #[test]
    fn mark_selected_image_failed_reports_flash_errors_and_bad_offsets() {
        let layout = test_layout(None);
        let mut flash = FaultFlash::<12>::new();
        flash.seed(
            &OtaSelectEntry::new(1, OtaImgState::Valid),
            &OtaSelectEntry::new(0xFFFF_FFFF, OtaImgState::Undefined),
        );
        let sel = select_otadata(&mut flash, &layout).expect("select");
        let cand = sel.candidates[0].expect("slot 0");
        flash.fail_erase_sector = Some(TEST_SEC0_INDEX);
        assert_eq!(
            mark_selected_image_failed(&mut flash, &layout, &sel, &cand),
            Err(OtaSelectError::Flash(FlashError::EraseFailed))
        );

        // A forged selection pointing outside the otadata sectors is refused.
        let mut forged = sel;
        if let Some(rec) = forged.selected.as_mut() {
            rec.sector_offset = 0x20000;
        }
        flash.fail_erase_sector = None;
        let before = flash.erase_count;
        assert_eq!(
            mark_selected_image_failed(&mut flash, &layout, &forged, &cand),
            Err(OtaSelectError::InvalidOtaData)
        );
        assert_eq!(flash.erase_count, before);
    }
}
