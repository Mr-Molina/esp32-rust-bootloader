//! Mask ROM flash and cache boundary abstraction.
//!
//! Provides hardware-independent interfaces ([`FlashIo`], [`CacheControl`])
//! along with `#![no_std]` test doubles (`MockFlash`, `MockCache`, gated under
//! `#[cfg(test)]`) and Xtensa Mask ROM implementations (`RomFlash`, `RomCache`).

// JUSTIFICATION: Hardware Mask ROM bindings for ESP32 Xtensa target require
// unsafe FFI.

/// Size of a standard SPI flash sector in bytes (4 KiB).
pub const FLASH_SECTOR_SIZE: usize = 4096;

/// Size of a standard SPI NOR flash page in bytes (256 B).
pub const FLASH_PAGE_SIZE: usize = 256;

/// Maximum hardware `SPI_FLASH_PP` FIFO payload per transfer (32 B).
pub const FLASH_PP_MAX_CHUNK: usize = 32;

/// Computes the next NOR page-program sub-chunk length (`<= 32` bytes)
/// without crossing a 256-byte flash page boundary.
#[inline]
#[must_use]
pub const fn next_program_chunk_len(offset: u32, remaining: usize) -> usize {
    let page_rem = FLASH_PAGE_SIZE - ((offset as usize) & (FLASH_PAGE_SIZE - 1));
    let max_chunk = if page_rem < FLASH_PP_MAX_CHUNK {
        page_rem
    } else {
        FLASH_PP_MAX_CHUNK
    };
    if remaining < max_chunk {
        remaining
    } else {
        max_chunk
    }
}

/// Flash operational errors.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlashError {
    /// Read operation failed in hardware.
    ReadFailed,
    /// Write operation failed in hardware.
    WriteFailed,
    /// Sector erase operation failed in hardware.
    EraseFailed,
    /// Requested length or offset violates 4-byte alignment requirement.
    UnalignedLength,
    /// Requested address range exceeds flash capacity.
    OutOfBounds,
}

/// 4-byte aligned sector buffer holding a full 4096-byte sector.
///
/// Intentionally omits `Copy` so callers pass `&mut AlignedSectorBuf`
/// explicitly and cannot trigger silent 4 KiB stack copies.
#[repr(C, align(4))]
#[derive(Clone)]
pub struct AlignedSectorBuf {
    /// Raw sector payload bytes.
    pub bytes: [u8; FLASH_SECTOR_SIZE],
}

impl AlignedSectorBuf {
    /// Creates a zero-initialized sector buffer aligned to 4 bytes.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            bytes: [0u8; FLASH_SECTOR_SIZE],
        }
    }
}

impl Default for AlignedSectorBuf {
    fn default() -> Self {
        Self::new()
    }
}

/// 4-byte aligned 64-byte bounce buffer for safe DMA/ROM SPI transfers.
#[repr(C, align(4))]
#[derive(Clone, Copy)]
pub struct AlignedBounce64 {
    /// Raw bounce buffer payload bytes.
    pub bytes: [u8; 64],
}

impl AlignedBounce64 {
    /// Creates a zero-initialized 64-byte bounce buffer aligned to 4 bytes.
    #[must_use]
    pub const fn new() -> Self {
        Self { bytes: [0u8; 64] }
    }
}

impl Default for AlignedBounce64 {
    fn default() -> Self {
        Self::new()
    }
}

/// SPI flash read/write/erase contract.
pub trait FlashIo {
    /// Returns the physical SPI flash capacity in bytes.
    ///
    /// Defaults to [`crate::partitions::FLASH_SIZE_BYTES`] (4 MiB) for minimal
    /// test doubles that do not model a custom flash chip size.
    fn capacity_bytes(&self) -> u32 {
        crate::partitions::FLASH_SIZE_BYTES
    }

    /// Reads bytes from `offset` into `buf`.
    fn read(&mut self, offset: u32, buf: &mut [u8]) -> Result<(), FlashError>;

    /// Writes `data` starting at `offset`.
    fn write(&mut self, offset: u32, data: &[u8]) -> Result<(), FlashError>;

    /// Erases the specified sector index to `0xFF`.
    fn erase_sector(&mut self, sector: u32) -> Result<(), FlashError>;
}

/// Minimum flash byte offset permitted for bootloader write/erase operations.
///
/// Protects sectors `0..9`: the 2nd-stage bootloader (`0x1000..0x8000`) and
/// the partition table (`0x8000..0x9000`).
pub const MIN_WRITABLE_FLASH_OFFSET: u32 = 0x9000;

/// Minimum 4 KiB flash sector index permitted for bootloader erase operations.
pub const MIN_WRITABLE_FLASH_SECTOR: u32 = MIN_WRITABLE_FLASH_OFFSET / (FLASH_SECTOR_SIZE as u32);

/// Maximum SPI NOR flash capacity addressable by ESP32 Mask ROM 24-bit flash
/// commands (`0x00_0000..=0xFF_FFFF`, 16 MiB).
pub const MAX_ROM_FLASH_SIZE: u32 = 16 * 1024 * 1024;

/// ESP32 CPU core identifier accepted by Mask ROM cache and MMU routines.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CpuId {
    /// PRO CPU (core 0).
    Pro = 0,
    /// APP CPU (core 1).
    App = 1,
}

impl CpuId {
    /// Converts a raw CPU index into a validated [`CpuId`].
    #[inline]
    #[must_use]
    pub const fn try_from_u32(cpu: u32) -> Option<Self> {
        match cpu {
            0 => Some(Self::Pro),
            1 => Some(Self::App),
            _ => None,
        }
    }

    /// Returns the raw hardware CPU index (`0` or `1`).
    #[inline]
    #[must_use]
    pub const fn as_u32(self) -> u32 {
        self as u32
    }

    /// Returns the raw signed hardware CPU index (`0` or `1`) for Mask ROM C APIs.
    #[inline]
    #[must_use]
    pub const fn as_i32(self) -> i32 {
        match self {
            Self::Pro => 0,
            Self::App => 1,
        }
    }
}

/// Returns `true` if `cpu` is a valid ESP32 CPU index (`0` or `1`).
#[inline]
#[must_use]
pub const fn is_valid_cpu_id(cpu: u32) -> bool {
    CpuId::try_from_u32(cpu).is_some()
}

/// Validates flash read offset, length, and 4-byte aligned read ceiling
/// against `chip_size` (capped to [`MAX_ROM_FLASH_SIZE`]) before issuing SPI
/// flash I/O.
#[inline]
pub const fn validate_rom_read_bounds(
    offset: u32,
    len: usize,
    chip_size: u32,
) -> Result<(), FlashError> {
    if chip_size == 0 || chip_size > MAX_ROM_FLASH_SIZE || len > u32::MAX as usize {
        return Err(FlashError::OutOfBounds);
    }
    let len_u32 = len as u32;
    let Some(end) = offset.checked_add(len_u32) else {
        return Err(FlashError::OutOfBounds);
    };
    if end > chip_size {
        return Err(FlashError::OutOfBounds);
    }
    if len_u32 > 0 {
        let Some(aligned_end_raw) = end.checked_add(3) else {
            return Err(FlashError::OutOfBounds);
        };
        let aligned_end = aligned_end_raw & !3;
        if aligned_end > chip_size {
            return Err(FlashError::OutOfBounds);
        }
    }
    Ok(())
}

/// Validates flash write alignment, protected bootloader/partition-table
/// floor, overflow safety, and `chip_size` ceiling (capped to
/// [`MAX_ROM_FLASH_SIZE`]) before SPI flash I/O.
#[inline]
pub const fn validate_rom_write_bounds(
    offset: u32,
    len: usize,
    chip_size: u32,
) -> Result<(), FlashError> {
    if (offset & 3) != 0 || (len & 3) != 0 {
        return Err(FlashError::UnalignedLength);
    }
    if chip_size == 0 || chip_size > MAX_ROM_FLASH_SIZE || len > u32::MAX as usize {
        return Err(FlashError::OutOfBounds);
    }
    if offset < MIN_WRITABLE_FLASH_OFFSET {
        return Err(FlashError::OutOfBounds);
    }
    let len_u32 = len as u32;
    let Some(end) = offset.checked_add(len_u32) else {
        return Err(FlashError::OutOfBounds);
    };
    if end > chip_size {
        return Err(FlashError::OutOfBounds);
    }
    Ok(())
}

/// Validates flash sector index against protected bootloader/partition-table
/// sectors and `chip_size` (capped to [`MAX_ROM_FLASH_SIZE`]) before issuing
/// SPI flash sector erase.
#[inline]
pub const fn validate_rom_erase_sector(sector: u32, chip_size: u32) -> Result<(), FlashError> {
    if chip_size == 0 || chip_size > MAX_ROM_FLASH_SIZE {
        return Err(FlashError::OutOfBounds);
    }
    if sector < MIN_WRITABLE_FLASH_SECTOR {
        return Err(FlashError::OutOfBounds);
    }
    let sector_count = chip_size / (FLASH_SECTOR_SIZE as u32);
    if sector >= sector_count {
        return Err(FlashError::OutOfBounds);
    }
    Ok(())
}

/// ESP32 flash MMU page granularity in bytes (64 KiB).
pub const ROM_MMU_PAGE_SIZE: u32 = 0x1_0000;

/// Maximum physical SPI flash span addressable by the 8-bit ESP32 flash MMU
/// page entry field (256 pages of 64 KiB = 16 MiB).
pub const ROM_MMU_MAX_FLASH_BYTES: u32 = 16 * 1024 * 1024;

/// Inclusive start of the ESP32 DROM0 flash cache MMU aperture (slots `0..64`).
pub const ROM_MMU_DROM0_START: u32 = 0x3F40_0000;

/// Exclusive end of the ESP32 DROM0 flash cache MMU aperture.
pub const ROM_MMU_DROM0_END: u32 = 0x3F80_0000;

/// Inclusive start of the ESP32 IROM0/IRAM flash cache MMU aperture (slots `64..256`).
pub const ROM_MMU_IROM0_START: u32 = 0x4000_0000;

/// Exclusive end of the ESP32 IROM0/IRAM flash cache MMU aperture.
pub const ROM_MMU_IROM0_END: u32 = 0x40C0_0000;

/// Validates CPU index, 64 KiB alignment, virtual aperture bounds, signed
/// `i32` page count range, and physical flash capacity before calling Mask ROM
/// `cache_flash_mmu_set`.
///
/// # Errors
///
/// Returns [`FlashError::UnalignedLength`] if `vaddr` or `paddr` is not aligned
/// to [`ROM_MMU_PAGE_SIZE`], or [`FlashError::OutOfBounds`] if `cpu` is not a
/// valid [`CpuId`], `page_count` is zero or exceeds `i32::MAX`, `chip_size` is
/// zero, the virtual range leaves a single DROM0/IROM0 aperture, or the
/// physical range exceeds `min(chip_size, ROM_MMU_MAX_FLASH_BYTES)`.
#[inline]
pub const fn validate_rom_mmu_map_pages(
    cpu: u32,
    vaddr: u32,
    paddr: u32,
    page_count: u32,
    chip_size: u32,
) -> Result<(), FlashError> {
    if !is_valid_cpu_id(cpu) {
        return Err(FlashError::OutOfBounds);
    }
    let page_mask = ROM_MMU_PAGE_SIZE - 1;
    if (vaddr & page_mask) != 0 || (paddr & page_mask) != 0 {
        return Err(FlashError::UnalignedLength);
    }
    if page_count == 0 || page_count > (i32::MAX as u32) || chip_size == 0 {
        return Err(FlashError::OutOfBounds);
    }

    let aperture_end = if vaddr >= ROM_MMU_DROM0_START && vaddr < ROM_MMU_DROM0_END {
        ROM_MMU_DROM0_END as u64
    } else if vaddr >= ROM_MMU_IROM0_START && vaddr < ROM_MMU_IROM0_END {
        ROM_MMU_IROM0_END as u64
    } else {
        return Err(FlashError::OutOfBounds);
    };

    let Some(span_bytes) = (page_count as u64).checked_mul(ROM_MMU_PAGE_SIZE as u64) else {
        return Err(FlashError::OutOfBounds);
    };
    let Some(vaddr_end) = (vaddr as u64).checked_add(span_bytes) else {
        return Err(FlashError::OutOfBounds);
    };
    if vaddr_end > aperture_end {
        return Err(FlashError::OutOfBounds);
    }

    let flash_limit = if chip_size < ROM_MMU_MAX_FLASH_BYTES {
        chip_size as u64
    } else {
        ROM_MMU_MAX_FLASH_BYTES as u64
    };
    let Some(paddr_end) = (paddr as u64).checked_add(span_bytes) else {
        return Err(FlashError::OutOfBounds);
    };
    if paddr_end > flash_limit {
        return Err(FlashError::OutOfBounds);
    }

    Ok(())
}

/// Cache disable, flush, MMU mapping, and UART synchronization contract.
pub trait CacheControl {
    /// Disables and flushes cache across PRO and APP CPUs.
    fn disable_and_flush(&mut self);

    /// Initializes the Flash MMU table for the specified CPU.
    fn mmu_init(&mut self, cpu: CpuId);

    /// Maps virtual address to physical flash pages in 64 KiB increments.
    fn mmu_map_pages(&mut self, cpu: CpuId, vaddr: u32, paddr: u32, page_count: u32) -> bool;

    /// Flushes cache lines for the specified CPU.
    fn flush_cache(&mut self, cpu: CpuId);

    /// Re-enables cache for the specified CPU.
    fn enable_cache(&mut self, cpu: CpuId);

    /// Drains any pending UART0 transmission FIFO.
    fn flush_uart0(&mut self);

    /// Delays execution by busy-waiting for `us` microseconds.
    fn delay_us(&mut self, us: u32);
}

/// DPORT PRO CPU cache control register (`soc/dport_reg.h`).
pub const DPORT_PRO_CACHE_CTRL_REG: u32 = 0x3FF0_0040;

/// DPORT APP CPU cache control register (`soc/dport_reg.h`).
pub const DPORT_APP_CACHE_CTRL_REG: u32 = 0x3FF0_0058;

/// `DPORT_{PRO,APP}_CACHE_ENABLE` bit in the per-CPU cache control register.
pub const DPORT_CACHE_ENABLE: u32 = 1 << 3;

/// Returns the DPORT cache control register address for `cpu`.
#[inline]
#[must_use]
pub const fn dport_cache_ctrl_reg(cpu: CpuId) -> u32 {
    match cpu {
        CpuId::Pro => DPORT_PRO_CACHE_CTRL_REG,
        CpuId::App => DPORT_APP_CACHE_CTRL_REG,
    }
}

/// Primitive flash-cache operations needed to make SPI1 ROM flash access
/// coherent with the SPI0 flash cache (ESP-IDF `spi_flash_disable_cache` /
/// `spi_flash_restore_cache` pattern).
pub trait FlashCacheOps {
    /// Returns `true` if the flash read cache of `cpu` is currently enabled.
    fn cache_read_enabled(&mut self, cpu: CpuId) -> bool;

    /// Disables the flash read cache of `cpu` (`Cache_Read_Disable`).
    fn cache_read_disable(&mut self, cpu: CpuId);

    /// Invalidates all flash cache lines of `cpu` (`Cache_Flush`).
    fn cache_flush(&mut self, cpu: CpuId);

    /// Re-enables the flash read cache of `cpu` (`Cache_Read_Enable`).
    fn cache_read_enable(&mut self, cpu: CpuId);
}

/// Per-CPU flash cache enable state captured by [`suspend_flash_cache`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlashCacheState {
    /// PRO CPU cache was enabled before suspension.
    pub pro: bool,
    /// APP CPU cache was enabled before suspension.
    pub app: bool,
}

/// Disables and flushes every currently enabled CPU flash cache and returns
/// which ones were enabled. Caches that are already disabled are untouched.
pub fn suspend_flash_cache<O: FlashCacheOps>(ops: &mut O) -> FlashCacheState {
    let mut state = FlashCacheState {
        pro: false,
        app: false,
    };
    for cpu in [CpuId::Pro, CpuId::App] {
        if ops.cache_read_enabled(cpu) {
            ops.cache_read_disable(cpu);
            ops.cache_flush(cpu);
            match cpu {
                CpuId::Pro => state.pro = true,
                CpuId::App => state.app = true,
            }
        }
    }
    state
}

/// Flushes and re-enables exactly the CPU flash caches recorded as enabled in
/// `state`, discarding any lines made stale by SPI1 writes/erases.
pub fn restore_flash_cache<O: FlashCacheOps>(ops: &mut O, state: FlashCacheState) {
    for (cpu, was_enabled) in [(CpuId::Pro, state.pro), (CpuId::App, state.app)] {
        if was_enabled {
            ops.cache_flush(cpu);
            ops.cache_read_enable(cpu);
        }
    }
}

/// Outcome policy controlling whether suspended SPI0 flash caches may be
/// safely re-enabled after a SPI1 flash operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlashCacheRestorePolicy {
    /// Flash device is confirmed idle (`WIP == 0`); restore previously enabled
    /// caches.
    Restore,
    /// Flash device could not be confirmed idle; keep caches disabled to avoid
    /// SPI0/SPI1 bus contention or corrupted cached reads.
    KeepDisabled,
}

/// RAII drop guard that restores suspended flash caches on normal exit and
/// unwind unless explicitly disarmed.
struct FlashCacheGuard<'a, O: FlashCacheOps> {
    ops: &'a mut O,
    state: FlashCacheState,
    restore_on_drop: bool,
}

impl<'a, O: FlashCacheOps> FlashCacheGuard<'a, O> {
    fn suspend(ops: &'a mut O) -> Self {
        let state = suspend_flash_cache(ops);
        Self {
            ops,
            state,
            restore_on_drop: true,
        }
    }

    fn disarm(&mut self) {
        self.restore_on_drop = false;
    }
}

impl<O: FlashCacheOps> Drop for FlashCacheGuard<'_, O> {
    fn drop(&mut self) {
        if self.restore_on_drop {
            restore_flash_cache(self.ops, self.state);
        }
    }
}

/// Runs `op` (a SPI1 ROM flash operation) with all enabled flash caches
/// suspended, restoring them afterwards on both normal returns and unwinds.
pub fn with_flash_cache_suspended<O: FlashCacheOps, T>(
    ops: &mut O,
    op: impl FnOnce(&mut O) -> T,
) -> T {
    let guard = FlashCacheGuard::suspend(ops);
    op(guard.ops)
}

/// Runs `op` with all enabled flash caches suspended, restoring them on exit
/// only when `op` reports [`FlashCacheRestorePolicy::Restore`].
///
/// If `op` reports [`FlashCacheRestorePolicy::KeepDisabled`], the drop guard
/// is disarmed and the flash caches remain disabled so SPI0 cannot collide
/// with an active or wedged SPI1 transfer.
pub fn with_flash_cache_suspended_checked<O: FlashCacheOps, T>(
    ops: &mut O,
    op: impl FnOnce(&mut O) -> (T, FlashCacheRestorePolicy),
) -> T {
    let mut guard = FlashCacheGuard::suspend(ops);
    let (result, policy) = op(guard.ops);
    if matches!(policy, FlashCacheRestorePolicy::KeepDisabled) {
        guard.disarm();
    }
    result
}

/// SPI0 external timing/status register 2 (`soc/spi_reg.h`).
pub const SPI0_EXT2_REG: u32 = 0x3FF4_30F8;

/// SPI1 external timing/status register 2 (`soc/spi_reg.h`).
pub const SPI1_EXT2_REG: u32 = 0x3FF4_20F8;

/// `SPI_ST` state-machine status bits `[2:0]` in `SPI{0,1}_EXT2_REG` (`0` = idle).
pub const SPI_EXT2_ST_MASK: u32 = 0x7;

/// Maximum poll iterations when waiting for SPI0/SPI1 state machines to idle.
pub const SPI_IDLE_MAX_POLLS: u32 = 50_000;

/// Maximum poll iterations when waiting for SPI NOR WIP bit to clear.
///
/// With a 10 us pacing delay per poll, 50,000 iterations caps wait time at
/// ~500 ms while feeding the RTC WDT every [`FLASH_WIP_WDT_FEED_INTERVAL`]
/// iterations.
pub const FLASH_WIP_MAX_POLLS: u32 = 50_000;

/// Microsecond CPU spin-delay between RDSR (`0x05`) WIP polls.
pub const FLASH_WIP_POLL_DELAY_US: u32 = 10;

/// Consecutive `0xFF` RDSR readings treated as a floating/disconnected MISO
/// line for early abort.
pub const FLASH_WIP_FLOATING_BUS_LIMIT: u32 = 64;

/// Poll iteration cadence at which the RTC watchdog is fed during long waits.
pub const FLASH_WIP_WDT_FEED_INTERVAL: u32 = 1024;

/// Waits with bounded polling for SPI1/SPI0 state machines to become idle and
/// for the SPI NOR flash WIP status bit to clear, feeding the watchdog
/// periodically and aborting early if RDSR stays stuck at `0xFF` (floating
/// MISO bus).
pub fn poll_flash_idle_and_wip<FIdle, FRdsr, FDelay, FFeedWdt>(
    err: FlashError,
    mut read_spi_ext2_busy: FIdle,
    mut read_rdsr: FRdsr,
    mut delay_us: FDelay,
    mut feed_wdt: FFeedWdt,
) -> Result<(), FlashError>
where
    FIdle: FnMut() -> bool,
    FRdsr: FnMut() -> Result<u32, FlashError>,
    FDelay: FnMut(u32),
    FFeedWdt: FnMut(),
{
    let mut spi_idle = false;
    for poll_idx in 0..SPI_IDLE_MAX_POLLS {
        if !read_spi_ext2_busy() {
            spi_idle = true;
            break;
        }
        if (poll_idx % FLASH_WIP_WDT_FEED_INTERVAL) == (FLASH_WIP_WDT_FEED_INTERVAL - 1) {
            feed_wdt();
        }
        delay_us(1);
    }
    if !spi_idle {
        return Err(err);
    }

    let mut consecutive_ff: u32 = 0;
    for poll_idx in 0..FLASH_WIP_MAX_POLLS {
        let status = read_rdsr().map_err(|_| err)?;
        if (status & 0x01) == 0 {
            return Ok(());
        }
        if (status & 0xFF) == 0xFF {
            consecutive_ff = consecutive_ff.saturating_add(1);
            if consecutive_ff >= FLASH_WIP_FLOATING_BUS_LIMIT {
                return Err(err);
            }
        } else {
            consecutive_ff = 0;
        }
        if (poll_idx % FLASH_WIP_WDT_FEED_INTERVAL) == (FLASH_WIP_WDT_FEED_INTERVAL - 1) {
            feed_wdt();
        }
        delay_us(FLASH_WIP_POLL_DELAY_US);
    }
    Err(err)
}

/// Pure `#![no_std]` in-memory mock flash for unit tests and Miri verification.
#[cfg(test)]
pub struct MockFlash<const SLOTS: usize> {
    sectors: [[u8; FLASH_SECTOR_SIZE]; SLOTS],
    capacity_bytes: u32,
}

#[cfg(test)]
impl<const SLOTS: usize> MockFlash<SLOTS> {
    /// Creates an erased [`MockFlash`] with all sectors initialized to `0xFF`
    /// and a default 4 MiB logical capacity.
    #[must_use]
    pub const fn new() -> Self {
        Self::with_capacity_bytes(crate::partitions::FLASH_SIZE_BYTES)
    }

    /// Creates an erased [`MockFlash`] reporting `capacity_bytes` from
    /// [`FlashIo::capacity_bytes`].
    #[must_use]
    pub const fn with_capacity_bytes(capacity_bytes: u32) -> Self {
        Self {
            sectors: [[0xFFu8; FLASH_SECTOR_SIZE]; SLOTS],
            capacity_bytes,
        }
    }

    /// Directly overwrites flash contents without NOR-AND bit clearing.
    ///
    /// Intended for setting up test fixtures.
    pub fn write_raw(&mut self, offset: u32, data: &[u8]) -> Result<(), FlashError> {
        let total_bytes = SLOTS.saturating_mul(FLASH_SECTOR_SIZE);
        let start = offset as usize;
        let end = start
            .checked_add(data.len())
            .ok_or(FlashError::OutOfBounds)?;
        if end > total_bytes {
            return Err(FlashError::OutOfBounds);
        }
        for (i, &byte) in data.iter().enumerate() {
            let curr = start + i;
            let sector = curr / FLASH_SECTOR_SIZE;
            let sec_offset = curr % FLASH_SECTOR_SIZE;
            self.sectors[sector][sec_offset] = byte;
        }
        Ok(())
    }
}

#[cfg(test)]
impl<const SLOTS: usize> Default for MockFlash<SLOTS> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
impl<const SLOTS: usize> FlashIo for MockFlash<SLOTS> {
    fn capacity_bytes(&self) -> u32 {
        self.capacity_bytes
    }

    fn read(&mut self, offset: u32, buf: &mut [u8]) -> Result<(), FlashError> {
        let total_bytes = SLOTS.saturating_mul(FLASH_SECTOR_SIZE);
        let start = offset as usize;
        let end = start
            .checked_add(buf.len())
            .ok_or(FlashError::OutOfBounds)?;
        if end > total_bytes {
            return Err(FlashError::OutOfBounds);
        }
        for (i, byte) in buf.iter_mut().enumerate() {
            let curr = start + i;
            let sector = curr / FLASH_SECTOR_SIZE;
            let sec_offset = curr % FLASH_SECTOR_SIZE;
            *byte = self.sectors[sector][sec_offset];
        }
        Ok(())
    }

    fn write(&mut self, offset: u32, data: &[u8]) -> Result<(), FlashError> {
        let total_bytes = SLOTS.saturating_mul(FLASH_SECTOR_SIZE);
        let chip_size = u32::try_from(total_bytes).map_err(|_| FlashError::OutOfBounds)?;
        validate_rom_write_bounds(offset, data.len(), chip_size)?;
        let start = offset as usize;
        for (i, &byte) in data.iter().enumerate() {
            let curr = start + i;
            let sector = curr / FLASH_SECTOR_SIZE;
            let sec_offset = curr % FLASH_SECTOR_SIZE;
            self.sectors[sector][sec_offset] &= byte;
        }
        Ok(())
    }

    fn erase_sector(&mut self, sector: u32) -> Result<(), FlashError> {
        let total_bytes = SLOTS.saturating_mul(FLASH_SECTOR_SIZE);
        let chip_size = u32::try_from(total_bytes).map_err(|_| FlashError::OutOfBounds)?;
        validate_rom_erase_sector(sector, chip_size)?;
        let sec_idx = sector as usize;
        self.sectors[sec_idx].fill(0xFF);
        Ok(())
    }
}

/// In-memory mock cache controller for unit tests and simulation.
#[cfg(test)]
#[derive(Debug, Default, Clone, Copy)]
pub struct MockCache;

#[cfg(test)]
impl MockCache {
    /// Creates a new [`MockCache`].
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

#[cfg(test)]
impl CacheControl for MockCache {
    fn disable_and_flush(&mut self) {}

    fn mmu_init(&mut self, _cpu: CpuId) {}

    fn mmu_map_pages(&mut self, cpu: CpuId, vaddr: u32, paddr: u32, page_count: u32) -> bool {
        validate_rom_mmu_map_pages(
            cpu.as_u32(),
            vaddr,
            paddr,
            page_count,
            ROM_MMU_MAX_FLASH_BYTES,
        )
        .is_ok()
    }

    fn flush_cache(&mut self, _cpu: CpuId) {}

    fn enable_cache(&mut self, _cpu: CpuId) {}

    fn flush_uart0(&mut self) {}

    fn delay_us(&mut self, _us: u32) {}
}

#[cfg(target_arch = "xtensa")]
use core::marker::PhantomData;
#[cfg(target_arch = "xtensa")]
use core::sync::atomic::AtomicBool;
#[cfg(target_arch = "xtensa")]
use core::sync::atomic::Ordering;

#[cfg(target_arch = "xtensa")]
use crate::clock_spi_psram::RomSpiflashChip;
#[cfg(target_arch = "xtensa")]
use crate::wdt::rtc_wdt_feed;
#[cfg(target_arch = "xtensa")]
use crate::wdt::XtensaWdtMmio;

#[cfg(target_arch = "xtensa")]
static ROM_FLASH_TAKEN: AtomicBool = AtomicBool::new(false);

#[cfg(target_arch = "xtensa")]
static ROM_CACHE_TAKEN: AtomicBool = AtomicBool::new(false);

#[cfg(target_arch = "xtensa")]
static ROM_CACHE_BUSY: AtomicBool = AtomicBool::new(false);

#[cfg(target_arch = "xtensa")]
// JUSTIFICATION: Mask ROM hardware functions for ESP32 Xtensa target
// require FFI linkage.
// SAFETY: Hardware functions match ESP32 ROM symbol addresses in linkall.x
// and ESP-IDF `esp32/rom/{spi_flash,cache,uart,ets_sys}.h` C signatures.
extern "C" {
    static mut g_rom_flashchip: RomSpiflashChip;
    fn esp_rom_spiflash_read_user_cmd(status: *mut u32, cmd: u8) -> i32;

    fn mmu_init(cpu: u32);
    fn Cache_Read_Disable_rom(cpu: u32);
    fn Cache_Flush_rom(cpu: u32);
    fn cache_flash_mmu_set_rom(
        cpu: i32,
        pid: i32,
        vaddr: u32,
        paddr: u32,
        psize: i32,
        num: i32,
    ) -> u32;
    fn Cache_Read_Enable_rom(cpu: u32);
    fn uart_tx_flush(uart_no: u8) -> i32;
    fn ets_delay_us(us: u32);

    fn esp_rom_spiflash_read(src_addr: u32, dest: *mut u32, len: i32) -> i32;
    fn esp_rom_spiflash_write(dest_addr: u32, src: *const u32, len: i32) -> i32;
    fn esp_rom_spiflash_erase_sector(sector_num: u32) -> i32;
}

/// Exclusive lock over ESP32 flash cache control MMIO and Mask ROM cache
/// routines, shared between [`RomFlash`] and [`RomCache`].
///
/// The 2nd-stage bootloader runs single-core on PRO CPU with interrupts masked
/// and APP CPU held in reset; `ROM_CACHE_BUSY` plus `compiler_fence` enforces
/// non-reentrant exclusivity across both hardware tokens.
#[cfg(target_arch = "xtensa")]
struct RomCacheLock;

#[cfg(target_arch = "xtensa")]
impl RomCacheLock {
    fn try_acquire() -> Option<Self> {
        if ROM_CACHE_BUSY
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            core::sync::atomic::compiler_fence(Ordering::SeqCst);
            Some(Self)
        } else {
            None
        }
    }
}

#[cfg(target_arch = "xtensa")]
impl Drop for RomCacheLock {
    fn drop(&mut self) {
        core::sync::atomic::compiler_fence(Ordering::SeqCst);
        ROM_CACHE_BUSY.store(false, Ordering::Release);
    }
}

#[cfg(target_arch = "xtensa")]
fn rom_flash_chip_size() -> u32 {
    // JUSTIFICATION: Reading flash capacity from ESP32 ROM chip descriptor.
    // SAFETY: `g_rom_flashchip` is initialized by Mask ROM and flash attach.
    unsafe { core::ptr::read_volatile(core::ptr::addr_of!(g_rom_flashchip.chip_size)) }
}

#[cfg(target_arch = "xtensa")]
fn spi_ext2_is_busy() -> bool {
    // JUSTIFICATION: Polling SPI1/SPI0 state-machine idle bits replaces
    // unbounded Mask ROM `esp_rom_spiflash_wait_idle`.
    // SAFETY: `SPI1_EXT2_REG` is a valid 4-byte aligned ESP32 SPI peripheral
    // MMIO register.
    let spi1 = unsafe { core::ptr::read_volatile(SPI1_EXT2_REG as *const u32) };
    // SAFETY: `SPI0_EXT2_REG` is a valid 4-byte aligned ESP32 SPI peripheral
    // MMIO register.
    let spi0 = unsafe { core::ptr::read_volatile(SPI0_EXT2_REG as *const u32) };
    ((spi1 | spi0) & SPI_EXT2_ST_MASK) != 0
}

#[cfg(target_arch = "xtensa")]
fn read_flash_rdsr(err: FlashError) -> Result<u32, FlashError> {
    let mut status = 0x01_u32;
    // JUSTIFICATION: Mask ROM read user command queries RDSR (0x05) to
    // inspect the NOR flash WIP bit.
    // SAFETY: Pointer to local stack variable `status` is valid for
    // 32-bit write by Mask ROM.
    let cmd_res = unsafe { esp_rom_spiflash_read_user_cmd(&mut status, 0x05) };
    if cmd_res != 0 {
        return Err(err);
    }
    Ok(status)
}

#[cfg(target_arch = "xtensa")]
fn wait_flash_wip_clear(err: FlashError) -> Result<(), FlashError> {
    poll_flash_idle_and_wip(
        err,
        spi_ext2_is_busy,
        || read_flash_rdsr(err),
        |us| {
            // JUSTIFICATION: CPU spin-delay paces SPI RDSR polling; it does
            // not feed the watchdog (explicit `rtc_wdt_feed` handles WDT).
            // SAFETY: Mask ROM `ets_delay_us` accepts any `u32` delay.
            unsafe {
                ets_delay_us(us);
            }
        },
        || {
            // JUSTIFICATION: Long flash erase/write polls must periodically
            // feed the RTC WDT while `RomFlash` owns the SPI1 bus.
            // SAFETY: Single-core PRO CPU with interrupts masked and APP CPU
            // held in reset; caller is blocked inside `FlashIo` so no other
            // `XtensaWdtMmio` RMW or `WDTWPROTECT` sequence is active.
            let mut wdt = unsafe { XtensaWdtMmio::steal() };
            rtc_wdt_feed(&mut wdt);
        },
    )
}

/// Xtensa Mask ROM SPI flash singleton driver (`!Send + !Sync`).
#[cfg(target_arch = "xtensa")]
#[derive(Debug)]
pub struct RomFlash {
    _not_send_sync: PhantomData<*mut ()>,
}

#[cfg(target_arch = "xtensa")]
impl RomFlash {
    /// Claims exclusive ownership of the Mask ROM SPI flash singleton.
    ///
    /// Returns `None` if the singleton has already been claimed.
    #[must_use]
    pub fn take() -> Option<Self> {
        if ROM_FLASH_TAKEN
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            Some(Self {
                _not_send_sync: PhantomData,
            })
        } else {
            None
        }
    }

    /// Reads flash bytes while statically borrowing exclusive [`RomCache`]
    /// access alongside the atomic cache lock.
    pub fn read_with_cache(
        &mut self,
        _cache: &mut RomCache,
        offset: u32,
        buf: &mut [u8],
    ) -> Result<(), FlashError> {
        self.read(offset, buf)
    }

    /// Programs flash bytes while statically borrowing exclusive [`RomCache`]
    /// access alongside the atomic cache lock.
    pub fn write_with_cache(
        &mut self,
        _cache: &mut RomCache,
        offset: u32,
        data: &[u8],
    ) -> Result<(), FlashError> {
        self.write(offset, data)
    }

    /// Erases a 4 KiB flash sector while statically borrowing exclusive
    /// [`RomCache`] access alongside the atomic cache lock.
    pub fn erase_sector_with_cache(
        &mut self,
        _cache: &mut RomCache,
        sector: u32,
    ) -> Result<(), FlashError> {
        self.erase_sector(sector)
    }
}

/// Mask ROM flash-cache primitives bound to an active [`RomCacheLock`].
#[cfg(target_arch = "xtensa")]
struct RomFlashCacheOps {
    _lock: RomCacheLock,
}

#[cfg(target_arch = "xtensa")]
impl RomFlashCacheOps {
    fn try_new() -> Option<Self> {
        Some(Self {
            _lock: RomCacheLock::try_acquire()?,
        })
    }
}

#[cfg(target_arch = "xtensa")]
impl FlashCacheOps for RomFlashCacheOps {
    fn cache_read_enabled(&mut self, cpu: CpuId) -> bool {
        // JUSTIFICATION: Reading DPORT cache control MMIO to capture the cache
        // enable state before SPI1 flash access.
        // SAFETY: `dport_cache_ctrl_reg` returns the 4-byte aligned ESP32
        // DPORT_{PRO,APP}_CACHE_CTRL_REG address; `self._lock` excludes
        // `RomCache`, interrupts stay masked in the 2nd-stage bootloader, and
        // APP CPU is held in reset (ESP32 ECO 3.10).
        let ctrl = unsafe { core::ptr::read_volatile(dport_cache_ctrl_reg(cpu) as *const u32) };
        (ctrl & DPORT_CACHE_ENABLE) != 0
    }

    fn cache_read_disable(&mut self, cpu: CpuId) {
        // JUSTIFICATION: Cache must be off while SPI1 drives the flash bus.
        // SAFETY: `cpu` is a validated `CpuId` (0 or 1); `self._lock` enforces
        // exclusive cache control; bootloader code and data execute from
        // IRAM/DRAM, never from the flash cache.
        unsafe {
            Cache_Read_Disable_rom(cpu.as_u32());
        }
    }

    fn cache_flush(&mut self, cpu: CpuId) {
        // JUSTIFICATION: Invalidate lines that SPI1 write/erase made stale.
        // SAFETY: `cpu` is a validated `CpuId` (0 or 1) under `self._lock`.
        unsafe {
            Cache_Flush_rom(cpu.as_u32());
        }
    }

    fn cache_read_enable(&mut self, cpu: CpuId) {
        // JUSTIFICATION: Restore a cache that was enabled before SPI1 access.
        // SAFETY: `cpu` is a validated `CpuId` (0 or 1) whose cache was enabled
        // (MMU already configured) when the guarded operation started.
        unsafe {
            Cache_Read_Enable_rom(cpu.as_u32());
        }
    }
}

/// Checks whether the flash device is confirmed idle after a failed SPI1 ROM
/// call, returning the safe cache-restore policy.
#[cfg(target_arch = "xtensa")]
fn restore_policy_after_error(err: FlashError) -> FlashCacheRestorePolicy {
    if wait_flash_wip_clear(err).is_ok() {
        FlashCacheRestorePolicy::Restore
    } else {
        FlashCacheRestorePolicy::KeepDisabled
    }
}

/// Unguarded Mask ROM SPI1 flash read; caller must suspend the flash cache.
#[cfg(target_arch = "xtensa")]
fn rom_spi1_read(
    mut offset: u32,
    mut buf: &mut [u8],
) -> (Result<(), FlashError>, FlashCacheRestorePolicy) {
    let chip_size = rom_flash_chip_size();
    if let Err(err) = validate_rom_read_bounds(offset, buf.len(), chip_size) {
        return (Err(err), FlashCacheRestorePolicy::Restore);
    }
    if buf.is_empty() {
        return (Ok(()), FlashCacheRestorePolicy::Restore);
    }
    if wait_flash_wip_clear(FlashError::ReadFailed).is_err() {
        return (
            Err(FlashError::ReadFailed),
            FlashCacheRestorePolicy::KeepDisabled,
        );
    }
    let mut bounce = AlignedBounce64::new();
    while !buf.is_empty() {
        let aligned_addr = offset & !3;
        let misalign = (offset & 3) as usize;
        let chunk_len = buf.len().min(64 - misalign);
        let flash_read_len_usize = (misalign + chunk_len + 3) & !3;
        let Ok(flash_read_len) = i32::try_from(flash_read_len_usize) else {
            return (
                Err(FlashError::OutOfBounds),
                FlashCacheRestorePolicy::Restore,
            );
        };
        // JUSTIFICATION: Mask ROM SPI flash read requires a 4-byte aligned
        // destination buffer.
        // SAFETY: `bounce.bytes` is 4-byte aligned by `#[repr(C, align(4))]`,
        // `flash_read_len <= 64`, and span was validated against `chip_size`.
        let res = unsafe {
            esp_rom_spiflash_read(
                aligned_addr,
                bounce.bytes.as_mut_ptr() as *mut u32,
                flash_read_len,
            )
        };
        if res != 0 {
            let policy = restore_policy_after_error(FlashError::ReadFailed);
            return (Err(FlashError::ReadFailed), policy);
        }
        buf[..chunk_len].copy_from_slice(&bounce.bytes[misalign..misalign + chunk_len]);
        buf = &mut buf[chunk_len..];
        if !buf.is_empty() {
            let Some(next_offset) = offset.checked_add(chunk_len as u32) else {
                return (
                    Err(FlashError::OutOfBounds),
                    FlashCacheRestorePolicy::Restore,
                );
            };
            offset = next_offset;
        }
    }
    (Ok(()), FlashCacheRestorePolicy::Restore)
}

/// Unguarded Mask ROM SPI1 flash program; caller must suspend the flash cache.
#[cfg(target_arch = "xtensa")]
fn rom_spi1_write(
    mut offset: u32,
    mut data: &[u8],
) -> (Result<(), FlashError>, FlashCacheRestorePolicy) {
    let chip_size = rom_flash_chip_size();
    if let Err(err) = validate_rom_write_bounds(offset, data.len(), chip_size) {
        return (Err(err), FlashCacheRestorePolicy::Restore);
    }
    if data.is_empty() {
        return (Ok(()), FlashCacheRestorePolicy::Restore);
    }
    let mut bounce = AlignedBounce64::new();
    while !data.is_empty() {
        let chunk_len = next_program_chunk_len(offset, data.len());
        let Ok(chunk_len_i32) = i32::try_from(chunk_len) else {
            return (
                Err(FlashError::OutOfBounds),
                FlashCacheRestorePolicy::Restore,
            );
        };
        bounce.bytes[..chunk_len].copy_from_slice(&data[..chunk_len]);
        if wait_flash_wip_clear(FlashError::WriteFailed).is_err() {
            return (
                Err(FlashError::WriteFailed),
                FlashCacheRestorePolicy::KeepDisabled,
            );
        }
        // JUSTIFICATION: Mask ROM SPI flash write requires 4-byte aligned
        // source buffer and 4-byte aligned length.
        // SAFETY: `bounce.bytes` is 4-byte aligned by `#[repr(C, align(4))]`,
        // `chunk_len % 4 == 0`, and span was validated against `chip_size`.
        let res = unsafe {
            esp_rom_spiflash_write(offset, bounce.bytes.as_ptr() as *const u32, chunk_len_i32)
        };
        if res != 0 {
            let policy = restore_policy_after_error(FlashError::WriteFailed);
            return (Err(FlashError::WriteFailed), policy);
        }
        if wait_flash_wip_clear(FlashError::WriteFailed).is_err() {
            return (
                Err(FlashError::WriteFailed),
                FlashCacheRestorePolicy::KeepDisabled,
            );
        }
        data = &data[chunk_len..];
        if !data.is_empty() {
            let Some(next_offset) = offset.checked_add(chunk_len as u32) else {
                return (
                    Err(FlashError::OutOfBounds),
                    FlashCacheRestorePolicy::Restore,
                );
            };
            offset = next_offset;
        }
    }
    (Ok(()), FlashCacheRestorePolicy::Restore)
}

/// Unguarded Mask ROM SPI1 sector erase; caller must suspend the flash cache.
#[cfg(target_arch = "xtensa")]
fn rom_spi1_erase_sector(sector: u32) -> (Result<(), FlashError>, FlashCacheRestorePolicy) {
    let chip_size = rom_flash_chip_size();
    if let Err(err) = validate_rom_erase_sector(sector, chip_size) {
        return (Err(err), FlashCacheRestorePolicy::Restore);
    }
    if wait_flash_wip_clear(FlashError::EraseFailed).is_err() {
        return (
            Err(FlashError::EraseFailed),
            FlashCacheRestorePolicy::KeepDisabled,
        );
    }
    // JUSTIFICATION: Calling Mask ROM SPI flash erase function for
    // sector erasure.
    // SAFETY: `sector` was validated against protected sectors and
    // `g_rom_flashchip.chip_size`.
    let res = unsafe { esp_rom_spiflash_erase_sector(sector) };
    if res != 0 {
        let policy = restore_policy_after_error(FlashError::EraseFailed);
        return (Err(FlashError::EraseFailed), policy);
    }
    if wait_flash_wip_clear(FlashError::EraseFailed).is_err() {
        return (
            Err(FlashError::EraseFailed),
            FlashCacheRestorePolicy::KeepDisabled,
        );
    }
    (Ok(()), FlashCacheRestorePolicy::Restore)
}

#[cfg(target_arch = "xtensa")]
impl FlashIo for RomFlash {
    fn capacity_bytes(&self) -> u32 {
        rom_flash_chip_size()
    }

    fn read(&mut self, offset: u32, buf: &mut [u8]) -> Result<(), FlashError> {
        let Some(mut cache_ops) = RomFlashCacheOps::try_new() else {
            return Err(FlashError::ReadFailed);
        };
        with_flash_cache_suspended_checked(&mut cache_ops, |_| rom_spi1_read(offset, buf))
    }

    fn write(&mut self, offset: u32, data: &[u8]) -> Result<(), FlashError> {
        let Some(mut cache_ops) = RomFlashCacheOps::try_new() else {
            return Err(FlashError::WriteFailed);
        };
        with_flash_cache_suspended_checked(&mut cache_ops, |_| rom_spi1_write(offset, data))
    }

    fn erase_sector(&mut self, sector: u32) -> Result<(), FlashError> {
        let Some(mut cache_ops) = RomFlashCacheOps::try_new() else {
            return Err(FlashError::EraseFailed);
        };
        with_flash_cache_suspended_checked(&mut cache_ops, |_| rom_spi1_erase_sector(sector))
    }
}

/// Xtensa Mask ROM cache and MMU singleton controller (`!Send + !Sync`).
#[cfg(target_arch = "xtensa")]
#[derive(Debug)]
pub struct RomCache {
    _not_send_sync: PhantomData<*mut ()>,
}

#[cfg(target_arch = "xtensa")]
impl RomCache {
    /// Claims exclusive ownership of the Mask ROM cache singleton.
    ///
    /// Returns `None` if the singleton has already been claimed.
    #[must_use]
    pub fn take() -> Option<Self> {
        if ROM_CACHE_TAKEN
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            Some(Self {
                _not_send_sync: PhantomData,
            })
        } else {
            None
        }
    }

    /// Disables the PRO CPU flash cache under [`RomCacheLock`], runs `op`, and
    /// unconditionally flushes the PRO CPU flash cache before releasing the
    /// lock.
    ///
    /// Returns `None` if [`RomCacheLock`] is already held.
    pub(crate) fn with_pro_cache_disabled<T>(&mut self, op: impl FnOnce() -> T) -> Option<T> {
        struct ProCacheFlushGuard {
            _lock: RomCacheLock,
        }

        impl Drop for ProCacheFlushGuard {
            fn drop(&mut self) {
                // JUSTIFICATION: SPI flash attachment requires invalidating PRO
                // cache lines on every exit path before releasing
                // `RomCacheLock`.
                // SAFETY: `CpuId::Pro` is validated (`0`) and `self._lock`
                // enforces exclusive cache control.
                unsafe {
                    Cache_Flush_rom(CpuId::Pro.as_u32());
                }
            }
        }

        let lock = RomCacheLock::try_acquire()?;
        // JUSTIFICATION: PRO flash cache must be disabled before reconfiguring
        // SPI0/SPI1 timing or calling Mask ROM SPI flash setup routines.
        // SAFETY: `CpuId::Pro` is validated (`0`), `lock` enforces exclusive
        // cache control, and the 2nd-stage bootloader runs from IRAM/DRAM.
        unsafe {
            Cache_Read_Disable_rom(CpuId::Pro.as_u32());
        }
        let _guard = ProCacheFlushGuard { _lock: lock };
        Some(op())
    }
}

#[cfg(target_arch = "xtensa")]
impl CacheControl for RomCache {
    fn disable_and_flush(&mut self) {
        let Some(_lock) = RomCacheLock::try_acquire() else {
            return;
        };
        // JUSTIFICATION: ESP32 dual-core cache disable and flush required
        // before SPI flash reads and MMU re-mapping.
        // SAFETY: Calling Cache_Read_Disable_rom and Cache_Flush_rom for
        // validated CPU IDs 0 (PRO) and 1 (APP) under `RomCacheLock`.
        unsafe {
            Cache_Read_Disable_rom(CpuId::Pro.as_u32());
            Cache_Read_Disable_rom(CpuId::App.as_u32());
            Cache_Flush_rom(CpuId::Pro.as_u32());
            Cache_Flush_rom(CpuId::App.as_u32());
        }
    }

    fn mmu_init(&mut self, cpu: CpuId) {
        let Some(_lock) = RomCacheLock::try_acquire() else {
            return;
        };
        // JUSTIFICATION: ESP32 Mask ROM MMU table reset for the target CPU.
        // SAFETY: `cpu` is a validated `CpuId` (0 = PRO, 1 = APP) under lock.
        unsafe {
            mmu_init(cpu.as_u32());
        }
    }

    fn mmu_map_pages(&mut self, cpu: CpuId, vaddr: u32, paddr: u32, page_count: u32) -> bool {
        const ROM_MMU_PAGE_SIZE_KIB: i32 = 64;
        let chip_size = rom_flash_chip_size();
        if validate_rom_mmu_map_pages(cpu.as_u32(), vaddr, paddr, page_count, chip_size).is_err() {
            return false;
        }
        let Ok(num) = i32::try_from(page_count) else {
            return false;
        };
        let Some(_lock) = RomCacheLock::try_acquire() else {
            return false;
        };
        let cpu_raw = cpu.as_i32();
        // JUSTIFICATION: ESP32 Mask ROM MMU configuration to map virtual
        // address to physical flash address.
        // SAFETY: `cpu_raw` is validated (0 or 1), `pid` is 0, `psize` is
        // 64 KiB, `vaddr` and `paddr` are 64 KiB-aligned, `num` is positive
        // and fits in `i32`, the virtual range stays within one DROM0/IROM0
        // aperture, and the physical range fits in `min(chip_size, 16 MiB)`.
        let ret = unsafe {
            cache_flash_mmu_set_rom(cpu_raw, 0, vaddr, paddr, ROM_MMU_PAGE_SIZE_KIB, num)
        };
        ret == 0
    }

    fn flush_cache(&mut self, cpu: CpuId) {
        let Some(_lock) = RomCacheLock::try_acquire() else {
            return;
        };
        // JUSTIFICATION: ESP32 Mask ROM cache flush after MMU update.
        // SAFETY: `cpu` is a validated `CpuId` (0 = PRO, 1 = APP) under lock.
        unsafe {
            Cache_Flush_rom(cpu.as_u32());
        }
    }

    fn enable_cache(&mut self, cpu: CpuId) {
        let Some(_lock) = RomCacheLock::try_acquire() else {
            return;
        };
        // JUSTIFICATION: ESP32 Mask ROM cache enable after MMU re-mapping.
        // SAFETY: `cpu` is a validated `CpuId` (0 = PRO, 1 = APP) under lock.
        unsafe {
            Cache_Flush_rom(cpu.as_u32());
            Cache_Read_Enable_rom(cpu.as_u32());
        }
    }

    fn flush_uart0(&mut self) {
        // JUSTIFICATION: ESP32 Mask ROM UART flush drains TX FIFO before
        // boot transitions.
        // SAFETY: Calling `STATUS uart_tx_flush(uint8_t)` with valid UART ID 0.
        // A non-zero ROM UART flush status does not alter the boot transition path.
        let _ = unsafe { uart_tx_flush(0) };
    }

    fn delay_us(&mut self, us: u32) {
        // JUSTIFICATION: Mask ROM microsecond busy wait for hardware settling.
        // SAFETY: Calling ets_delay_us with duration in microseconds.
        unsafe {
            ets_delay_us(us);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_aligned_buffer_alignments() {
        assert_eq!(core::mem::align_of::<AlignedSectorBuf>(), 4);
        assert_eq!(core::mem::align_of::<AlignedBounce64>(), 4);
        let sec = AlignedSectorBuf::default();
        let bounce = AlignedBounce64::default();
        assert_eq!(sec.bytes.len(), FLASH_SECTOR_SIZE);
        assert_eq!(bounce.bytes.len(), 64);
    }

    #[test]
    fn test_mock_flash_erase_and_raw_write() {
        let mut flash = MockFlash::<4>::new();
        let mut buf = [0u8; 8];

        flash.read(0, &mut buf).expect("read initial sector");
        assert_eq!(buf, [0xFF; 8]);

        flash
            .write_raw(0, &[0x12, 0x34, 0x56, 0x78])
            .expect("write raw");
        flash.read(0, &mut buf[..4]).expect("read back");
        assert_eq!(&buf[..4], &[0x12, 0x34, 0x56, 0x78]);
    }

    #[test]
    fn test_mock_flash_nor_clearing() {
        let mut flash = MockFlash::<12>::new();
        // Erased state is 0xFF. Writes require 4-byte alignment and >= 0x9000.
        flash
            .write(MIN_WRITABLE_FLASH_OFFSET, &[0xC3, 0xFF, 0xFF, 0xFF])
            .expect("first aligned write");
        let mut read_bytes = [0u8; 4];
        flash
            .read(MIN_WRITABLE_FLASH_OFFSET, &mut read_bytes)
            .expect("read");
        assert_eq!(read_bytes[0], 0xC3);

        // Writing 0b1010_1010 (0xAA) should AND with 0b1100_0011 -> 0b1000_0010 (0x82).
        flash
            .write(MIN_WRITABLE_FLASH_OFFSET, &[0xAA, 0xFF, 0xFF, 0xFF])
            .expect("second aligned write");
        flash
            .read(MIN_WRITABLE_FLASH_OFFSET, &mut read_bytes)
            .expect("read");
        assert_eq!(read_bytes[0], 0xC3 & 0xAA);
    }

    #[test]
    fn test_mock_flash_erase_sector() {
        let mut flash = MockFlash::<12>::new();
        flash
            .write_raw(MIN_WRITABLE_FLASH_OFFSET, &[0x00, 0x00, 0x00, 0x00])
            .expect("write raw");
        let mut read_bytes = [0u8; 4];
        flash
            .read(MIN_WRITABLE_FLASH_OFFSET, &mut read_bytes)
            .expect("read");
        assert_eq!(read_bytes, [0x00; 4]);

        flash
            .erase_sector(MIN_WRITABLE_FLASH_SECTOR)
            .expect("erase writable sector 9");
        flash
            .read(MIN_WRITABLE_FLASH_OFFSET, &mut read_bytes)
            .expect("read after erase");
        assert_eq!(read_bytes, [0xFF; 4]);
    }

    #[test]
    fn test_mock_flash_bounds_and_hardware_parity_guards() {
        let mut small_flash = MockFlash::<2>::new();
        let mut buf = [0u8; 1];

        // Total capacity is 2 * 4096 = 8192 bytes.
        let out_of_bounds_offset = 8192;
        assert_eq!(
            small_flash.read(out_of_bounds_offset, &mut buf),
            Err(FlashError::OutOfBounds)
        );
        assert_eq!(
            small_flash.write(out_of_bounds_offset, &[0xAA, 0xBB, 0xCC, 0xDD]),
            Err(FlashError::OutOfBounds)
        );
        assert_eq!(small_flash.erase_sector(2), Err(FlashError::OutOfBounds));

        // Hardware-parity alignment and protected-sector guards (LOGIC-084).
        let mut flash = MockFlash::<12>::new();
        assert_eq!(
            flash.write(MIN_WRITABLE_FLASH_OFFSET + 1, &[0xAA, 0xBB, 0xCC, 0xDD]),
            Err(FlashError::UnalignedLength)
        );
        assert_eq!(
            flash.write(MIN_WRITABLE_FLASH_OFFSET, &[0xAA]),
            Err(FlashError::UnalignedLength)
        );
        assert_eq!(
            flash.write(0, &[0xAA, 0xBB, 0xCC, 0xDD]),
            Err(FlashError::OutOfBounds)
        );
        assert_eq!(
            flash.write(0x8000, &[0xAA, 0xBB, 0xCC, 0xDD]),
            Err(FlashError::OutOfBounds)
        );
        assert_eq!(flash.erase_sector(0), Err(FlashError::OutOfBounds));
        assert_eq!(flash.erase_sector(8), Err(FlashError::OutOfBounds));
        assert_eq!(flash.erase_sector(12), Err(FlashError::OutOfBounds));
    }

    #[test]
    fn test_mock_cache() {
        let mut cache = MockCache::new();
        cache.disable_and_flush();
        cache.mmu_init(CpuId::Pro);
        cache.mmu_init(CpuId::App);
        assert!(cache.mmu_map_pages(CpuId::Pro, 0x3F40_0000, 0x20000, 1));
        assert!(cache.mmu_map_pages(CpuId::App, 0x3F40_0000, 0x20000, 1));
        cache.flush_cache(CpuId::App);
        cache.enable_cache(CpuId::Pro);
        cache.flush_uart0();
        cache.delay_us(10);
    }

    #[test]
    fn test_cpu_id_validation() {
        assert_eq!(CpuId::try_from_u32(0), Some(CpuId::Pro));
        assert_eq!(CpuId::try_from_u32(1), Some(CpuId::App));
        assert_eq!(CpuId::try_from_u32(2), None);
        assert_eq!(CpuId::try_from_u32(u32::MAX), None);
        assert!(is_valid_cpu_id(0));
        assert!(is_valid_cpu_id(1));
        assert!(!is_valid_cpu_id(2));
    }

    #[test]
    fn test_rom_flash_bounds_validators() {
        const CHIP_4M: u32 = 4 * 1024 * 1024;

        // Read validation: partition table at 0x8000 allowed, overflow/OOB rejected.
        assert_eq!(validate_rom_read_bounds(0x8000, 32, CHIP_4M), Ok(()));
        assert_eq!(validate_rom_read_bounds(CHIP_4M - 4, 4, CHIP_4M), Ok(()));
        assert_eq!(
            validate_rom_read_bounds(CHIP_4M - 2, 4, CHIP_4M),
            Err(FlashError::OutOfBounds)
        );
        assert_eq!(
            validate_rom_read_bounds(u32::MAX - 2, 4, CHIP_4M),
            Err(FlashError::OutOfBounds)
        );
        assert_eq!(
            validate_rom_read_bounds(0x8000, 32, 0),
            Err(FlashError::OutOfBounds)
        );

        // Write validation: protects < 0x9000, alignment, overflow, chip_size.
        assert_eq!(validate_rom_write_bounds(0x9000, 32, CHIP_4M), Ok(()));
        assert_eq!(
            validate_rom_write_bounds(0x1000, 32, CHIP_4M),
            Err(FlashError::OutOfBounds)
        );
        assert_eq!(
            validate_rom_write_bounds(0x8000, 32, CHIP_4M),
            Err(FlashError::OutOfBounds)
        );
        assert_eq!(
            validate_rom_write_bounds(0x9002, 32, CHIP_4M),
            Err(FlashError::UnalignedLength)
        );
        assert_eq!(
            validate_rom_write_bounds(0x9000, 30, CHIP_4M),
            Err(FlashError::UnalignedLength)
        );
        assert_eq!(
            validate_rom_write_bounds(u32::MAX - 3, 8, CHIP_4M),
            Err(FlashError::OutOfBounds)
        );

        // Erase validation: protects sectors 0..9 and rejects >= chip_size/4K.
        assert_eq!(validate_rom_erase_sector(9, CHIP_4M), Ok(()));
        assert_eq!(validate_rom_erase_sector(1023, CHIP_4M), Ok(()));
        assert_eq!(
            validate_rom_erase_sector(0, CHIP_4M),
            Err(FlashError::OutOfBounds)
        );
        assert_eq!(
            validate_rom_erase_sector(8, CHIP_4M),
            Err(FlashError::OutOfBounds)
        );
        assert_eq!(
            validate_rom_erase_sector(1024, CHIP_4M),
            Err(FlashError::OutOfBounds)
        );

        // 24-bit SPI NOR address cap at MAX_ROM_FLASH_SIZE (16 MiB, LOGIC-035).
        assert_eq!(
            validate_rom_read_bounds(MAX_ROM_FLASH_SIZE - 4, 4, MAX_ROM_FLASH_SIZE),
            Ok(())
        );
        assert_eq!(
            validate_rom_write_bounds(MAX_ROM_FLASH_SIZE - 4, 4, MAX_ROM_FLASH_SIZE),
            Ok(())
        );
        assert_eq!(
            validate_rom_erase_sector((MAX_ROM_FLASH_SIZE / 4096) - 1, MAX_ROM_FLASH_SIZE),
            Ok(())
        );
        for oversized in [MAX_ROM_FLASH_SIZE + 1, 32 * 1024 * 1024, u32::MAX] {
            assert_eq!(
                validate_rom_read_bounds(0x8000, 32, oversized),
                Err(FlashError::OutOfBounds)
            );
            assert_eq!(
                validate_rom_write_bounds(0x0100_1000, 32, oversized),
                Err(FlashError::OutOfBounds)
            );
            assert_eq!(
                validate_rom_write_bounds(0x9000, 32, oversized),
                Err(FlashError::OutOfBounds)
            );
            assert_eq!(
                validate_rom_erase_sector(0x1001, oversized),
                Err(FlashError::OutOfBounds)
            );
            assert_eq!(
                validate_rom_erase_sector(9, oversized),
                Err(FlashError::OutOfBounds)
            );
        }
        assert_eq!(
            validate_rom_erase_sector(9, 0),
            Err(FlashError::OutOfBounds)
        );
    }

    #[test]
    fn test_next_program_chunk_len_bounds_and_page_split() {
        assert_eq!(next_program_chunk_len(0x18000, 32), 32);
        assert_eq!(next_program_chunk_len(0x18000, 64), 32);
        assert_eq!(next_program_chunk_len(0x180F0, 32), 16);
        assert_eq!(next_program_chunk_len(0x18100, 16), 16);
        assert_eq!(next_program_chunk_len(0x18000, 0), 0);
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum CacheOp {
        Query(CpuId),
        Disable(CpuId),
        Flush(CpuId),
        Enable(CpuId),
        Body,
    }

    struct RecordingCacheOps {
        enabled: [bool; 2],
        log: [Option<CacheOp>; 16],
        len: usize,
    }

    impl RecordingCacheOps {
        const fn new(pro: bool, app: bool) -> Self {
            Self {
                enabled: [pro, app],
                log: [None; 16],
                len: 0,
            }
        }

        fn push(&mut self, op: CacheOp) {
            if self.len < self.log.len() {
                self.log[self.len] = Some(op);
                self.len += 1;
            }
        }

        fn ops(&self) -> &[Option<CacheOp>] {
            &self.log[..self.len]
        }
    }

    impl FlashCacheOps for RecordingCacheOps {
        fn cache_read_enabled(&mut self, cpu: CpuId) -> bool {
            self.push(CacheOp::Query(cpu));
            self.enabled[cpu.as_u32() as usize]
        }

        fn cache_read_disable(&mut self, cpu: CpuId) {
            self.push(CacheOp::Disable(cpu));
            self.enabled[cpu.as_u32() as usize] = false;
        }

        fn cache_flush(&mut self, cpu: CpuId) {
            self.push(CacheOp::Flush(cpu));
        }

        fn cache_read_enable(&mut self, cpu: CpuId) {
            self.push(CacheOp::Enable(cpu));
            self.enabled[cpu.as_u32() as usize] = true;
        }
    }

    fn run_guarded(
        ops: &mut RecordingCacheOps,
        result: Result<(), FlashError>,
    ) -> Result<(), FlashError> {
        with_flash_cache_suspended(ops, |o| {
            o.push(CacheOp::Body);
            // Both caches must be disabled while the ROM SPI1 op runs.
            assert_eq!(o.enabled, [false, false]);
            result
        })
    }

    #[test]
    fn test_flash_cache_guard_noop_when_caches_disabled() {
        let mut ops = RecordingCacheOps::new(false, false);
        assert_eq!(run_guarded(&mut ops, Ok(())), Ok(()));
        assert_eq!(
            ops.ops(),
            &[
                Some(CacheOp::Query(CpuId::Pro)),
                Some(CacheOp::Query(CpuId::App)),
                Some(CacheOp::Body),
            ]
        );
        assert_eq!(ops.enabled, [false, false]);
    }

    #[test]
    fn test_flash_cache_guard_pro_enabled_restores_only_pro() {
        let mut ops = RecordingCacheOps::new(true, false);
        assert_eq!(
            run_guarded(&mut ops, Err(FlashError::ReadFailed)),
            Err(FlashError::ReadFailed)
        );
        assert_eq!(
            ops.ops(),
            &[
                Some(CacheOp::Query(CpuId::Pro)),
                Some(CacheOp::Disable(CpuId::Pro)),
                Some(CacheOp::Flush(CpuId::Pro)),
                Some(CacheOp::Query(CpuId::App)),
                Some(CacheOp::Body),
                Some(CacheOp::Flush(CpuId::Pro)),
                Some(CacheOp::Enable(CpuId::Pro)),
            ]
        );
        assert_eq!(ops.enabled, [true, false]);
    }

    #[test]
    fn test_flash_cache_guard_both_enabled_restores_both() {
        let mut ops = RecordingCacheOps::new(true, true);
        assert_eq!(run_guarded(&mut ops, Ok(())), Ok(()));
        assert_eq!(
            ops.ops(),
            &[
                Some(CacheOp::Query(CpuId::Pro)),
                Some(CacheOp::Disable(CpuId::Pro)),
                Some(CacheOp::Flush(CpuId::Pro)),
                Some(CacheOp::Query(CpuId::App)),
                Some(CacheOp::Disable(CpuId::App)),
                Some(CacheOp::Flush(CpuId::App)),
                Some(CacheOp::Body),
                Some(CacheOp::Flush(CpuId::Pro)),
                Some(CacheOp::Enable(CpuId::Pro)),
                Some(CacheOp::Flush(CpuId::App)),
                Some(CacheOp::Enable(CpuId::App)),
            ]
        );
        assert_eq!(ops.enabled, [true, true]);
    }

    #[test]
    fn test_flash_cache_suspend_state_tracking() {
        let mut ops = RecordingCacheOps::new(false, true);
        let state = suspend_flash_cache(&mut ops);
        assert_eq!(
            state,
            FlashCacheState {
                pro: false,
                app: true
            }
        );
        assert_eq!(ops.enabled, [false, false]);
        restore_flash_cache(&mut ops, state);
        assert_eq!(ops.enabled, [false, true]);
    }

    #[test]
    fn test_dport_cache_ctrl_constants() {
        assert_eq!(DPORT_PRO_CACHE_CTRL_REG, 0x3FF0_0040);
        assert_eq!(DPORT_APP_CACHE_CTRL_REG, 0x3FF0_0058);
        assert_eq!(DPORT_CACHE_ENABLE, 1 << 3);
        assert_eq!(dport_cache_ctrl_reg(CpuId::Pro), DPORT_PRO_CACHE_CTRL_REG);
        assert_eq!(dport_cache_ctrl_reg(CpuId::App), DPORT_APP_CACHE_CTRL_REG);
    }

    #[test]
    fn test_rom_mmu_map_pages_validation() {
        const CHIP_4M: u32 = 4 * 1024 * 1024;
        const CHIP_32M: u32 = 32 * 1024 * 1024;

        // CpuId signed conversion matches Mask ROM C `int cpu_no` ABI.
        assert_eq!(CpuId::Pro.as_i32(), 0);
        assert_eq!(CpuId::App.as_i32(), 1);

        // Valid full DROM0 (64 pages) and full IROM0 (192 pages) mappings.
        assert_eq!(
            validate_rom_mmu_map_pages(0, ROM_MMU_DROM0_START, 0x0, 64, CHIP_4M),
            Ok(())
        );
        assert_eq!(
            validate_rom_mmu_map_pages(1, ROM_MMU_IROM0_START, 0x0, 192, ROM_MMU_MAX_FLASH_BYTES),
            Ok(())
        );
        assert_eq!(
            validate_rom_mmu_map_pages(0, 0x3F7F_0000, 0x3F_0000, 1, CHIP_4M),
            Ok(())
        );
        assert_eq!(
            validate_rom_mmu_map_pages(1, 0x40BF_0000, 0xFF_0000, 1, CHIP_32M),
            Ok(())
        );

        // Invalid CPU IDs rejected.
        assert_eq!(
            validate_rom_mmu_map_pages(2, ROM_MMU_DROM0_START, 0x0, 1, CHIP_4M),
            Err(FlashError::OutOfBounds)
        );
        assert_eq!(
            validate_rom_mmu_map_pages(u32::MAX, ROM_MMU_DROM0_START, 0x0, 1, CHIP_4M),
            Err(FlashError::OutOfBounds)
        );

        // Non-64 KiB aligned vaddr or paddr rejected.
        assert_eq!(
            validate_rom_mmu_map_pages(0, 0x3F40_1000, 0x0, 1, CHIP_4M),
            Err(FlashError::UnalignedLength)
        );
        assert_eq!(
            validate_rom_mmu_map_pages(0, ROM_MMU_DROM0_START, 0x1000, 1, CHIP_4M),
            Err(FlashError::UnalignedLength)
        );
        assert_eq!(
            validate_rom_mmu_map_pages(0, 0x400D_0004, 0x2_0000, 1, CHIP_4M),
            Err(FlashError::UnalignedLength)
        );

        // Zero page count and signed i32 wraparound (> i32::MAX) rejected.
        assert_eq!(
            validate_rom_mmu_map_pages(0, ROM_MMU_DROM0_START, 0x0, 0, CHIP_4M),
            Err(FlashError::OutOfBounds)
        );
        assert_eq!(
            validate_rom_mmu_map_pages(0, ROM_MMU_DROM0_START, 0x0, (i32::MAX as u32) + 1, CHIP_4M),
            Err(FlashError::OutOfBounds)
        );
        assert_eq!(
            validate_rom_mmu_map_pages(0, ROM_MMU_DROM0_START, 0x0, u32::MAX, CHIP_4M),
            Err(FlashError::OutOfBounds)
        );

        // Virtual aperture overflow and out-of-aperture addresses rejected.
        assert_eq!(
            validate_rom_mmu_map_pages(0, ROM_MMU_DROM0_START, 0x0, 65, CHIP_32M),
            Err(FlashError::OutOfBounds)
        );
        assert_eq!(
            validate_rom_mmu_map_pages(0, 0x3F7F_0000, 0x0, 2, CHIP_32M),
            Err(FlashError::OutOfBounds)
        );
        assert_eq!(
            validate_rom_mmu_map_pages(0, ROM_MMU_DROM0_END, 0x0, 1, CHIP_4M),
            Err(FlashError::OutOfBounds)
        );
        assert_eq!(
            validate_rom_mmu_map_pages(0, 0x3FFF_0000, 0x0, 1, CHIP_4M),
            Err(FlashError::OutOfBounds)
        );
        assert_eq!(
            validate_rom_mmu_map_pages(0, ROM_MMU_IROM0_START, 0x0, 193, CHIP_32M),
            Err(FlashError::OutOfBounds)
        );
        assert_eq!(
            validate_rom_mmu_map_pages(0, 0x40BF_0000, 0x0, 2, CHIP_32M),
            Err(FlashError::OutOfBounds)
        );
        assert_eq!(
            validate_rom_mmu_map_pages(0, ROM_MMU_IROM0_END, 0x0, 1, CHIP_4M),
            Err(FlashError::OutOfBounds)
        );

        // Physical flash capacity and 16 MiB hardware 8-bit page ceiling enforced.
        assert_eq!(
            validate_rom_mmu_map_pages(0, ROM_MMU_DROM0_START, 0x0, 1, 0),
            Err(FlashError::OutOfBounds)
        );
        assert_eq!(
            validate_rom_mmu_map_pages(0, ROM_MMU_DROM0_START, 0x3F_0000, 2, CHIP_4M),
            Err(FlashError::OutOfBounds)
        );
        assert_eq!(
            validate_rom_mmu_map_pages(0, ROM_MMU_DROM0_START, 0xFF_0000, 2, CHIP_32M),
            Err(FlashError::OutOfBounds)
        );
        assert_eq!(
            validate_rom_mmu_map_pages(0, ROM_MMU_DROM0_START, 0x100_0000, 1, CHIP_32M),
            Err(FlashError::OutOfBounds)
        );
        assert_eq!(
            validate_rom_mmu_map_pages(0, ROM_MMU_DROM0_START, 0xFFFF_0000, 1, CHIP_32M),
            Err(FlashError::OutOfBounds)
        );

        // MockCache enforces the same MMU bounds contract.
        let mut cache = MockCache::new();
        assert!(cache.mmu_map_pages(CpuId::Pro, 0x400D_0000, 0x1_0000, 4));
        assert!(!cache.mmu_map_pages(CpuId::Pro, 0x3F40_1000, 0x0, 1));
        assert!(!cache.mmu_map_pages(CpuId::Pro, ROM_MMU_DROM0_START, 0x0, 0));
        assert!(!cache.mmu_map_pages(CpuId::Pro, ROM_MMU_DROM0_START, 0x0, (i32::MAX as u32) + 1));
        assert!(!cache.mmu_map_pages(CpuId::Pro, ROM_MMU_DROM0_START, 0x0, 65));
        assert!(!cache.mmu_map_pages(CpuId::Pro, ROM_MMU_DROM0_START, 0x100_0000, 1));
    }

    #[test]
    fn test_flash_cache_checked_keeps_disabled_when_wip_uncertain() {
        let mut ops = RecordingCacheOps::new(true, true);
        let res = with_flash_cache_suspended_checked(&mut ops, |o| {
            o.push(CacheOp::Body);
            assert_eq!(o.enabled, [false, false]);
            (
                Err::<(), FlashError>(FlashError::WriteFailed),
                FlashCacheRestorePolicy::KeepDisabled,
            )
        });
        assert_eq!(res, Err(FlashError::WriteFailed));
        assert_eq!(ops.enabled, [false, false]);
        assert_eq!(
            ops.ops(),
            &[
                Some(CacheOp::Query(CpuId::Pro)),
                Some(CacheOp::Disable(CpuId::Pro)),
                Some(CacheOp::Flush(CpuId::Pro)),
                Some(CacheOp::Query(CpuId::App)),
                Some(CacheOp::Disable(CpuId::App)),
                Some(CacheOp::Flush(CpuId::App)),
                Some(CacheOp::Body),
            ]
        );
    }

    #[test]
    fn test_flash_cache_checked_restores_when_idle_confirmed() {
        let mut ops = RecordingCacheOps::new(true, false);
        let res = with_flash_cache_suspended_checked(&mut ops, |o| {
            o.push(CacheOp::Body);
            (
                Err::<(), FlashError>(FlashError::EraseFailed),
                FlashCacheRestorePolicy::Restore,
            )
        });
        assert_eq!(res, Err(FlashError::EraseFailed));
        assert_eq!(ops.enabled, [true, false]);
        assert_eq!(
            ops.ops(),
            &[
                Some(CacheOp::Query(CpuId::Pro)),
                Some(CacheOp::Disable(CpuId::Pro)),
                Some(CacheOp::Flush(CpuId::Pro)),
                Some(CacheOp::Query(CpuId::App)),
                Some(CacheOp::Body),
                Some(CacheOp::Flush(CpuId::Pro)),
                Some(CacheOp::Enable(CpuId::Pro)),
            ]
        );
    }

    #[test]
    #[should_panic(expected = "simulated body panic")]
    fn test_with_flash_cache_suspended_restores_on_unwind() {
        struct UnwindAssert {
            ops: RecordingCacheOps,
        }

        impl Drop for UnwindAssert {
            fn drop(&mut self) {
                // If FlashCacheGuard did not restore on unwind, this panics
                // during unwind and aborts the test process.
                assert_eq!(self.ops.enabled, [true, true]);
            }
        }

        let mut holder = UnwindAssert {
            ops: RecordingCacheOps::new(true, true),
        };
        with_flash_cache_suspended(&mut holder.ops, |o| {
            assert_eq!(o.enabled, [false, false]);
            panic!("simulated body panic");
        });
    }

    #[test]
    fn test_poll_flash_idle_and_wip_bounds_wdt_and_floating_bus() {
        // 1. Bounded SPI_EXT2_REG idle timeout feeds WDT and returns Err.
        let mut idle_polls = 0u32;
        let mut wdt_feeds = 0u32;
        let res = poll_flash_idle_and_wip(
            FlashError::WriteFailed,
            || {
                idle_polls += 1;
                true
            },
            || Ok(0x00),
            |_| {},
            || wdt_feeds += 1,
        );
        assert_eq!(res, Err(FlashError::WriteFailed));
        assert_eq!(idle_polls, SPI_IDLE_MAX_POLLS);
        assert!(wdt_feeds > 0);

        // 2. Floating MISO bus (RDSR == 0xFF) aborts early at FLASH_WIP_FLOATING_BUS_LIMIT.
        let mut rdsr_polls = 0u32;
        let res_float = poll_flash_idle_and_wip(
            FlashError::EraseFailed,
            || false,
            || {
                rdsr_polls += 1;
                Ok(0xFF)
            },
            |_| {},
            || {},
        );
        assert_eq!(res_float, Err(FlashError::EraseFailed));
        assert_eq!(rdsr_polls, FLASH_WIP_FLOATING_BUS_LIMIT);

        // 3. Transient 0xFF followed by busy (0x01) resets floating counter and succeeds while feeding WDT.
        let mut step = 0u32;
        let mut feeds = 0u32;
        let res_ok = poll_flash_idle_and_wip(
            FlashError::WriteFailed,
            || false,
            || {
                step += 1;
                if step <= 5 {
                    Ok(0xFF)
                } else if step <= FLASH_WIP_WDT_FEED_INTERVAL + 10 {
                    Ok(0x01)
                } else {
                    Ok(0x00)
                }
            },
            |_| {},
            || feeds += 1,
        );
        assert_eq!(res_ok, Ok(()));
        assert_eq!(feeds, 1);

        // 4. Genuine WIP timeout (status 0x01) caps at FLASH_WIP_MAX_POLLS and feeds WDT periodically.
        let mut busy_polls = 0u32;
        let mut busy_feeds = 0u32;
        let res_timeout = poll_flash_idle_and_wip(
            FlashError::ReadFailed,
            || false,
            || {
                busy_polls += 1;
                Ok(0x01)
            },
            |_| {},
            || busy_feeds += 1,
        );
        assert_eq!(res_timeout, Err(FlashError::ReadFailed));
        assert_eq!(busy_polls, FLASH_WIP_MAX_POLLS);
        assert_eq!(
            busy_feeds,
            FLASH_WIP_MAX_POLLS / FLASH_WIP_WDT_FEED_INTERVAL
        );
    }
}
