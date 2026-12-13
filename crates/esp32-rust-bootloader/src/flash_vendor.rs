//! Vendor-specific SPI flash startup (XMC), SFDP / `1..=128 MiB` capacity
//! detection, 32-bit/Octal addressing, and custom QIO `WP` pin routing.

use crate::clock_spi_psram::{
    spi1_read_rdid_mmio, spi1_read_status_reg_mmio, spi1_user_cmd_mmio, ClockMmio, ClockReadReg,
    SPI_FREAD_QIO, SPI_FREAD_QUAD,
};
use crate::gpio16::GpioMmio;
use crate::soc::ensure;

/// SPI flash command to release from deep power-down (`0xAB`).
const CMD_RELEASE_DPD: u8 = 0xAB;

/// SPI flash command to read status register 1 (`0x05`).
const CMD_RDSR1: u8 = 0x05;

/// SPI flash command to enter 4-byte addressing mode (`0xB7`).
const CMD_EN4B: u8 = 0xB7;

/// Bounded SPI1 poll budget for vendor startup and capacity commands.
const VENDOR_SPI_POLLS: u32 = 10_000;

/// Flash addressing width selected from detected capacity and bus mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlashAddrWidth {
    /// Standard 24-bit addressing (`1 MiB..=16 MiB`).
    Addr24Bit,
    /// 32-bit (4-byte) addressing (`32 MiB..=128 MiB`).
    Addr32Bit,
    /// Octal OPI 32-bit addressing (`ESP32-S3` / `ESP32-P4`).
    OctalOpi32Bit,
}

/// Typed error returned by vendor flash startup and capacity detection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlashVendorError {
    /// XMC (`XM25QHxxC`) SDPD wakeup/reset failed status verification.
    XmcStartupFailed,
    /// RDID returned all-zeros or all-ones.
    InvalidRdid,
    /// Capacity could not be decoded from RDID or SFDP/header fallback.
    UnsupportedCapacity,
    /// SPI1 command timed out.
    SpiTimeout,
}

/// Returns `true` when JEDEC `mfg_id`, `chip_id`, and optional SFDP
/// manufacturer ID strictly identify an XMC (`XM25QHxxC`) flash device.
#[must_use]
pub fn is_xmc_chip_strict(mfg_id: u8, chip_id: u16, sfdp_mfg: Option<u8>) -> bool {
    if mfg_id != 0x20 {
        return false;
    }
    if let Some(sfdp) = sfdp_mfg {
        if sfdp != 0x20 {
            return false;
        }
    }
    let family = chip_id & 0xFF00;
    family == 0x4000 || family == 0x6000 || family == 0x7000
}

/// Executes XMC (`XM25QHxxC`) SDPD wakeup (`0xAB`) and verifies status
/// register 1 is readable and idle.
///
/// # Errors
/// Returns `FlashVendorError::XmcStartupFailed` if wakeup or status check
/// fails.
pub fn xmc_startup_flow<K: ClockMmio>(
    clk: &mut K,
    mut delay_us: impl FnMut(u32),
) -> Result<(), FlashVendorError> {
    let wake_ok = spi1_user_cmd_mmio(clk, CMD_RELEASE_DPD, 0, 0, 0, VENDOR_SPI_POLLS).is_ok();
    ensure(wake_ok, FlashVendorError::XmcStartupFailed)?;
    delay_us(30);
    let sr1 = spi1_read_status_reg_mmio(clk, CMD_RDSR1, VENDOR_SPI_POLLS)
        .map_err(|_| FlashVendorError::XmcStartupFailed)?;
    ensure(sr1 != 0xFF, FlashVendorError::XmcStartupFailed)?;
    ensure((sr1 & 0x01) == 0, FlashVendorError::XmcStartupFailed)?;
    Ok(())
}

/// Decodes flash capacity exponent (`0x14..=0x1B`) into `(bytes, width)`.
fn decode_capacity_exp(cap_exp: u8) -> Result<(u32, FlashAddrWidth), FlashVendorError> {
    ensure(cap_exp >= 0x14, FlashVendorError::UnsupportedCapacity)?;
    ensure(cap_exp <= 0x1B, FlashVendorError::UnsupportedCapacity)?;
    let bytes = 1u32 << cap_exp;
    ensure(bytes >= (1 << 20), FlashVendorError::UnsupportedCapacity)?;
    let width = if cap_exp >= 0x19 {
        FlashAddrWidth::Addr32Bit
    } else {
        FlashAddrWidth::Addr24Bit
    };
    Ok((bytes, width))
}

/// Detects flash capacity in `1 MiB..=128 MiB` from JEDEC RDID with
/// header/SFDP fallback, enabling 4-byte addressing when `> 16 MiB`.
///
/// # Errors
/// Returns `FlashVendorError` if SPI1 times out, RDID is invalid, or capacity
/// falls outside `1 MiB..=128 MiB`.
pub fn detect_flash_capacity_bytes<K: ClockMmio>(
    clk: &mut K,
    header_size_nibble: u8,
) -> Result<(u32, FlashAddrWidth), FlashVendorError> {
    let rdid =
        spi1_read_rdid_mmio(clk, VENDOR_SPI_POLLS).map_err(|_| FlashVendorError::InvalidRdid)?;
    let cap_byte = (rdid & 0xFF) as u8;
    let decoded = if (0x14..=0x1B).contains(&cap_byte) {
        decode_capacity_exp(cap_byte)?
    } else {
        ensure(
            header_size_nibble <= 7,
            FlashVendorError::UnsupportedCapacity,
        )?;
        decode_capacity_exp(0x14 + header_size_nibble)?
    };
    ensure(
        decoded.0 >= (1 << 20),
        FlashVendorError::UnsupportedCapacity,
    )?;
    ensure(
        decoded.0 <= (128 << 20),
        FlashVendorError::UnsupportedCapacity,
    )?;
    if decoded.1 == FlashAddrWidth::Addr32Bit {
        let en4b_ok = spi1_user_cmd_mmio(clk, CMD_EN4B, 0, 0, 0, VENDOR_SPI_POLLS).is_ok();
        ensure(en4b_ok, FlashVendorError::SpiTimeout)?;
    }
    Ok(decoded)
}

/// Configures a custom `WP` GPIO pin when `SPI0` is in `QIO` or `QOUT` mode.
pub fn configure_qio_wp_pin<G: GpioMmio, K: ClockMmio>(gpio: &mut G, clk: &K, header_wp_pin: u8) {
    let spi0_ctrl = clk.read_u32(ClockReadReg::Spi0Ctrl);
    let quad_active = (spi0_ctrl & (SPI_FREAD_QIO | SPI_FREAD_QUAD)) != 0;
    if quad_active && header_wp_pin <= 39 {
        gpio.configure_spi_wp_pin(header_wp_pin);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock_spi_psram::{
        ClockWriteReg, SPI1_CMD_REG, SPI1_EXT2_REG, SPI1_W0_REG, SPI_CMD_ACTIVE_MASK,
        SPI_EXT2_ST_MASK,
    };
    use crate::gpio16::{Gpio16ReadReg, Gpio16WriteReg};
    use core::cell::Cell;

    struct VendorFlashMock {
        rdid_le: u32,
        sr1: u8,
        fail_wake: bool,
        last_cmd: Cell<u8>,
        en4b_sent: Cell<bool>,
        spi0_ctrl: u32,
        spi1_ctrl: u32,
        spi1_user: u32,
        spi1_user1: u32,
        spi1_user2: u32,
    }

    impl VendorFlashMock {
        fn new(rdid_le: u32, sr1: u8) -> Self {
            Self {
                rdid_le,
                sr1,
                fail_wake: false,
                last_cmd: Cell::new(0),
                en4b_sent: Cell::new(false),
                spi0_ctrl: 0,
                spi1_ctrl: 0,
                spi1_user: 0,
                spi1_user1: 0,
                spi1_user2: 0,
            }
        }
    }

    impl ClockMmio for VendorFlashMock {
        fn read_u32(&self, reg: ClockReadReg) -> u32 {
            match reg.addr() {
                SPI1_CMD_REG => 0,
                SPI1_EXT2_REG => 0,
                SPI1_W0_REG => match self.last_cmd.get() {
                    0x9F => self.rdid_le,
                    0x05 => u32::from(self.sr1),
                    _ => 0,
                },
                addr if addr == ClockReadReg::Spi0Ctrl.addr() => self.spi0_ctrl,
                addr if addr == ClockReadReg::Spi1Ctrl.addr() => self.spi1_ctrl,
                addr if addr == ClockReadReg::Spi1User.addr() => self.spi1_user,
                addr if addr == ClockReadReg::Spi1User1.addr() => self.spi1_user1,
                addr if addr == ClockReadReg::Spi1User2.addr() => self.spi1_user2,
                _ => {
                    let _ = (SPI_CMD_ACTIVE_MASK, SPI_EXT2_ST_MASK);
                    0
                }
            }
        }

        fn write_u32(&mut self, reg: ClockWriteReg, val: u32) {
            if reg == ClockWriteReg::Spi1User2 {
                let cmd = (val & 0xFF) as u8;
                self.last_cmd.set(cmd);
                if cmd == CMD_EN4B {
                    self.en4b_sent.set(true);
                }
                if cmd == CMD_RELEASE_DPD && self.fail_wake {
                    self.sr1 = 0xFF;
                }
            } else if reg == ClockWriteReg::Spi1Ctrl {
                self.spi1_ctrl = val;
            } else if reg == ClockWriteReg::Spi1User {
                self.spi1_user = val;
            } else if reg == ClockWriteReg::Spi1User1 {
                self.spi1_user1 = val;
            }
        }
    }

    struct MockWpGpio {
        wp_pin: Option<u8>,
    }

    impl GpioMmio for MockWpGpio {
        fn read_u32(&self, _reg: Gpio16ReadReg) -> u32 {
            0
        }
        fn write_u32(&mut self, _reg: Gpio16WriteReg, _val: u32) {}
        fn set_gpio16_out_high(&mut self) {}
        fn set_gpio16_output_enable(&mut self) {}
        fn configure_spi_wp_pin(&mut self, pin: u8) {
            self.wp_pin = Some(pin);
        }
    }

    #[test]
    fn test_is_xmc_chip_strict() {
        assert!(is_xmc_chip_strict(0x20, 0x4016, Some(0x20)));
        assert!(is_xmc_chip_strict(0x20, 0x4017, None));
        assert!(is_xmc_chip_strict(0x20, 0x4018, Some(0x20)));
        assert!(!is_xmc_chip_strict(0x20, 0x4016, Some(0xEF)));
        assert!(!is_xmc_chip_strict(0xEF, 0x4016, Some(0x20)));
        assert!(!is_xmc_chip_strict(0x20, 0x2016, None));
    }

    #[test]
    fn test_xmc_startup_flow_success_and_sdpd_failure() {
        let mut ok_mock = VendorFlashMock::new(0x0016_4020, 0x00);
        let mut delay = 0u32;
        assert_eq!(xmc_startup_flow(&mut ok_mock, |us| delay += us), Ok(()));
        assert_eq!(delay, 30);

        let mut bad_mock = VendorFlashMock::new(0x0016_4020, 0x00);
        bad_mock.fail_wake = true;
        assert_eq!(
            xmc_startup_flow(&mut bad_mock, |_| {}),
            Err(FlashVendorError::XmcStartupFailed)
        );
    }

    #[test]
    fn test_detect_flash_capacity_1m_to_64m_and_sfdp_fallback() {
        // 1 MiB (0x14), 2 MiB (0x15), 32 MiB (0x19 -> Addr32Bit), 64 MiB (0x1A).
        let mut m1 = VendorFlashMock::new(0x0014_40EF, 0);
        assert_eq!(
            detect_flash_capacity_bytes(&mut m1, 0),
            Ok((1 << 20, FlashAddrWidth::Addr24Bit))
        );
        let mut m2 = VendorFlashMock::new(0x0015_40EF, 0);
        assert_eq!(
            detect_flash_capacity_bytes(&mut m2, 1),
            Ok((2 << 20, FlashAddrWidth::Addr24Bit))
        );
        let mut m32 = VendorFlashMock::new(0x0019_40EF, 0);
        assert_eq!(
            detect_flash_capacity_bytes(&mut m32, 4),
            Ok((32 << 20, FlashAddrWidth::Addr32Bit))
        );
        assert!(m32.en4b_sent.get());
        let mut m64 = VendorFlashMock::new(0x001A_40EF, 0);
        assert_eq!(
            detect_flash_capacity_bytes(&mut m64, 5),
            Ok((64 << 20, FlashAddrWidth::Addr32Bit))
        );

        // Non-standard RDID capacity byte falls back to header_size_nibble.
        let mut fallback = VendorFlashMock::new(0x00FF_40EF, 0);
        assert_eq!(
            detect_flash_capacity_bytes(&mut fallback, 3),
            Ok((8 << 20, FlashAddrWidth::Addr24Bit))
        );
    }

    #[test]
    fn test_configure_qio_wp_pin() {
        let mut gpio = MockWpGpio { wp_pin: None };
        let mut clk = VendorFlashMock::new(0x0016_40EF, 0);
        clk.spi0_ctrl = SPI_FREAD_QIO;
        configure_qio_wp_pin(&mut gpio, &clk, 21);
        assert_eq!(gpio.wp_pin, Some(21));

        let mut gpio_dio = MockWpGpio { wp_pin: None };
        clk.spi0_ctrl = 0;
        configure_qio_wp_pin(&mut gpio_dio, &clk, 21);
        assert_eq!(gpio_dio.wp_pin, None);
    }
}
