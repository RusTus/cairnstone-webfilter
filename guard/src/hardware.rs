//! Hardware backends: the bypass relays and the hardware watchdog.
//!
//! Nothing here is touched unless the config names it: the default config uses no relay and no watchdog,
//! so installing or updating never probes hardware on its own.

use crate::controller::Mode;
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::path::Path;

/// Something that can put the network ports inline or in bypass.
pub trait Bypass {
    fn set(&mut self, mode: Mode) -> io::Result<()>;
}

/// Plain PC without bypass hardware: only software decisions (logged), nothing to switch.
pub struct NoRelay;

impl Bypass for NoRelay {
    fn set(&mut self, _mode: Mode) -> io::Result<()> {
        Ok(())
    }
}

// Linux ppdev ioctls (linux/ppdev.h): _IO('p', 0x8b), _IO('p', 0x8c), _IOW('p', 0x86, unsigned char)
const PPCLAIM: u64 = 0x708b;
const PPRELEASE: u64 = 0x708c;
const PPWDATA: u64 = 0x4001_7086;

/// Relay board driven by the parallel port's eight data pins, through the kernel's ppdev driver
/// (`/dev/parport0`). Which byte means "inline" and which means "bypass" comes from the config,
/// measured on the real hardware.
pub struct ParallelRelay {
    file: File,
    inline_byte: u8,
    bypass_byte: u8,
}

impl ParallelRelay {
    pub fn open(device: &Path, inline_byte: u8, bypass_byte: u8) -> io::Result<Self> {
        let file = OpenOptions::new().read(true).write(true).open(device)?;
        // SAFETY: plain ioctl on an fd we own; PPCLAIM takes no argument.
        if unsafe { libc::ioctl(file.as_raw_fd(), PPCLAIM as _) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            file,
            inline_byte,
            bypass_byte,
        })
    }
}

impl Bypass for ParallelRelay {
    fn set(&mut self, mode: Mode) -> io::Result<()> {
        let byte: u8 = match mode {
            Mode::Inline => self.inline_byte,
            Mode::Bypass => self.bypass_byte,
        };
        // SAFETY: PPWDATA reads one unsigned char from the pointer we pass; `byte` outlives the call.
        if unsafe { libc::ioctl(self.file.as_raw_fd(), PPWDATA as _, &byte as *const u8) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

impl Drop for ParallelRelay {
    fn drop(&mut self) {
        // SAFETY: releasing the port we claimed in open().
        unsafe { libc::ioctl(self.file.as_raw_fd(), PPRELEASE as _) };
    }
}

// linux/watchdog.h: _IOWR('W', 6, int)
const WDIOC_SETTIMEOUT: u64 = 0xC004_5706;

/// The hardware watchdog (`/dev/watchdog`). If it is not petted in time, the hardware resets the box -
/// during the reset the parallel port drops its pins and the relays fall back to bypass.
pub trait Watchdog {
    fn pet(&mut self) -> io::Result<()>;
    /// Planned stop (service stopped by the admin): disarm so the box is not reset.
    fn disarm(&mut self) -> io::Result<()>;
}

pub struct NoWatchdog;

impl Watchdog for NoWatchdog {
    fn pet(&mut self) -> io::Result<()> {
        Ok(())
    }
    fn disarm(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub struct LinuxWatchdog {
    file: Option<File>,
}

impl LinuxWatchdog {
    pub fn open(device: &Path, timeout_secs: i32) -> io::Result<Self> {
        let file = OpenOptions::new().write(true).open(device)?;
        let mut t: libc::c_int = timeout_secs;
        // SAFETY: WDIOC_SETTIMEOUT reads and writes back one int through the pointer.
        if unsafe {
            libc::ioctl(
                file.as_raw_fd(),
                WDIOC_SETTIMEOUT as _,
                &mut t as *mut libc::c_int,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { file: Some(file) })
    }
}

impl Watchdog for LinuxWatchdog {
    fn pet(&mut self) -> io::Result<()> {
        match self.file.as_mut() {
            Some(f) => f.write_all(b"\0"),
            None => Ok(()),
        }
    }
    fn disarm(&mut self) -> io::Result<()> {
        // "Magic close": writing 'V' before closing tells the driver this stop is intentional.
        if let Some(mut f) = self.file.take() {
            f.write_all(b"V")?;
        }
        Ok(())
    }
}
