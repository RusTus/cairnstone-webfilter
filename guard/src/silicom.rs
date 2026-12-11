//! Silicom bypass network cards on Intel chips (82576 "BPI6" family, i350 / i80 "BPi35 / BPi80" family).
//!
//! Written from Silicom's own GPL Linux driver as published in the Linux kernel's staging tree
//! (drivers/staging/silicom, Linux 3.7 - 3.14): the protocol facts below (pins, frame layout, register
//! addresses, command values, timings) come from that public source; no code is copied.
//!
//! The card's bypass controller hangs off two software-definable pins of the Intel chip on the card's first
//! port of each pair (PCI function 0 or 2): a clock pin and a data pin, driven by writing the chip's CTRL /
//! CTRL_EXT registers. A frame is: sync (2 bits, 10b), write (10b) or read (01b), a 4-bit register address,
//! then 8 data bits, most significant bit first; each bit is clock high then clock low, 100 us apiece.
//! Register 10 takes commands (command mode on/off, bypass on/off, watchdog on with a timeout / off); the
//! watchdog is reset by a short clock pulse with no frame. If the pulses stop (the guard hangs, the box
//! crashes or loses power), the card's relays join the pair's two ports: traffic flows with no filtering.
//!
//! The chip's registers are reached through the port's PCI memory window (sysfs resource0), alongside the
//! igb driver that keeps running the ports (Silicom's own driver did the same). Nothing here runs unless
//! guard.toml names the card (Settings, Hardware bypass card, after Detect).

use crate::controller::Mode;
use std::fs::OpenOptions;
use std::io;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::time::Duration;

const CTRL: usize = 0x00000;
const STATUS: usize = 0x00008;
const CTRL_EXT: usize = 0x00018;

// frame
const SYNC: (u8, u8) = (0b10, 2);
const WRITE: (u8, u8) = (0b10, 2);
const READ: (u8, u8) = (0b01, 2);
const ADDR_BITS: u8 = 4;
const DATA_BITS: u8 = 8;

// controller registers
const REG_STATUS: u8 = 0;
const REG_VERSION: u8 = 1;
const REG_WDT: u8 = 4;
const REG_SIGNATURE: u8 = 7;
const REG_COMMAND: u8 = 10;
const SIGNATURE: u8 = 0xcd;

// commands (register 10)
const CMND_ON: u8 = 0x4;
const CMND_OFF: u8 = 0x2;
const BYPASS_ON: u8 = 0xa;
const BYPASS_OFF: u8 = 0x8;
const WDT_ON: u8 = 0x10; // | log2(timeout / 100 ms)
const WDT_OFF: u8 = 0x6;

// status register bits
const ST_WDT_ON: u8 = 0x01;
const ST_BYPASS_OFF: u8 = 0x10;
const ST_WDT_EXPIRED: u8 = 0x40;

// timings (microseconds)
const PULSE_US: u64 = 100;
const COMMAND_GAP_US: u64 = 200;
const WDT_PULSE_US: u64 = 1;
const LATCH_MS: u64 = 13;

/// Which pins carry the clock and the data (it differs between the two chip families).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    /// 82576 copper cards (PEG2BPI6, PEG4BPI6, PEG2BPi5...): clock SDP7, data SDP6, both in CTRL_EXT. The older
    /// 82571EB copper cards (PEG4BPIN) are driven the same way: Silicom's GPL driver gives them none of its
    /// other pin layouts (10G, 540, fiber, i80), and the 82571EB has CTRL_EXT and its SDP pins at the same places.
    I82576,
    /// i350 / 82580 cards (PE2G2BPi35, PE2G4BPi80...): clock SDP6 in CTRL_EXT, data SDP0 in CTRL.
    I350,
}

/// Silicom (subsystem vendor 0x1374) card models this supports, by PCI subsystem device id.
pub fn family_of(subsystem_device: u16) -> Option<(Family, &'static str)> {
    Some(match subsystem_device {
        0x0300 => (Family::I82576, "PEG2BPI6"),
        0x0038 => (Family::I82576, "PEG4BPIN"), // two 82571EB chips (8086:105e) behind a PCIe switch
        0x0310 => (Family::I82576, "MEG2BPI6"),
        0x0318 => (Family::I82576, "XEG2BPI6"),
        0x0320 => (Family::I82576, "PEG4BPI6"),
        0x0330 => (Family::I82576, "MEG4BPI6"),
        0x0340 => (Family::I82576, "PEG6BPI6"),
        0x0360 => (Family::I82576, "PEG2BPI6SC6"),
        0x0400 => (Family::I82576, "M1EG2BPI6"),
        0x0420 => (Family::I82576, "M1EG4BPI6"),
        0x0440 => (Family::I82576, "M1EG6BPI6"),
        0x0046 => (Family::I82576, "PEG4BPIL"),
        0x0052 => (Family::I82576, "PEG2BPI5"),
        0x0053 => (Family::I82576, "PEG6BPI"),
        0x0054 => (Family::I82576, "PEG2BISC6"),
        0x03c0 => (Family::I350, "PE2G2BPi35"),
        0x03c1 => (Family::I350, "PE2G2BPFi35"),
        0x03cc => (Family::I350, "PAC1200BPi35"),
        0x03d0 => (Family::I350, "PE2G4BPi35L"),
        0x03d1 => (Family::I350, "PE2G4BPFi35"),
        0x03d8 => (Family::I350, "PE2G4BPi35"),
        0x03e0 => (Family::I350, "PE2G6BPi35"),
        0x0380 => (Family::I350, "PE2G4BPi80L"),
        0x0381 => (Family::I350, "PE2G4BPFi80"),
        0x0388 => (Family::I350, "PE2G4BPi80"),
        0x0390 => (Family::I350, "PE2G2BPi80"),
        0x0391 => (Family::I350, "PE2G2BPFi80"),
        0x0460 => (Family::I350, "M1E2G4BPi80"),
        0x0470 => (Family::I350, "M6E2G8BPi80"),
        0x0474 => (Family::I350, "M6E2G8BPi80A"),
        _ => return None,
    })
}

/// 32-bit registers of the chip (the real memory window, or a simulated card in tests).
pub trait Regs: Send {
    fn read(&self, off: usize) -> u32;
    fn write(&mut self, off: usize, v: u32);
}

/// The port's PCI memory window (`/sys/bus/pci/devices/BDF/resource0`), first page only.
pub struct Mmio {
    ptr: *mut u32,
}

// SAFETY: the mapping is owned by this value and only used through &self/&mut self.
unsafe impl Send for Mmio {}

const MAP_LEN: usize = 4096;

impl Mmio {
    pub fn open(resource0: &Path) -> io::Result<Self> {
        let f = OpenOptions::new().read(true).write(true).open(resource0)?;
        // SAFETY: shared mapping of the device window; length is one page, offset 0; checked below.
        let p = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                MAP_LEN,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                f.as_raw_fd(),
                0,
            )
        };
        if p == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { ptr: p.cast() })
    }
}

impl Regs for Mmio {
    fn read(&self, off: usize) -> u32 {
        assert!(off + 4 <= MAP_LEN && off.is_multiple_of(4));
        // SAFETY: inside the mapped page, aligned; volatile because it is device memory.
        unsafe { std::ptr::read_volatile(self.ptr.add(off / 4)) }
    }
    fn write(&mut self, off: usize, v: u32) {
        assert!(off + 4 <= MAP_LEN && off.is_multiple_of(4));
        // SAFETY: as above.
        unsafe { std::ptr::write_volatile(self.ptr.add(off / 4), v) }
        let _ = self.read(STATUS); // flush the posted write before the next timed step
    }
}

impl Drop for Mmio {
    fn drop(&mut self) {
        // SAFETY: unmapping exactly what open() mapped.
        unsafe { libc::munmap(self.ptr.cast(), MAP_LEN) };
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Pin {
    Low,
    High,
    /// Released (input), so the card can drive it (reading).
    In,
}

/// The bit-banged link to the card's bypass controller.
pub struct Card<R: Regs> {
    regs: R,
    family: Family,
    /// microsecond sleeps (skipped in tests)
    sleep: fn(u64),
}

fn real_sleep(us: u64) {
    std::thread::sleep(Duration::from_micros(us));
}

/// What the card says about itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Info {
    pub version: u8,
    pub status: u8,
}

impl Info {
    pub fn bypass_on(&self) -> bool {
        self.status & ST_BYPASS_OFF == 0 || self.status & ST_WDT_EXPIRED != 0
    }
    pub fn watchdog_on(&self) -> bool {
        self.status & ST_WDT_ON != 0
    }
}

impl<R: Regs> Card<R> {
    pub fn new(regs: R, family: Family) -> Self {
        Self {
            regs,
            family,
            sleep: real_sleep,
        }
    }

    /// (register, direction bit, data bit) of the clock and data pins.
    fn pins(&self) -> ((usize, u32, u32), (usize, u32, u32)) {
        match self.family {
            Family::I82576 => ((CTRL_EXT, 0x800, 0x80), (CTRL_EXT, 0x400, 0x40)),
            Family::I350 => ((CTRL_EXT, 0x400, 0x40), (CTRL, 0x0040_0000, 0x0004_0000)),
        }
    }

    fn drive(&mut self, clk: Pin, dat: Pin) {
        let ((creg, cdir, cbit), (dreg, ddir, dbit)) = self.pins();
        let apply = |v: u32, dir: u32, bit: u32, p: Pin| match p {
            Pin::Low => (v | dir) & !bit,
            Pin::High => v | dir | bit,
            Pin::In => v & !(dir | bit),
        };
        if creg == dreg {
            let v = self.regs.read(creg);
            let v = apply(apply(v, cdir, cbit, clk), ddir, dbit, dat);
            self.regs.write(creg, v);
        } else {
            let d = self.regs.read(dreg);
            self.regs.write(dreg, apply(d, ddir, dbit, dat));
            let c = self.regs.read(creg);
            self.regs.write(creg, apply(c, cdir, cbit, clk));
        }
    }

    fn data_in(&self) -> bool {
        let (_, (dreg, _, dbit)) = self.pins();
        self.regs.read(dreg) & dbit != 0
    }

    fn send(&mut self, value: u8, bits: u8) {
        for i in (0..bits).rev() {
            let b = if (value >> i) & 1 == 1 {
                Pin::High
            } else {
                Pin::Low
            };
            self.drive(Pin::High, b);
            (self.sleep)(PULSE_US);
            self.drive(Pin::Low, b);
            (self.sleep)(PULSE_US);
        }
    }

    fn receive(&mut self, bits: u8) -> u8 {
        let mut v = 0u8;
        for i in (0..bits).rev() {
            self.drive(Pin::Low, Pin::In);
            (self.sleep)(PULSE_US);
            self.drive(Pin::High, Pin::In);
            if self.data_in() {
                v |= 1 << i;
            }
            (self.sleep)(PULSE_US);
        }
        v
    }

    pub fn write_reg(&mut self, addr: u8, value: u8) {
        self.drive(Pin::Low, Pin::Low);
        (self.sleep)(COMMAND_GAP_US);
        self.send(SYNC.0, SYNC.1);
        self.send(WRITE.0, WRITE.1);
        self.send(addr, ADDR_BITS);
        self.send(value, DATA_BITS);
        self.drive(Pin::Low, Pin::Low);
        (self.sleep)(COMMAND_GAP_US * 4);
    }

    pub fn read_reg(&mut self, addr: u8) -> u8 {
        self.drive(Pin::Low, Pin::Low);
        (self.sleep)(COMMAND_GAP_US);
        self.send(SYNC.0, SYNC.1);
        self.send(READ.0, READ.1);
        self.send(addr, ADDR_BITS);
        self.drive(Pin::High, Pin::In); // turnaround: the card drives the data pin from here
        (self.sleep)(PULSE_US);
        let v = self.receive(DATA_BITS);
        self.drive(Pin::Low, Pin::Low);
        (self.sleep)(COMMAND_GAP_US * 4);
        v
    }

    fn command(&mut self, c: u8) {
        self.write_reg(REG_COMMAND, c);
    }

    /// The watchdog reset: one short clock pulse, no frame.
    pub fn pulse(&mut self) {
        self.drive(Pin::Low, Pin::Low);
        (self.sleep)(WDT_PULSE_US);
        self.drive(Pin::High, Pin::Low);
        (self.sleep)(WDT_PULSE_US);
        self.drive(Pin::Low, Pin::Low);
        (self.sleep)(COMMAND_GAP_US * 4);
    }

    /// Version and status, or an error when no Silicom bypass controller answers on these pins.
    pub fn info(&mut self) -> io::Result<Info> {
        let version = self.read_reg(REG_VERSION);
        if version == 0xff || version == 0x00 && self.read_reg(REG_SIGNATURE) != SIGNATURE {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "no bypass controller answers on this port",
            ));
        }
        if !matches!(version, 0xa0 | 0xa1) && self.read_reg(REG_SIGNATURE) != SIGNATURE {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "the bypass controller's signature is wrong",
            ));
        }
        Ok(Info {
            version,
            status: self.read_reg(REG_STATUS),
        })
    }

    fn latch(&self, version: u8) {
        if version & 0x0f >= 1 {
            (self.sleep)(LATCH_MS * 1000);
        }
    }

    /// Inline (relays open) with the card's watchdog armed: unless `pulse` comes within `timeout_ms`, the
    /// card goes to bypass by itself. Returns the timeout the card really uses (100 ms x a power of two).
    pub fn inline(&mut self, version: u8, timeout_ms: u32) -> u32 {
        let (code, real) = wdt_code(timeout_ms);
        self.command(CMND_ON);
        self.command(BYPASS_OFF);
        self.latch(version);
        self.command(WDT_ON | code);
        self.command(CMND_OFF);
        real
    }

    /// Bypass now (relays join the two ports), watchdog off so it stays that way.
    pub fn bypass(&mut self, version: u8) {
        self.command(CMND_ON);
        self.command(WDT_OFF);
        self.command(BYPASS_ON);
        self.latch(version);
        self.command(CMND_OFF);
    }

    /// The watchdog timeout the card holds now (ms), 0 when off.
    pub fn programmed_timeout(&mut self) -> u32 {
        if self.read_reg(REG_STATUS) & ST_WDT_ON == 0 {
            return 0;
        }
        (1u32 << (self.read_reg(REG_WDT) & 0x1f).min(15)) * 100
    }
}

/// The card's watchdog code for a timeout, and the timeout it really gives: 100 ms x 2^code, rounded up.
pub fn wdt_code(timeout_ms: u32) -> (u8, u32) {
    let t = timeout_ms.clamp(100, 3_276_800);
    let mut code = 0u8;
    while (1u32 << code) * 100 < t {
        code += 1;
    }
    (code, (1u32 << code) * 100)
}

/// A Silicom card in guard.toml, driven as the guard's relay.
pub struct SilicomRelay {
    card: Card<Mmio>,
    version: u8,
    timeout_ms: u32,
    mode: Mode,
}

/// sysfs path of a PCI device (BDF like 0000:03:00.0).
pub fn pci_dir(bdf: &str) -> PathBuf {
    Path::new("/sys/bus/pci/devices").join(bdf)
}

pub fn valid_bdf(bdf: &str) -> bool {
    let b = bdf.as_bytes();
    b.len() == 12
        && b[4] == b':'
        && b[7] == b':'
        && b[10] == b'.'
        && b.iter()
            .enumerate()
            .all(|(i, c)| [4, 7, 10].contains(&i) || c.is_ascii_hexdigit())
        && matches!(b[11], b'0' | b'2')
}

impl SilicomRelay {
    pub fn open(bdf: &str, family: Family, timeout_ms: u32) -> io::Result<Self> {
        if !valid_bdf(bdf) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the bypass card's PCI address must be its first port of a pair (function 0 or 2)",
            ));
        }
        let mut card = Card::new(Mmio::open(&pci_dir(bdf).join("resource0"))?, family);
        let info = card.info()?;
        Ok(Self {
            card,
            version: info.version,
            timeout_ms,
            mode: Mode::Bypass,
        })
    }
}

impl crate::hardware::Bypass for SilicomRelay {
    fn set(&mut self, mode: Mode) -> io::Result<()> {
        match mode {
            Mode::Inline => {
                self.card.inline(self.version, self.timeout_ms);
            }
            Mode::Bypass => self.card.bypass(self.version),
        }
        self.mode = mode;
        Ok(())
    }

    fn needs_feed(&self) -> bool {
        true
    }

    fn feed(&mut self) -> io::Result<()> {
        if self.mode == Mode::Inline {
            self.card.pulse();
        }
        Ok(())
    }
}

/// Every bypass pair the guard drives: all go inline together and all drop back to bypass together. If
/// one pair cannot be switched, the others are put back to bypass and the error is returned (the guard
/// then fails safe, as with a single pair).
pub struct Pairs<B: crate::hardware::Bypass> {
    pairs: Vec<B>,
}

impl<B: crate::hardware::Bypass> Pairs<B> {
    pub fn new(pairs: Vec<B>) -> Self {
        Self { pairs }
    }
}

impl<B: crate::hardware::Bypass> crate::hardware::Bypass for Pairs<B> {
    fn set(&mut self, mode: Mode) -> io::Result<()> {
        for i in 0..self.pairs.len() {
            if let Err(e) = self.pairs[i].set(mode) {
                for p in self.pairs.iter_mut() {
                    let _ = p.set(Mode::Bypass);
                }
                return Err(io::Error::new(
                    e.kind(),
                    format!("bypass pair {}: {e}", i + 1),
                ));
            }
        }
        Ok(())
    }

    fn needs_feed(&self) -> bool {
        self.pairs.iter().any(|p| p.needs_feed())
    }

    fn feed(&mut self) -> io::Result<()> {
        // feed every pair even if one fails, so a single bad pair does not starve the others
        let mut first = Ok(());
        for p in self.pairs.iter_mut() {
            if let Err(e) = p.feed()
                && first.is_ok()
            {
                first = Err(e);
            }
        }
        first
    }
}

/// `wsa-guard silicom list`: the supported Silicom cards in this box, one entry per bypass pair, as JSON:
/// pci (first port), family, model, ports (network names of the pair). Reads sysfs only.
pub fn list(root: &Path) -> String {
    let rd = |p: PathBuf| {
        std::fs::read_to_string(p)
            .map(|s| s.trim().to_string())
            .unwrap_or_default()
    };
    let hex = |s: String| u16::from_str_radix(s.trim_start_matches("0x"), 16).ok();
    let mut out = vec![];
    let Ok(dir) = std::fs::read_dir(root) else {
        return "[]".into();
    };
    let mut names: Vec<String> = dir
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    for bdf in names.iter().filter(|b| valid_bdf(b)) {
        let d = root.join(bdf);
        if hex(rd(d.join("vendor"))) != Some(0x8086)
            || hex(rd(d.join("subsystem_vendor"))) != Some(0x1374)
        {
            continue;
        }
        let Some((family, model)) = hex(rd(d.join("subsystem_device"))).and_then(family_of) else {
            continue;
        };
        let partner = format!(
            "{}{}",
            &bdf[..11],
            if bdf.ends_with('0') { '1' } else { '3' }
        );
        let net = |p: PathBuf| {
            std::fs::read_dir(p.join("net"))
                .ok()
                .and_then(|mut it| it.next())
                .and_then(|e| e.ok())
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .unwrap_or_default()
        };
        let fam = match family {
            Family::I82576 => "i82576",
            Family::I350 => "i350",
        };
        out.push(format!(
            "{{\"pci\": \"{bdf}\", \"family\": \"{fam}\", \"model\": \"{model}\", \"ports\": [\"{}\", \"{}\"]}}",
            net(d.clone()),
            net(root.join(&partner))
        ));
    }
    format!("[{}]", out.join(", "))
}

/// `wsa-guard silicom detect BDF FAMILY`: what the card says, as JSON (for the web UI). Reads only.
pub fn detect(bdf: &str, family: Family) -> io::Result<String> {
    if !valid_bdf(bdf) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not the first port of a pair",
        ));
    }
    let mut card = Card::new(Mmio::open(&pci_dir(bdf).join("resource0"))?, family);
    let info = card.info()?;
    let wdt = card.programmed_timeout();
    Ok(format!(
        "{{\"version\": {}, \"status\": {}, \"bypass\": {}, \"watchdog\": {}, \"watchdog_ms\": {}}}",
        info.version,
        info.status,
        info.bypass_on(),
        info.watchdog_on(),
        wdt
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A simulated card: decodes the frames from the pin writes and answers reads, like the controller.
    struct Sim {
        family: Family,
        ctrl: u32,
        ctrl_ext: u32,
        last_clk: bool,
        bits: Vec<bool>,
        reading: Option<(u8, u8)>, // (value, bits left)
        regs: [u8; 16],
        writes: Vec<(u8, u8)>,
        pulses: usize,
        frame_started: bool,
    }

    impl Sim {
        fn new(family: Family) -> Self {
            let mut regs = [0u8; 16];
            regs[REG_VERSION as usize] = 0xa1;
            regs[REG_STATUS as usize] = ST_BYPASS_OFF;
            regs[REG_SIGNATURE as usize] = SIGNATURE;
            Self {
                family,
                ctrl: 0x1234_0000 & !0x00c4_0000,
                ctrl_ext: 0x0000_1000,
                last_clk: false,
                bits: vec![],
                reading: None,
                regs,
                writes: vec![],
                pulses: 0,
                frame_started: false,
            }
        }
        fn pins(&self) -> (bool, bool, bool) {
            // (clock, data, data driven by us)
            match self.family {
                Family::I82576 => (
                    self.ctrl_ext & 0x80 != 0,
                    self.ctrl_ext & 0x40 != 0,
                    self.ctrl_ext & 0x400 != 0,
                ),
                Family::I350 => (
                    self.ctrl_ext & 0x40 != 0,
                    self.ctrl & 0x0004_0000 != 0,
                    self.ctrl & 0x0040_0000 != 0,
                ),
            }
        }
        fn val(bits: &[bool]) -> u8 {
            bits.iter().fold(0, |a, b| a << 1 | *b as u8)
        }
        fn on_change(&mut self) {
            let (clk, dat, driven) = self.pins();
            if clk && !self.last_clk {
                // rising edge: a bit
                if let Some((v, left)) = self.reading {
                    let _ = (v, left);
                } else if driven {
                    self.bits.push(dat);
                    self.frame_started = true;
                    self.decode();
                }
            }
            if !clk
                && self.last_clk
                && let Some((v, left)) = self.reading.take()
                && left > 1
            {
                self.reading = Some((v, left - 1));
            }
            self.last_clk = clk;
        }
        fn decode(&mut self) {
            let b = &self.bits;
            if b.len() == 8 && Self::val(&b[0..2]) == 0b10 && Self::val(&b[2..4]) == 0b01 {
                let addr = Self::val(&b[4..8]);
                self.reading = Some((self.regs[addr as usize & 15], 10)); // falling edges: last address bit, then 8 data bits
                self.bits.clear();
            } else if b.len() == 16 && Self::val(&b[0..2]) == 0b10 && Self::val(&b[2..4]) == 0b10 {
                let addr = Self::val(&b[4..8]);
                let v = Self::val(&b[8..16]);
                self.writes.push((addr, v));
                if addr == REG_COMMAND {
                    let st = &mut self.regs[REG_STATUS as usize];
                    match v {
                        BYPASS_ON => *st &= !ST_BYPASS_OFF,
                        BYPASS_OFF => *st |= ST_BYPASS_OFF,
                        WDT_OFF => *st &= !ST_WDT_ON,
                        c if c & WDT_ON != 0 => {
                            *st |= ST_WDT_ON;
                            self.regs[REG_WDT as usize] = c & 0x0f;
                        }
                        _ => {}
                    }
                }
                self.bits.clear();
            }
        }
        /// the bit the card puts on the data pin now
        fn out_bit(&self) -> bool {
            match self.reading {
                Some((v, left)) if left <= 8 => (v >> (left - 1)) & 1 == 1,
                _ => false,
            }
        }
    }

    impl Regs for Sim {
        fn read(&self, off: usize) -> u32 {
            let (_, _, driven) = self.pins();
            let data_bit = !driven && self.out_bit();
            match (off, self.family) {
                (CTRL_EXT, Family::I82576) => {
                    (self.ctrl_ext & !0x40) | if data_bit { 0x40 } else { self.ctrl_ext & 0x40 }
                }
                (CTRL, Family::I350) => {
                    (self.ctrl & !0x0004_0000)
                        | if data_bit {
                            0x0004_0000
                        } else {
                            self.ctrl & 0x0004_0000
                        }
                }
                (CTRL, _) => self.ctrl,
                (CTRL_EXT, _) => self.ctrl_ext,
                _ => 0,
            }
        }
        fn write(&mut self, off: usize, v: u32) {
            let was_low = !self.pins().0 && !self.pins().1;
            match off {
                CTRL => self.ctrl = v,
                CTRL_EXT => self.ctrl_ext = v,
                _ => {}
            }
            // a bare clock pulse with both low around it and no frame in progress: watchdog reset
            let (clk, dat, _) = self.pins();
            if clk && !dat && was_low && self.bits.is_empty() && self.reading.is_none() {
                self.pulses += 1;
                self.last_clk = clk;
                return;
            }
            self.on_change();
        }
    }

    fn card(f: Family) -> Card<Sim> {
        Card {
            regs: Sim::new(f),
            family: f,
            sleep: |_| {},
        }
    }

    struct Fake {
        mode: Mode,
        fail_inline: bool,
        fed: usize,
    }
    impl crate::hardware::Bypass for Fake {
        fn set(&mut self, mode: Mode) -> io::Result<()> {
            if mode == Mode::Inline && self.fail_inline {
                return Err(io::Error::other("no answer"));
            }
            self.mode = mode;
            Ok(())
        }
        fn needs_feed(&self) -> bool {
            true
        }
        fn feed(&mut self) -> io::Result<()> {
            self.fed += 1;
            Ok(())
        }
    }
    fn fake(fail_inline: bool) -> Fake {
        Fake {
            mode: Mode::Bypass,
            fail_inline,
            fed: 0,
        }
    }

    #[test]
    fn pairs_switch_together() {
        use crate::hardware::Bypass;
        let mut p = Pairs::new(vec![fake(false), fake(false)]);
        p.set(Mode::Inline).unwrap();
        assert!(p.pairs.iter().all(|f| f.mode == Mode::Inline));
        p.feed().unwrap();
        assert!(p.pairs.iter().all(|f| f.fed == 1));
        p.set(Mode::Bypass).unwrap();
        assert!(p.pairs.iter().all(|f| f.mode == Mode::Bypass));
        // the second pair does not answer: the first goes back to bypass too
        let mut p = Pairs::new(vec![fake(false), fake(true)]);
        let e = p.set(Mode::Inline).unwrap_err();
        assert!(e.to_string().contains("pair 2"), "{e}");
        assert!(p.pairs.iter().all(|f| f.mode == Mode::Bypass));
    }

    #[test]
    fn watchdog_codes() {
        assert_eq!(wdt_code(0), (0, 100));
        assert_eq!(wdt_code(100), (0, 100));
        assert_eq!(wdt_code(1000), (4, 1600));
        assert_eq!(wdt_code(3200), (5, 3200));
        assert_eq!(wdt_code(4000), (6, 6400));
        assert_eq!(wdt_code(u32::MAX), (15, 3_276_800));
    }

    #[test]
    fn frames_reach_the_controller_on_both_families() {
        for f in [Family::I82576, Family::I350] {
            let mut c = card(f);
            let info = c.info().unwrap();
            assert_eq!(info.version, 0xa1, "{f:?}");
            assert!(!info.bypass_on() && !info.watchdog_on(), "{f:?}");
            let real = c.inline(info.version, 3000);
            assert_eq!(real, 3200);
            assert_eq!(
                c.regs.writes,
                vec![
                    (10, CMND_ON),
                    (10, BYPASS_OFF),
                    (10, WDT_ON | 5),
                    (10, CMND_OFF)
                ],
                "{f:?}"
            );
            assert_eq!(c.programmed_timeout(), 3200, "{f:?}");
            c.regs.writes.clear();
            c.bypass(info.version);
            assert_eq!(
                c.regs.writes,
                vec![
                    (10, CMND_ON),
                    (10, WDT_OFF),
                    (10, BYPASS_ON),
                    (10, CMND_OFF)
                ]
            );
            assert!(c.info().unwrap().bypass_on());
            assert_eq!(c.programmed_timeout(), 0);
        }
    }

    #[test]
    fn watchdog_pulse_is_not_a_frame() {
        let mut c = card(Family::I82576);
        c.pulse();
        c.pulse();
        assert_eq!(c.regs.pulses, 2);
        assert!(c.regs.writes.is_empty());
    }

    #[test]
    fn other_bits_in_the_registers_are_kept() {
        let mut c = card(Family::I350);
        let before = (c.regs.ctrl & !0x0044_0000, c.regs.ctrl_ext & !0x440);
        c.info().unwrap();
        c.pulse();
        assert_eq!(
            (c.regs.ctrl & !0x0044_0000, c.regs.ctrl_ext & !0x440),
            before
        );
    }

    #[test]
    fn no_card_answers() {
        let mut c = card(Family::I82576);
        c.regs.regs = [0xff; 16];
        assert!(c.info().is_err());
        c.regs.regs = [0; 16];
        assert!(c.info().is_err());
    }

    #[test]
    fn lists_cards_from_sysfs() {
        let t = tempfile::tempdir().unwrap();
        let dev = |bdf: &str, sub: &str, net: &str| {
            let d = t.path().join(bdf);
            std::fs::create_dir_all(d.join("net").join(net)).unwrap();
            std::fs::write(d.join("vendor"), "0x8086\n").unwrap();
            std::fs::write(d.join("subsystem_vendor"), "0x1374\n").unwrap();
            std::fs::write(d.join("subsystem_device"), format!("{sub}\n")).unwrap();
        };
        dev("0000:03:00.0", "0x0300", "enp3s0f0");
        dev("0000:03:00.1", "0x0300", "enp3s0f1");
        dev("0000:04:00.0", "0x0301", "enp4s0f0"); // fiber: not supported
        assert_eq!(
            list(t.path()),
            r#"[{"pci": "0000:03:00.0", "family": "i82576", "model": "PEG2BPI6", "ports": ["enp3s0f0", "enp3s0f1"]}]"#
        );
        // a PEG4BPIN: two dual-port 82571EB chips, each on a bus of its own behind the card's PCIe switch
        let t = tempfile::tempdir().unwrap();
        let dev = |bdf: &str, net: &str| {
            let d = t.path().join(bdf);
            std::fs::create_dir_all(d.join("net").join(net)).unwrap();
            std::fs::write(d.join("vendor"), "0x8086\n").unwrap();
            std::fs::write(d.join("subsystem_vendor"), "0x1374\n").unwrap();
            std::fs::write(d.join("subsystem_device"), "0x0038\n").unwrap();
        };
        dev("0000:03:00.0", "enp3s0f0");
        dev("0000:03:00.1", "enp3s0f1");
        dev("0000:04:00.0", "enp4s0f0");
        dev("0000:04:00.1", "enp4s0f1");
        assert_eq!(
            list(t.path()),
            r#"[{"pci": "0000:03:00.0", "family": "i82576", "model": "PEG4BPIN", "ports": ["enp3s0f0", "enp3s0f1"]}, {"pci": "0000:04:00.0", "family": "i82576", "model": "PEG4BPIN", "ports": ["enp4s0f0", "enp4s0f1"]}]"#
        );
    }

    #[test]
    fn models_and_addresses() {
        assert_eq!(family_of(0x0300), Some((Family::I82576, "PEG2BPI6")));
        assert_eq!(family_of(0x03c0), Some((Family::I350, "PE2G2BPi35")));
        assert_eq!(family_of(0x0038), Some((Family::I82576, "PEG4BPIN")));
        assert_eq!(
            family_of(0x0301),
            None,
            "fiber 82576 cards use other pins: not supported"
        );
        assert!(valid_bdf("0000:03:00.0") && valid_bdf("0000:0a:00.2"));
        assert!(
            !valid_bdf("0000:03:00.1"),
            "the second port of a pair is not the controller"
        );
        assert!(!valid_bdf("../../etc/x00.0"));
    }
}
