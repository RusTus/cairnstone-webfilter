//! The decision logic: when should traffic go through the filter (inline) and when should the relays drop
//! to bypass? Pure and hardware-free, so it can be tested exhaustively.
//!
//! Rules:
//! - Start in bypass. The network works before the filter is proven healthy.
//! - Go inline only after `healthy_to_inline` consecutive healthy checks (no flapping on a lucky check).
//! - Go to bypass after `unhealthy_to_bypass` consecutive failed checks.
//! - A forced-bypass request (maintenance) always wins.
//! - No flapping: every relay switch drops the link for a moment, both ways. A drop to bypass soon after going
//!   inline (within `stable_ticks`) means the trouble is not over, so the box stays in bypass longer each time
//!   (`holds`: e.g. 1 min, 5 min, 15 min, 1 h). A long enough stable run inline forgives the past.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Traffic passes through the box and is filtered.
    Inline,
    /// Relays connect WAN and LAN directly; the box is out of the path.
    Bypass,
}

#[derive(Debug, Clone, Copy)]
pub struct Thresholds {
    pub healthy_to_inline: u32,
    pub unhealthy_to_bypass: u32,
    /// Ticks inline after which a drop to bypass counts as a fresh start, not flapping.
    pub stable_ticks: u32,
    /// Healthy ticks needed to go back inline after the 1st, 2nd... quick repeat drop (the last one repeats).
    pub holds: [u32; 4],
}

#[derive(Debug)]
pub struct Controller {
    t: Thresholds,
    mode: Mode,
    healthy_streak: u32,
    unhealthy_streak: u32,
    inline_ticks: u32,
    /// How many quick repeat drops in a row (0: none, back after `healthy_to_inline`).
    level: usize,
}

impl Controller {
    pub fn new(t: Thresholds) -> Self {
        assert!(t.healthy_to_inline >= 1 && t.unhealthy_to_bypass >= 1);
        Self {
            t,
            mode: Mode::Bypass,
            healthy_streak: 0,
            unhealthy_streak: 0,
            inline_ticks: 0,
            level: 0,
        }
    }

    /// Healthy ticks needed in a row before going back inline.
    pub fn needed(&self) -> u32 {
        match self.level {
            0 => self.t.healthy_to_inline,
            n => self.t.holds[(n - 1).min(self.t.holds.len() - 1)].max(self.t.healthy_to_inline),
        }
    }

    pub fn mode(&self) -> Mode {
        self.mode
    }

    /// Feed one health check result. Returns the new mode if it changed.
    pub fn tick(&mut self, healthy: bool, force_bypass: bool) -> Option<Mode> {
        if healthy {
            self.healthy_streak = self.healthy_streak.saturating_add(1);
            self.unhealthy_streak = 0;
        } else {
            self.unhealthy_streak = self.unhealthy_streak.saturating_add(1);
            self.healthy_streak = 0;
        }
        if self.mode == Mode::Inline {
            self.inline_ticks = self.inline_ticks.saturating_add(1);
            if self.inline_ticks >= self.t.stable_ticks {
                self.level = 0;
            }
        }
        let want = if force_bypass {
            Mode::Bypass
        } else {
            match self.mode {
                Mode::Bypass if self.healthy_streak >= self.needed() => Mode::Inline,
                Mode::Inline if self.unhealthy_streak >= self.t.unhealthy_to_bypass => Mode::Bypass,
                m => m,
            }
        };
        if want != self.mode {
            if want == Mode::Bypass && !force_bypass && self.inline_ticks < self.t.stable_ticks {
                self.level += 1; // back in trouble soon after going inline: hold bypass longer
            }
            if want == Mode::Inline {
                self.inline_ticks = 0;
            }
            self.mode = want;
            Some(want)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c() -> Controller {
        Controller::new(Thresholds {
            healthy_to_inline: 3,
            unhealthy_to_bypass: 2,
            stable_ticks: 100,
            holds: [10, 20, 40, 80],
        })
    }

    /// Ticks until it goes inline (None: not within `max`).
    fn until_inline(c: &mut Controller, max: u32) -> Option<u32> {
        (1..=max).find(|_| c.tick(true, false) == Some(Mode::Inline))
    }

    fn drop_to_bypass(c: &mut Controller) {
        c.tick(false, false);
        assert_eq!(c.tick(false, false), Some(Mode::Bypass));
    }

    #[test]
    fn flapping_holds_bypass_longer_each_time() {
        let mut c = c();
        assert_eq!(until_inline(&mut c, 50), Some(3));
        for _ in 0..200 {
            c.tick(true, false);
        }
        // one drop after a long stable run: back quickly
        drop_to_bypass(&mut c);
        assert_eq!(until_inline(&mut c, 50), Some(3));
        // trouble again soon after: 10 ticks, then 20, 40, 80, and it stays at 80
        for want in [10, 20, 40, 80, 80] {
            c.tick(true, false);
            drop_to_bypass(&mut c);
            assert_eq!(until_inline(&mut c, 500), Some(want));
        }
        // a stable run forgives it
        for _ in 0..100 {
            c.tick(true, false);
        }
        drop_to_bypass(&mut c);
        assert_eq!(until_inline(&mut c, 50), Some(3));
    }

    #[test]
    fn a_failure_during_the_hold_starts_it_again() {
        let mut c = c();
        until_inline(&mut c, 50);
        drop_to_bypass(&mut c);
        until_inline(&mut c, 50);
        drop_to_bypass(&mut c);
        assert_eq!(c.needed(), 20);
        for _ in 0..19 {
            c.tick(true, false);
        }
        c.tick(false, false);
        assert_eq!(until_inline(&mut c, 500), Some(20));
    }

    #[test]
    fn maintenance_is_not_flapping() {
        let mut c = c();
        until_inline(&mut c, 50);
        assert_eq!(c.tick(true, true), Some(Mode::Bypass));
        assert_eq!(c.tick(true, false), Some(Mode::Inline));
        assert_eq!(c.needed(), 3);
    }

    #[test]
    fn starts_in_bypass() {
        assert_eq!(c().mode(), Mode::Bypass);
    }

    #[test]
    fn goes_inline_only_after_enough_healthy_checks() {
        let mut c = c();
        assert_eq!(c.tick(true, false), None);
        assert_eq!(c.tick(true, false), None);
        assert_eq!(c.tick(true, false), Some(Mode::Inline));
        assert_eq!(c.tick(true, false), None);
    }

    #[test]
    fn a_failure_resets_the_healthy_streak() {
        let mut c = c();
        c.tick(true, false);
        c.tick(true, false);
        c.tick(false, false);
        c.tick(true, false);
        c.tick(true, false);
        assert_eq!(c.mode(), Mode::Bypass);
        assert_eq!(c.tick(true, false), Some(Mode::Inline));
    }

    #[test]
    fn one_failed_check_does_not_bypass() {
        let mut c = c();
        for _ in 0..3 {
            c.tick(true, false);
        }
        assert_eq!(c.tick(false, false), None);
        assert_eq!(c.tick(true, false), None);
        assert_eq!(c.mode(), Mode::Inline);
    }

    #[test]
    fn consecutive_failures_bypass() {
        let mut c = c();
        for _ in 0..3 {
            c.tick(true, false);
        }
        c.tick(false, false);
        assert_eq!(c.tick(false, false), Some(Mode::Bypass));
    }

    #[test]
    fn force_bypass_wins_immediately_and_recovery_needs_a_fresh_streak() {
        let mut c = c();
        for _ in 0..3 {
            c.tick(true, false);
        }
        assert_eq!(c.tick(true, true), Some(Mode::Bypass));
        assert_eq!(c.tick(true, true), None);
        // force lifted: the healthy streak kept counting, so it returns at once - but only because the
        // checks really were healthy the whole time
        assert_eq!(c.tick(true, false), Some(Mode::Inline));
    }

    #[test]
    fn force_lifted_while_unhealthy_stays_in_bypass() {
        let mut c = c();
        c.tick(false, true);
        assert_eq!(c.tick(false, false), None);
        assert_eq!(c.mode(), Mode::Bypass);
    }
}
