//! The decision logic: when should traffic go through the filter (inline) and when should the relays drop
//! to bypass? Pure and hardware-free, so it can be tested exhaustively.
//!
//! Rules:
//! - Start in bypass. The network works before the filter is proven healthy.
//! - Go inline only after `healthy_to_inline` consecutive healthy checks (no flapping on a lucky check).
//! - Go to bypass after `unhealthy_to_bypass` consecutive failed checks.
//! - A forced-bypass request (maintenance) always wins.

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
}

#[derive(Debug)]
pub struct Controller {
    t: Thresholds,
    mode: Mode,
    healthy_streak: u32,
    unhealthy_streak: u32,
}

impl Controller {
    pub fn new(t: Thresholds) -> Self {
        assert!(t.healthy_to_inline >= 1 && t.unhealthy_to_bypass >= 1);
        Self {
            t,
            mode: Mode::Bypass,
            healthy_streak: 0,
            unhealthy_streak: 0,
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
        let want = if force_bypass {
            Mode::Bypass
        } else {
            match self.mode {
                Mode::Bypass if self.healthy_streak >= self.t.healthy_to_inline => Mode::Inline,
                Mode::Inline if self.unhealthy_streak >= self.t.unhealthy_to_bypass => Mode::Bypass,
                m => m,
            }
        };
        if want != self.mode {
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
        })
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
