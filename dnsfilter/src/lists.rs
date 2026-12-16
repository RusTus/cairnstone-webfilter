//! Domain lists: which category a name belongs to.
//!
//! A list entry covers the domain and all its subdomains ("example.com" also matches "a.b.example.com").
//! Accepted line formats, so common public lists load as-is:
//!   example.com                 plain domain
//!   0.0.0.0 example.com         hosts file (127.0.0.1 too)
//!   ||example.com^              adblock-style domain rule
//! Comments (#, !) and blank lines are ignored.

use std::collections::{HashMap, HashSet};
use std::io::{self, BufRead};

/// The built-in exceptions shipped with the filter (dnsfilter/exceptions.txt): (category, site).
pub fn builtin_exceptions() -> Vec<(String, String)> {
    include_str!("../exceptions.txt")
        .lines()
        .map(|l| l.split('#').next().unwrap_or("").trim())
        .filter_map(|l| {
            let mut p = l.split_whitespace();
            let (c, s) = (p.next()?, p.next()?);
            Some((
                c.to_string(),
                s.trim_start_matches("*.").to_ascii_lowercase(),
            ))
        })
        .collect()
}

#[derive(Default, Debug)]
pub struct DomainLists {
    categories: Vec<String>,
    map: HashMap<String, u16>,
    /// Sites an administrator put in another category (or none): see `correct`.
    corrected: HashSet<String>,
}

/// Normalise one list line to a domain, or None.
pub fn parse_line(line: &str) -> Option<String> {
    let line = line.split(['#', '!']).next()?.trim();
    if line.is_empty() {
        return None;
    }
    let mut parts = line.split_whitespace();
    let first = parts.next()?;
    let raw = match first {
        "0.0.0.0" | "127.0.0.1" | "::" | "::1" => parts.next()?,
        _ => first,
    };
    let raw = raw.strip_prefix("||").unwrap_or(raw);
    let raw = raw.strip_suffix('^').unwrap_or(raw);
    let d = raw.trim_end_matches('.').to_ascii_lowercase();
    let valid = !d.is_empty()
        && d.len() <= 253
        && d.contains('.')
        && d != "localhost"
        && d.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_')
        && !d.split('.').any(str::is_empty);
    valid.then_some(d)
}

impl DomainLists {
    fn category_id(&mut self, category: &str) -> u16 {
        if let Some(i) = self.categories.iter().position(|c| c == category) {
            return i as u16;
        }
        self.categories.push(category.to_string());
        (self.categories.len() - 1) as u16
    }

    /// Add every domain from a list. The first category to claim a domain keeps it.
    pub fn add_list(&mut self, category: &str, reader: impl BufRead) -> io::Result<usize> {
        let id = self.category_id(category);
        let mut n = 0;
        for line in reader.lines() {
            if let Some(d) = parse_line(&line?) {
                self.map.entry(d).or_insert(id);
                n += 1;
            }
        }
        Ok(n)
    }

    pub fn add_domain(&mut self, category: &str, domain: &str) {
        let id = self.category_id(category);
        if let Some(d) = parse_line(domain) {
            self.map.entry(d).or_insert(id);
        }
    }

    /// Like `add_domain`, also taking single-label names (an intranet host).
    pub fn add_name(&mut self, category: &str, name: &str) {
        let n = name.trim().trim_end_matches('.').to_ascii_lowercase();
        if !n.is_empty()
            && n.len() <= 253
            && n.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_')
        {
            let id = self.category_id(category);
            self.map.entry(n).or_insert(id);
        }
    }

    /// An administrator's corrections, after the lists are loaded: each site (and everything under it) is in the
    /// given category instead, or in none when the category is empty. Entries for names under a corrected site are
    /// dropped, so a list naming "www.site" separately cannot bring the old category back. Entries in a `keep`
    /// category (the security lists) stay: correcting a hosting site must not unblock the phishing pages on it.
    pub fn correct(&mut self, fixes: &[(String, String)], keep: &[&str]) {
        let keep: HashSet<u16> = self
            .categories
            .iter()
            .enumerate()
            .filter(|(_, c)| keep.contains(&c.as_str()))
            .map(|(i, _)| i as u16)
            .collect();
        let sites: HashMap<String, &str> = fixes
            .iter()
            .filter_map(|(s, c)| parse_line(s).map(|d| (d, c.as_str())))
            .collect();
        if sites.is_empty() {
            return;
        }
        self.map.retain(|name, id| {
            if keep.contains(id) {
                return true;
            }
            let mut rest = name.as_str();
            while let Some(i) = rest.find('.') {
                rest = &rest[i + 1..];
                if sites.contains_key(rest) {
                    return false;
                }
            }
            true
        });
        for (site, cat) in sites {
            let id = self.category_id(cat);
            self.map.insert(site.clone(), id);
            self.corrected.insert(site);
        }
    }

    /// Built-in exceptions (dnsfilter/exceptions.txt), after the lists are loaded and before an administrator's
    /// corrections: each (category, site) takes the site and everything under it out of that category only. Entries
    /// of that category for the site or names under it are dropped; when a parent domain still puts the site in it,
    /// the site is listed in no category. Other categories (the security lists) are never touched.
    pub fn exempt(&mut self, rules: &[(String, String)]) -> usize {
        let mut n = 0;
        for (cat, site) in rules {
            let Some(id) = self
                .categories
                .iter()
                .position(|c| c == cat)
                .map(|i| i as u16)
            else {
                continue;
            };
            let Some(site) = parse_line(site) else {
                continue;
            };
            let under = format!(".{site}");
            let before = self.map.len();
            self.map
                .retain(|name, i| *i != id || (name != &site && !name.ends_with(&under)));
            n += before - self.map.len();
            if self.lookup(&site) == Some(cat.as_str()) {
                let none = self.category_id("");
                self.map.insert(site, none);
                n += 1;
            }
        }
        n
    }

    /// Whether an administrator's correction decides this name's category (the name or a parent domain).
    pub fn is_corrected(&self, name: &str) -> bool {
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        let mut rest = name.as_str();
        loop {
            if self.map.contains_key(rest) {
                return self.corrected.contains(rest);
            }
            match rest.find('.') {
                Some(i) => rest = &rest[i + 1..],
                None => return false,
            }
        }
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// Every listed name: (name, its category, "" for none; whether an administrator's correction put it there).
    pub fn entries(&self) -> impl Iterator<Item = (&str, &str, bool)> {
        self.map.iter().map(|(n, &id)| {
            (
                n.as_str(),
                self.categories[id as usize].as_str(),
                self.corrected.contains(n),
            )
        })
    }

    /// Like `lookup`, also giving the listed entry that matched (the name itself or a parent domain).
    pub fn lookup_entry(&self, name: &str) -> Option<(String, &str)> {
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        let mut rest = name.as_str();
        loop {
            if let Some(&id) = self.map.get(rest) {
                let c = &self.categories[id as usize];
                return (!c.is_empty()).then(|| (rest.to_string(), c.as_str()));
            }
            let i = rest.find('.')?;
            rest = &rest[i + 1..];
        }
    }

    /// Category of `name` or of the nearest listed parent domain.
    pub fn lookup(&self, name: &str) -> Option<&str> {
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        let mut rest = name.as_str();
        loop {
            if let Some(&id) = self.map.get(rest) {
                let c = &self.categories[id as usize];
                return (!c.is_empty()).then_some(c.as_str());
            }
            {
                let i = rest.find('.')?;
                rest = &rest[i + 1..]
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn built_in_exceptions() {
        let mut l = DomainLists::default();
        l.add_list(
            "games",
            "nvidia.com\nplay.google.com\nm.play.google.com\n".as_bytes(),
        )
        .unwrap();
        l.add_list("phishing", "bad.play.google.com\n".as_bytes())
            .unwrap();
        l.add_list("doh", "akadns.net\ndns.google\n".as_bytes())
            .unwrap();
        let rules: Vec<(String, String)> = [
            ("games", "play.google.com"),
            ("games", "services.gfe.nvidia.com"),
            ("doh", "*.akadns.net"),
            ("adult", "example.com"),
        ]
        .iter()
        .map(|(c, s)| (c.to_string(), s.trim_start_matches("*.").to_string()))
        .collect();
        l.exempt(&rules);
        assert_eq!(l.lookup("play.google.com"), None);
        assert_eq!(l.lookup("m.play.google.com"), None);
        assert_eq!(
            l.lookup("bad.play.google.com"),
            Some("phishing"),
            "security lists stay"
        );
        assert_eq!(
            l.lookup("services.gfe.nvidia.com"),
            None,
            "under a listed parent: in no category"
        );
        assert_eq!(
            l.lookup("www.nvidia.com"),
            Some("games"),
            "the rest of the parent stays"
        );
        assert_eq!(l.lookup("e123.akadns.net"), None);
        assert_eq!(l.lookup("dns.google"), Some("doh"));
        assert!(
            !l.is_corrected("play.google.com"),
            "not an administrator's correction"
        );
        // the shipped list parses: categories and sites
        for (c, s) in builtin_exceptions() {
            assert!(!c.is_empty() && parse_line(&s).is_some(), "{c} {s}");
        }
        assert!(
            builtin_exceptions()
                .iter()
                .any(|(c, s)| c == "doh" && s == "akadns.net")
        );
        assert!(!builtin_exceptions().iter().any(|(_, s)| s == "dns.google"));
        // iCloud leaves the encrypted-DNS category, but Private Relay and Apple's DoH stay blocked by name
        let mut l = DomainLists::default();
        l.add_list(
            "doh",
            "mask.icloud.com\ngateway.icloud.com\np169-content.icloud.com\np56-fmip.icloud.com\n\
             apple-dns.net\ndoh.dns.apple.com\nweather-edge.apple.com\n"
                .as_bytes(),
        )
        .unwrap();
        l.exempt(&builtin_exceptions());
        for n in [
            "gateway.icloud.com",
            "p169-content.icloud.com",
            "p56-fmip.icloud.com",
            "gateway.fe2.apple-dns.net",
            "weather-edge.apple.com",
        ] {
            assert_eq!(l.lookup(n), None, "{n}");
        }
        assert_eq!(l.lookup("news-edge.fe2.apple-dns.net"), None);
        assert_eq!(l.lookup("doh.dns.apple.com"), Some("doh"));
        let mut names = DomainLists::default();
        crate::policy::DOH_SERVERS
            .iter()
            .for_each(|d| names.add_domain("doh", d));
        for n in [
            "mask.icloud.com",
            "mask-h2.icloud.com",
            "mask-api.icloud.com",
            "mask-h.icloud.com",
            "doh.dns.apple.com",
            "apple-native-relay.apple.com",
            "apple-native-relay.mask.apple-dns.net",
            "mask-api.fe2.apple-dns.net",
        ] {
            assert_eq!(names.lookup(n), Some("doh"), "{n}");
        }
        for n in [
            "gateway.icloud.com",
            "gateway.fe2.apple-dns.net",
            "attester.gateway.fe2.apple-dns.net",
            "sharedstreams.fe2.apple-dns.net",
        ] {
            assert_eq!(names.lookup(n), None, "{n}");
        }
    }

    #[test]
    fn corrections() {
        let mut l = DomainLists::default();
        l.add_list(
            "adult",
            "magazine.example\nwww.magazine.example\nxxx.example\n".as_bytes(),
        )
        .unwrap();
        l.add_domain("phishing", "bad.shop.example");
        l.add_domain("adult", "shop.example");
        l.correct(
            &[
                ("Magazine.example".into(), "".into()),
                ("shop.example".into(), "shopping".into()),
            ],
            &["phishing"],
        );
        assert_eq!(l.lookup("www.magazine.example"), None);
        assert_eq!(l.lookup("magazine.example"), None);
        assert!(l.lookup_entry("a.magazine.example").is_none());
        assert_eq!(l.lookup("xxx.example"), Some("adult"));
        assert_eq!(l.lookup("bad.shop.example"), Some("phishing"));
        assert_eq!(
            l.lookup_entry("www.shop.example"),
            Some(("shop.example".into(), "shopping"))
        );
        assert!(l.is_corrected("www.shop.example") && l.is_corrected("a.magazine.example"));
        assert!(!l.is_corrected("xxx.example") && !l.is_corrected("other.example"));
    }

    #[test]
    fn line_formats() {
        assert_eq!(parse_line("Example.COM."), Some("example.com".into()));
        assert_eq!(
            parse_line("0.0.0.0 ads.example.com # tracker"),
            Some("ads.example.com".into())
        );
        assert_eq!(
            parse_line("127.0.0.1\tbad.example"),
            Some("bad.example".into())
        );
        assert_eq!(parse_line("||evil.example^"), Some("evil.example".into()));
        assert_eq!(parse_line("# comment"), None);
        assert_eq!(parse_line("! adblock comment"), None);
        assert_eq!(parse_line(""), None);
        assert_eq!(parse_line("0.0.0.0 localhost"), None);
        assert_eq!(parse_line("nodot"), None);
        assert_eq!(parse_line("bad..example"), None);
        assert_eq!(parse_line("http://x.example/path"), None);
    }

    #[test]
    fn lookup_matches_subdomains_not_lookalikes() {
        let mut l = DomainLists::default();
        l.add_list("gambling", "casino.example\n".as_bytes())
            .unwrap();
        l.add_list("adult", "adult.example\n".as_bytes()).unwrap();
        assert_eq!(l.lookup("casino.example"), Some("gambling"));
        assert_eq!(l.lookup("www.casino.example."), Some("gambling"));
        assert_eq!(l.lookup("WWW.ADULT.EXAMPLE"), Some("adult"));
        assert_eq!(l.lookup("notcasino.example"), None);
        assert_eq!(l.lookup("example"), None);
        assert_eq!(l.len(), 2);
    }

    #[test]
    fn first_category_wins() {
        let mut l = DomainLists::default();
        l.add_domain("malware", "x.example");
        l.add_domain("ads", "x.example");
        assert_eq!(l.lookup("x.example"), Some("malware"));
    }
}
