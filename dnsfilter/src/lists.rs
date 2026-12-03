//! Domain lists: which category a name belongs to.
//!
//! A list entry covers the domain and all its subdomains ("example.com" also matches "a.b.example.com").
//! Accepted line formats, so common public lists load as-is:
//!   example.com                 plain domain
//!   0.0.0.0 example.com         hosts file (127.0.0.1 too)
//!   ||example.com^              adblock-style domain rule
//! Comments (#, !) and blank lines are ignored.

use std::collections::HashMap;
use std::io::{self, BufRead};

#[derive(Default, Debug)]
pub struct DomainLists {
    categories: Vec<String>,
    map: HashMap<String, u16>,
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

    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// Like `lookup`, also giving the listed entry that matched (the name itself or a parent domain).
    pub fn lookup_entry(&self, name: &str) -> Option<(String, &str)> {
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        let mut rest = name.as_str();
        loop {
            if let Some(&id) = self.map.get(rest) {
                return Some((rest.to_string(), &self.categories[id as usize]));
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
                return Some(&self.categories[id as usize]);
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
