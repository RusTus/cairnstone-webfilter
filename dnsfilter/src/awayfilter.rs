//! The away filter: a compact copy of the category lists for the browser extension, so a laptop away from the
//! office can block in the browser what the box would block (docs/PLAN-OFF-NETWORK.md, step 2).
//!
//! It is an xor filter that stores a value (Graf and Lemire, "Xor Filters: Faster and Smaller Than Bloom and Cuckoo
//! Filters", 2020): each name gives three slots, and the xor of the three is the name's fingerprint and category.
//! 16 bits a slot and about 1.23 slots a name: about 2.5 bytes a name, whatever its length. A name that is not in
//! the lists gives a random value, so it matches by chance once in 2^(16 - category bits) lookups (about once in
//! 2,000 with up to 31 categories); the extension then asks the box when it can.
//!
//! File (little-endian): "WXF1", seed u32, slots per block u32, names u32, category bits u8, three zero bytes,
//! category names length u16, the names joined by '\n' (category 1, 2, ...; 0 is "none": a site an administrator
//! put in no category, so it stops the search), then the slots, u16 each. The hash is MurmurHash3 (x86, 32-bit)
//! of the name's bytes, three times with three seeds; webui/extension/background.js reads the same file.

use std::collections::HashMap;

const MAGIC: &[u8; 4] = b"WXF1";

pub fn murmur3(data: &[u8], seed: u32) -> u32 {
    const C1: u32 = 0xcc9e_2d51;
    const C2: u32 = 0x1b87_3593;
    let mut h = seed;
    let mut chunks = data.chunks_exact(4);
    for c in &mut chunks {
        let mut k = u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
        k = k.wrapping_mul(C1).rotate_left(15).wrapping_mul(C2);
        h ^= k;
        h = h.rotate_left(13).wrapping_mul(5).wrapping_add(0xe654_6b64);
    }
    let rest = chunks.remainder();
    if !rest.is_empty() {
        let mut k = 0u32;
        for (i, b) in rest.iter().enumerate() {
            k |= (*b as u32) << (8 * i);
        }
        h ^= k.wrapping_mul(C1).rotate_left(15).wrapping_mul(C2);
    }
    h ^= data.len() as u32;
    fmix(h)
}

fn fmix(mut h: u32) -> u32 {
    h ^= h >> 16;
    h = h.wrapping_mul(0x85eb_ca6b);
    h ^= h >> 13;
    h = h.wrapping_mul(0xc2b2_ae35);
    h ^ (h >> 16)
}

/// The three hashes of a name.
fn hashes(name: &[u8], seed: u32) -> [u32; 3] {
    [
        murmur3(name, seed),
        murmur3(name, seed.wrapping_add(0x9e37_79b9)),
        murmur3(name, seed.wrapping_add(0x3c6e_f372)),
    ]
}

fn slots(h: &[u32; 3], block: u32) -> [usize; 3] {
    let at = |i: usize| i * block as usize + ((h[i] as u64 * block as u64) >> 32) as usize;
    [at(0), at(1), at(2)]
}

fn fingerprint(h: &[u32; 3]) -> u32 {
    fmix(h[0] ^ h[1].rotate_left(16) ^ h[2].rotate_left(8))
}

pub struct Filter {
    pub seed: u32,
    pub block: u32,
    pub names: u32,
    pub cat_bits: u8,
    pub categories: Vec<String>,
    pub slots: Vec<u16>,
}

impl Filter {
    /// Build from (name, category: 0 for none, else 1..=categories.len()). Names must be distinct.
    pub fn build(entries: &[(&str, u16)], categories: Vec<String>) -> Result<Filter, String> {
        let cat_bits = (usize::BITS - categories.len().leading_zeros()) as u8;
        if cat_bits > 8 {
            return Err(format!("too many categories ({})", categories.len()));
        }
        let n = entries.len();
        let block = ((n as f64 * 1.23).ceil() as u32 + 32).div_ceil(3);
        let size = 3 * block as usize;
        let fp_mask = (1u32 << (16 - cat_bits)) - 1;
        for attempt in 0..100u32 {
            let seed = murmur3(&attempt.to_le_bytes(), 0x5753_4146);
            let hs: Vec<[u32; 3]> = entries
                .iter()
                .map(|(name, _)| hashes(name.as_bytes(), seed))
                .collect();
            let mut count = vec![0u32; size];
            let mut mask = vec![0u32; size];
            for (k, h) in hs.iter().enumerate() {
                for s in slots(h, block) {
                    count[s] += 1;
                    mask[s] ^= k as u32;
                }
            }
            let mut queue: Vec<usize> = (0..size).filter(|&s| count[s] == 1).collect();
            let mut stack: Vec<(u32, usize)> = Vec::with_capacity(n);
            while let Some(s) = queue.pop() {
                if count[s] != 1 {
                    continue;
                }
                let k = mask[s];
                stack.push((k, s));
                for t in slots(&hs[k as usize], block) {
                    count[t] -= 1;
                    mask[t] ^= k;
                    if count[t] == 1 {
                        queue.push(t);
                    }
                }
            }
            if stack.len() != n {
                continue; // a knot this seed cannot undo: the next seed
            }
            let mut out = vec![0u16; size];
            for &(k, s) in stack.iter().rev() {
                let h = &hs[k as usize];
                let value = ((fingerprint(h) & fp_mask) << cat_bits) | entries[k as usize].1 as u32;
                let [a, b, c] = slots(h, block);
                out[s] = 0;
                out[s] = (value as u16) ^ out[a] ^ out[b] ^ out[c];
            }
            return Ok(Filter {
                seed,
                block,
                names: n as u32,
                cat_bits,
                categories,
                slots: out,
            });
        }
        Err("could not build the filter".into())
    }

    /// The category number of a name in the filter (0: none), or None.
    #[cfg(test)]
    pub fn get(&self, name: &str) -> Option<u16> {
        let h = hashes(name.as_bytes(), self.seed);
        let [a, b, c] = slots(&h, self.block);
        let v = (self.slots[a] ^ self.slots[b] ^ self.slots[c]) as u32;
        let fp_mask = (1u32 << (16 - self.cat_bits)) - 1;
        (v >> self.cat_bits == fingerprint(&h) & fp_mask)
            .then_some((v & ((1 << self.cat_bits) - 1)) as u16)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let names = self.categories.join("\n");
        let mut out = Vec::with_capacity(24 + names.len() + self.slots.len() * 2);
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&self.seed.to_le_bytes());
        out.extend_from_slice(&self.block.to_le_bytes());
        out.extend_from_slice(&self.names.to_le_bytes());
        out.extend_from_slice(&[self.cat_bits, 0, 0, 0]);
        out.extend_from_slice(&(names.len() as u16).to_le_bytes());
        out.extend_from_slice(names.as_bytes());
        for s in &self.slots {
            out.extend_from_slice(&s.to_le_bytes());
        }
        out
    }
}

/// The filter for the extension: every listed name in a category some group may block (at any time; security
/// categories always), and every site an administrator corrected (in its new category, or "none").
pub fn for_policy(policy: &crate::policy::Policy) -> Result<Filter, String> {
    let wanted = |c: &str| {
        !c.is_empty()
            && (crate::policy::HARD.contains(&c) || policy.groups.iter().any(|g| g.block.any(c)))
    };
    let mut ids: HashMap<&str, u16> = HashMap::new();
    let mut categories: Vec<String> = Vec::new();
    let mut entries: Vec<(&str, u16)> = Vec::new();
    for (name, cat, corrected) in policy.lists.entries() {
        let id = if wanted(cat) {
            *ids.entry(cat).or_insert_with(|| {
                categories.push(cat.to_string());
                categories.len() as u16
            })
        } else if corrected {
            0
        } else {
            continue;
        };
        entries.push((name, id));
    }
    // (the same order each time for the same lists: the same file, so browsers fetch it only when it changes)
    let order: Vec<String> = {
        let mut c = categories.clone();
        c.sort();
        c
    };
    let renumber: Vec<u16> = std::iter::once(0)
        .chain(
            categories
                .iter()
                .map(|c| order.iter().position(|x| x == c).unwrap() as u16 + 1),
        )
        .collect();
    for e in &mut entries {
        e.1 = renumber[e.1 as usize];
    }
    entries.sort_unstable();
    Filter::build(&entries, order)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn murmur3_known_values() {
        assert_eq!(murmur3(b"", 0), 0);
        assert_eq!(murmur3(b"", 1), 0x514e_28b7);
        assert_eq!(murmur3(b"hello", 0), 0x248b_fa47);
        assert_eq!(murmur3(b"Hello, world!", 1234), 0xfaf6_cdb3);
    }

    #[test]
    fn finds_every_name_and_few_others() {
        let names: Vec<String> = (0..50_000).map(|i| format!("site{i}.example")).collect();
        let entries: Vec<(&str, u16)> = names
            .iter()
            .enumerate()
            .map(|(i, n)| (n.as_str(), (i % 4) as u16))
            .collect();
        let f = Filter::build(&entries, vec!["a".into(), "b".into(), "c".into()]).unwrap();
        assert_eq!(f.cat_bits, 2);
        for (n, c) in &entries {
            assert_eq!(f.get(n), Some(*c), "{n}");
        }
        let wrong = (0..100_000)
            .filter(|i| f.get(&format!("other{i}.example")).is_some())
            .count();
        // 14 fingerprint bits: about 6 in 100,000
        assert!(wrong < 30, "{wrong} false matches");
        let bytes = f.to_bytes();
        assert_eq!(&bytes[..4], b"WXF1");
        assert!(bytes.len() < 50_000 * 3, "{} bytes", bytes.len());
    }

    /// The file webui/tests/test_rules.js reads with the extension's code: both sides must agree. After a change to
    /// the format, write it again with WSA_WRITE_FIXTURE=1 cargo test fixture.
    #[test]
    fn fixture_for_the_extension() {
        let names: Vec<String> = (0..2000).map(|i| format!("site{i}.example")).collect();
        let mut entries: Vec<(&str, u16)> = names
            .iter()
            .enumerate()
            .map(|(i, n)| (n.as_str(), (i % 4) as u16))
            .collect();
        entries.push(("casino.example", 2));
        entries.push(("lessons.casino.example", 0));
        entries.push(("news.example", 3));
        entries.sort_unstable();
        let cats = vec!["adult".into(), "gambling".into(), "games".into()];
        let bytes = Filter::build(&entries, cats).unwrap().to_bytes();
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../webui/tests/away-filter.wxf"
        );
        if std::env::var_os("WSA_WRITE_FIXTURE").is_some() {
            std::fs::write(path, &bytes).unwrap();
        }
        assert!(
            std::fs::read(path).unwrap() == bytes,
            "{path} differs: WSA_WRITE_FIXTURE=1 cargo test fixture"
        );
    }

    #[test]
    fn empty_and_tiny() {
        let f = Filter::build(&[], vec![]).unwrap();
        assert_eq!(f.get("x.example"), None);
        let f = Filter::build(&[("one.example", 1)], vec!["games".into()]).unwrap();
        assert_eq!(f.get("one.example"), Some(1));
    }
}
