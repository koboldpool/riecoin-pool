//! Share weighting against "asymmetric" miners (the rule stelo.xyz uses, written from its public description).
//!
//! A miner that sieves shallower (a small PrimeTableLimit, PTL) or a GPU miner with a different sieve/test balance
//! finds 5-shares at a higher rate per block than a full-depth miner: each number it tests is less likely prime
//! (its ratio r = candidates per prime is higher), and short tuples suffer less from that than full ones. If every
//! share counts 1, such a miner gets more PPLNS credit than its share of the blocks found.
//!
//! The fix: weight each share by (reference shares per block) / (that miner's shares per block), so credit follows
//! expected blocks. The miner's shares per block come from its own share mix over the last 7 days (the ratio of
//! 5-shares to 6+-shares gives its r, stelo's r = (s + 2) / 2); the reference is a miner sieving to PTL = 2^31 at
//! the current difficulty, r = Difficulty / (c ln PTL), c = e^γ / ln 2 ≈ 2.569544 (Mertens: a number that survives
//! sieving by the primes up to PTL is prime with chance about e^γ ln PTL / ln n). A miner's shares per block are
//! bounded to [LO, HI] x the reference.
//!
//! Few 6+-shares make the estimate noisy, so it leans low: the 6+-share count is taken one standard deviation
//! (Poisson, sqrt n) below what was seen, which reads as a shallower sieve and so a lower weight. A miner without
//! any 6+-share yet gets the lowest weight (1 / HI). The lean fades as the count grows (sqrt n / n), so a new honest
//! miner climbs to its own weight within its first few dozen 6+-shares, while a shallow miner gains nothing by
//! switching to fresh addresses (stelo instead gives everyone under 100 6+-shares a flat 0.77, which a shallow
//! miner could farm with new addresses).

use crate::stella;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::{BufRead, BufReader};

const EULER_GAMMA: f64 = 0.577_215_664_901_532_9;

/// The weighting's settings. `Rule::default()` is what the pool uses.
#[derive(Debug, Clone, Copy)]
pub struct Rule {
    /// Sieve depth of the reference miner (stelo: 2^31).
    pub ref_ptl: f64,
    /// Window of the per-miner share mix, seconds (stelo: 7 days).
    pub window: u64,
    /// How far the estimate leans low, in standard deviations of the 6+-share count (0 = no lean).
    pub lean: f64,
    /// Shares per block are bounded to [lo, hi] x the reference (stelo: 0.8 and 1.3, see `hi`).
    pub lo: f64,
    /// stelo bounds at 1.3, which still overpays any miner sieving shallower than about PTL 2^27; 4 covers every
    /// real setting (rieMiner and our GPU miner take PTL 2^22 and up) and only limits estimates gone wild.
    pub hi: f64,
}

impl Default for Rule {
    fn default() -> Self {
        Rule { ref_ptl: 2_147_483_648.0, window: 7 * 86_400, lo: 0.8, hi: 4.0, lean: 1.0 }
    }
}

/// c = e^γ / ln 2 ≈ 2.569544.
pub fn sieve_c() -> f64 {
    EULER_GAMMA.exp() / std::f64::consts::LN_2
}

/// r (candidates per prime) for numbers of `difficulty` bits sieved with the primes up to `ptl`: Difficulty / (c ln PTL).
pub fn sieve_r(difficulty: f64, ptl: f64) -> f64 {
    difficulty / (sieve_c() * ptl.ln())
}

/// The pattern has numbers beyond the share threshold (mainnet: 7 numbers, shares of 5): otherwise (regtest's
/// one-number pattern) every share is a block and there is nothing to weight.
fn has_model(len: usize, kmin: u32) -> bool {
    let m = len.saturating_sub(2);
    m > 0 && (kmin.saturating_sub(2) as usize) < m
}

/// Expected shares per block for the reference miner (PTL `ref_ptl`) at `difficulty`.
pub fn reference_shares_per_block(difficulty: f64, len: usize, kmin: u32, ref_ptl: f64) -> f64 {
    if !has_model(len, kmin) {
        return 1.0;
    }
    stella::shares_per_block(1.0 / sieve_r(difficulty, ref_ptl), len, kmin)
}

/// A miner's own expected shares per block from its share mix: `at` shares with exactly kmin primes, `above` with more.
pub fn miner_shares_per_block(at: u64, above: u64, len: usize, kmin: u32) -> Option<f64> {
    miner_shares_per_block_f(at as f64, above as f64, len, kmin)
}

fn miner_shares_per_block_f(at: f64, above: f64, len: usize, kmin: u32) -> Option<f64> {
    if above <= 0.0 {
        return None;
    }
    let p = stella::estimate_p(at, above, len, kmin)?;
    Some(stella::shares_per_block(p, len, kmin))
}

/// Weight of one share of a miner whose window holds `at` kmin-shares and `above` better ones:
/// reference / clamp(miner's shares per block, lo x reference, hi x reference), the miner's figure taken from
/// `above - lean * sqrt(above)` (none left: the lowest weight).
pub fn share_weight(at: u64, above: u64, difficulty: f64, len: usize, kmin: u32, rule: &Rule) -> f64 {
    if !has_model(len, kmin) {
        return 1.0;
    }
    let reference = reference_shares_per_block(difficulty, len, kmin, rule.ref_ptl);
    let seen = above as f64;
    let cautious = seen - rule.lean * seen.sqrt();
    let own = miner_shares_per_block_f(at as f64, cautious, len, kmin)
        .unwrap_or(rule.hi * reference)
        .clamp(rule.lo * reference, rule.hi * reference);
    reference / own
}

/// The work a share is credited: 1 with the weighting off (the old behaviour), else its weight.
pub fn share_work(enabled: bool, at: u64, above: u64, difficulty: f64, len: usize, kmin: u32, rule: &Rule) -> f64 {
    if enabled { share_weight(at, above, difficulty, len, kmin, rule) } else { 1.0 }
}

/// Each address's accepted shares by k over a sliding window, in hourly buckets (rebuilt from shares.jsonl at start).
#[derive(Default)]
pub struct ShareMix {
    window: u64,
    by_addr: HashMap<String, VecDeque<(u64, BTreeMap<u32, u64>)>>,
}

impl ShareMix {
    pub fn new(window: u64) -> Self {
        ShareMix { window, by_addr: HashMap::new() }
    }

    pub fn add(&mut self, addr: &str, ts: u64, k: u32) {
        let hour = ts / 3600;
        let q = self.by_addr.entry(addr.to_string()).or_default();
        if q.back().is_none_or(|b| b.0 != hour) {
            q.push_back((hour, BTreeMap::new()));
        }
        *q.back_mut().unwrap().1.entry(k).or_default() += 1;
    }

    fn drop_old(q: &mut VecDeque<(u64, BTreeMap<u32, u64>)>, now: u64, window: u64) {
        // A bucket goes once its whole hour is older than the window.
        while q.front().is_some_and(|b| (b.0 + 1) * 3600 <= now.saturating_sub(window)) {
            q.pop_front();
        }
    }

    /// (shares with exactly kmin primes, shares with more) of `addr` in the window ending at `now`.
    pub fn counts(&mut self, addr: &str, now: u64, kmin: u32) -> (u64, u64) {
        let Some(q) = self.by_addr.get_mut(addr) else { return (0, 0) };
        Self::drop_old(q, now, self.window);
        let (mut at, mut above) = (0, 0);
        for (_, ks) in q.iter() {
            for (&k, &c) in ks {
                if k == kmin {
                    at += c;
                } else if k > kmin {
                    above += c;
                }
            }
        }
        (at, above)
    }

    /// Forgets addresses with no share in the window.
    pub fn prune(&mut self, now: u64) {
        let window = self.window;
        self.by_addr.retain(|_, q| {
            Self::drop_old(q, now, window);
            !q.is_empty()
        });
    }

    /// The window ending at `now`, from a shares.jsonl (lines with "addr", "ts" and "k"; others are skipped).
    pub fn from_log(path: &std::path::Path, now: u64, window: u64) -> Self {
        let mut mix = ShareMix::new(window);
        let Ok(f) = std::fs::File::open(path) else { return mix };
        for line in BufReader::new(f).lines().map_while(Result::ok) {
            let Ok(v) = serde_json::from_str::<Value>(&line) else { continue };
            let (Some(addr), Some(ts), Some(k)) = (v["addr"].as_str(), v["ts"].as_u64(), v["k"].as_u64()) else { continue };
            if ts + window > now {
                mix.add(addr, ts, k as u32);
            }
        }
        mix.prune(now);
        mix
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const D: f64 = 1150.519_531_25; // mainnet difficulty on 2026-11-27 (nBits 0x47e85 / 256)
    const LEN: usize = 7;
    const KMIN: u32 = 5;

    fn binom(n: i32, k: i32) -> f64 {
        (0..k).fold(1.0, |a, i| a * (n - i) as f64 / (i + 1) as f64)
    }

    /// Expected (5-shares, 6-shares, 7-shares = blocks) for `cands` candidates whose first two numbers are prime,
    /// each other number prime with chance q.
    fn expected(q: f64, cands: f64) -> (f64, f64, f64) {
        let b = |j: i32| binom(5, j) * q.powi(j) * (1.0 - q).powi(5 - j) * cands;
        (b(3), b(4), b(5))
    }

    #[test]
    fn stelo_constants() {
        assert!((sieve_c() - 2.569_544).abs() < 1e-6, "{}", sieve_c());
        let r = sieve_r(D, 2f64.powi(31));
        assert!((r - 20.84).abs() < 0.01, "{r}");
        // stelo.xyz (27 Nov 2026, difficulty 1152.402): "4036 shares per block" at PTL 2^31.
        let spb = reference_shares_per_block(1152.402, LEN, KMIN, 2f64.powi(31));
        assert!((spb / 4036.0 - 1.0).abs() < 0.005, "{spb}");
        // No model with one number per pattern (regtest): every share is a block.
        assert_eq!(reference_shares_per_block(D, 1, 1, 2f64.powi(31)), 1.0);
        assert_eq!(share_weight(10, 10, D, 1, 1, &Rule::default()), 1.0);
    }

    #[test]
    fn matches_stelo_round_table() {
        // stelo.xyz's current-round table (27 Nov 2026): s = 5-shares / 6-shares (7 days), r = (s + 2) / 2, Sh/Block.
        for (s, r, spb) in [(33.40f64, 17.70f64, 2873.0f64),(38.35, 20.17, 3773.0), (40.40, 21.20, 4182.0), (36.33, 19.16, 3391.0)] {
            assert!(((s + 2.0) / 2.0 - r).abs() < 0.01);
            // We count 7-shares with the 6-shares (stelo's s leaves them out): add the 7-shares that go with them.
            let (n6, q) = (100_000.0, 1.0 / r);
            let n7 = n6 * q / (5.0 * (1.0 - q));
            let ours = miner_shares_per_block((s * n6) as u64, (n6 + n7) as u64, LEN, KMIN).unwrap();
            assert!((ours / spb - 1.0).abs() < 0.002, "s {s}: ours {ours}, stelo {spb}");
        }
    }

    /// Miners that send the same number of shares but sieve to different depths. Returns, per PTL, (fair part =
    /// its part of the expected blocks, part of the credit with every share 1, part of the weighted credit).
    fn credit_parts(ptls: &[u32], rule: &Rule) -> Vec<(u32, f64, f64, f64)> {
        let shares_each = 20_000.0;
        let rows: Vec<(u32, f64, f64, f64)> = ptls
            .iter()
            .map(|&bits| {
                let q = 1.0 / sieve_r(D, 2f64.powi(bits as i32));
                let (s5, s6, s7) = expected(q, 1.0);
                let cands = shares_each / (s5 + s6 + s7);
                let (s5, s6, s7) = expected(q, cands);
                let w = share_weight(s5.round() as u64, (s6 + s7).round() as u64, D, LEN, KMIN, rule);
                (bits, s7, shares_each, shares_each * w)
            })
            .collect();
        let tot = |i: usize| rows.iter().map(|r| [r.1, r.2, r.3][i]).sum::<f64>();
        let (tb, to, tn) = (tot(0), tot(1), tot(2));
        rows.iter().map(|r| (r.0, r.1 / tb, r.2 / to, r.3 / tn)).collect()
    }

    #[test]
    fn shallow_sieve_no_longer_overpaid() {
        // Exact expected mixes, so no lean: the lean is for noisy counts (see the tests below).
        let rule = Rule { lean: 0.0, ..Rule::default() };
        let parts = credit_parts(&[20, 24, 27, 31, 32], &rule);
        for (bits, fair, old, new) in &parts {
            println!("PTL 2^{bits}: fair {:.2} %, flat {:.2} % ({:.2}x), weighted {:.2} % ({:.3}x)", fair * 100.0, old * 100.0, old / fair, new * 100.0, new / fair);
        }
        let shallow = parts[0];
        // Today (every share 1) the 2^20 miner gets 1.88x its fair part (2.5x what a 2^31 miner gets per block).
        assert!(shallow.2 / shallow.1 > 1.8 && parts[3].2 / parts[3].1 < 0.8);
        // Weighted, every miner gets its fair part (within 1 %), shallow ones never more.
        for (bits, fair, _, new) in &parts {
            assert!((new / fair - 1.0).abs() < 0.01, "PTL 2^{bits}: {}", new / fair);
        }
        // With stelo's own upper bound (1.3) the 2^20 and 2^24 miners would still be overpaid.
        let stelo = credit_parts(&[20, 24, 27, 31, 32], &Rule { hi: 1.3, lean: 0.0, ..Rule::default() });
        assert!(stelo[0].3 / stelo[0].1 > 1.5 && stelo[1].3 / stelo[1].1 > 1.1);
    }

    #[test]
    fn bounds_and_newcomers() {
        let rule = Rule::default();
        // No 6+-share yet (or just one, which the lean takes away): the lowest weight (1 / 4), whatever the mix.
        for (at, above) in [(0, 0), (500, 0), (40, 1)] {
            assert!((share_weight(at, above, D, LEN, KMIN, &rule) - 0.25).abs() < 1e-12);
        }
        // A mix far "better" than any real sieve (e.g. a miner keeping back its 5-shares) is capped at 1 / 0.8.
        assert!((share_weight(100, 1000, D, LEN, KMIN, &rule) - 1.25).abs() < 1e-12);
        // A mix far worse is floored at 1 / 4.
        assert!((share_weight(100_000, 100, D, LEN, KMIN, &rule) - 0.25).abs() < 1e-12);
        // A reference miner's own expected mix gets weight 1 (a big count, so the lean is negligible).
        let q = 1.0 / sieve_r(D, rule.ref_ptl);
        let (s5, s6, s7) = expected(q, 1e11);
        let w = share_weight(s5 as u64, (s6 + s7) as u64, D, LEN, KMIN, &rule);
        assert!((w - 1.0).abs() < 0.005, "{w}");
    }

    /// Weight of a miner sieving to 2^`bits` after `shares` shares with exactly the expected mix (default rule).
    fn weight_after(bits: i32, shares: f64) -> f64 {
        let q = 1.0 / sieve_r(D, 2f64.powi(bits));
        let (a, b, c) = expected(q, 1.0);
        let (s5, s6, s7) = expected(q, shares / (a + b + c));
        share_weight(s5.round() as u64, (s6 + s7).round() as u64, D, LEN, KMIN, &Rule::default())
    }

    #[test]
    fn honest_newcomer_climbs_to_its_weight() {
        // A full-depth miner (true weight 1): low at first, close to 1 after a few thousand shares.
        let ramp: Vec<f64> = [200.0, 1_000.0, 4_000.0, 20_000.0].iter().map(|&n| weight_after(31, n)).collect();
        println!("full depth after 200 / 1k / 4k / 20k shares: {ramp:.3?}");
        assert!(ramp.windows(2).all(|w| w[1] > w[0]), "{ramp:?}");
        assert!(ramp[2] > 0.8 && ramp[3] > 0.9 && ramp[3] <= 1.0, "{ramp:?}");
    }

    #[test]
    fn fresh_addresses_gain_nothing() {
        // A shallow miner (2^22) splitting its shares over many fresh addresses: every chunk's weight stays at or
        // under the weight it gets on one address with a full week of shares.
        let settled = weight_after(22, 50_000.0);
        for chunk in [100.0, 400.0, 1_000.0, 3_000.0] {
            let w = weight_after(22, chunk);
            println!("PTL 2^22: chunk {chunk}: {w:.3} (settled {settled:.3})");
            assert!(w <= settled + 1e-9, "chunk {chunk}: {w} > {settled}");
        }
    }

    #[test]
    fn switched_off_counts_one() {
        assert_eq!(share_work(false, 100_000, 100, D, LEN, KMIN, &Rule::default()), 1.0);
        assert_eq!(share_work(false, 0, 0, D, LEN, KMIN, &Rule::default()), 1.0);
        assert!(share_work(true, 0, 0, D, LEN, KMIN, &Rule::default()) < 1.0);
    }

    /// Small deterministic RNG and Poisson draws (normal approximation above 50) for the noisy test.
    struct Rng(u64);
    impl Rng {
        fn unit(&mut self) -> f64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 >> 11) as f64 / (1u64 << 53) as f64
        }
        fn poisson(&mut self, mean: f64) -> u64 {
            if mean > 50.0 {
                let z = (-2.0 * self.unit().max(1e-300).ln()).sqrt() * (2.0 * std::f64::consts::PI * self.unit()).cos();
                return (mean + z * mean.sqrt()).round().max(0.0) as u64;
            }
            let (l, mut k, mut p) = ((-mean).exp(), 0, 1.0);
            loop {
                p *= self.unit();
                if p <= l {
                    return k;
                }
                k += 1;
            }
        }
    }

    #[test]
    fn noisy_week_stays_fair_on_average() {
        // 500 simulated weeks of a full-depth miner and a shallow (2^22) miner, each sending ~10,000 shares a week;
        // their mixes are random draws. On average neither gets more than its fair part (+3 %).
        let rule = Rule::default();
        let mut rng = Rng(0x2026_1127);
        let (mut ratio_full, mut ratio_shallow) = (0.0, 0.0);
        let weeks = 500;
        for _ in 0..weeks {
            let mut rows = Vec::new();
            for bits in [31, 22] {
                let q = 1.0 / sieve_r(D, 2f64.powi(bits));
                let (a, b, c) = expected(q, 1.0);
                let (s5, s6, s7) = expected(q, 10_000.0 / (a + b + c));
                let (n5, n6, n7) = (rng.poisson(s5), rng.poisson(s6), rng.poisson(s7));
                let w = share_weight(n5, n6 + n7, D, LEN, KMIN, &rule);
                rows.push((s7, (n5 + n6 + n7) as f64 * w));
            }
            let (tb, tc) = (rows[0].0 + rows[1].0, rows[0].1 + rows[1].1);
            ratio_full += (rows[0].1 / tc) / (rows[0].0 / tb);
            ratio_shallow += (rows[1].1 / tc) / (rows[1].0 / tb);
        }
        let (rf, rs) = (ratio_full / weeks as f64, ratio_shallow / weeks as f64);
        println!("average credit / fair part: full depth {rf:.3}, PTL 2^22 {rs:.3}");
        assert!(rs < 1.03 && rf > 0.97, "{rf} {rs}");
    }

    #[test]
    fn window_and_log() {
        let mut mix = ShareMix::new(7 * 86_400);
        let t0 = 1_795_000_000;
        // 8 days of shares, one an hour: 6-shares every 10th hour.
        for h in 0..192u64 {
            mix.add("A", t0 + h * 3600, if h % 10 == 0 { 6 } else { 5 });
        }
        mix.add("B", t0, 5);
        let now = t0 + 192 * 3600;
        let (at, above) = mix.counts("A", now, 5);
        assert_eq!(at + above, 168); // the last 7 days only
        assert_eq!(above, (24..192).filter(|h| h % 10 == 0).count() as u64);
        assert_eq!(mix.counts("nobody", now, 5), (0, 0));
        mix.prune(now);
        assert!(mix.by_addr.contains_key("A") && !mix.by_addr.contains_key("B"));
        // From a share log: old lines and broken lines are skipped.
        let path = std::env::temp_dir().join(format!("riecoin-weight-{}.jsonl", std::process::id()));
        std::fs::write(
            &path,
            format!(
                "{{\"addr\":\"A\",\"ts\":{},\"k\":5,\"work\":1.0}}\nnot json\n{{\"addr\":\"A\",\"ts\":{now},\"k\":6}}\n{{\"addr\":\"A\",\"ts\":{now},\"k\":5}}\n{{\"ts\":{now},\"k\":5}}\n",
                now - 8 * 86_400
            ),
        )
        .unwrap();
        let mut from = ShareMix::from_log(&path, now, 7 * 86_400);
        let _ = std::fs::remove_file(&path);
        assert_eq!(from.counts("A", now, 5), (1, 1));
    }

    /// Replays a real share log through the weighting, in order, and prints each miner's mix, r and credit:
    /// REPLAY_SHARES=<shares.jsonl> [REPLAY_KEY=worker] [REPLAY_LEAN=1] [REPLAY_DIFFICULTY=1150.52]
    /// cargo test --release replay_weighting -- --ignored --nocapture
    /// REPLAY_KEY=worker keys the mix by address.worker (our LAN rigs all pay to the pool address).
    #[test]
    #[ignore]
    fn replay_weighting() {
        let path = std::env::var("REPLAY_SHARES").unwrap();
        let by_worker = std::env::var("REPLAY_KEY").is_ok_and(|v| v == "worker");
        let env = |k: &str, d: f64| std::env::var(k).ok().and_then(|v| v.parse().ok()).unwrap_or(d);
        let rule = Rule { lean: env("REPLAY_LEAN", 1.0), ..Rule::default() };
        let diff = env("REPLAY_DIFFICULTY", D);
        let text = std::fs::read_to_string(path).unwrap();
        let mut mix = ShareMix::new(rule.window);
        let mut rows: BTreeMap<String, (BTreeMap<u64, u64>, f64, f64)> = BTreeMap::new();
        for v in text.lines().filter_map(|l| serde_json::from_str::<Value>(l).ok()) {
            let (Some(addr), Some(ts), Some(k)) = (v["addr"].as_str(), v["ts"].as_u64(), v["k"].as_u64()) else { continue };
            let key = if by_worker { format!("{}.{}", &addr[addr.len().saturating_sub(6)..], v["worker"].as_str().unwrap_or("")) } else { addr.to_string() };
            let (at, above) = mix.counts(&key, ts, KMIN);
            let w = share_weight(at, above, diff, LEN, KMIN, &rule);
            mix.add(&key, ts, k as u32);
            let e = rows.entry(key).or_default();
            *e.0.entry(k).or_default() += 1;
            e.1 += 1.0;
            e.2 += w;
        }
        let (to, tn) = (rows.values().map(|r| r.1).sum::<f64>(), rows.values().map(|r| r.2).sum::<f64>());
        println!("difficulty {diff}, reference {:.0} shares/block (r {:.2}), lean {}", reference_shares_per_block(diff, LEN, KMIN, rule.ref_ptl), sieve_r(diff, rule.ref_ptl), rule.lean);
        println!("{:<22} {:>6} {:>5} {:>4} {:>7} {:>7} {:>9} {:>9} {:>8}", "miner", "5-sh", "6-sh", "7-sh", "r", "weight", "flat %", "weighted%", "change");
        for (key, (ks, old, new)) in &rows {
            let (at, above) = (*ks.get(&5).unwrap_or(&0), ks.iter().filter(|(k, _)| **k > 5).map(|(_, c)| c).sum::<u64>());
            let r = stella::estimate_p(at as f64, above as f64, LEN, KMIN).filter(|_| above > 0).map(|p| 1.0 / p);
            println!(
                "{key:<22} {at:>6} {:>5} {:>4} {:>7} {:>7.3} {:>9.2} {:>9.2} {:>+7.1}%",
                ks.get(&6).unwrap_or(&0),
                ks.get(&7).unwrap_or(&0),
                r.map(|r| format!("{r:.1}")).unwrap_or("-".into()),
                share_weight(at, above, diff, LEN, KMIN, &rule),
                old / to * 100.0,
                new / tn * 100.0,
                ((new / tn) / (old / to) - 1.0) * 100.0
            );
        }
    }
}
