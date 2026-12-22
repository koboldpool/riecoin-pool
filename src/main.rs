//! riecoin-pool: Kobold Pool's Riecoin (RIC) pool. Bitcoin stratum v1 as rieMiner speaks it (notify params 9 =
//! PoW version 1 and 10 = accepted constellation patterns; submit [login, job, extraNonce2, ntime, nOffset]), the
//! Stella k-share check in Rust, getblocktemplate/submitblock against riecoind. Same data files as the other
//! Kobold Pool engines (shares.jsonl, blocks.jsonl, stats.json, pool-config.json), so the site and payout.py read them.
//!
//!   -> mining.subscribe ["rieMiner/2507"]        <- [[["mining.notify", id]], extraNonce1 (4 bytes), 4]
//!   -> mining.authorize ["ric1q....worker", "x"] <- true
//!   <- mining.notify [job, prevhash, coinb1, coinb2, [branch], version, nbits, ntime, clean, 1, [[0, 2, 4, 2, 4, 6, 2], ...]]
//!   -> mining.submit [login, job, extraNonce2 (8 hex), ntime (16 hex), nOffset (64 hex, most significant first)]
//!
//! A share is an n with its pattern's first two numbers prime and at least k of them prime (k = pattern length - 2,
//! at least 4: 5 of 7 on mainnet); a full constellation is a block. Each share's work is weighted by how many
//! shares per block its miner needs (its own share mix over 7 days, against a miner sieving to PTL 2^31; see
//! weight.rs), so a shallow-sieving miner gets no more than its part of the blocks; block work is that reference.
//! With --share-weighting off every share counts 1 and expected shares per block are estimated from the share
//! counts (how often a share has more than k primes), as before.

use riecoin_pool::{agents, liveips};
use riecoin_pool::chain::{EN2_SIZE, block_id, coinbase_branch, coinbase_parts, coinbase_tail, compact_size, header, pow_hash, root_from_branch, swap_words};
use riecoin_pool::common::*;
use riecoin_pool::login_hint::{self, Coin, Found, Own};
use riecoin_pool::refusal::{self, Close, RateLimit, Verdict};
use riecoin_pool::rpc::Rpc;
use riecoin_pool::stella::{self, Bad};
use riecoin_pool::weight::{self, ShareMix};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

mod dedupe;
mod limits;

const MAX_LINE: usize = 16_384;
/// A session with no line for this long is closed. A logged-in miner may go a long time without sending anything
/// (a slow CPU waits for its first share; rieMiner sends no keepalives). The pool writes a job at least every
/// REFRESH (30 s), so a dead connection fails on write long before this.
const IDLE_S: u64 = 3600;
/// Longest a write to one miner may take. Jobs go to every miner from one thread, so without this a miner that stops
/// reading (dead network) held up new jobs for everyone until the kernel gave up (~15 min; 4 Dec: Epic stuck on old
/// heights while one miner's connections died).
const MINER_WRITE: Duration = Duration::from_secs(5);
/// Templates (jobs) kept for late submits.
const KEEP_JOBS: usize = 16;
/// Submit allowance: a bucket of SUBMIT_BURST submits that refills at SUBMIT_RATE per second. Miners send found
/// shares in batches, so a burst is fine; a submit above the allowance gets an error and the session stays.
const SUBMIT_RATE: f64 = 25.0;
const SUBMIT_BURST: f64 = 100.0;
/// Only a sustained flood closes the session: more than ten times the allowance within FLOOD_WINDOW.
const FLOOD_WINDOW: Duration = Duration::from_secs(10);
const FLOOD_SUBMITS: usize = 10 * 25 * 10;
/// Genuinely invalid shares in a row (failed prime check, malformed, duplicate) before the session is closed.
/// Stale and unknown-job shares neither count nor reset the count.
const MAX_BAD_IN_A_ROW: u32 = 30;
const HASHRATE_WINDOW: Duration = Duration::from_secs(1800);
/// A fresh template this often even without a new block (new transactions, a newer time).
const REFRESH: Duration = Duration::from_secs(30);
/// The node refuses blocks more than 15 s ahead (MAX_FUTURE_BLOCK_TIME); keep a margin.
const MAX_FUTURE: u64 = 10;
/// Weight, in shares, of the --prime-prob prior in the share-model estimate.
const PRIOR_SHARES: f64 = 200.0;

struct Config {
    network: String,
    listen: String,
    /// Every login on this port mines solo.
    listen_solo: String,
    rpc: String,
    cookie: PathBuf,
    /// The pool wallet's address: every block's coinbase pays it.
    address: String,
    data: PathBuf,
    name: String,
    tag: String,
    /// No work while the node's tip is older than this (seconds; 0 = no limit): still syncing.
    max_tip_age: u64,
    /// No work with fewer peers than this (default 1 on mainnet, 0 elsewhere): never mine a private fork.
    min_peers: usize,
    /// Prior for the chance that a number of a share's pattern (after the first two) is prime.
    prime_prob: f64,
    /// Weight shares by their miner's shares per block (weight.rs); off = every share counts 1 (before 2026-11-27).
    share_weighting: bool,
}

fn config() -> Config {
    let mut c = Config {
        network: "mainnet".into(),
        listen: "0.0.0.0:3540".into(),
        listen_solo: "0.0.0.0:3550".into(),
        rpc: String::new(),
        cookie: PathBuf::new(),
        address: String::new(),
        data: "pool-data".into(),
        name: "riecoin-pool".into(),
        tag: "/KoboldPool/".into(),
        max_tip_age: 86_400,
        min_peers: usize::MAX, // set below from the network
        prime_prob: 0.05,
        share_weighting: true,
    };
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    while i < args.len() {
        let v = args.get(i + 1).cloned().unwrap_or_default();
        match args[i].as_str() {
            "--network" => c.network = v,
            "--listen" => c.listen = v,
            "--listen-solo" => c.listen_solo = v,
            "--rpc" => c.rpc = v,
            "--cookie" => c.cookie = v.into(),
            "--address" => c.address = v,
            "--data" => c.data = v.into(),
            "--name" => c.name = v,
            "--tag" => c.tag = v,
            "--max-tip-age" => c.max_tip_age = v.parse().expect("--max-tip-age seconds"),
            "--min-peers" => c.min_peers = v.parse().expect("--min-peers N"),
            "--prime-prob" => c.prime_prob = v.parse().expect("--prime-prob 0..1"),
            "--share-weighting" => {
                c.share_weighting = match v.as_str() {
                    "on" => true,
                    "off" => false,
                    _ => panic!("--share-weighting on|off"),
                }
            }
            "--help" | "-h" => {
                println!(
                    "riecoin-pool --address <pool wallet address> --cookie <riecoind datadir>/.cookie [--network mainnet|testnet|regtest]\n  \
                     [--rpc 127.0.0.1:28332] [--listen 0.0.0.0:3540] [--listen-solo 0.0.0.0:3550|off] [--data pool-data]\n  \
                     [--name riecoin-pool] [--tag /KoboldPool/] [--max-tip-age 86400] [--min-peers 1 on mainnet, else 0] [--prime-prob 0.05]\n  \
                     [--share-weighting on|off (default on)]"
                );
                std::process::exit(0);
            }
            other => panic!("unknown option {other}"),
        }
        i += 2;
    }
    if c.rpc.is_empty() {
        c.rpc = match c.network.as_str() {
            "mainnet" => "127.0.0.1:28332",
            "testnet" => "127.0.0.1:38332",
            "regtest" => "127.0.0.1:18443",
            other => panic!("--network mainnet|testnet|regtest, not {other}"),
        }
        .into();
    }
    if c.min_peers == usize::MAX {
        c.min_peers = if c.network == "mainnet" { 1 } else { 0 };
    }
    assert!(c.tag.len() <= 64, "--tag at most 64 bytes");
    assert!(c.prime_prob > 0.0 && c.prime_prob < 1.0, "--prime-prob between 0 and 1");
    c
}

/// A block template, ready for stratum: one job, shared by every session.
struct Template {
    id: String,
    height: u64,
    /// The parent, raw byte order (as in the header).
    prev: [u8; 32],
    version: u32,
    bits: u32,
    curtime: u64,
    /// The median time past of the tip, + 1.
    mintime: u64,
    patterns: Vec<Vec<u32>>,
    coinb1: Vec<u8>,
    coinb2: Vec<u8>,
    /// The coinbase value (subsidy + fees) and the witness commitment, for the solo coinbases (22 Dec 2026).
    value: u64,
    commitment: Option<Vec<u8>>,
    branch: Vec<[u8; 32]>,
    txs: Vec<Vec<u8>>,
    created: Instant,
}

impl Template {
    fn kmin(&self) -> u32 {
        stella::min_share_k(self.patterns[0].len())
    }

    fn coinbase(&self, en1: &[u8], en2: &[u8]) -> Vec<u8> {
        let mut cb = self.coinb1.clone();
        cb.extend_from_slice(en1);
        cb.extend_from_slice(en2);
        cb.extend_from_slice(&self.coinb2);
        cb
    }

    fn block(&self, header: &[u8; 112], coinbase: &[u8]) -> Vec<u8> {
        let mut b = header.to_vec();
        compact_size(1 + self.txs.len() as u64, &mut b);
        b.extend_from_slice(coinbase);
        for t in &self.txs {
            b.extend_from_slice(t);
        }
        b
    }

    /// coinb2 of a solo coinbase (22 Dec 2026): the value to the miner's own script; a solo fee (`fee_bp`, 0 now)
    /// would be a second output to the pool's script.
    fn solo_coinb2(&self, tag: &[u8], miner: &[u8], pool: &[u8], fee_bp: u32) -> Vec<u8> {
        let fee = (self.value as u128 * fee_bp as u128 / 10_000) as u64;
        let outs: Vec<(u64, &[u8])> = if fee > 0 { vec![(self.value - fee, miner), (fee, pool)] } else { vec![(self.value, miner)] };
        coinbase_tail(self.height, tag, &outs, self.commitment.as_deref())
    }

    fn notify(&self, clean: bool) -> Value {
        self.notify_with(&self.coinb2, clean)
    }

    /// mining.notify with this coinb2 (the pool's, or a solo session's own).
    fn notify_with(&self, coinb2: &[u8], clean: bool) -> Value {
        json!([
            self.id,
            hex(&swap_words(&self.prev)),
            hex(&self.coinb1),
            hex(coinb2),
            self.branch.iter().map(|b| hex(b)).collect::<Vec<_>>(),
            format!("{:08x}", self.version),
            format!("{:08x}", self.bits),
            format!("{:016x}", self.curtime),
            clean,
            1,
            self.patterns
        ])
    }
}

fn parse_template(v: &Value, id: String, tag: &[u8], pool_script: &[u8]) -> Result<Template, String> {
    let s = |k: &str| v.get(k).and_then(|x| x.as_str()).ok_or(format!("template without {k}"));
    let n = |k: &str| v.get(k).and_then(|x| x.as_u64()).ok_or(format!("template without {k}"));
    if v.get("powversion").and_then(|x| x.as_i64()) != Some(1) {
        return Err(format!("unsupported powversion {:?}", v.get("powversion")));
    }
    let patterns: Vec<Vec<u32>> = serde_json::from_value(v.get("patterns").cloned().unwrap_or_default()).map_err(|e| format!("patterns: {e}"))?;
    if patterns.is_empty() || patterns.iter().any(|p| p.is_empty()) {
        return Err("no constellation patterns".into());
    }
    let height = n("height")?;
    let mut txs = Vec::new();
    let mut txids = Vec::new();
    for t in v.get("transactions").and_then(|x| x.as_array()).ok_or("no transactions")? {
        let data = unhex(t.get("data").and_then(|x| x.as_str()).ok_or("tx without data")?).ok_or("bad tx hex")?;
        // Cross-check the node's wtxid ("hash") against the data; the txid goes into the merkle tree.
        if t.get("hash").and_then(|x| x.as_str()).and_then(from_display) != Some(riecoin_pool::chain::sha256d(&data)) {
            return Err("transaction hash does not match its data".into());
        }
        txids.push(t.get("txid").and_then(|x| x.as_str()).and_then(from_display).ok_or("tx without txid")?);
        txs.push(data);
    }
    let commitment = match v.get("default_witness_commitment").and_then(|x| x.as_str()) {
        Some(h) => Some(unhex(h).ok_or("bad witness commitment")?),
        None => None,
    };
    let value = n("coinbasevalue")?;
    let (coinb1, coinb2) = coinbase_parts(height, tag, value, pool_script, commitment.as_deref());
    Ok(Template {
        id,
        height,
        prev: from_display(s("previousblockhash")?).ok_or("bad previousblockhash")?,
        version: n("version")? as u32,
        bits: u32::from_str_radix(s("bits")?, 16).map_err(|_| "bad bits")?,
        curtime: n("curtime")?,
        mintime: n("mintime")?,
        patterns,
        coinb1,
        coinb2,
        value,
        commitment,
        branch: coinbase_branch(&txids),
        txs,
        created: Instant::now(),
    })
}

#[derive(Default)]
struct Counters {
    accepted: AtomicU64,
    rejected: AtomicU64,
    stale: AtomicU64,
    blocks_submitted: AtomicU64,
    blocks_accepted: AtomicU64,
}

struct Shared {
    cfg: Config,
    rpc: Rpc,
    pool_script: Vec<u8>,
    nbits_min: u32,
    jobs: Mutex<VecDeque<Arc<Template>>>,
    sessions: Mutex<Vec<Arc<Session>>>,
    /// Recent accepted shares for the hash rate: (time, address, worker, work, solo).
    recent: Mutex<VecDeque<(Instant, String, String, f64, bool)>>,
    /// Accepted shares by k since the start (for the share model).
    k_counts: Mutex<HashMap<u32, u64>>,
    /// Each address's shares by k over the weighting window (with --share-weighting on).
    mix: Mutex<ShareMix>,
    /// Address -> the node's validateaddress verdict (Ok: valid on the node's network; Err: what it found), cached.
    addr_ok: Mutex<HashMap<String, Result<(), Found>>>,
    /// Address -> its scriptPubKey (validateaddress), for solo coinbases.
    scripts: Mutex<HashMap<String, Vec<u8>>>,
    next_session: AtomicU64,
    next_job: AtomicU64,
    next_en1: AtomicU32,
    node_up: AtomicBool,
    peers: AtomicUsize,
    refresh_now: AtomicBool,
    /// The parent of the pool's last block that became the tip: jobs on it are stale at once.
    solved_parent: Mutex<Option<[u8; 32]>>,
    /// Fees in basis points (100 = 1 %), from <data>/pool-config.json, re-read every 10 s.
    fee_bp: AtomicU32,
    solo_fee_bp: AtomicU32,
    /// Share work since the pool's last block: effort = round work / block work.
    round_work: Mutex<f64>,
    counters: Counters,
    files: Mutex<(File, File, File, File)>, // shares.jsonl, blocks.jsonl, pool.log, rejects.jsonl
    started: u64,
    /// Refusal lines in pool.log, at most REFUSALS_PER_WINDOW per IP per minute.
    refusals: Mutex<RateLimit>,
}

impl Shared {
    fn log(&self, msg: &str) {
        let line = format!("{} {msg}\n", now());
        print!("{line}");
        if let Ok(mut f) = self.files.lock() {
            let _ = f.2.write_all(line.as_bytes());
        }
    }

    /// "session N IP <msg>", unless that IP already had its refusal lines this minute.
    fn refusal(&self, sess: &Session, msg: &str) {
        let ip = refusal::ip_of(&sess.peer);
        let verdict = self.refusals.lock().unwrap().check(ip, Instant::now());
        if let Verdict::Log { suppressed_before } = verdict {
            if suppressed_before > 0 {
                self.log(&refusal::suppressed_line(ip, suppressed_before));
            }
            self.log(&format!("session {} {} {msg}", sess.id, sess.peer));
        }
    }

    fn record(&self, which: usize, v: Value) {
        if let Ok(mut f) = self.files.lock() {
            let file = match which {
                0 => &mut f.0,
                1 => &mut f.1,
                _ => &mut f.3, // REJECTS
            };
            let _ = writeln!(file, "{v}");
        }
    }

    fn current(&self) -> Option<Arc<Template>> {
        self.jobs.lock().unwrap().back().cloned()
    }

    /// The chance p that a pattern number (after the first two) is prime: the shares seen, with the
    /// --prime-prob prior worth PRIOR_SHARES shares.
    fn prime_prob(&self, t: &Template) -> f64 {
        let len = t.patterns[0].len();
        let kmin = t.kmin();
        let p0 = self.cfg.prime_prob;
        let Some((at0, above0)) = prior(p0, len, kmin) else { return p0 };
        let counts = self.k_counts.lock().unwrap();
        let at = *counts.get(&kmin).unwrap_or(&0) as f64;
        let above: f64 = counts.iter().filter(|(k, _)| **k > kmin).map(|(_, c)| *c as f64).sum();
        stella::estimate_p(at + PRIOR_SHARES * at0, above + PRIOR_SHARES * above0, len, kmin).unwrap_or(p0)
    }

    /// Expected work per block for the current template: weighted, the reference miner's shares per block (the
    /// unit share weights are in); unweighted, the pool's own estimate from its share counts.
    fn block_work(&self, t: &Template) -> f64 {
        if self.cfg.share_weighting {
            return weight::reference_shares_per_block(t.bits as f64 / 256.0, t.patterns[0].len(), t.kmin(), weight::Rule::default().ref_ptl);
        }
        stella::shares_per_block(self.prime_prob(t), t.patterns[0].len(), t.kmin())
    }

    /// The work of an accepted k-share from `addr` (its weight, or 1 with the weighting off); adds it to the mix.
    fn share_work(&self, addr: &str, job: &Template, k: u32) -> f64 {
        if !self.cfg.share_weighting {
            return 1.0;
        }
        let rule = weight::Rule::default();
        let mut mix = self.mix.lock().unwrap();
        let (at, above) = mix.counts(addr, now(), job.kmin());
        let w = weight::share_work(true, at, above, job.bits as f64 / 256.0, job.patterns[0].len(), job.kmin(), &rule);
        mix.add(addr, now(), k);
        w
    }
}

/// Share fractions (exactly kmin, more than kmin) under the model at p; None when the model has no spread.
fn prior(p: f64, len: usize, kmin: u32) -> Option<(f64, f64)> {
    let m = len.saturating_sub(2) as i32;
    let j0 = kmin.saturating_sub(2) as i32;
    if m <= 0 || j0 >= m {
        return None;
    }
    let b = |j: i32| (0..j).fold(1.0, |a, i| a * (m - i) as f64 / (i + 1) as f64) * p.powi(j) * (1.0 - p).powi(m - j);
    let at = b(j0);
    let above: f64 = (j0 + 1..=m).map(b).sum();
    Some((at / (at + above), above / (at + above)))
}

struct SessState {
    subscribed: bool,
    en1: [u8; 4],
    logins: HashSet<String>,
    /// Who this connection's coinbases pay, set by its first login (22 Dec 2026): None before it, Payee::Pool for
    /// PPLNS, Payee::Solo for solo (the solo port, or a password containing "solo"): the miner's own address.
    payee: Option<Payee>,
    /// A solo connection's own coinb2 per job (job id, coinb2, solo fee in basis points), newest last.
    solo_jobs: VecDeque<(String, Vec<u8>, u32)>,
    limiter: SubmitLimiter,
    bad_in_a_row: u32,
    /// Shares seen, by parent block: the 112-byte header (see dedupe.rs).
    seen: dedupe::Seen<[u8; 32], [u8; 112]>,
    /// The agent string from mining.subscribe (miner software), for agents.json.
    agent: String,
}

/// Who a connection's coinbases pay.
#[derive(Clone, Debug, PartialEq)]
enum Payee {
    Pool,
    /// The miner's address and its scriptPubKey.
    Solo(String, Vec<u8>),
}

struct Session {
    id: u64,
    peer: String,
    solo_port: bool,
    out: Mutex<TcpStream>,
    st: Mutex<SessState>,
    alive: AtomicBool,
    /// Why the pool ended the session (the first reason wins).
    close: Mutex<Option<Close>>,
}

impl Session {
    fn send(&self, v: &Value) {
        let mut line = v.to_string();
        line.push('\n');
        let res = match self.out.lock() {
            Ok(mut s) => {
                let r = s.write_all(line.as_bytes());
                if r.is_err() {
                    let _ = s.shutdown(std::net::Shutdown::Both); // ends the session's reader too
                }
                r
            }
            Err(_) => Err(std::io::ErrorKind::Other.into()),
        };
        if let Err(e) = res {
            self.end(refusal::write_failed(e.kind()));
        }
    }

    /// Ends the session after the current request, with this reason on its "closed" line.
    fn end(&self, why: Close) {
        self.close.lock().unwrap().get_or_insert(why);
        self.alive.store(false, Ordering::Relaxed);
    }

    fn notify(&self, method: &str, params: Value) {
        self.send(&json!({"id": null, "method": method, "params": params}));
    }
}

// ------------------------------------------------------------------------------------- node link

/// Polls the node: a new template when the tip changes, after a found block, or every REFRESH.
fn node_loop(sh: Arc<Shared>) {
    let mut last_tip = String::new();
    let mut waiting = false;
    let mut last_peers = Instant::now() - Duration::from_secs(60);
    loop {
        if last_peers.elapsed() >= Duration::from_secs(10) {
            last_peers = Instant::now();
            if let Ok(n) = sh.rpc.call("getconnectioncount", json!([])) {
                sh.peers.store(n.as_u64().unwrap_or(0) as usize, Ordering::Relaxed);
            }
        }
        match sh.rpc.call("getbestblockhash", json!([])) {
            Ok(Value::String(tip)) => {
                if !sh.node_up.swap(true, Ordering::Relaxed) {
                    sh.log(&format!("node RPC {} up", sh.cfg.rpc));
                }
                let stale = sh.current().is_none_or(|t| t.created.elapsed() >= REFRESH);
                let clean = tip != last_tip;
                if clean || stale || sh.refresh_now.swap(false, Ordering::Relaxed) {
                    let id = format!("{:x}", sh.next_job.fetch_add(1, Ordering::Relaxed));
                    match sh
                        .rpc
                        .call("getblocktemplate", json!([{"rules": ["segwit"]}]))
                        .and_then(|v| parse_template(&v, id, sh.cfg.tag.as_bytes(), &sh.pool_script))
                    {
                        Ok(t) => {
                            let age = now().saturating_sub(t.mintime);
                            let peers = sh.peers.load(Ordering::Relaxed);
                            let why = if sh.cfg.max_tip_age > 0 && age > sh.cfg.max_tip_age {
                                Some(format!("the tip is {} h old (still syncing?)", age / 3600))
                            } else if peers < sh.cfg.min_peers {
                                Some(format!("the node has {peers} peers"))
                            } else {
                                None
                            };
                            if let Some(why) = why {
                                if !waiting {
                                    sh.log(&format!("no work for miners: {why}; waiting"));
                                }
                                sh.jobs.lock().unwrap().clear();
                                waiting = true;
                                last_tip.clear();
                            } else {
                                if waiting {
                                    sh.log("node ready: handing out work");
                                }
                                waiting = false;
                                last_tip = tip;
                                install(&sh, t, clean);
                            }
                        }
                        Err(e) => {
                            if !waiting {
                                sh.log(&format!("getblocktemplate failed: {e}"));
                            }
                            sh.jobs.lock().unwrap().clear();
                            waiting = true;
                            last_tip.clear();
                        }
                    }
                }
            }
            Ok(other) => sh.log(&format!("getbestblockhash: unexpected {other}")),
            Err(e) => {
                if sh.node_up.swap(false, Ordering::Relaxed) {
                    sh.log(&format!("node RPC down: {e}"));
                }
                thread::sleep(Duration::from_secs(2));
            }
        }
        thread::sleep(Duration::from_millis(if waiting { 5000 } else { 500 }));
    }
}

fn install(sh: &Arc<Shared>, t: Template, clean: bool) {
    let t = Arc::new(t);
    {
        let mut jobs = sh.jobs.lock().unwrap();
        jobs.push_back(t.clone());
        while jobs.len() > KEEP_JOBS {
            jobs.pop_front();
        }
    }
    if clean {
        sh.log(&format!(
            "new block template: height {} bits {:08x} (difficulty {:.2}) txs {} patterns {:?}",
            t.height,
            t.bits,
            t.bits as f64 / 256.0,
            t.txs.len(),
            t.patterns
        ));
    }
    let sessions: Vec<Arc<Session>> = sh.sessions.lock().unwrap().clone();
    for s in sessions {
        if s.alive.load(Ordering::Relaxed) {
            push_job(sh, &s, &t, clean);
        }
    }
}

fn push_job(sh: &Shared, sess: &Session, t: &Template, clean: bool) {
    let params = {
        let mut st = sess.st.lock().unwrap();
        if st.logins.is_empty() {
            return;
        }
        match st.payee.clone() {
            // 22 Dec 2026: a solo connection mines a coinbase that pays its own address (the block is the payment).
            Some(Payee::Solo(_, script)) => {
                let fee_bp = sh.solo_fee_bp.load(Ordering::Relaxed);
                let cb2 = t.solo_coinb2(sh.cfg.tag.as_bytes(), &script, &sh.pool_script, fee_bp);
                let params = t.notify_with(&cb2, clean);
                st.solo_jobs.retain(|(id, _, _)| id != &t.id);
                st.solo_jobs.push_back((t.id.clone(), cb2, fee_bp));
                while st.solo_jobs.len() > KEEP_JOBS {
                    st.solo_jobs.pop_front();
                }
                params
            }
            _ => t.notify(clean),
        }
    };
    sess.notify("mining.notify", params);
}

/// The scriptPubKey of a valid address (cached; asks the node's validateaddress).
fn script_of(sh: &Shared, addr: &str) -> Option<Vec<u8>> {
    if let Some(s) = sh.scripts.lock().unwrap().get(addr) {
        return Some(s.clone());
    }
    let v = sh.rpc.call("validateaddress", json!([addr])).ok()?;
    if v.get("isvalid").and_then(|x| x.as_bool()) != Some(true) {
        return None;
    }
    let script = unhex(v.get("scriptPubKey").and_then(|x| x.as_str()).unwrap_or("")).filter(|s| !s.is_empty())?;
    let mut cache = sh.scripts.lock().unwrap();
    if cache.len() > 10_000 {
        cache.clear();
    }
    cache.insert(addr.to_string(), script.clone());
    Some(script)
}

// ------------------------------------------------------------------------------------- miners

/// Which file `Shared::record` writes to: one line per refused share, for our monitoring only (the site never reads it).
const REJECTS: usize = 2;

/// A refused submit (any error answer) as one line in rejects.jsonl.
fn log_reject(sh: &Shared, sess: &Session, p: &[Value], reply: &Value) {
    let Some(e) = reply.get("error").filter(|e| !e.is_null()) else { return };
    let who = p.first().and_then(|v| v.as_str()).unwrap_or("");
    let (addr, worker) = who.split_once('.').unwrap_or((who, ""));
    let reason = e.get(1).and_then(|v| v.as_str()).unwrap_or("");
    sh.record(REJECTS, json!({"ts": now(), "addr": addr, "worker": worker, "ip": sess.peer,
        "reason": reason, "stale": reason.contains("stale")}));
}

fn err(id: &Value, code: u32, msg: &str) -> Value {
    json!({"id": id, "result": null, "error": [code, msg, null]})
}

fn ok(id: &Value, result: Value) -> Value {
    json!({"id": id, "result": result, "error": null})
}

/// Stratum extensions miners send besides subscribe/authorize/submit (16 Dec 2026: every coin takes them, so no miner is
/// turned away over a method): answers that keep the miner connected and are not logged as refusals.
/// None for other protocols' methods (eth_submitLogin, eth_getWork, XMRig's login, ...), which stay "unknown method".
fn extension_reply(method: &str, rid: &Value, req: &Value) -> Option<Value> {
    Some(match method {
        // The pool sets the difficulty, so suggestions are accepted and ignored.
        "mining.suggest_difficulty" | "mining.suggest_target" | "mining.extranonce.subscribe" => ok(rid, json!(true)),
        // suprminer's probe for HashGate (HCP), Suprnova's marketplace control protocol. We don't speak it, so the
        // answer is Suprnova's own pools' "Not supported"; suprminer then mines on as with a normal pool.
        "mining.hashgate" => json!({"id": rid, "result": null, "error": [20, "Not supported", null]}),
        // BIP310: every extension asked for is answered "not used" (no version rolling here).
        "mining.configure" => {
            let asked = req["params"].get(0).and_then(|v| v.as_array()).cloned().unwrap_or_default();
            let no: serde_json::Map<String, Value> =
                asked.iter().filter_map(|e| e.as_str()).map(|e| (e.to_string(), json!(false))).collect();
            ok(rid, Value::Object(no))
        }
        // Hashrate reports: noted, nothing to do.
        "mining.multi_version" | "mining.hashrate" | "eth_submitHashrate" => ok(rid, json!(true)),
        // Keepalives.
        "mining.ping" | "ping" => ok(rid, json!("pong")),
        "keepalived" => ok(rid, json!({"status": "KEEPALIVED"})),
        _ => return None,
    })
}

/// The refusal texts' view of this pool (mainnet).
const OWN: Own = Own { coin: Coin::Riecoin, format: "starts with ric1", example: "ric1q...x7k2.rig1" };

/// Why a login was refused.
#[derive(Debug, PartialEq)]
enum BadLogin {
    /// The worker name after the dot is too long or has other characters than letters, digits, _ and -.
    Worker,
    /// The node could not be asked.
    NodeDown,
    /// The address is not one of the node's network; what the node (or the shape) told about it.
    Address(Found),
}

/// What validateaddress said about an invalid address: a bad checksum of a ric1 address is a typo.
fn node_found(r: &Value, addr: &str) -> Found {
    let e = r.get("error").and_then(|e| e.as_str()).unwrap_or("").to_ascii_lowercase();
    if e.contains("checksum") && addr.to_ascii_lowercase().starts_with("ric1") { Found::Typo } else { Found::Nothing }
}

/// "<address>[.worker]": (address, worker), if the node knows the address as one of its network.
fn check_login(sh: &Shared, login: &str) -> Result<(String, String), BadLogin> {
    let (addr, worker) = login.split_once('.').unwrap_or((login, ""));
    // The address first: an epicbox login ("es...@epicbox.host.rig") has dots in what looks like the worker.
    if addr.is_empty() || addr.len() > 90 || !addr.chars().all(|c| c.is_ascii_alphanumeric()) {
        return Err(BadLogin::Address(Found::Nothing));
    }
    if worker.len() > 32 || !worker.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
        return Err(BadLogin::Worker);
    }
    let known = sh.addr_ok.lock().unwrap().get(addr).copied();
    let valid = match known {
        Some(v) => v,
        None => {
            let r = sh.rpc.call("validateaddress", json!([addr])).map_err(|_| BadLogin::NodeDown)?;
            let v = if r.get("isvalid").and_then(|x| x.as_bool()).unwrap_or(false) { Ok(()) } else { Err(node_found(&r, addr)) };
            let mut cache = sh.addr_ok.lock().unwrap();
            if cache.len() > 10_000 {
                cache.clear();
            }
            cache.insert(addr.to_string(), v);
            v
        }
    };
    valid.map_err(BadLogin::Address)?;
    Ok((addr.to_string(), if worker.is_empty() { "default".into() } else { worker.to_string() }))
}

fn valid_login(sh: &Shared, login: &str) -> Option<(String, String)> {
    check_login(sh, login).ok()
}

/// The error text for a refused login. Address mistakes on mainnet say what to fix; the rest as before.
fn login_refusal(network: &str, login: &str, why: &BadLogin) -> String {
    match why {
        BadLogin::Address(found) if network == "mainnet" => login_hint::text(&OWN, login, *found),
        _ => format!("login is not a valid Riecoin {network} address (with an optional .worker)"),
    }
}

fn serve_miner(sh: Arc<Shared>, stream: TcpStream, solo_port: bool) {
    let peer = stream.peer_addr().map(|a| a.to_string()).unwrap_or_default();
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(IDLE_S)));
    let _ = stream.set_write_timeout(Some(MINER_WRITE));
    let started = Instant::now();
    let Ok(out) = stream.try_clone() else { return };
    let id = sh.next_session.fetch_add(1, Ordering::Relaxed);
    let en1 = sh.next_en1.fetch_add(1, Ordering::Relaxed).to_le_bytes();
    let sess = Arc::new(Session {
        id,
        peer: peer.clone(),
        solo_port,
        out: Mutex::new(out),
        alive: AtomicBool::new(true),
        close: Mutex::new(None),
        st: Mutex::new(SessState {
            subscribed: false,
            en1,
            logins: HashSet::new(),
            payee: None,
            solo_jobs: VecDeque::new(),
            limiter: SubmitLimiter::new(Instant::now()),
            bad_in_a_row: 0,
            seen: dedupe::Seen::new(),
            agent: String::new(),
        }),
    });
    sh.sessions.lock().unwrap().push(sess.clone());
    let mut reader = BufReader::new(limits::LoginReader::new(stream, Duration::from_secs(IDLE_S)));
    let mut line: Vec<u8> = Vec::new();
    let close = loop {
        line.clear();
        match (&mut reader).take(MAX_LINE as u64 + 1).read_until(b'\n', &mut line) {
            Ok(0) => break Close::HungUp,
            Err(e) => {
                if !line.is_empty() {
                    sh.refusal(&sess, &refusal::bad_line("unfinished line when the read ended", &line));
                }
                break refusal::close_for(e.kind(), IDLE_S);
            }
            Ok(n) if n > MAX_LINE => {
                sh.refusal(&sess, &refusal::bad_line(&format!("line too long (over {MAX_LINE} bytes)"), &line));
                break Close::TooLong;
            }
            Ok(_) => {}
        }
        if line.iter().all(|b| b.is_ascii_whitespace()) {
            continue;
        }
        let Ok(req) = serde_json::from_slice::<Value>(&line) else {
            sh.refusal(&sess, &refusal::bad_line("bad JSON", &line));
            break Close::BadJson;
        };
        let rid = req.get("id").cloned().unwrap_or(Value::Null);
        let p = req.get("params").and_then(|v| v.as_array()).cloned().unwrap_or_default();
        let method = req.get("method").and_then(|m| m.as_str()).unwrap_or("");
        let had_login = !sess.st.lock().unwrap().logins.is_empty();
        let mut known = true;
        let reply = match method {
            "mining.subscribe" => subscribe(&sh, &sess, &rid, &p),
            "mining.authorize" => authorize(&sh, &sess, &rid, &p),
            "mining.submit" => {
                let r = submit(&sh, &sess, &rid, &p);
                log_reject(&sh, &sess, &p, &r);
                r
            }
            m => extension_reply(m, &rid, &req).unwrap_or_else(|| {
                known = false;
                err(&rid, 20, "unknown method")
            }),
        };
        // Refused shares go to rejects.jsonl; every other refusal to pool.log (not the HashGate probe's normal
        // "Not supported").
        if method != "mining.submit" && method != "mining.hashgate" {
            let login = (method == "mining.authorize").then(|| p.first().and_then(|v| v.as_str()).unwrap_or(""));
            if let Some(msg) = refusal::refused_reply(method, known, &reply, login) {
                sh.refusal(&sess, &msg);
            }
        }
        sess.send(&reply);
        if !sess.st.lock().unwrap().logins.is_empty() {
            reader.get_mut().logged_in();
        }
        if !sess.alive.load(Ordering::Relaxed) {
            break sess.close.lock().unwrap().clone().unwrap_or(Close::WriteFailed);
        }
        if method == "mining.authorize" && reply.get("result") == Some(&Value::Bool(true)) {
            // Only the very first login gets a job pushed; a repeated authorize does not.
            if !had_login {
                if let Some(t) = sh.current() {
                    push_job(&sh, &sess, &t, true);
                }
            }
        }
    };
    sess.alive.store(false, Ordering::Relaxed);
    sh.sessions.lock().unwrap().retain(|s| s.id != sess.id);
    if reader.get_ref().login_expired() {
        sess.end(Close::Kicked("no login within 60 s".into()));
    }
    // A kick explains the end better than what the read saw after it.
    let close = match sess.close.lock().unwrap().take() {
        Some(k @ (Close::Kicked(_) | Close::TcpTimeout | Close::WriteStuck)) => k,
        _ => close,
    };
    let logins = sess.st.lock().unwrap().logins.iter().cloned().collect::<Vec<_>>().join(",");
    sh.log(&format!("session {} {} closed ({}) reason: {}; after {} s", sess.id, sess.peer, logins, close.reason(),
        started.elapsed().as_secs()));
}

fn subscribe(sh: &Shared, sess: &Session, rid: &Value, p: &[Value]) -> Value {
    if sh.current().is_none() {
        // Closed after the error, so the miner reconnects; on an open connection it may wait for minutes.
        sess.end(Close::Kicked("refused subscribe: pool has no work from its node yet".into()));
        return err(rid, 20, "pool has no work from its node yet");
    }
    let mut st = sess.st.lock().unwrap();
    st.subscribed = true;
    st.agent = agents::clean(p.first().and_then(|v| v.as_str()).unwrap_or(""));
    let sid = format!("{:x}", sess.id);
    ok(rid, json!([[["mining.notify", sid]], hex(&st.en1), EN2_SIZE]))
}

fn authorize(sh: &Shared, sess: &Session, rid: &Value, p: &[Value]) -> Value {
    if !sess.st.lock().unwrap().subscribed {
        return err(rid, 25, "not subscribed");
    }
    let login = p.first().and_then(|v| v.as_str()).unwrap_or("");
    // Checked outside the session lock: it may ask the node.
    let (addr, worker) = match check_login(sh, login) {
        Ok(aw) => aw,
        Err(why) => {
            let text = login_refusal(&sh.cfg.network, login, &why);
            if matches!(why, BadLogin::Address(_)) {
                // Shown by miners that support it (cgminer-style), before the error reply.
                sess.send(&json!({"id": null, "method": "client.show_message", "params": [text]}));
            }
            return err(rid, 24, &text);
        }
    };
    let solo = sess.solo_port || p.get(1).and_then(|v| v.as_str()).is_some_and(|pw| pw.to_ascii_lowercase().contains("solo"));
    // 22 Dec 2026: solo coinbases pay the miner's own address, so a solo login needs its script (from the node).
    let payee = if solo {
        match script_of(sh, &addr) {
            Some(script) => Payee::Solo(addr.clone(), script),
            None => return err(rid, 24, "the pool could not get this address's script from its node; try again in a minute"),
        }
    } else {
        Payee::Pool
    };
    let mut st = sess.st.lock().unwrap();
    if st.logins.len() >= 8 && !st.logins.contains(login) {
        return err(rid, 24, "too many logins in one session");
    }
    // One payee per connection: its jobs carry one coinbase.
    if let Some(have) = st.payee.as_ref().filter(|have| **have != payee) {
        let now_to = match have {
            Payee::Pool => "PPLNS".to_string(),
            Payee::Solo(a, _) => format!("solo to {a}"),
        };
        return err(rid, 24, &format!("this connection already mines {now_to}; use a new connection for {login}"));
    }
    st.payee = Some(payee);
    st.logins.insert(login.to_string());
    let agent = st.agent.clone();
    drop(st);
    agents::note(&addr, &worker, &agent);
    // Telegram linking: a "tg=123456" code in the password waits for this connection's first accepted share.
    liveips::login(&addr, &sess.peer, p.get(1).and_then(|v| v.as_str()).unwrap_or(""));
    sh.log(&format!("session {} {} authorized {login}{} agent={:?}", sess.id, sess.peer, if solo { " (solo)" } else { "" }, agent));
    ok(rid, json!(true))
}

/// mining.submit [login, job, extraNonce2 (8 hex), ntime (hex, up to 16 digits), nOffset (64 hex, most significant first)].
fn submit(sh: &Arc<Shared>, sess: &Session, rid: &Value, p: &[Value]) -> Value {
    let s = |i: usize| p.get(i).and_then(|v| v.as_str()).unwrap_or("");
    let login = s(0).to_string();
    let job_id = s(1).to_string();
    let en2: Option<[u8; 4]> = unhex(s(2)).and_then(|b| b.try_into().ok());
    let ntime = (!s(3).is_empty() && s(3).len() <= 16).then(|| u64::from_str_radix(s(3), 16).ok()).flatten();
    let nonce = from_display(s(4));
    let (Some(en2), Some(ntime), Some(nonce)) = (en2, ntime, nonce) else {
        bad_share(sess, &mut sess.st.lock().unwrap());
        return err(rid, 20, "bad params: [login, job, extranonce2, ntime, nOffset]");
    };
    let current = sh.current();
    let solved = *sh.solved_parent.lock().unwrap();
    let job = sh.jobs.lock().unwrap().iter().rev().find(|j| j.id == job_id).cloned();
    let (hdr, coinbase, job, solo, solo_fee) = {
        let mut st = sess.st.lock().unwrap();
        if !st.subscribed {
            return err(rid, 25, "not subscribed");
        }
        if !st.logins.contains(&login) {
            return err(rid, 24, "login not authorized");
        }
        // Bursts within the allowance pass; above it the submit is refused but the session stays. Only a
        // sustained flood (more than ten times the allowance over 10 s) closes the session.
        match st.limiter.check(Instant::now()) {
            SubmitVerdict::Ok => {}
            SubmitVerdict::Refuse => return err(rid, 20, "too many submits"),
            SubmitVerdict::Flood => {
                sess.end(Close::Kicked(format!("submit flood: over {FLOOD_SUBMITS} submits in {} s", FLOOD_WINDOW.as_secs())));
                return err(rid, 20, "too many submits");
            }
        }
        let solo = matches!(st.payee, Some(Payee::Solo(..)));
        // Stale and unknown-job shares (sent for the previous block right after a new one) leave the bad-share
        // count as it is.
        let Some(job) = job else { return err(rid, 21, "job not found") };
        if current.as_ref().is_none_or(|c| c.prev != job.prev) || solved == Some(job.prev) {
            sh.counters.stale.fetch_add(1, Ordering::Relaxed);
            return err(rid, 21, "stale job: the chain has a new block");
        }
        if ntime < job.mintime || ntime > now() + MAX_FUTURE {
            return err(rid, 20, "ntime out of range (check the clock)");
        }
        // A solo connection's coinbase is its own (pays its address); a job it never got is unknown to it.
        let (coinbase, solo_fee) = if solo {
            let Some((_, cb2, fee_bp)) = st.solo_jobs.iter().find(|(id, _, _)| id == &job_id) else {
                return err(rid, 21, "job not found");
            };
            let mut cb = job.coinb1.clone();
            cb.extend_from_slice(&st.en1);
            cb.extend_from_slice(&en2);
            cb.extend_from_slice(cb2);
            (cb, Some(*fee_bp))
        } else {
            (job.coinbase(&st.en1, &en2), None)
        };
        let root = root_from_branch(&coinbase, &job.branch);
        let hdr = header(job.version, &job.prev, &root, ntime, job.bits, &nonce);
        if !st.seen.insert(job.prev, hdr) {
            // A miner resending the same share is broken: counts as bad.
            bad_share(sess, &mut st);
            return err(rid, 22, "duplicate share");
        }
        (hdr, coinbase, job, solo, solo_fee)
    };
    // The prime tests run outside the session lock.
    let hash = pow_hash(&hdr);
    let kmin = job.kmin();
    let checked = stella::candidate(&hash, job.bits, &nonce, sh.nbits_min).map(|c| (stella::share_k(&c.n, &job.patterns), c));
    let (k, cand) = match checked {
        Ok((k, c)) if k >= kmin => (k, c),
        other => {
            sh.counters.rejected.fetch_add(1, Ordering::Relaxed);
            bad_share(sess, &mut sess.st.lock().unwrap());
            let why = match other {
                Err(Bad::Version) => "nOffset is not PoW version 1".to_string(),
                Err(Bad::Bits) => "nBits below the minimum".to_string(),
                Err(Bad::Primorial) => "primorial too large".to_string(),
                Err(Bad::Offset) => stella::OFFSET_TOO_LARGE.to_string(),
                Ok((k, _)) => format!("{k}-share, {kmin}-shares or better expected"),
            };
            return err(rid, 23, &why);
        }
    };
    sess.st.lock().unwrap().bad_in_a_row = 0;
    let block = k as usize >= job.patterns.iter().map(|p| p.len()).min().unwrap_or(usize::MAX) && stella::is_block(&cand.n, &job.patterns);
    let raw = block.then(|| job.block(&hdr, &coinbase));
    credit(sh, &login, solo, solo_fee, &job, &hdr, k, raw);
    liveips::seen(&valid_login(sh, &login).unwrap_or_default().0, &sess.peer);
    ok(rid, json!(true))
}

/// One more genuinely invalid share in a row (failed prime check, malformed, duplicate); over MAX_BAD_IN_A_ROW the
/// session is closed.
fn bad_share(sess: &Session, st: &mut SessState) {
    st.bad_in_a_row += 1;
    if st.bad_in_a_row > MAX_BAD_IN_A_ROW {
        sess.end(Close::Kicked(format!("{} bad shares in a row", st.bad_in_a_row)));
    }
}

#[derive(Debug, PartialEq)]
enum SubmitVerdict {
    Ok,
    /// Above the allowance: answer with an error, keep the session.
    Refuse,
    /// A sustained flood: close the session.
    Flood,
}

/// Token bucket for submits (SUBMIT_RATE, SUBMIT_BURST) plus a flood counter over FLOOD_WINDOW.
struct SubmitLimiter {
    tokens: f64,
    last: Instant,
    flood_start: Instant,
    flood_count: usize,
}

impl SubmitLimiter {
    fn new(now: Instant) -> Self {
        SubmitLimiter { tokens: SUBMIT_BURST, last: now, flood_start: now, flood_count: 0 }
    }

    fn check(&mut self, now: Instant) -> SubmitVerdict {
        if now.duration_since(self.flood_start) >= FLOOD_WINDOW {
            (self.flood_start, self.flood_count) = (now, 0);
        }
        self.flood_count += 1;
        if self.flood_count > FLOOD_SUBMITS {
            return SubmitVerdict::Flood;
        }
        self.tokens = (self.tokens + now.duration_since(self.last).as_secs_f64() * SUBMIT_RATE).min(SUBMIT_BURST);
        self.last = now;
        if self.tokens < 1.0 {
            return SubmitVerdict::Refuse;
        }
        self.tokens -= 1.0;
        SubmitVerdict::Ok
    }
}

/// Counts an accepted share (shares.jsonl, hash rate, effort) and, for a block, sends `raw` to the node and
/// records the found/result events.
/// `solo_fee`: Some(fee in basis points) when the coinbase paid the finder's own address (solo since 22 Dec 2026).
#[allow(clippy::too_many_arguments)]
fn credit(sh: &Arc<Shared>, login: &str, solo: bool, solo_fee: Option<u32>, job: &Template, hdr: &[u8; 112], k: u32, raw: Option<Vec<u8>>) {
    let block = raw.is_some();
    let block_work = sh.block_work(job);
    let (addr, worker) = valid_login(sh, login).unwrap_or_default();
    let work = sh.share_work(&addr, job, k);
    sh.counters.accepted.fetch_add(1, Ordering::Relaxed);
    *sh.k_counts.lock().unwrap().entry(k).or_default() += 1;
    let mode = if solo { "solo" } else { "pplns" };
    sh.record(0, json!({"ts": now(), "addr": addr, "worker": worker, "work": work, "height": job.height,
                        "block": block, "mode": mode, "k": k}));
    sh.recent.lock().unwrap().push_back((Instant::now(), addr.clone(), worker.clone(), work, solo));
    agents::seen(&addr, &worker);
    if k > job.kmin() {
        sh.log(&format!("{k}-share from {login} at height {}", job.height));
    }
    let effort = {
        let mut rw = sh.round_work.lock().unwrap();
        *rw += work;
        let e = *rw / block_work;
        if block {
            *rw = 0.0;
        }
        e
    };
    let Some(raw) = raw else { return };
    let mut id = block_id(hdr);
    id.reverse();
    let id = hex(&id);
    sh.counters.blocks_submitted.fetch_add(1, Ordering::Relaxed);
    sh.log(&format!("BLOCK found by {login} at height {} id {id}", job.height));
    let mut prev = job.prev;
    prev.reverse();
    let mut pow = pow_hash(hdr);
    pow.reverse();
    let mut found = json!({"ts": now(), "event": "found", "height": job.height, "id": id, "parent": hex(&prev),
                        "finder": login, "sent": true, "block_work": block_work, "mode": mode,
                        "effort": effort, "hash": hex(&pow),
                        "fee_bp": solo_fee.unwrap_or_else(|| if solo { sh.solo_fee_bp.load(Ordering::Relaxed) } else { sh.fee_bp.load(Ordering::Relaxed) })});
    if solo_fee.is_some() {
        // The coinbase pays the finder: the block is the payment (payout.py checks the chain and credits nothing).
        found["paid_by_chain"] = json!(true);
        found["pays"] = json!(addr);
    }
    sh.record(1, found);
    let (accepted, reason) = match sh.rpc.call("submitblock", json!([hex(&raw)])) {
        Ok(Value::Null) => (true, "accepted".to_string()),
        // Valid but not on the best chain (another block at this height came first), or already known.
        Ok(Value::String(r)) if r == "inconclusive" || r == "duplicate" => (true, r),
        Ok(Value::String(r)) => (false, r),
        Ok(other) => (false, other.to_string()),
        Err(e) => (false, e),
    };
    let tip = accepted && sh.rpc.call("getbestblockhash", json!([])).ok().and_then(|v| v.as_str().map(|s| s == id)).unwrap_or(false);
    if accepted {
        sh.counters.blocks_accepted.fetch_add(1, Ordering::Relaxed);
    }
    if tip {
        *sh.solved_parent.lock().unwrap() = Some(job.prev);
    }
    sh.log(&format!(
        "node {} block {id} at height {} ({reason}{})",
        if accepted { "ACCEPTED" } else { "refused" },
        job.height,
        if accepted && !tip { ", not the tip" } else { "" }
    ));
    sh.record(1, json!({"ts": now(), "event": "result", "height": job.height, "id": id, "finder": login,
                       "accepted": accepted, "tip": tip, "code": if accepted { 0 } else { 1 }, "reason": reason}));
    sh.refresh_now.store(true, Ordering::Relaxed);
}

// ------------------------------------------------------------------------------------- stats

/// Reads the fees from <data>/pool-config.json: {"fee_percent": 0.0, "solo_fee_percent": 0.0}.
/// A missing file is created with 0 % for both. A broken file or out-of-range value keeps the
/// current fees and is logged, so a typo never changes the fee by accident.
fn load_fees(sh: &Shared) {
    let path = sh.cfg.data.join("pool-config.json");
    if !path.exists() {
        let _ = std::fs::write(&path, "{\n  \"fee_percent\": 0.0,\n  \"solo_fee_percent\": 0.0\n}\n");
    }
    let parsed = std::fs::read_to_string(&path).ok().and_then(|t| serde_json::from_str::<Value>(&t).ok());
    let Some(cfg) = parsed else {
        sh.log("pool-config.json does not parse; fees unchanged");
        return;
    };
    for (key, slot) in [("fee_percent", &sh.fee_bp), ("solo_fee_percent", &sh.solo_fee_bp)] {
        let Some(pct) = cfg.get(key).and_then(|v| v.as_f64()) else { continue };
        if !(0.0..=10.0).contains(&pct) {
            sh.log(&format!("pool-config.json: {key} {pct} outside 0..10 %; unchanged"));
            continue;
        }
        let bp = (pct * 100.0).round() as u32;
        let old = slot.swap(bp, Ordering::Relaxed);
        if old != bp {
            sh.log(&format!("{key} is now {:.2} % (was {:.2} %)", bp as f64 / 100.0, old as f64 / 100.0));
        }
    }
}

/// Recent work per address: total, per worker, any solo share, and the solo part on its own (one address can
/// mine both ports, so its solo and PPLNS hashrate are counted apart, as in peer-pool).
type MinerWork = std::collections::HashMap<String, (f64, std::collections::HashMap<String, f64>, bool, f64)>;

fn add_share(by_addr: &mut MinerWork, addr: &str, worker: &str, work: f64, solo: bool) {
    let e = by_addr.entry(addr.to_string()).or_default();
    e.0 += work;
    *e.1.entry(worker.to_string()).or_default() += work;
    e.2 |= solo;
    if solo {
        e.3 += work;
    }
}

/// stats.json "miners": "solo_hashrate" is the part of "hashrate" from solo shares.
fn miners_json(by_addr: &MinerWork, secs: f64) -> Vec<Value> {
    by_addr
        .iter()
        .map(|(a, (w, ws, solo, solo_w))| {
            json!({"addr": a, "hashrate": w / secs, "solo": solo, "solo_hashrate": solo_w / secs,
                   "workers": ws.iter().map(|(n, x)| json!({"name": n, "hashrate": x / secs})).collect::<Vec<_>>()})
        })
        .collect()
}

fn stats_loop(sh: Arc<Shared>) {
    loop {
        thread::sleep(Duration::from_secs(10));
        load_fees(&sh);
        sh.mix.lock().unwrap().prune(now());
        let dropped = sh.refusals.lock().unwrap().flush(Instant::now());
        for (ip, n) in dropped {
            sh.log(&refusal::suppressed_line(&ip, n));
        }
        let mut by_addr = MinerWork::new();
        let total = {
            let mut recent = sh.recent.lock().unwrap();
            while recent.front().is_some_and(|r| r.0.elapsed() > HASHRATE_WINDOW) {
                recent.pop_front();
            }
            let mut total = 0.0;
            for (_, a, w, work, solo) in recent.iter() {
                total += work;
                add_share(&mut by_addr, a, w, *work, *solo);
            }
            total
        };
        // Until the window has filled, divide by the time the pool has run, not the whole window.
        let secs = HASHRATE_WINDOW.as_secs_f64().min((now() - sh.started).max(10) as f64);
        let t = sh.current();
        let miners = miners_json(&by_addr, secs);
        let peers = sh.peers.load(Ordering::Relaxed);
        let node_up = sh.node_up.load(Ordering::Relaxed);
        let block_work = t.as_ref().map(|t| sh.block_work(t));
        let mut k_counts: Vec<(u32, u64)> = sh.k_counts.lock().unwrap().iter().map(|(k, c)| (*k, *c)).collect();
        k_counts.sort();
        let st = json!({
            "updated": now(), "started": sh.started, "name": sh.cfg.name, "network": sh.cfg.network,
            "node_online": node_up, "peer_online": node_up && peers > 0, "peers": peers,
            "sessions": sh.sessions.lock().unwrap().len(),
            "hashrate": total / secs, "unit": "shares/s",
            "fee_percent": sh.fee_bp.load(Ordering::Relaxed) as f64 / 100.0,
            "solo_fee_percent": sh.solo_fee_bp.load(Ordering::Relaxed) as f64 / 100.0,
            "height": t.as_ref().map(|t| t.height), "bits": t.as_ref().map(|t| format!("{:08x}", t.bits)),
            "difficulty": t.as_ref().map(|t| t.bits as f64 / 256.0),
            "patterns": t.as_ref().map(|t| t.patterns.clone()),
            "share_k": t.as_ref().map(|t| t.kmin()),
            "prime_prob": t.as_ref().map(|t| sh.prime_prob(t)),
            "k_counts": k_counts.iter().map(|(k, c)| (k.to_string(), json!(c))).collect::<serde_json::Map<_, _>>(),
            "network_work_per_block": block_work,
            "round_effort": block_work.map(|w| *sh.round_work.lock().unwrap() / w),
            "accepted": sh.counters.accepted.load(Ordering::Relaxed),
            "rejected": sh.counters.rejected.load(Ordering::Relaxed),
            "stale": sh.counters.stale.load(Ordering::Relaxed),
            "blocks_submitted": sh.counters.blocks_submitted.load(Ordering::Relaxed),
            "blocks_accepted": sh.counters.blocks_accepted.load(Ordering::Relaxed),
            "miners": miners,
            "job_age_s": t.as_ref().map(|t| t.created.elapsed().as_secs()),
        });
        let tmp = sh.cfg.data.join("stats.json.tmp");
        if std::fs::write(&tmp, serde_json::to_vec_pretty(&st).unwrap()).is_ok() {
            let _ = std::fs::rename(&tmp, sh.cfg.data.join("stats.json"));
        }
    }
}

/// The round's work so far, rebuilt from the share log so a restart does not reset the round effort: the work of
/// every share after the last block share (the same rule the live count uses).
fn round_work_from_log(path: &std::path::Path) -> f64 {
    let Ok(f) = File::open(path) else { return 0.0 };
    let mut work = 0.0;
    for line in BufReader::new(f).lines().map_while(Result::ok) {
        let Ok(v) = serde_json::from_str::<Value>(&line) else { continue };
        work += v.get("work").and_then(Value::as_f64).unwrap_or(0.0);
        if v.get("block").and_then(Value::as_bool) == Some(true) {
            work = 0.0;
        }
    }
    work
}

fn main() {
    let cfg = config();
    assert!(!cfg.cookie.as_os_str().is_empty(), "--cookie <riecoind datadir>/.cookie is required");
    std::fs::create_dir_all(&cfg.data).expect("create the data directory");
    let open = |n: &str| OpenOptions::new().create(true).append(true).open(cfg.data.join(n)).expect("open log file");
    let files = (open("shares.jsonl"), open("blocks.jsonl"), open("pool.log"), open("rejects.jsonl"));
    let rpc = Rpc { addr: cfg.rpc.clone(), cookie: cfg.cookie.clone(), timeout: Duration::from_secs(30) };
    // The pool address must be valid on the node's network; its script goes into every coinbase.
    let pool_script = loop {
        match rpc.call("validateaddress", json!([cfg.address])) {
            Ok(v) if v.get("isvalid").and_then(|x| x.as_bool()) == Some(true) => {
                break unhex(v.get("scriptPubKey").and_then(|x| x.as_str()).unwrap_or("")).expect("scriptPubKey");
            }
            Ok(_) => panic!("--address {} is not a valid address on the node's network", cfg.address),
            Err(e) => {
                eprintln!("waiting for the node to check the pool address: {e}");
                thread::sleep(Duration::from_secs(10));
            }
        }
    };
    let nbits_min = match cfg.network.as_str() {
        "mainnet" => 600 * 256,
        "testnet" => 512 * 256,
        _ => 288 * 256,
    };
    let seed = u32::from_le_bytes(riecoin_pool::chain::sha256d(&now().to_le_bytes())[..4].try_into().unwrap()) ^ std::process::id();
    let sh = Arc::new(Shared {
        rpc,
        pool_script,
        nbits_min,
        jobs: Mutex::new(VecDeque::new()),
        sessions: Mutex::new(Vec::new()),
        recent: Mutex::new(VecDeque::new()),
        k_counts: Mutex::new(HashMap::new()),
        mix: Mutex::new(if cfg.share_weighting {
            ShareMix::from_log(&cfg.data.join("shares.jsonl"), now(), weight::Rule::default().window)
        } else {
            ShareMix::new(weight::Rule::default().window)
        }),
        addr_ok: Mutex::new(HashMap::new()),
        scripts: Mutex::new(HashMap::new()),
        next_session: AtomicU64::new(1),
        next_job: AtomicU64::new(1),
        next_en1: AtomicU32::new(seed),
        node_up: AtomicBool::new(false),
        peers: AtomicUsize::new(0),
        refresh_now: AtomicBool::new(false),
        solved_parent: Mutex::new(None),
        fee_bp: AtomicU32::new(0),
        solo_fee_bp: AtomicU32::new(0),
        round_work: Mutex::new(round_work_from_log(&cfg.data.join("shares.jsonl"))),
        counters: Counters::default(),
        files: Mutex::new(files),
        started: now(),
        refusals: Mutex::new(RateLimit::default()),
        cfg,
    });
    load_fees(&sh);
    sh.log(&format!(
        "{} {} starting: network {}, node RPC {}, coinbase pays {}",
        sh.cfg.name,
        env!("CARGO_PKG_VERSION"),
        sh.cfg.network,
        sh.cfg.rpc,
        sh.cfg.address
    ));
    {
        let s = sh.clone();
        thread::spawn(move || node_loop(s));
    }
    {
        let s = sh.clone();
        thread::spawn(move || stats_loop(s));
    }
    agents::start(sh.cfg.data.clone());
    liveips::start(sh.cfg.data.clone());
    let accept = |addr: String, solo: bool, sh: Arc<Shared>| {
        let listener = TcpListener::bind(&addr).unwrap_or_else(|e| panic!("listen {addr}: {e}"));
        sh.log(&format!("stratum listening on {addr} ({})", if solo { "solo" } else { "PPLNS" }));
        for conn in listener.incoming() {
            match conn {
                Ok(s) => {
                    let sh2 = sh.clone();
                    let ip = s.peer_addr().map(|a| a.ip()).unwrap_or(std::net::IpAddr::from([0, 0, 0, 0]));
                    match limits::conns().admit(ip) {
                        Ok(slot) => {
                            thread::spawn(move || {
                                let _slot = slot;
                                serve_miner(sh2, s, solo)
                            });
                        }
                        Err(why) => {
                            if limits::conns().log_due() {
                                sh2.log(&format!("connection from {ip} refused: {why}"));
                            }
                        }
                    }
                }
                Err(e) => sh.log(&format!("accept failed: {e}")),
            }
        }
    };
    if sh.cfg.listen_solo != "off" {
        let (addr, sh2) = (sh.cfg.listen_solo.clone(), sh.clone());
        thread::spawn(move || accept(addr, true, sh2));
    }
    accept(sh.cfg.listen.clone(), false, sh.clone());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_work_restarts_after_the_last_block() {
        let path = std::env::temp_dir().join(format!("riecoin-round-work-{}.jsonl", std::process::id()));
        std::fs::write(
            &path,
            concat!(
                "{\"work\":1.0,\"block\":false,\"k\":5}\n",
                "{\"work\":1.0,\"block\":true,\"k\":7}\n",
                "{\"work\":1.0,\"block\":false,\"k\":5}\n",
                "not json\n",
                "{\"work\":1.0,\"block\":false,\"k\":6}\n",
            ),
        )
        .unwrap();
        let work = round_work_from_log(&path);
        let _ = std::fs::remove_file(&path);
        assert_eq!(work, 2.0);
        assert_eq!(round_work_from_log(&path), 0.0);
    }
}

#[cfg(test)]
mod solo_split_tests {
    use super::*;

    fn miner<'a>(m: &'a [Value], addr: &str) -> &'a Value {
        m.iter().find(|x| x["addr"] == addr).unwrap()
    }

    #[test]
    fn one_address_on_both_ports_is_split() {
        let mut by = MinerWork::new();
        add_share(&mut by, "A", "rig1", 300.0, false);
        add_share(&mut by, "A", "rig2", 100.0, true);
        add_share(&mut by, "A", "rig2", 200.0, true);
        add_share(&mut by, "B", "x", 50.0, false);
        add_share(&mut by, "C", "y", 60.0, true);
        let m = miners_json(&by, 10.0);
        assert_eq!(m.len(), 3);
        let a = miner(&m, "A");
        assert_eq!(a["hashrate"], json!(60.0));
        assert_eq!(a["solo_hashrate"], json!(30.0));
        assert_eq!(a["solo"], json!(true));
        let rigs: Vec<(String, f64)> = a["workers"].as_array().unwrap().iter()
            .map(|w| (w["name"].as_str().unwrap().to_string(), w["hashrate"].as_f64().unwrap())).collect();
        assert!(rigs.contains(&("rig1".into(), 30.0)) && rigs.contains(&("rig2".into(), 30.0)));
        let b = miner(&m, "B");
        assert_eq!((b["solo"].clone(), b["solo_hashrate"].clone()), (json!(false), json!(0.0)));
        let c = miner(&m, "C");
        assert_eq!((c["solo"].clone(), c["hashrate"].clone(), c["solo_hashrate"].clone()), (json!(true), json!(6.0), json!(6.0)));
    }

    /// Offline check: SPLIT_SHARES=<shares.jsonl> SPLIT_OUT=<file> cargo test --release replay_share_log -- --ignored
    /// replays the last hashrate window of a share log through the stats code and writes the stats.json fields.
    #[test]
    #[ignore]
    fn replay_share_log() {
        let text = std::fs::read_to_string(std::env::var("SPLIT_SHARES").unwrap()).unwrap();
        let shares: Vec<Value> = text.lines().filter_map(|l| serde_json::from_str(l).ok()).collect();
        let last = shares.iter().filter_map(|s| s["ts"].as_f64()).fold(0.0, f64::max);
        let win = HASHRATE_WINDOW.as_secs_f64();
        let (mut by, mut total) = (MinerWork::new(), 0.0);
        for s in shares.iter().filter(|s| s["ts"].as_f64().is_some_and(|t| t > last - win)) {
            let work = s["work"].as_f64().unwrap_or(0.0);
            total += work;
            add_share(&mut by, s["addr"].as_str().unwrap_or(""), s["worker"].as_str().unwrap_or(""), work, s["mode"] == "solo");
        }
        let st = json!({"window_s": win, "last_ts": last, "hashrate": total / win, "miners": miners_json(&by, win)});
        std::fs::write(std::env::var("SPLIT_OUT").unwrap(), serde_json::to_vec_pretty(&st).unwrap()).unwrap();
    }
}

#[cfg(test)]
mod nowork_tests {
    use super::*;

    /// A pool without work yet (node unreachable here), its files in a temporary folder.
    pub(super) fn shared_without_work() -> Arc<Shared> {
        shared_without_work_on("regtest")
    }

    /// The same on a given network.
    pub(super) fn shared_without_work_on(network: &str) -> Arc<Shared> {
        let data = std::env::temp_dir().join(format!("riecoin-pool-nowork-{}-{network}", std::process::id()));
        std::fs::create_dir_all(&data).unwrap();
        let open = |n: &str| OpenOptions::new().create(true).append(true).open(data.join(n)).unwrap();
        let files = (open("shares.jsonl"), open("blocks.jsonl"), open("pool.log"), open("rejects.jsonl"));
        let cfg = Config {
            network: network.into(),
            listen: "127.0.0.1:0".into(),
            listen_solo: "127.0.0.1:0".into(),
            rpc: "127.0.0.1:9".into(),
            cookie: PathBuf::new(),
            address: String::new(),
            data,
            name: "test".into(),
            tag: "/test/".into(),
            max_tip_age: 0,
            min_peers: 0,
            prime_prob: 0.05,
            share_weighting: false,
        };
        Arc::new(Shared {
            rpc: Rpc { addr: cfg.rpc.clone(), cookie: cfg.cookie.clone(), timeout: Duration::from_secs(1) },
            pool_script: Vec::new(),
            nbits_min: 288 * 256,
            jobs: Mutex::new(VecDeque::new()),
            sessions: Mutex::new(Vec::new()),
            recent: Mutex::new(VecDeque::new()),
            k_counts: Mutex::new(HashMap::new()),
            mix: Mutex::new(ShareMix::new(weight::Rule::default().window)),
            addr_ok: Mutex::new(HashMap::new()),
            scripts: Mutex::new(HashMap::new()),
            next_session: AtomicU64::new(1),
            next_job: AtomicU64::new(1),
            next_en1: AtomicU32::new(1),
            node_up: AtomicBool::new(false),
            peers: AtomicUsize::new(0),
            refresh_now: AtomicBool::new(false),
            solved_parent: Mutex::new(None),
            fee_bp: AtomicU32::new(0),
            solo_fee_bp: AtomicU32::new(0),
            round_work: Mutex::new(0.0),
            counters: Counters::default(),
            files: Mutex::new(files),
            started: now(),
            refusals: Mutex::new(RateLimit::default()),
            cfg,
        })
    }

    /// 29 Nov (PeerCash): a miner refused while the pool had no work was left on an open connection and sat on it for
    /// minutes. Now the error arrives and the pool closes the connection, so the miner reconnects.
    #[test]
    fn subscribe_without_work_is_refused_and_closed() {
        let sh = shared_without_work();
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut c = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (s, _) = l.accept().unwrap();
        let t = {
            let sh = sh.clone();
            thread::spawn(move || serve_miner(sh, s, false))
        };
        c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        c.write_all(b"{\"id\":1,\"method\":\"mining.subscribe\",\"params\":[\"rieMiner/0.94\"]}\n").unwrap();
        let mut r = BufReader::new(c);
        let mut line = String::new();
        r.read_line(&mut line).unwrap();
        let v: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["id"], 1);
        assert_eq!(v["error"], json!([20, "pool has no work from its node yet", null]));
        line.clear();
        assert_eq!(r.read_line(&mut line).expect("the pool must close the connection, not leave it open"), 0, "{line}");
        t.join().unwrap();
        assert!(sh.sessions.lock().unwrap().is_empty());
    }
}

#[cfg(test)]
mod kicks_tests {
    use super::*;

    /// A burst of found shares in one second (rieMiner on a fast rig) must not end the session.
    #[test]
    fn burst_of_50_in_a_second_keeps_the_session() {
        let t0 = Instant::now();
        let mut l = SubmitLimiter::new(t0);
        for i in 0..50 {
            assert_eq!(l.check(t0 + Duration::from_millis(i * 20)), SubmitVerdict::Ok, "submit {i}");
        }
        // Bursts every few seconds all day stay within the allowance.
        let mut t = t0;
        for _ in 0..1000 {
            t += Duration::from_secs(5);
            for i in 0..50 {
                assert_eq!(l.check(t + Duration::from_millis(i * 10)), SubmitVerdict::Ok);
            }
        }
    }

    #[test]
    fn above_the_allowance_is_refused_not_closed() {
        let t0 = Instant::now();
        let mut l = SubmitLimiter::new(t0);
        let v: Vec<SubmitVerdict> = (0..300).map(|_| l.check(t0)).collect();
        assert_eq!(v.iter().filter(|x| **x == SubmitVerdict::Ok).count(), SUBMIT_BURST as usize);
        assert!(v[100..].iter().all(|x| *x == SubmitVerdict::Refuse));
        // A second later the bucket has refilled 25.
        let ok = (0..50).filter(|_| l.check(t0 + Duration::from_secs(1)) == SubmitVerdict::Ok).count();
        assert_eq!(ok, SUBMIT_RATE as usize);
    }

    #[test]
    fn sustained_flood_closes_the_session() {
        let t0 = Instant::now();
        let mut l = SubmitLimiter::new(t0);
        // 400 submits a second (16 times the allowance) for 10 s.
        let mut flood_at = None;
        for i in 0..4000u64 {
            if l.check(t0 + Duration::from_micros(i * 2500)) == SubmitVerdict::Flood {
                flood_at = Some(i);
                break;
            }
        }
        assert_eq!(flood_at, Some(FLOOD_SUBMITS as u64));
    }

    #[test]
    fn idle_timeout_is_an_hour() {
        assert!(IDLE_S >= 3600);
    }

    pub(super) fn template(id: &str, prev: u8) -> Template {
        Template {
            id: id.into(),
            height: 100,
            prev: [prev; 32],
            version: 0x2000_0000,
            bits: 600 * 256,
            curtime: now(),
            mintime: now() - 600,
            patterns: vec![vec![0, 2, 4, 2, 4, 6, 2]],
            coinb1: vec![1, 2, 3],
            coinb2: vec![4, 5, 6],
            value: 5_000_000_000,
            commitment: None,
            branch: Vec::new(),
            txs: Vec::new(),
            created: Instant::now(),
        }
    }

    /// A logged-in session on a pool whose jobs are "old" (parent 1, the previous block) and "cur" (parent 2).
    fn session(sh: &Arc<Shared>) -> (Arc<Session>, TcpStream) {
        {
            let mut jobs = sh.jobs.lock().unwrap();
            jobs.push_back(Arc::new(template("old", 1)));
            jobs.push_back(Arc::new(template("cur", 2)));
        }
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let c = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (s, _) = l.accept().unwrap();
        let mut logins = HashSet::new();
        logins.insert("L".to_string());
        let sess = Arc::new(Session {
            id: 1,
            peer: "127.0.0.1:1".into(),
            solo_port: false,
            out: Mutex::new(s),
            alive: AtomicBool::new(true),
            close: Mutex::new(None),
            st: Mutex::new(SessState {
                subscribed: true,
                en1: [0; 4],
                logins,
                payee: Some(Payee::Pool),
                solo_jobs: VecDeque::new(),
                limiter: SubmitLimiter::new(Instant::now()),
                bad_in_a_row: 0,
                seen: dedupe::Seen::new(),
                agent: String::new(),
            }),
        });
        (sess, c)
    }

    /// Submit on `job` with nOffset low byte `low` (2 = PoW version 1; 3 fails the check) and extraNonce2 `en2`.
    fn send(sh: &Arc<Shared>, sess: &Session, job: &str, low: u8, en2: u32) -> Value {
        let p = vec![json!("L"), json!(job), json!(format!("{en2:08x}")), json!(format!("{:016x}", now())),
                     json!(format!("{}{low:02x}", "0".repeat(62)))];
        // A fresh allowance each time: this test is about the bad-share count, not the rate limit.
        sess.st.lock().unwrap().limiter = SubmitLimiter::new(Instant::now());
        submit(sh, sess, &json!(1), &p)
    }

    fn bad(sess: &Session) -> u32 {
        sess.st.lock().unwrap().bad_in_a_row
    }

    /// Stale / unknown-job shares (right after a new block) neither count toward the bad-shares kick nor reset it;
    /// failed shares, malformed submits and duplicates count.
    #[test]
    fn stale_shares_do_not_count_invalid_ones_do() {
        let sh = super::nowork_tests::shared_without_work();
        let (sess, _c) = session(&sh);
        let mut n = 0;
        let mut next = || {
            n += 1;
            n
        };
        for _ in 0..20 {
            assert_eq!(send(&sh, &sess, "cur", 3, next())["error"][0], 23);
        }
        assert_eq!(bad(&sess), 20);
        // 200 stale and unknown-job shares: no change, no kick.
        for _ in 0..100 {
            assert_eq!(send(&sh, &sess, "old", 2, next())["error"][1], "stale job: the chain has a new block");
            assert_eq!(send(&sh, &sess, "gone", 2, next())["error"][1], "job not found");
        }
        assert_eq!(bad(&sess), 20);
        assert!(sess.alive.load(Ordering::Relaxed));
        // A duplicate and a malformed submit count.
        let d = next();
        send(&sh, &sess, "cur", 3, d);
        assert_eq!(send(&sh, &sess, "cur", 3, d)["error"][1], "duplicate share");
        assert_eq!(bad(&sess), 22);
        let r = submit(&sh, &sess, &json!(1), &[json!("L"), json!("cur"), json!("zz")]);
        assert_eq!(r["error"][0], 20);
        assert_eq!(bad(&sess), 23);
        // Up to 30 the session stays; the 31st invalid share closes it.
        for _ in 0..7 {
            send(&sh, &sess, "cur", 3, next());
        }
        assert_eq!(bad(&sess), 30);
        assert!(sess.alive.load(Ordering::Relaxed));
        send(&sh, &sess, "cur", 3, next());
        assert!(!sess.alive.load(Ordering::Relaxed));
        assert_eq!(sess.close.lock().unwrap().clone(), Some(Close::Kicked("31 bad shares in a row".into())));
    }
}

#[cfg(test)]
mod refusals_tests {
    use super::*;

    const GOOD: &str = "ric1qs62hgrclp8k8jqter4jly63xr4y378cc69pl26";
    /// Refused on 1 Dec: the node said "Invalid checksum".
    const TYPO: &str = "ric1qqpzryqpzryqpzryqpzryqpzryqpzryqpzryqpz";
    const PEER: &str = "0x1a2b1a2b1a2b1a2b1a2b1a2b1a2b1a2b1a2b1a2b";

    #[test]
    fn node_answers_map_to_what_to_fix() {
        let bad_sum = json!({"isvalid": false, "error_locations": [], "error": "Invalid checksum"});
        let other = json!({"isvalid": false, "error_locations": [], "error": "Invalid or unsupported Segwit (Bech32) encoding or Script."});
        assert_eq!(node_found(&bad_sum, TYPO), Found::Typo);
        assert_eq!(node_found(&bad_sum, "neb1qqqq"), Found::Nothing);
        assert_eq!(node_found(&other, PEER), Found::Nothing);
    }

    #[test]
    fn refusal_texts() {
        let l = |login: &str, why: BadLogin| login_refusal("mainnet", login, &why);
        assert_eq!(
            l(&format!("{TYPO}.testbox"), BadLogin::Address(Found::Typo)),
            "Your login looks like a Riecoin address but is not valid (a typo, bad checksum or missing characters). Copy the address again from your wallet (starts with ric1)."
        );
        assert_eq!(
            l(&format!("{PEER}.rig1"), BadLogin::Address(Found::Nothing)),
            "Your login is a PeerCash address, but this is the Riecoin pool. Mine PeerCash on peer.koboldpool.com port 3500 (solo 3510), or log in here with a Riecoin address (starts with ric1)."
        );
        assert_eq!(
            l("tric1qs62hgrclp8k8jqter4jly63xr4y378cc69pl26", BadLogin::Address(Found::Nothing)),
            "Your login is a Riecoin testnet address, but this pool is on mainnet. Use your mainnet Riecoin address (starts with ric1)."
        );
        assert_eq!(
            l("YOUR_ADDRESS", BadLogin::Address(Found::Nothing)),
            "Your login \"YOUR_ADDRESS\" is a placeholder, not an address. Put your own Riecoin address there (starts with ric1), e.g. ric1q...x7k2.rig1"
        );
        assert!(l("esTestTestTestTestTestTestTestTestTestTestTestTestTe@epicbox.stackwallet.com.rig", BadLogin::Address(Found::Nothing))
            .starts_with("Your login is an Epic Cash address, but this is the Riecoin pool. Mine Epic Cash on epic.koboldpool.com port 3560"));
        // Other reasons, and other networks, keep the old text.
        let old = "login is not a valid Riecoin mainnet address (with an optional .worker)";
        assert_eq!(l(&format!("{GOOD}.bad worker!"), BadLogin::Worker), old);
        assert_eq!(l(GOOD, BadLogin::NodeDown), old);
        assert_eq!(login_refusal("regtest", PEER, &BadLogin::Address(Found::Nothing)),
                   "login is not a valid Riecoin regtest address (with an optional .worker)");
    }

    #[test]
    fn check_login_reasons() {
        let sh = super::nowork_tests::shared_without_work_on("mainnet");
        sh.addr_ok.lock().unwrap().insert(GOOD.into(), Ok(()));
        sh.addr_ok.lock().unwrap().insert(TYPO.into(), Err(Found::Typo));
        assert_eq!(check_login(&sh, &format!("{GOOD}.rig1")), Ok((GOOD.to_string(), "rig1".to_string())));
        assert_eq!(check_login(&sh, GOOD), Ok((GOOD.to_string(), "default".to_string())));
        assert_eq!(check_login(&sh, TYPO), Err(BadLogin::Address(Found::Typo)));
        assert_eq!(check_login(&sh, &format!("{GOOD}.bad worker")), Err(BadLogin::Worker));
        assert_eq!(check_login(&sh, "esTest@epicbox.stackwallet.com.rig000000"), Err(BadLogin::Address(Found::Nothing)));
        assert_eq!(check_login(&sh, "YOUR_ADDRESS.rig1"), Err(BadLogin::Address(Found::Nothing)));
        assert_eq!(check_login(&sh, ""), Err(BadLogin::Address(Found::Nothing)));
        // Not cached and the node is unreachable here.
        assert_eq!(check_login(&sh, PEER), Err(BadLogin::NodeDown));
    }

    /// Over a real session: a wrong-coin login gets client.show_message and then the error (code 24), the session
    /// stays; a valid login afterwards is authorized and gets its job, as before.
    #[test]
    fn wrong_coin_then_valid_login_over_a_session() {
        let sh = super::nowork_tests::shared_without_work_on("mainnet");
        sh.jobs.lock().unwrap().push_back(Arc::new(super::kicks_tests::template("cur", 2)));
        sh.addr_ok.lock().unwrap().insert(GOOD.into(), Ok(()));
        sh.addr_ok.lock().unwrap().insert(PEER.into(), Err(Found::Nothing));
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut c = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (s, _) = l.accept().unwrap();
        let t = {
            let sh = sh.clone();
            thread::spawn(move || serve_miner(sh, s, false))
        };
        c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut r = BufReader::new(c.try_clone().unwrap());
        let mut read = || {
            let mut line = String::new();
            r.read_line(&mut line).unwrap();
            serde_json::from_str::<Value>(&line).unwrap()
        };
        c.write_all(b"{\"id\":1,\"method\":\"mining.subscribe\",\"params\":[\"rieMiner/0.94\"]}
").unwrap();
        assert!(read()["error"].is_null());
        c.write_all(format!("{{\"id\":2,\"method\":\"mining.authorize\",\"params\":[\"{PEER}.rig1\",\"x\"]}}
").as_bytes()).unwrap();
        let want = login_refusal("mainnet", &format!("{PEER}.rig1"), &BadLogin::Address(Found::Nothing));
        let note = read();
        assert_eq!(note, json!({"id": null, "method": "client.show_message", "params": [want]}));
        let reply = read();
        assert_eq!(reply["id"], 2);
        assert_eq!(reply["error"], json!([24, want, null]));
        c.write_all(format!("{{\"id\":3,\"method\":\"mining.authorize\",\"params\":[\"{GOOD}.rig1\",\"x\"]}}
").as_bytes()).unwrap();
        let ok = read();
        assert_eq!(ok, json!({"id": 3, "result": true, "error": null}));
        assert_eq!(read()["method"], "mining.notify");
        drop(r);
        c.shutdown(std::net::Shutdown::Both).unwrap();
        t.join().unwrap();
        let log = std::fs::read_to_string(sh.cfg.data.join("pool.log")).unwrap();
        assert!(log.contains(&format!("refused mining.authorize: error 24 \"Your login is a PeerCash address, but this is the Riecoin pool.")), "{log}");
        assert!(log.contains(&format!("authorized {GOOD}.rig1")), "{log}");
    }
}

#[cfg(test)]
mod methods_tests {
    use super::*;

    /// 16 Dec 2026: stratum extensions get answers that keep the miner connected and are not logged as refusals
    /// (suprminer's HashGate probe gets Suprnova's own reply); other protocols' methods stay "unknown method".
    #[test]
    fn extension_methods_keep_the_miner_and_other_protocols_stay_refused() {
        let sh = nowork_tests::shared_without_work();
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut c = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (s, _) = l.accept().unwrap();
        let t = {
            let sh = sh.clone();
            thread::spawn(move || serve_miner(sh, s, false))
        };
        c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut r = BufReader::new(c.try_clone().unwrap());
        let mut ask = |req: &str| -> Value {
            c.write_all(format!("{req}\n").as_bytes()).unwrap();
            let mut line = String::new();
            assert!(r.read_line(&mut line).unwrap() > 0, "the pool must answer and keep the connection");
            serde_json::from_str(&line).unwrap()
        };
        assert_eq!(
            ask(r#"{"id":4,"method":"mining.hashgate","params":{"miner":"suprminer","protocol":1,"version":"1.9.97","worker":"ric1.rig"}}"#),
            json!({"id": 4, "result": null, "error": [20, "Not supported", null]})
        );
        assert_eq!(
            ask(r#"{"id":5,"method":"mining.configure","params":[["version-rolling","minimum-difficulty"],{"version-rolling.mask":"1fffe000"}]}"#),
            json!({"id": 5, "result": {"version-rolling": false, "minimum-difficulty": false}, "error": null})
        );
        assert_eq!(ask(r#"{"id":6,"method":"mining.configure","params":[]}"#), json!({"id": 6, "result": {}, "error": null}));
        for (id, m) in [(7, "mining.extranonce.subscribe"), (8, "mining.suggest_difficulty"), (9, "mining.suggest_target"),
                        (10, "mining.multi_version"), (11, "mining.hashrate"), (12, "eth_submitHashrate")] {
            assert_eq!(ask(&format!(r#"{{"id":{id},"method":"{m}","params":[1]}}"#)), json!({"id": id, "result": true, "error": null}), "{m}");
        }
        assert_eq!(ask(r#"{"id":13,"method":"mining.ping","params":[]}"#), json!({"id": 13, "result": "pong", "error": null}));
        assert_eq!(ask(r#"{"id":14,"method":"ping"}"#), json!({"id": 14, "result": "pong", "error": null}));
        assert_eq!(ask(r#"{"id":15,"method":"keepalived","params":{"id":"x"}}"#), json!({"id": 15, "result": {"status": "KEEPALIVED"}, "error": null}));
        // Scanners / other protocols: still refused.
        for (id, m) in [(16, "eth_submitLogin"), (17, "eth_getWork"), (18, "kobold.ping"), (19, "login"), (20, "mining.hashgate.hello")] {
            assert_eq!(ask(&format!(r#"{{"id":{id},"method":"{m}","params":[]}}"#)), json!({"id": id, "result": null, "error": [20, "unknown method", null]}), "{m}");
        }
        c.shutdown(std::net::Shutdown::Both).unwrap();
        t.join().unwrap();
        let log = std::fs::read_to_string(sh.cfg.data.join("pool.log")).unwrap_or_default();
        for m in ["mining.hashgate:", "mining.configure", "mining.extranonce", "mining.suggest", "mining.multi_version",
                  "mining.hashrate", "eth_submitHashrate", "mining.ping", "\"ping\"", "keepalived"] {
            assert!(!log.contains(&format!("refused {m}")) && !log.contains(&format!("unknown method \"{}", m.trim_matches('"'))),
                    "{m} logged as a refusal:\n{log}");
        }
    }
}

#[cfg(test)]
mod solo_direct_tests {
    use super::*;

    const MINER: &str = "ric1qminer";
    const OTHER: &str = "ric1qother";

    fn pool_with_job() -> Arc<Shared> {
        let sh = nowork_tests::shared_without_work();
        sh.jobs.lock().unwrap().push_back(Arc::new(kicks_tests::template("cur", 2)));
        for (a, script) in [(MINER, vec![0x00, 0x14, 0xaa, 0xbb]), (OTHER, vec![0x00, 0x14, 0xcc, 0xdd])] {
            sh.addr_ok.lock().unwrap().insert(a.into(), Ok(()));
            sh.scripts.lock().unwrap().insert(a.into(), script);
        }
        sh
    }

    /// A connection: subscribe, then `ask` sends a line and returns the next reply line.
    fn connect(sh: &Arc<Shared>, solo_port: bool) -> (impl FnMut(&str) -> Value, TcpStream, thread::JoinHandle<()>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let c = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (s, _) = l.accept().unwrap();
        let t = {
            let sh = sh.clone();
            thread::spawn(move || serve_miner(sh, s, solo_port))
        };
        c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut w = c.try_clone().unwrap();
        let mut r = BufReader::new(c.try_clone().unwrap());
        let ask = move |req: &str| -> Value {
            if !req.is_empty() {
                w.write_all(format!("{req}\n").as_bytes()).unwrap();
            }
            let mut line = String::new();
            r.read_line(&mut line).unwrap();
            serde_json::from_str(&line).unwrap()
        };
        (ask, c, t)
    }

    fn outputs_of(cb2: &str, tag: &[u8]) -> Vec<(u64, Vec<u8>)> {
        let b = unhex(cb2).unwrap();
        let mut o = 1 + tag.len() + 4;
        let n = b[o] as usize;
        o += 1;
        (0..n)
            .map(|_| {
                let v = u64::from_le_bytes(b[o..o + 8].try_into().unwrap());
                let l = b[o + 8] as usize;
                let s = b[o + 9..o + 9 + l].to_vec();
                o += 9 + l;
                (v, s)
            })
            .collect()
    }

    /// 22 Dec 2026: a solo connection's job pays the miner's own script the whole value; a PPLNS one the pool's.
    #[test]
    fn solo_job_pays_the_miner_pplns_job_the_pool() {
        let sh = pool_with_job();
        let tag = sh.cfg.tag.clone();
        let (mut ask, c, t) = connect(&sh, true);
        assert!(ask(r#"{"id":1,"method":"mining.subscribe","params":["rieMiner/0.94"]}"#)["error"].is_null());
        assert_eq!(ask(&format!(r#"{{"id":2,"method":"mining.authorize","params":["{MINER}.rig","x"]}}"#))["result"], true);
        let n = ask("");
        assert_eq!(n["method"], "mining.notify");
        assert_eq!(outputs_of(n["params"][3].as_str().unwrap(), tag.as_bytes()), vec![(5_000_000_000, vec![0x00, 0x14, 0xaa, 0xbb])]);
        // Another address on the same solo connection: refused (one coinbase per connection); the same one is fine.
        let r = ask(&format!(r#"{{"id":3,"method":"mining.authorize","params":["{OTHER}.rig","x"]}}"#));
        assert_eq!(r["error"][0], 24, "{r}");
        assert!(r["error"][1].as_str().unwrap().contains("already mines solo to ric1qminer"), "{r}");
        assert_eq!(ask(&format!(r#"{{"id":4,"method":"mining.authorize","params":["{MINER}.rig2","x"]}}"#))["result"], true);
        // A job this connection never got (another connection's id) is unknown to it.
        let r = ask(&format!(r#"{{"id":5,"method":"mining.submit","params":["{MINER}.rig","nope","00000001","{:016x}","{}02"]}}"#, now(), "0".repeat(62)));
        assert_eq!(r["error"][1], "job not found");
        c.shutdown(std::net::Shutdown::Both).unwrap();
        t.join().unwrap();

        let (mut ask, c, t) = connect(&sh, false);
        ask(r#"{"id":1,"method":"mining.subscribe","params":["rieMiner/0.94"]}"#);
        assert_eq!(ask(&format!(r#"{{"id":2,"method":"mining.authorize","params":["{MINER}.rig","x"]}}"#))["result"], true);
        let n = ask("");
        assert_eq!(n["params"][3], json!(hex(&[4, 5, 6])), "PPLNS: the pool's coinb2");
        // Solo by password on a PPLNS connection: refused, this one already mines PPLNS.
        let r = ask(&format!(r#"{{"id":3,"method":"mining.authorize","params":["{OTHER}.rig","solo"]}}"#));
        assert!(r["error"][1].as_str().unwrap().contains("already mines PPLNS"), "{r}");
        c.shutdown(std::net::Shutdown::Both).unwrap();
        t.join().unwrap();
    }

    /// A future solo fee is a second output, to the pool's script.
    #[test]
    fn solo_fee_is_a_second_output_to_the_pool() {
        let t = kicks_tests::template("cur", 2);
        let cb2 = t.solo_coinb2(b"/t/", &[0x51], &[0x52], 50);
        assert_eq!(outputs_of(&hex(&cb2), b"/t/"), vec![(4_975_000_000, vec![0x51]), (25_000_000, vec![0x52])]);
        let cb2 = t.solo_coinb2(b"/t/", &[0x51], &[0x52], 0);
        assert_eq!(outputs_of(&hex(&cb2), b"/t/"), vec![(5_000_000_000, vec![0x51])]);
    }
}

#[cfg(test)]
mod replay_tests {
    use super::*;

    /// A submit is remembered: not forgotten by logging in again, and the same header on another job id is the same
    /// share. (Duplicates are refused before the prime tests, so no real proof is needed here.)
    #[test]
    fn a_share_counts_once() {
        let sh = nowork_tests::shared_without_work();
        sh.jobs.lock().unwrap().push_back(Arc::new(kicks_tests::template("cur", 2)));
        sh.addr_ok.lock().unwrap().insert("ric1qminer".into(), Ok(()));
        sh.scripts.lock().unwrap().insert("ric1qminer".into(), vec![0x00, 0x14, 0xaa, 0xbb]);
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let c = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (s, _) = l.accept().unwrap();
        {
            let sh = sh.clone();
            thread::spawn(move || serve_miner(sh, s, false));
        }
        c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut w = c.try_clone().unwrap();
        let mut r = BufReader::new(c);
        let mut id = 0;
        let mut ask = |method: &str, params: Value| -> Value {
            id += 1;
            writeln!(w, "{}", json!({"id": id, "method": method, "params": params})).unwrap();
            loop {
                let mut line = String::new();
                r.read_line(&mut line).unwrap();
                let v: Value = serde_json::from_str(&line).unwrap();
                if v["id"] == json!(id) {
                    return v;
                }
            }
        };
        ask("mining.subscribe", json!(["t"]));
        assert_eq!(ask("mining.authorize", json!(["ric1qminer.w", "x"]))["result"], true);
        let ntime = format!("{:016x}", now());
        let submit = |job: &str| json!(["ric1qminer.w", job, "00000001", ntime, format!("{}02", "0".repeat(62))]);
        assert_ne!(ask("mining.submit", submit("cur"))["error"][0], 22);
        assert_eq!(ask("mining.submit", submit("cur"))["error"][1], "duplicate share");
        assert_eq!(ask("mining.authorize", json!(["ric1qminer.w", "x"]))["result"], true);
        assert_eq!(ask("mining.submit", submit("cur"))["error"][1], "duplicate share", "after logging in again");
        sh.jobs.lock().unwrap().push_back(Arc::new(kicks_tests::template("next", 2)));
        push_job(&sh, &sh.sessions.lock().unwrap()[0].clone(), &sh.current().unwrap(), false);
        assert_eq!(ask("mining.submit", submit("next"))["error"][1], "duplicate share", "on the next job");
    }
}
