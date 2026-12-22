//! Login refusal texts: when a pool refuses a login, say which mistake it most likely is and how to fix it.
//! The same file is in every Kobold pool engine; only the `Own` the engine passes in differs.

/// A coin a login can belong to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Coin {
    PeerCash,
    Zycord,
    Neb,
    Bound,
    Riecoin,
    Quantus,
    Abel,
    Neurai,
    Zano,
    Epic,
    Beam,
    Mercatura,
    Monero,
    B0rg,
}

/// Coins another pool's address can be recognised as (B0RG is not open to miners, so it is left out).
const OTHERS: [Coin; 13] = [
    Coin::PeerCash,
    Coin::Zycord,
    Coin::Neb,
    Coin::Bound,
    Coin::Riecoin,
    Coin::Quantus,
    Coin::Abel,
    Coin::Neurai,
    Coin::Zano,
    Coin::Epic,
    Coin::Beam,
    Coin::Mercatura,
    Coin::Monero,
];

impl Coin {
    pub fn name(self) -> &'static str {
        match self {
            Coin::PeerCash => "PeerCash",
            Coin::Zycord => "Zycord",
            Coin::Neb => "NEB",
            Coin::Bound => "BOUND",
            Coin::Riecoin => "Riecoin",
            Coin::Quantus => "Quantus",
            Coin::Abel => "ABEL",
            Coin::Neurai => "Neurai",
            Coin::Zano => "Zano",
            Coin::Epic => "Epic Cash",
            Coin::Beam => "Beam",
            Coin::Mercatura => "Mercatura",
            Coin::Monero => "Monero",
            Coin::B0rg => "B0RG",
        }
    }

    fn article(self) -> &'static str {
        match self {
            Coin::Epic | Coin::Abel => "an",
            _ => "a",
        }
    }

    /// Where Kobold Pool mines it: (server, PPLNS port, solo port). None: we don't mine it.
    fn server(self) -> Option<(&'static str, u16, u16)> {
        match self {
            Coin::PeerCash => Some(("peer.koboldpool.com", 3500, 3510)),
            Coin::Zycord => Some(("zycord.koboldpool.com", 3520, 3530)),
            Coin::Neb => Some(("neb.koboldpool.com", 3460, 3470)),
            Coin::Bound => Some(("bound.koboldpool.com", 3480, 3490)),
            Coin::Riecoin => Some(("ric.koboldpool.com", 3540, 3550)),
            Coin::Quantus => Some(("quan.koboldpool.com", 3640, 3650)),
            Coin::Abel => Some(("abel.koboldpool.com", 3620, 3630)),
            Coin::Neurai => Some(("xna.koboldpool.com", 3660, 3670)),
            Coin::Zano => Some(("zano.koboldpool.com", 3700, 3710)),
            Coin::Epic => Some(("epic.koboldpool.com", 3560, 3570)),
            Coin::Beam => Some(("beam.koboldpool.com", 3680, 3690)),
            Coin::Mercatura => Some(("mca.koboldpool.com", 3860, 3870)),
            Coin::Monero | Coin::B0rg => None,
        }
    }

    /// Where to mine it, e.g. "epic.koboldpool.com port 3560 (solo 3570)".
    fn where_to_mine(self) -> Option<String> {
        let (host, pplns, solo) = self.server()?;
        let s = format!("{host} port {pplns} (solo {solo})");
        Some(if self == Coin::Abel { format!("{s}, or with a GPU on abelgpu.koboldpool.com port 3720 (solo 3730)") } else { s })
    }
}

/// The pool that refuses the login.
pub struct Own {
    pub coin: Coin,
    /// The address format in a few words, e.g. "0x + 40 hex characters".
    pub format: &'static str,
    /// A shortened example login (not a real address), e.g. "0x1a2b...9f0e.rig1".
    pub example: &'static str,
}

/// What the engine itself already knows about the refused address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Found {
    /// Nothing more than "not valid": let the shape of the login decide.
    Nothing,
    /// The address is ours in shape but its checksum or length is wrong.
    Typo,
    /// A valid address of our coin's testnet (or another network of it).
    Testnet,
}

/// The most likely mistake behind a refused login.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Mistake {
    /// No address at all (empty, or only a worker name such as ".rig1").
    Empty,
    /// The login is a placeholder from a guide or config (the text, shortened).
    Placeholder(String),
    /// Another coin's address.
    OtherCoin(Coin),
    /// Our coin's address with a typo, bad checksum or missing characters.
    Typo,
    /// Our coin's testnet address.
    Testnet,
    Unknown,
}

/// The address part of a login: everything before the first worker separator.
pub fn address_part(login: &str) -> &str {
    let t = login.trim();
    let end = t.find(|c: char| matches!(c, '.' | '+' | '@' | '/' | ':' | ',' | ';' | '#') || c.is_whitespace()).unwrap_or(t.len());
    &t[..end]
}

fn is_hex(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_b58(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() && !matches!(b, b'0' | b'O' | b'I' | b'l'))
}

fn is_bech32ish(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// Some(testnet?) when `a` (an address part) has this coin's exact shape: prefix, characters and length.
fn exact(coin: Coin, a: &str, login: &str) -> Option<bool> {
    let l = a.to_ascii_lowercase();
    let n = a.len();
    match coin {
        Coin::PeerCash => (l.len() == 42 && l.starts_with("0x") && is_hex(&l[2..])).then_some(false),
        Coin::Zycord => (l.len() == 66 && l.starts_with("0x") && is_hex(&l[2..])).then_some(false),
        Coin::Neb => (l.starts_with("neb1") && (40..=110).contains(&n) && is_bech32ish(&l)).then_some(false),
        Coin::Bound => (a.starts_with('B') && (48..=56).contains(&n) && is_b58(a)).then_some(false),
        Coin::Riecoin => {
            if (l.starts_with("ric1") && (40..=70).contains(&n) && is_bech32ish(&l))
                || (a.starts_with('R') && (33..=35).contains(&n) && is_b58(a))
            {
                Some(false)
            } else if (l.starts_with("tric1") || l.starts_with("rric1")) && (40..=70).contains(&n) && is_bech32ish(&l) {
                Some(true)
            } else {
                None
            }
        }
        Coin::Quantus => (a.starts_with("qz") && (45..=52).contains(&n) && is_b58(a)).then_some(false),
        Coin::Abel => (n >= 140 && is_hex(&l) && (l.starts_with("00") || l.starts_with("01"))).then(|| l.starts_with("01")),
        Coin::Neurai => (a.starts_with('N') && n == 34 && is_b58(a)).then_some(false),
        Coin::Zano => (((a.starts_with('Z') && (95..=99).contains(&n)) || (a.starts_with("iZ") && (105..=112).contains(&n)))
            && is_b58(a))
        .then_some(false),
        Coin::Epic => (login.to_ascii_lowercase().contains("@epicbox")
            || (a.starts_with("es") && (50..=56).contains(&n) && is_b58(a))
            || (l.starts_with("epic1") && n >= 40 && is_bech32ish(&l)))
        .then_some(false),
        Coin::Beam => ((60..=70).contains(&n) && is_hex(&l) && !l.starts_with("0x")).then_some(false),
        Coin::Mercatura => {
            if l.starts_with("mca1") && (40..=110).contains(&n) && is_bech32ish(&l) {
                Some(false)
            } else if l.starts_with("tmca1") && (40..=110).contains(&n) && is_bech32ish(&l) {
                Some(true)
            } else {
                None
            }
        }
        Coin::Monero => ((a.starts_with('4') || a.starts_with('8')) && (n == 95 || n == 106) && is_b58(a)).then_some(false),
        Coin::B0rg => (a.starts_with('B') && (25..=36).contains(&n) && is_b58(a)).then_some(false),
    }
}

/// Some(testnet?) when `a` looks like our own coin's address, typos included (wrong length, a bad character,
/// bad checksum). Never matches another coin's exact shape.
fn own_like(coin: Coin, a: &str, login: &str) -> Option<bool> {
    let l = a.to_ascii_lowercase();
    match coin {
        // 0x addresses: PeerCash has 40 hex, Zycord 64; anything else starting with 0x is closer to ours.
        Coin::PeerCash => ((l.starts_with("0x") && exact(Coin::Zycord, a, login).is_none())
            || (l.len() == 40 && is_hex(&l)))
        .then_some(false),
        Coin::Zycord => ((l.starts_with("0x") && exact(Coin::PeerCash, a, login).is_none())
            || (l.len() == 64 && is_hex(&l)))
        .then_some(false),
        Coin::Neb => {
            if l.starts_with("neb") {
                Some(false)
            } else if l.starts_with("tneb") || l.starts_with("rneb") {
                Some(true)
            } else {
                None
            }
        }
        Coin::Bound => (a.starts_with('B') && is_b58(a) && a.len() > 36).then_some(false),
        Coin::Riecoin => {
            if l.starts_with("tric1") || l.starts_with("rric1") {
                Some(true)
            } else if l.starts_with("ric") || (a.starts_with('R') && (25..=40).contains(&a.len())) {
                Some(false)
            } else {
                None
            }
        }
        Coin::Quantus => l.starts_with("qz").then_some(false),
        Coin::Abel => (a.len() >= 100 && is_hex(&l) && (l.starts_with("00") || l.starts_with("01"))).then(|| l.starts_with("01")),
        Coin::B0rg => (a.starts_with('B') && a.len() <= 40 && exact(Coin::Bound, a, login).is_none()).then_some(false),
        other => exact(other, a, login),
    }
}

/// Placeholder logins seen in guides and configs (lowercase, letters and digits only).
fn is_placeholder(raw: &str) -> bool {
    let t = raw.trim();
    if t.contains('<') || t.contains('>') || t.contains('{') || t.contains('}') || t.contains('[') || t.contains(']') {
        return true;
    }
    let n: String = t.chars().filter(|c| c.is_ascii_alphanumeric()).map(|c| c.to_ascii_lowercase()).collect();
    const EXACT: [&str; 16] = [
        "x", "xx", "xxx", "xxxx", "user", "username", "login", "worker", "miner", "test", "example", "abc", "123", "1234",
        "wallet", "address",
    ];
    const PART: [&str; 16] = [
        "your", "tudireccion", "tuwallet", "tucartera", "tubilletera", "direccion", "walletaddr", "addresshere",
        "adresse", "endereco", "indirizzo", "cartera", "billetera", "portefeuille", "deinewallet", "mywallet",
    ];
    EXACT.contains(&n.as_str()) || PART.iter().any(|p| n.contains(p))
}

/// A short, printable-ASCII copy of what the miner sent, safe to put in a reply.
fn shorten(s: &str) -> String {
    let p: String = s.trim().chars().filter(|c| (' '..='~').contains(c) && *c != '"' && *c != '\\').collect();
    if p.len() > 30 { format!("{}...", &p[..27]) } else { p }
}

/// The most likely mistake behind a refused login.
pub fn guess(own: Coin, login: &str, found: Found) -> Mistake {
    let a = address_part(login);
    if a.is_empty() && !login.to_ascii_lowercase().contains("@epicbox") {
        return Mistake::Empty;
    }
    match found {
        Found::Typo => return Mistake::Typo,
        Found::Testnet => return Mistake::Testnet,
        Found::Nothing => {}
    }
    if let Some(test) = own_like(own, a, login) {
        return if test { Mistake::Testnet } else { Mistake::Typo };
    }
    // Same coin family as ours (ABEL on both ABEL pools) is handled above; any other exact shape is another coin.
    if let Some(c) = OTHERS.iter().copied().find(|&c| c != own && exact(c, a, login).is_some()) {
        return Mistake::OtherCoin(c);
    }
    if is_placeholder(a) || is_placeholder(login) {
        return Mistake::Placeholder(shorten(login));
    }
    Mistake::Unknown
}

/// The error text for a refused login: the mistake in one sentence, then the fix.
pub fn text(own: &Own, login: &str, found: Found) -> String {
    let coin = own.coin.name();
    let (fmt, ex) = (own.format, own.example);
    match guess(own.coin, login, found) {
        Mistake::Empty => format!("Your login has no address. Put your {coin} address there ({fmt}), e.g. {ex}"),
        Mistake::Placeholder(p) => {
            format!("Your login \"{p}\" is a placeholder, not an address. Put your own {coin} address there ({fmt}), e.g. {ex}")
        }
        Mistake::OtherCoin(c) => {
            let other = c.name();
            match c.where_to_mine() {
                Some(w) => format!(
                    "Your login is {} {other} address, but this is the {coin} pool. Mine {other} on {w}, or log in here with a {coin} address ({fmt}).",
                    c.article()
                ),
                None => format!(
                    "Your login is {} {other} address, but Kobold Pool does not mine {other}. Log in here with a {coin} address ({fmt}), e.g. {ex}",
                    c.article()
                ),
            }
        }
        Mistake::Typo => format!(
            "Your login looks like a {coin} address but is not valid (a typo, bad checksum or missing characters). Copy the address again from your wallet ({fmt})."
        ),
        Mistake::Testnet => {
            format!("Your login is a {coin} testnet address, but this pool is on mainnet. Use your mainnet {coin} address ({fmt}).")
        }
        Mistake::Unknown => {
            format!("Your login is not a {coin} address. Log in with your {coin} address ({fmt}), optionally with .worker, e.g. {ex}")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PEER: Own = Own { coin: Coin::PeerCash, format: "0x + 40 hex characters", example: "0x1a2b...9f0e.rig1" };
    const RIC: Own = Own { coin: Coin::Riecoin, format: "starts with ric1", example: "ric1q...x7k2.rig1" };

    // Logins refused on the live pools (Nov/Dec 2026), plus well-formed samples of each coin.
    const EPICBOX: &str = "esTestTestTestTestTestTestTestTestTestTestTestTestTe@epicbox.stackwallet.com.rig000000";
    const XMR: &str = "42TestTestTestTestTestTestTestTestTestTestTestTestTestTestTestTestTestTestTestTestTestTestTestT";
    const QUAN: &str = "qzTestTestTestTestTestTestTestTestTestTestTestTest.1";
    const PEER_ADDR: &str = "0x1a2b1a2b1a2b1a2b1a2b1a2b1a2b1a2b1a2b1a2b";
    const ZYC_ADDR: &str = "0x0c3d0c3d0c3d0c3d0c3d0c3d0c3d0c3d0c3d0c3d0c3d0c3d0c3d0c3d0c3d0c3d";
    const BOUND_ADDR: &str = "BW1wCwnmMwoK1ZUjZywqMuc3vDP9yjpZqKRsN3DbWvHBJa51DUSm";
    const NEB_ADDR: &str = "neb13qpzryqpzryqpzryqpzryqpzryqpzryqpzryqpzryqpzryqpzryqpzryqp";
    const RIC_ADDR: &str = "ric1qs62hgrclp8k8jqter4jly63xr4y378cc69pl26";
    const MCA_ADDR: &str = "mca1qw508d6qejxtdg4y5r3zarvary0c5xw7kq8f3xm";

    fn abel_addr() -> String {
        format!("0001000000{}", "ab".repeat(100))
    }

    #[test]
    fn address_part_splits_off_the_worker() {
        assert_eq!(address_part(" 0xabc.rig1 "), "0xabc");
        assert_eq!(address_part("ric1qxyz+diff"), "ric1qxyz");
        assert_eq!(address_part("es123@epicbox.stackwallet.com"), "es123");
        assert_eq!(address_part(""), "");
    }

    #[test]
    fn real_refusals_on_peercash() {
        assert_eq!(guess(Coin::PeerCash, EPICBOX, Found::Nothing), Mistake::OtherCoin(Coin::Epic));
        assert_eq!(guess(Coin::PeerCash, XMR, Found::Nothing), Mistake::OtherCoin(Coin::Monero));
        assert_eq!(guess(Coin::PeerCash, QUAN, Found::Nothing), Mistake::OtherCoin(Coin::Quantus));
        assert_eq!(guess(Coin::PeerCash, "qzTestTestTestTestTestTestTestTestTestTestTestTes.PC", Found::Nothing), Mistake::OtherCoin(Coin::Quantus));
    }

    #[test]
    fn each_coin_is_recognised_on_another_pool() {
        let cases: [(&str, Coin); 12] = [
            (PEER_ADDR, Coin::PeerCash),
            (ZYC_ADDR, Coin::Zycord),
            (BOUND_ADDR, Coin::Bound),
            (NEB_ADDR, Coin::Neb),
            (RIC_ADDR, Coin::Riecoin),
            ("qzTestTestTestTestTestTestTestTestTestTestTestTest", Coin::Quantus),
            ("NXyRwBH5LYGWpo6BUhZrsGPsRA3ShtfMqr", Coin::Neurai),
            ("ZxTestTestTestTestTestTestTestTestTestTestTestTestTestTestTestTestTestTestTestTestTestTestTestTes", Coin::Zano),
            ("1b0c6f5d14e1b8bbd1d9da6b1d3b5e7fb5a8c7c1f1a3e2d5c4b6a7980f1e2d3c4b5", Coin::Beam),
            (MCA_ADDR, Coin::Mercatura),
            ("esTestTestTestTestTestTestTestTestTestTestTestTestTe", Coin::Epic),
            (XMR, Coin::Monero),
        ];
        for (addr, coin) in cases {
            assert_eq!(guess(Coin::Abel, &format!("{addr}.rig1"), Found::Nothing), Mistake::OtherCoin(coin), "{addr}");
        }
        assert_eq!(guess(Coin::Riecoin, &abel_addr(), Found::Nothing), Mistake::OtherCoin(Coin::Abel));
        assert_eq!(guess(Coin::Riecoin, "tmca1qw508d6qejxtdg4y5r3zarvary0c5xw7kq8f3xm", Found::Nothing), Mistake::OtherCoin(Coin::Mercatura));
    }

    #[test]
    fn own_coin_typos_and_testnet() {
        // One hex digit short, a non-hex character, and the 0x+64 of Zycord on PeerCash.
        assert_eq!(guess(Coin::PeerCash, "0x8e06f5dc3d0b49a694a6f337e6f2bc4bf60863d.rig1", Found::Nothing), Mistake::Typo);
        assert_eq!(guess(Coin::PeerCash, "0x8e06f5dc3d0b49a694a6f337e6f2bc4bf60863dO", Found::Nothing), Mistake::Typo);
        assert_eq!(guess(Coin::PeerCash, &format!("{ZYC_ADDR}.w"), Found::Nothing), Mistake::OtherCoin(Coin::Zycord));
        assert_eq!(guess(Coin::Zycord, PEER_ADDR, Found::Nothing), Mistake::OtherCoin(Coin::PeerCash));
        assert_eq!(guess(Coin::Zycord, &ZYC_ADDR[2..], Found::Nothing), Mistake::Typo);
        // Riecoin: the node said "Invalid checksum" (engine passes Typo), or the shape says testnet.
        assert_eq!(guess(Coin::Riecoin, "ric1qqpzryqpzryqpzryqpzryqpzryqpzryqpzryqpz.testbox", Found::Typo), Mistake::Typo);
        assert_eq!(guess(Coin::Riecoin, "ric1qqpzryqpzryqpzryqpzryqpzryqpzryqpzryqpz.testbox", Found::Nothing), Mistake::Typo);
        assert_eq!(guess(Coin::Riecoin, "tric1qqpzryqpzryqpzryqpzryqpzryqpzryqpzryqpz", Found::Nothing), Mistake::Testnet);
        assert_eq!(guess(Coin::Bound, BOUND_ADDR, Found::Testnet), Mistake::Testnet);
        // ABEL is ours on both ABEL pools.
        assert_eq!(guess(Coin::Abel, &abel_addr(), Found::Nothing), Mistake::Typo);
    }

    #[test]
    fn empty_and_placeholders() {
        assert_eq!(guess(Coin::PeerCash, "", Found::Nothing), Mistake::Empty);
        assert_eq!(guess(Coin::PeerCash, "   ", Found::Nothing), Mistake::Empty);
        assert_eq!(guess(Coin::PeerCash, ".rig1", Found::Nothing), Mistake::Empty);
        for p in ["YOUR_ADDRESS", "YOUR_WALLET_ADDRESS.rig1", "TU_DIRECCION", "<wallet>", "x", "{address}", "wallet.rig1"] {
            assert!(matches!(guess(Coin::PeerCash, p, Found::Nothing), Mistake::Placeholder(_)), "{p}");
        }
        assert_eq!(guess(Coin::PeerCash, "myrig", Found::Nothing), Mistake::Unknown);
    }

    #[test]
    fn texts_say_what_to_fix() {
        assert_eq!(
            text(&PEER, EPICBOX, Found::Nothing),
            "Your login is an Epic Cash address, but this is the PeerCash pool. Mine Epic Cash on epic.koboldpool.com port 3560 (solo 3570), or log in here with a PeerCash address (0x + 40 hex characters)."
        );
        assert_eq!(
            text(&PEER, XMR, Found::Nothing),
            "Your login is a Monero address, but Kobold Pool does not mine Monero. Log in here with a PeerCash address (0x + 40 hex characters), e.g. 0x1a2b...9f0e.rig1"
        );
        assert_eq!(
            text(&PEER, QUAN, Found::Nothing),
            "Your login is a Quantus address, but this is the PeerCash pool. Mine Quantus on quan.koboldpool.com port 3640 (solo 3650), or log in here with a PeerCash address (0x + 40 hex characters)."
        );
        assert_eq!(
            text(&RIC, "ric1qqpzryqpzryqpzryqpzryqpzryqpzryqpzryqpz.testbox", Found::Typo),
            "Your login looks like a Riecoin address but is not valid (a typo, bad checksum or missing characters). Copy the address again from your wallet (starts with ric1)."
        );
        assert_eq!(
            text(&RIC, "tric1qqpzryqpzryqpzryqpzryqpzryqpzryqpzryqpz", Found::Nothing),
            "Your login is a Riecoin testnet address, but this pool is on mainnet. Use your mainnet Riecoin address (starts with ric1)."
        );
        assert_eq!(text(&PEER, "", Found::Nothing), "Your login has no address. Put your PeerCash address there (0x + 40 hex characters), e.g. 0x1a2b...9f0e.rig1");
        assert_eq!(
            text(&PEER, "YOUR_ADDRESS.rig1", Found::Nothing),
            "Your login \"YOUR_ADDRESS.rig1\" is a placeholder, not an address. Put your own PeerCash address there (0x + 40 hex characters), e.g. 0x1a2b...9f0e.rig1"
        );
        assert_eq!(
            text(&PEER, "myrig", Found::Nothing),
            "Your login is not a PeerCash address. Log in with your PeerCash address (0x + 40 hex characters), optionally with .worker, e.g. 0x1a2b...9f0e.rig1"
        );
        assert!(text(&RIC, &abel_addr(), Found::Nothing).contains("abel.koboldpool.com port 3620 (solo 3630), or with a GPU on abelgpu.koboldpool.com port 3720 (solo 3730)"));
    }

    #[test]
    fn texts_are_short_and_plain() {
        let logins = [EPICBOX, XMR, QUAN, "", "YOUR_ADDRESS", "myrig", "\"quoted\\\u{7}bell\u{e9}", &abel_addr()];
        for l in logins {
            for f in [Found::Nothing, Found::Typo, Found::Testnet] {
                let t = text(&PEER, l, f);
                assert!(t.len() <= 260, "{t}");
                assert!(t.bytes().all(|b| (0x20..0x7f).contains(&b)), "{t}");
            }
        }
    }
}
