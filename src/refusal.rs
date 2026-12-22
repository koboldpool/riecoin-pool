//! Why a miner was refused or dropped, for pool.log: close reasons, short safe excerpts of what a client sent,
//! and a per-IP rate limit so a flood of refusals can't fill the disk.

use serde_json::Value;
use std::collections::HashMap;
use std::io::ErrorKind;
use std::time::{Duration, Instant};

/// Longest excerpt of client data in a log line (characters, printable ASCII only).
pub const EXCERPT_MAX: usize = 120;
/// Refusal lines per IP per window; more are counted and summed up in one line.
pub const REFUSALS_PER_WINDOW: u32 = 20;
pub const REFUSAL_WINDOW: Duration = Duration::from_secs(60);

/// Why a session ended: appended to its "closed" line as "reason: ...".
#[derive(Clone, Debug, PartialEq)]
pub enum Close {
    HungUp,
    /// No line within the read timeout (seconds).
    Idle(u64),
    /// The kernel gave up on the connection (ETIMEDOUT: the miner stopped acknowledging our data for ~15 min).
    TcpTimeout,
    ReadError(String),
    BadJson,
    TooLong,
    /// The pool dropped it (too many submits, too many bad shares).
    Kicked(String),
    /// Writing to the client failed.
    WriteFailed,
    /// A write to the miner hit the pool's write timeout: the miner stopped reading (its network died).
    WriteStuck,
}

impl Close {
    pub fn reason(&self) -> String {
        match self {
            Close::HungUp => "client hung up".into(),
            Close::Idle(s) => format!("idle {s} s"),
            Close::TcpTimeout => "network to the miner died (TCP timeout)".into(),
            Close::ReadError(e) => format!("read error: {e}"),
            Close::BadJson => "bad JSON".into(),
            Close::TooLong => "line too long".into(),
            Close::Kicked(why) => format!("kicked: {why}"),
            Close::WriteFailed => "send failed (client gone)".into(),
            Close::WriteStuck => "miner stopped reading (write timeout 5 s)".into(),
        }
    }
}

/// The close reason for a failed read; `idle_s` is the session's read timeout.
pub fn close_for(kind: ErrorKind, idle_s: u64) -> Close {
    match kind {
        ErrorKind::WouldBlock => Close::Idle(idle_s),
        ErrorKind::TimedOut => Close::TcpTimeout,
        ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted | ErrorKind::BrokenPipe | ErrorKind::UnexpectedEof => {
            Close::HungUp
        }
        other => Close::ReadError(format!("{other:?}")),
    }
}

/// The close reason for a failed write to the miner.
pub fn write_failed(kind: ErrorKind) -> Close {
    match kind {
        ErrorKind::TimedOut => Close::TcpTimeout,
        ErrorKind::WouldBlock => Close::WriteStuck,
        _ => Close::WriteFailed,
    }
}

/// At most EXCERPT_MAX characters of `raw`: printable ASCII only, so no line breaks, control characters
/// or binary noise (a TLS handshake keeps its readable parts, such as the host name).
pub fn excerpt(raw: &[u8]) -> String {
    raw.iter().filter(|b| (0x20..0x7f).contains(*b)).take(EXCERPT_MAX).map(|&b| b as char).collect()
}

/// "TLS" for a TLS handshake (first byte 0x16), "HTTP" for an HTTP request line.
pub fn looks_like(raw: &[u8]) -> Option<&'static str> {
    const HTTP: [&str; 9] = ["GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ", "CONNECT ", "PATCH ", "PRI * HTTP"];
    if raw.first() == Some(&0x16) {
        Some("TLS")
    } else if HTTP.iter().any(|m| raw.starts_with(m.as_bytes())) {
        Some("HTTP")
    } else {
        None
    }
}

/// `<what>[, looks like TLS|HTTP]: "<excerpt>"`: a line the pool could not use.
pub fn bad_line(what: &str, raw: &[u8]) -> String {
    let like = looks_like(raw).map(|w| format!(", looks like {w}")).unwrap_or_default();
    format!("refused line: {what}{like}: \"{}\"", excerpt(raw))
}

/// The refusal text for an error reply to a non-submit request, or None when the reply is not an error.
/// `login` is the login an authorize tried.
pub fn refused_reply(method: &str, known: bool, reply: &Value, login: Option<&str>) -> Option<String> {
    let e = reply.get("error").filter(|e| !e.is_null())?;
    let code = e.get(0).map(|c| c.to_string()).unwrap_or_else(|| "?".into());
    let msg = e.get(1).and_then(|m| m.as_str()).unwrap_or("");
    let what = if known { method.to_string() } else { format!("unknown method \"{}\"", excerpt(method.as_bytes())) };
    let login = login.map(|l| format!(" (login \"{}\")", excerpt(l.as_bytes()))).unwrap_or_default();
    Some(format!("refused {what}: error {code} \"{}\"{login}", excerpt(msg.as_bytes())))
}

/// The IP of "ip:port" or "[v6]:port".
pub fn ip_of(peer: &str) -> &str {
    let host = peer.rsplit_once(':').map(|(h, _)| h).unwrap_or(peer);
    host.trim_start_matches('[').trim_end_matches(']')
}

pub fn suppressed_line(ip: &str, n: u64) -> String {
    format!("refusals from {ip}: ... {n} more suppressed (over {REFUSALS_PER_WINDOW} a minute)")
}

#[derive(Debug, PartialEq)]
pub enum Verdict {
    /// Write the line; first a summary of `suppressed_before` lines dropped in the IP's previous window.
    Log { suppressed_before: u64 },
    Suppress,
}

/// Per IP: window start, lines written, lines suppressed.
#[derive(Default)]
pub struct RateLimit {
    win: HashMap<String, (Instant, u32, u64)>,
}

impl RateLimit {
    pub fn check(&mut self, ip: &str, now: Instant) -> Verdict {
        let e = self.win.entry(ip.to_string()).or_insert((now, 0, 0));
        let mut before = 0;
        if now.duration_since(e.0) >= REFUSAL_WINDOW {
            before = e.2;
            *e = (now, 0, 0);
        }
        if e.1 < REFUSALS_PER_WINDOW {
            e.1 += 1;
            Verdict::Log { suppressed_before: before }
        } else {
            e.2 += 1;
            Verdict::Suppress
        }
    }

    /// Ends the windows older than REFUSAL_WINDOW: (ip, suppressed) for those that dropped lines.
    pub fn flush(&mut self, now: Instant) -> Vec<(String, u64)> {
        let mut out = Vec::new();
        self.win.retain(|ip, e| {
            let open = now.duration_since(e.0) < REFUSAL_WINDOW;
            if !open && e.2 > 0 {
                out.push((ip.clone(), e.2));
            }
            open
        });
        out.sort();
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn close_reasons() {
        assert_eq!(Close::HungUp.reason(), "client hung up");
        assert_eq!(Close::Idle(600).reason(), "idle 600 s");
        assert_eq!(Close::BadJson.reason(), "bad JSON");
        assert_eq!(Close::TooLong.reason(), "line too long");
        assert_eq!(Close::Kicked("31 bad shares in a row".into()).reason(), "kicked: 31 bad shares in a row");
        assert_eq!(Close::WriteFailed.reason(), "send failed (client gone)");
        assert_eq!(close_for(ErrorKind::WouldBlock, 600), Close::Idle(600));
        assert_eq!(close_for(ErrorKind::ConnectionReset, 600), Close::HungUp);
        assert_eq!(close_for(ErrorKind::PermissionDenied, 600).reason(), "read error: PermissionDenied");
    }

    /// 3 Dec: the kernel's TCP timeout (ETIMEDOUT, the miner's network died) is not our one-hour idle timer.
    #[test]
    fn tcp_timeout_is_not_idle() {
        assert_eq!(close_for(ErrorKind::TimedOut, 3600), Close::TcpTimeout);
        assert_eq!(Close::TcpTimeout.reason(), "network to the miner died (TCP timeout)");
        assert_eq!(close_for(ErrorKind::WouldBlock, 3600).reason(), "idle 3600 s");
        assert_eq!(write_failed(ErrorKind::TimedOut), Close::TcpTimeout);
        assert_eq!(write_failed(ErrorKind::BrokenPipe), Close::WriteFailed);
        assert_eq!(write_failed(ErrorKind::WouldBlock), Close::WriteStuck);
        assert_eq!(Close::WriteStuck.reason(), "miner stopped reading (write timeout 5 s)");
    }

    #[test]
    fn excerpts_are_short_and_clean() {
        let long = "x".repeat(500);
        assert_eq!(excerpt(long.as_bytes()).chars().count(), EXCERPT_MAX);
        assert_eq!(excerpt(b"a\r\nb\tc\x00d\x1b[31m"), "abcd[31m");
        assert_eq!(excerpt(&[0x16, 0x03, 0x01, 0x02, 0x00, b'h', b'i', 0xff, 0xfe, 0xe3, 0xb4, 0xbf]), "hi");
        assert_eq!(excerpt("a\u{202e}b\u{e9}c".as_bytes()), "abc");
        assert_eq!(looks_like(&[0x16, 0x03, 0x01]), Some("TLS"));
        assert_eq!(looks_like(b"GET / HTTP/1.1\r\n"), Some("HTTP"));
        assert_eq!(looks_like(b"{\"id\":1}"), None);
        assert_eq!(bad_line("bad JSON", b"GET /x HTTP/1.1\r\n"), "refused line: bad JSON, looks like HTTP: \"GET /x HTTP/1.1\"");
        assert_eq!(bad_line("bad JSON", b"hello\n"), "refused line: bad JSON: \"hello\"");
        let tls = [&[0x16u8, 0x03, 0x01, 0x00, 0xc8, 0x01][..], b"pool.example.com"].concat();
        assert_eq!(bad_line("line too long", &tls), "refused line: line too long, looks like TLS: \"pool.example.com\"");
    }

    #[test]
    fn refusal_texts() {
        let r = json!({"id": 2, "result": null, "error": [24, "login is not a valid address", null]});
        assert_eq!(refused_reply("mining.authorize", true, &r, Some("bad\naddr.w")).unwrap(),
                   "refused mining.authorize: error 24 \"login is not a valid address\" (login \"badaddr.w\")");
        let u = json!({"id": 3, "result": null, "error": [20, "unknown method"]});
        assert_eq!(refused_reply("eth_submitLogin", false, &u, None).unwrap(),
                   "refused unknown method \"eth_submitLogin\": error 20 \"unknown method\"");
        assert_eq!(refused_reply("mining.subscribe", true, &json!({"id": 1, "result": true, "error": null}), None), None);
        assert_eq!(ip_of("1.2.3.4:5555"), "1.2.3.4");
        assert_eq!(ip_of("[2001:db8::1]:3480"), "2001:db8::1");
        assert_eq!(suppressed_line("1.2.3.4", 7), "refusals from 1.2.3.4: ... 7 more suppressed (over 20 a minute)");
    }

    #[test]
    fn rate_limit_per_ip_per_minute() {
        let t0 = Instant::now();
        let mut rl = RateLimit::default();
        for _ in 0..REFUSALS_PER_WINDOW {
            assert_eq!(rl.check("1.1.1.1", t0), Verdict::Log { suppressed_before: 0 });
        }
        for _ in 0..5 {
            assert_eq!(rl.check("1.1.1.1", t0 + Duration::from_secs(30)), Verdict::Suppress);
        }
        // Another IP has its own budget.
        assert_eq!(rl.check("2.2.2.2", t0), Verdict::Log { suppressed_before: 0 });
        // Window still open: nothing to sum up yet.
        assert!(rl.flush(t0 + Duration::from_secs(59)).is_empty());
        // The next refusal after the window first reports what was dropped.
        assert_eq!(rl.check("1.1.1.1", t0 + Duration::from_secs(61)), Verdict::Log { suppressed_before: 5 });
        // A flood that stops: the 10-second sweep sums it up once and forgets the IP.
        for _ in 0..(REFUSALS_PER_WINDOW + 3) {
            rl.check("3.3.3.3", t0);
        }
        assert_eq!(rl.flush(t0 + Duration::from_secs(60)), vec![("3.3.3.3".to_string(), 3)]);
        assert!(rl.flush(t0 + Duration::from_secs(200)).is_empty());
        assert!(rl.win.is_empty());
    }
}
