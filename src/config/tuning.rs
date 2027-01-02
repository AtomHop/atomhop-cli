//! Node-specific tuning. Values here are normalized before deduplication.
use super::{Protocol, V, node::boolean};
use anyhow::{Context, Result, ensure};
use serde::Serialize;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Idle {
    pub check: u64,
    pub timeout: u64,
    pub minimum: usize,
    pub disable_reuse: bool,
}

impl Default for Idle {
    fn default() -> Self {
        Self {
            check: 30,
            timeout: 30,
            minimum: 0,
            disable_reuse: false,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Tuning {
    pub prefer: Option<u8>,
    pub hop_max: Option<u64>,
    pub up: u64,
    pub down: u64,
    pub udp_mtu: u16,
    pub idle: Idle,
}

impl Default for Tuning {
    fn default() -> Self {
        Self {
            prefer: None,
            hop_max: None,
            up: 0,
            down: 0,
            udp_mtu: 1197,
            idle: Idle::default(),
        }
    }
}

fn unsigned(v: &V) -> Option<u64> {
    v.as_u64().or_else(|| {
        let s = v.as_str()?.trim();
        if s.is_empty() || !s.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        s.parse().ok()
    })
}

fn rate(v: &V) -> Option<u64> {
    if v.is_null() || v.as_str() == Some("") {
        return Some(0);
    }
    // Bare integers denote Mbit/s. Suffix case distinguishes bits from bytes.
    if let Some(n) = unsigned(v) {
        return n.checked_mul(125_000);
    }
    let s = v.as_str()?.trim();
    let n = s.bytes().take_while(u8::is_ascii_digit).count();
    let value = s[..n].parse::<u64>().ok()?;
    let suffix = s[n..].trim_start();
    let (unit, bits) = if let Some(unit) = suffix.strip_suffix("bps") {
        (unit, true)
    } else {
        (suffix.strip_suffix("Bps")?, false)
    };
    let scale = match unit {
        "" => 1,
        "K" => 1_000,
        "M" => 1_000_000,
        "G" => 1_000_000_000,
        "T" => 1_000_000_000_000,
        _ => return None,
    };
    let bytes = value.checked_mul(scale)?;
    Some(if bits { bytes / 8 } else { bytes })
}

fn interval(v: &V) -> Option<(u64, Option<u64>)> {
    let (a, b) = if v.is_null() || v.as_str() == Some("") {
        (0, 0)
    } else if let Some(n) = unsigned(v) {
        (n, n)
    } else {
        let (start, end) = v.as_str()?.trim().split_once('-')?;
        let start = unsigned(&V::from(start))?;
        let end = unsigned(&V::from(end))?;
        (start.min(end), start.max(end))
    };
    let low = if a == 0 { 30 } else { a.max(5) };
    if b > u32::MAX as u64 {
        return None;
    }
    Some((low, (b > low).then_some(b)))
}

impl Tuning {
    pub(super) fn parse(kind: Protocol, v: &V) -> Result<(Self, u64)> {
        let mut t = Self::default();
        let mut hop = 30;
        let map = v.as_mapping().context("node")?;
        for field in [
            "idle-session-check-interval",
            "idle-session-timeout",
            "min-idle-session",
            "disable-reuse",
        ] {
            ensure!(
                kind == Protocol::Anytls || !map.contains_key(field),
                "{field}"
            );
        }
        for field in ["up", "down", "udp-mtu", "ports", "hop-interval"] {
            ensure!(
                kind == Protocol::Hysteria2 || !map.contains_key(field),
                "{field}"
            );
        }
        if kind == Protocol::Hysteria2 {
            t.up = rate(&v["up"]).context("up")?;
            t.down = rate(&v["down"]).context("down")?;
            if !v["udp-mtu"].is_null() {
                let mtu = unsigned(&v["udp-mtu"]).context("udp-mtu")?;
                if mtu != 0 {
                    // A datagram must have room for the protocol and destination headers.
                    ensure!((64..=65535).contains(&mtu), "udp-mtu");
                    t.udp_mtu = mtu as u16;
                }
            }
            (hop, t.hop_max) = interval(&v["hop-interval"]).context("hop-interval")?;
        }
        if kind == Protocol::Anytls {
            let duration = |name: &'static str| -> Result<u64> {
                if v[name].is_null() {
                    return Ok(30);
                }
                let s = unsigned(&v[name])
                    .filter(|&x| x <= u32::MAX as u64)
                    .context(name)?;
                Ok(if s <= 5 { 30 } else { s })
            };
            t.idle.check = duration("idle-session-check-interval")?;
            t.idle.timeout = duration("idle-session-timeout")?;
            if !v["min-idle-session"].is_null() {
                t.idle.minimum = unsigned(&v["min-idle-session"])
                    .filter(|&k| k <= 128)
                    .context("min-idle-session")? as usize;
            }
            t.idle.disable_reuse = boolean(&v["disable-reuse"], false).context("disable-reuse")?;
        }
        Ok((t, hop))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bits_bytes_and_units() {
        for (s, n) in [
            ("50", 6_250_000),
            ("100 Mbps", 12_500_000),
            ("250KBps", 250000),
            ("24 bps", 3),
            ("2 Gbps", 250_000_000),
            ("0", 0),
        ] {
            assert_eq!(rate(&V::from(s)), Some(n));
        }
        for s in [
            "1.2 Mbps",
            "10mbps",
            "123 nonsense",
            "18446744073709551615 TByte",
            "-1",
            "1-2",
        ] {
            assert!(rate(&V::from(s)).is_none());
        }
    }
    #[test]
    fn ranges_have_a_lower_bound() {
        for (s, bounds) in [
            ("0", (30, None)),
            ("3", (5, None)),
            ("1-2", (5, None)),
            ("15-8", (8, Some(15))),
            ("4-12", (5, Some(12))),
        ] {
            assert_eq!(interval(&V::from(s)), Some(bounds));
        }
        for s in ["-5", "5-", "1-2-3", "a", "18446744073709551615"] {
            assert!(interval(&V::from(s)).is_none());
        }
    }
}
