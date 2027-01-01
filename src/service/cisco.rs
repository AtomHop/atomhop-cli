//! Read-only split tunnel discovery. Never change VPN settings or store the
//! diagnostic output, control endpoint, resolvers or enterprise suffixes.
use super::{Arc, Decision, Duration, Result, RwLock, Target};
use crate::config::overwrite::domain;
use anyhow::{Context, ensure};
use ipnet::IpNet;
use std::{collections::HashSet, net::IpAddr, process::Stdio};

pub(super) type Live = Arc<RwLock<Networks>>;

#[derive(Default, Debug, PartialEq)]
pub(super) struct Networks {
    secured: Vec<IpNet>,
    private_dns: HashSet<String>,
    endpoints: HashSet<IpAddr>,
    paused: bool,
}

fn field<'a>(data: &'a str, name: &str) -> Option<&'a str> {
    data.lines()
        .filter_map(|s| s.trim().split_once(':'))
        .find(|(k, _)| k.trim() == name)
        .map(|(_, v)| v.trim())
}

impl Networks {
    fn parse(stats: &str, dns: &str) -> Option<Self> {
        let mut state = Self::default();
        match field(stats, "Connection State")? {
            "Disconnected" => return Some(state),
            "Connected" => {}
            _ => return None,
        }
        for family in ["IPv4", "IPv6"] {
            match field(stats, &format!("Tunnel Mode ({family})")) {
                Some("Split Include") => {}
                Some("Bypass All Traffic" | "Disabled" | "None") => continue,
                None if family == "IPv6" => continue,
                // Full-tunnel and split-exclude policies cannot be inferred
                // from a short positive list. Never change corporate policy.
                Some(_) => {
                    return Some(Self {
                        paused: true,
                        ..Self::default()
                    });
                }
                _ => return None,
            }
            let (_, section) = stats.split_once(&format!("[ Secured Routes ({family}) ]"))?;
            let start = state.secured.len();
            for row in section
                .split('[')
                .next()?
                .lines()
                .map(str::trim)
                .filter(|x| !x.is_empty())
            {
                let mut cols = row.split_whitespace();
                let address = cols.next()?;
                let prefix = cols.next()?;
                // Secure Client emits a fixed-width table. Accept the known
                // heading only before the first route. A bad row must
                // invalidate the sample instead of dropping a protected prefix.
                if state.secured.len() == start
                    && address == "Network"
                    && prefix == "Subnet"
                    && cols.next() == Some("Host(s)")
                    && cols.next().is_none()
                {
                    continue;
                }
                let net = format!("{address}/{prefix}").parse::<IpNet>().ok()?;
                if net.prefix_len() == 0 || net.addr().is_ipv4() != (family == "IPv4") {
                    return None;
                }
                state.secured.push(net.trunc());
            }
            if state.secured.len() == start {
                return None;
            }
        }
        if let Some(ip) = field(stats, "Server Address").and_then(|s| s.parse().ok()) {
            state.endpoints.insert(ip);
        }
        if state.secured.is_empty() {
            return Some(state);
        }
        if !dns.contains("resolver #") {
            return None;
        }
        // Only trust supplemental resolvers whose DNS servers are routed
        // through the verified split include table. Ignore search lists.
        for resolver in dns.split("resolver #").skip(1) {
            let Some(suffix) = field(resolver, "domain").and_then(domain) else {
                continue;
            };
            if !suffix.contains('.') || !resolver.contains("Supplemental") {
                continue;
            }
            let owned = resolver
                .lines()
                .map(str::trim)
                .filter(|line| line.starts_with("nameserver["))
                .filter_map(|line| line.split_once(':')?.1.trim().parse::<IpAddr>().ok())
                .any(|a| state.secured.iter().any(|n| n.contains(&a)));
            if owned {
                state.private_dns.insert(suffix);
            }
        }
        Some(state)
    }
    fn matches(&self, target: &Target) -> bool {
        if self.secured.is_empty() && self.endpoints.is_empty() {
            return false;
        }
        if let Some(ip) = target.ip() {
            let ip = ip.to_canonical();
            return self.endpoints.contains(&ip) || self.secured.iter().any(|n| n.contains(&ip));
        }
        let mut host = target.host.trim_end_matches('.');
        loop {
            if self.private_dns.contains(host) {
                return true;
            }
            let Some((_, rest)) = host.split_once('.') else {
                return false;
            };
            host = rest;
        }
    }
    pub(super) fn decision(&self, target: &Target, hint: Option<&Target>) -> Option<Decision> {
        if self.paused {
            return Some(Decision::Reject);
        }
        (self.matches(target) || hint.is_some_and(|h| self.matches(h))).then_some(Decision::Direct)
    }
}

async fn output(bin: &str, arg: &str) -> Option<String> {
    let result = tokio::time::timeout(
        Duration::from_secs(4),
        tokio::process::Command::new(bin)
            .arg(arg)
            .env("LC_ALL", "C")
            .kill_on_drop(true)
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output(),
    )
    .await
    .ok()?
    .ok()?;
    (result.status.success() && result.stdout.len() <= 1024 * 1024)
        .then(|| String::from_utf8_lossy(&result.stdout).into_owned())
}
async fn read(bin: &str) -> Option<Networks> {
    let stats = output(bin, "stats").await?;
    let dns = if field(&stats, "Connection State") == Some("Connected") {
        output("/usr/sbin/scutil", "--dns").await?
    } else {
        String::new()
    };
    Networks::parse(&stats, &dns)
}

unsafe extern "C" {
    fn notify_register_check(name: *const libc::c_char, token: *mut libc::c_int) -> u32;
    fn notify_check(token: libc::c_int, changed: *mut libc::c_int) -> u32;
    fn notify_cancel(token: libc::c_int) -> u32;
}
struct Notifications(i32);
impl Notifications {
    fn new() -> Option<Self> {
        let mut token = 0;
        // SAFETY: static C string, writable token and platform libSystem ABI.
        let rc = unsafe {
            notify_register_check(
                c"com.apple.system.config.network_change".as_ptr(),
                &mut token,
            )
        };
        (rc == 0).then(|| Self(token))
    }
    fn changed(&self) -> bool {
        let mut changed = 0;
        // SAFETY: the token is valid until Drop and the flag is writable.
        unsafe { notify_check(self.0, &mut changed) == 0 && changed != 0 }
    }
}
impl Drop for Notifications {
    fn drop(&mut self) {
        // SAFETY: this object owns one registration.
        unsafe {
            notify_cancel(self.0);
        }
    }
}
pub(super) async fn start(enabled: bool) -> Result<Live> {
    if !enabled || cfg!(test) {
        return Ok(Live::default());
    }
    let Some(bin) = [
        "/opt/cisco/secureclient/bin/vpn",
        "/opt/cisco/anyconnect/bin/vpn",
    ]
    .into_iter()
    .find(|p| std::path::Path::new(p).is_file()) else {
        return Ok(Live::default());
    };
    let notifications = Notifications::new();
    if let Some(n) = &notifications {
        n.changed();
    }
    let initial = read(bin).await.context("Cannot verify Cisco VPN routes")?;
    ensure!(!initial.paused, "Unsupported Cisco VPN policy");
    let live = Arc::new(RwLock::new(initial));
    let weak = Arc::downgrade(&live);
    tokio::spawn(async move {
        let mut last = std::time::Instant::now();
        let mut retry = false;
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            if weak.strong_count() == 0 {
                break;
            }
            let poll = if retry {
                5
            } else if notifications.is_some() {
                60
            } else {
                10
            };
            if !notifications.as_ref().is_some_and(Notifications::changed)
                && last.elapsed() < Duration::from_secs(poll)
            {
                continue;
            }
            last = std::time::Instant::now();
            let sample = read(bin).await;
            let Some(live) = weak.upgrade() else { break };
            retry = sample.is_none();
            // During reconnect a missing or truncated sample is not a
            // confirmed disconnect. Keep the previous protected routes.
            if let Some(next) = sample {
                *live.write().unwrap() = next;
            }
        }
    });
    Ok(live)
}
#[cfg(test)]
mod tests {
    use super::*;
    const STATS: &str = "Connection State: Connected\nTunnel Mode (IPv4): Split Include\nTunnel Mode (IPv6): Bypass All Traffic\nServer Address: 198.51.100.5\n[ Secured Routes (IPv4) ]\n 192.0.2.0 24\n[ End ]";
    const DNS: &str = "resolver #1\n domain : example.org\n nameserver[0] : 192.0.2.1\n flags : Supplemental\nresolver #2\n domain : external.test\n nameserver[0] : 203.0.113.2\n flags : Supplemental";
    #[test]
    fn secure_client_table_header_and_bad_rows() {
        let table = STATS.replace(
            "192.0.2.0 24",
            "Network      Subnet   Host(s)\n    192.0.2.0   24    256\n    203.0.113.1   32    1",
        );
        assert_eq!(Networks::parse(&table, DNS).unwrap().secured.len(), 2);
        for broken in [
            table.replace("203.0.113.1", "invalid"),
            table.replace("Host(s)", "Unknown"),
            STATS.replace("192.0.2.0 24", "Network    Subnet   Host(s)"),
        ] {
            assert!(Networks::parse(&broken, DNS).is_none());
        }
    }

    #[test]
    fn split_dns_control_and_route_changes() {
        let state = Networks::parse(STATS, DNS).unwrap();
        for h in [
            "198.51.100.5",
            "::ffff:192.0.2.22",
            "wiki.example.org.",
            "example.org",
        ] {
            assert!(state.matches(&Target::new(h, 443).unwrap()))
        }
        for h in ["notexample.org", "external.test", "203.0.113.2"] {
            assert!(!state.matches(&Target::new(h, 443).unwrap()))
        }
        assert_eq!(
            Networks::parse("Connection State: Disconnected", ""),
            Some(Networks::default())
        );
        assert!(
            Networks::parse(&STATS.replace("Split Include", "Tunnel All"), DNS)
                .unwrap()
                .paused
        );
        assert!(Networks::parse(&STATS.replace("24", "99"), DNS).is_none());
        assert!(Networks::parse(STATS, "").is_none());
        let v6 = STATS.replace("Bypass All Traffic", "Split Include")
            + "\n[ Secured Routes (IPv6) ]\n2001:db8:: 32\n";
        assert!(
            Networks::parse(&v6, DNS)
                .unwrap()
                .matches(&Target::new("2001:db8::a", 443).unwrap())
        );
    }
}
