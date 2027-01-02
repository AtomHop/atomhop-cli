//! An optional ordered prefix for routing. The host always owns the fallback.
//! Do not include input strings in errors or send them to a status subscriber.
use super::{Decision, Matcher, Rule, Target};
use crate::error;
use anyhow::{Context, Result, ensure};
use ipnet::IpNet;
use serde::Deserialize;
use std::{io::Read, os::unix::fs::OpenOptionsExt, path::Path};

const LIMIT: usize = 128 * 1024;
#[derive(Default)]
pub struct Overwrite {
    rules: Vec<Rule>,
    pub(crate) dns: Vec<http::Uri>,
    pub ignored: Vec<usize>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    #[serde(default)]
    rules: Vec<String>,
    #[serde(default)]
    dns: Option<Dns>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct Dns {
    proxy_server_nameserver: Vec<String>,
}

fn invalid(line: usize) -> anyhow::Error {
    error::message(error::INVALID, format!("Invalid overwrite at line {line}"))
}

pub(crate) fn domain(s: &str) -> Option<String> {
    let host = s.strip_suffix('.').unwrap_or(s);
    (host.len() <= 253
        && host.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
        })
        && host.bytes().any(|b| b.is_ascii_alphabetic()))
    .then(|| host.to_ascii_lowercase())
}

impl Overwrite {
    pub fn parse(input: &[u8]) -> Result<Self> {
        ensure!(input.len() <= LIMIT, "Overwrite exceeds 128 KiB");
        let text = std::str::from_utf8(input)
            .map_err(|_| invalid(1))?
            .trim_start_matches('\u{feff}');
        let mut out = Self::default();
        let mut rows = Vec::new();
        let mut servers = Vec::new();
        let mut first = 0;
        let mut in_dns = false;
        let mut dns_header = None;
        for (offset, raw) in text.lines().enumerate() {
            let i = offset + 1;
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') || matches!(line, "---" | "...") {
                continue;
            }
            if first == 0 {
                first = i;
            }
            let key = line.split(" #").next().unwrap().trim_end();
            match key {
                "rules:" | "rules: []" => {
                    in_dns = false;
                    continue;
                }
                "dns:" => {
                    in_dns = true;
                    dns_header = Some(i);
                    continue;
                }
                "proxy-server-nameserver:" if in_dns => continue,
                _ => {}
            }
            let value = line
                .strip_prefix("- ")
                .ok_or_else(|| invalid(i))?
                .trim_start();
            if value.starts_with(['&', '*', '!', '|', '>']) || value.is_empty() {
                return Err(invalid(i));
            }
            if in_dns {
                if servers.len() == 8 {
                    return Err(invalid(i));
                }
                servers.push(i);
            } else {
                if rows.len() == 2048 {
                    return Err(invalid(i));
                }
                rows.push((i, line));
            }
        }
        if first == 0 {
            return Ok(out);
        }
        let doc: Document = serde_yaml_ng::from_str(text)
            .map_err(|e| invalid(e.location().map_or(first, |l| l.line())))?;
        if doc.rules.len() != rows.len() {
            return Err(invalid(first));
        }
        if let Some(i) = dns_header {
            let dns = doc.dns.ok_or_else(|| invalid(i))?.proxy_server_nameserver;
            if dns.is_empty() || dns.len() != servers.len() {
                return Err(invalid(i));
            }
            for (url, line) in dns.into_iter().zip(servers) {
                let uri: http::Uri = url.parse().map_err(|_| invalid(line))?;
                let authority = uri.authority().ok_or_else(|| invalid(line))?;
                let host = authority
                    .host()
                    .trim_start_matches('[')
                    .trim_end_matches(']');
                let suffix = &authority.as_str()[authority.host().len()..];
                if !url.starts_with("https://")
                    || url.contains(['#', '@', '?', '\\'])
                    || url.len() > 1024
                    || uri.path() == "/"
                    || !uri.path().starts_with('/')
                    || !host.is_ascii()
                    || (host.parse::<std::net::IpAddr>().is_err()
                        && (domain(host).is_none() || host.contains('_') || host.ends_with('.')))
                    || (!suffix.is_empty() && authority.port_u16().is_none_or(|p| p == 0))
                    || out.dns.contains(&uri)
                {
                    return Err(invalid(line));
                }
                out.dns.push(uri);
            }
        }
        for (row, (i, _)) in doc.rules.iter().zip(rows) {
            let parts: Vec<_> = row.split(',').map(str::trim).collect();
            // Validate the action before deciding whether the fallback is
            // protected. An ignored rule must not conceal a spelling mistake.
            let action = |value: &str| match value {
                "DIRECT" => Ok(Decision::Direct),
                "PROXY" => Ok(Decision::Group),
                "REJECT" => Ok(Decision::Reject),
                _ => Err(invalid(i)),
            };
            let (test, value) = match parts.as_slice() {
                ["MATCH", s] => {
                    action(s)?;
                    out.ignored.push(i);
                    continue;
                }
                ["DOMAIN", s, a] => (Matcher::Domain(domain(s).ok_or_else(|| invalid(i))?), *a),
                ["DOMAIN-SUFFIX", s, a] => {
                    (Matcher::Suffix(domain(s).ok_or_else(|| invalid(i))?), *a)
                }
                [kind @ ("IP-CIDR" | "IP-CIDR6"), s, a]
                | [kind @ ("IP-CIDR" | "IP-CIDR6"), s, a, "no-resolve"] => {
                    let net = s.parse::<IpNet>().map_err(|_| invalid(i))?;
                    if net.addr().is_ipv6() != (*kind == "IP-CIDR6") {
                        return Err(invalid(i));
                    }
                    if net.prefix_len() == 0 {
                        action(a)?;
                        out.ignored.push(i);
                        continue;
                    }
                    (Matcher::Net(net.trunc()), *a)
                }
                _ => return Err(invalid(i)),
            };
            out.rules.push(Rule {
                test,
                action: action(value)?,
            });
        }
        Ok(out)
    }

    pub fn read(path: Option<&Path>) -> Result<Self> {
        let Some(path) = path else {
            return Ok(Self::default());
        };
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
            .open(path)
            .context("Cannot open overwrite file")?;
        ensure!(
            file.metadata()?.is_file(),
            "Expected a regular overwrite file"
        );
        let mut bytes = Vec::new();
        file.take(LIMIT as u64 + 1).read_to_end(&mut bytes)?;
        let rules = Self::parse(&bytes).map_err(error::or(error::INVALID))?;
        for line in &rules.ignored {
            eprintln!("Ignored fallback at overwrite line {line}")
        }
        Ok(rules)
    }

    pub fn len(&self) -> usize {
        self.rules.len()
    }
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty() && self.dns.is_empty()
    }
    pub fn dns_len(&self) -> usize {
        self.dns.len()
    }

    pub(crate) fn decide(&self, target: &Target, hint: Option<&Target>) -> Option<Decision> {
        if self.rules.is_empty() {
            return None;
        }
        let ip = target.ip().map(|ip| ip.to_canonical());
        let name =
            if ip.is_none() { Some(target) } else { hint }.map(|t| t.host.trim_end_matches('.'));
        self.rules
            .iter()
            .find(|r| r.matches(ip, name, target.port))
            .map(|r| r.action)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn dst(s: &str) -> Target {
        Target::new(s, 443).unwrap()
    }
    #[test]
    fn ordering_and_protected_tail() {
        let policy=Overwrite::parse(b"# local\nrules:\n - DOMAIN,api.example.org,PROXY\n - 'DOMAIN-SUFFIX,EXAMPLE.ORG,DIRECT'\n - IP-CIDR,192.0.2.0/24,REJECT,no-resolve\n - MATCH,DIRECT\n - IP-CIDR,0.0.0.0/0,PROXY\n - IP-CIDR6,::/0,DIRECT\n - IP-CIDR6,2001:db8::/32,DIRECT\n").unwrap();
        assert_eq!(policy.ignored, [6, 7, 8]);
        assert_eq!(policy.len(), 4);
        let ip = dst("192.0.2.4");
        for (s, expected) in [
            ("api.EXAMPLE.org.", Some(Decision::Group)),
            ("example.org", Some(Decision::Direct)),
            ("sub.example.org", Some(Decision::Direct)),
            ("notexample.org", None),
            ("example.org.bad", None),
            ("::ffff:192.0.2.4", Some(Decision::Reject)),
            ("2001:db8::1", Some(Decision::Direct)),
            ("192.0.3.1", None),
        ] {
            assert_eq!(policy.decide(&dst(s), None), expected)
        }
        assert_eq!(
            policy.decide(&ip, Some(&dst("sub.example.org"))),
            Some(Decision::Direct)
        );
        assert_eq!(
            policy.decide(&ip, Some(&dst("else.test"))),
            Some(Decision::Reject)
        );
    }
    #[test]
    fn invalid_actions_block_saving_even_on_protected_fallbacks() {
        for rule in [
            "MATCH,DIREKT",
            "MATCH,",
            "IP-CIDR,0.0.0.0/0,PROX",
            "IP-CIDR6,::/0,,no-resolve",
        ] {
            let input = format!("rules:\n - DOMAIN,docs.example.org,PROXY\n - {rule}");
            let err = Overwrite::parse(input.as_bytes()).err().unwrap();
            assert_eq!(err.to_string(), "Invalid overwrite at line 3");
        }
    }

    #[test]
    fn node_dns_is_separate_and_strict() {
        let dns = "dns:\n  proxy-server-nameserver:\n    - https://dns.google/dns-query\n    - https://[2606:4700:4700::1111]:8443/dns-query\n";
        let p = Overwrite::parse(dns.as_bytes()).unwrap();
        assert_eq!(p.len(), 0);
        assert_eq!(p.dns_len(), 2);
        assert!(!p.is_empty());
        for text in [
            format!("{dns}rules:\n - MATCH,DIRECT"),
            format!("rules:\n - DOMAIN,x.net,DIRECT\n{dns}"),
        ] {
            assert_eq!(Overwrite::parse(text.as_bytes()).unwrap().dns_len(), 2);
        }
        for url in [
            "http://secret.org/dns",
            "https://secret.org:0/dns",
            "https://secret.org:99999/dns",
            "https://secret.org/",
            "https://secret.org/dns?a",
            "https://me@secret.org/dns",
            "https://secret.org/dns#x",
            "https://secret.org/dns\n    - https://secret.org/dns",
        ] {
            let text = format!("dns:\n  proxy-server-nameserver:\n    - {url}");
            let msg = Overwrite::parse(text.as_bytes()).err().unwrap().to_string();
            assert!(msg.starts_with("Invalid overwrite at line "));
            assert!(!msg.contains("secret"));
        }
        for text in [
            "dns:",
            "dns:\n  proxy-server-nameserver: []",
            "dns:\n  nameserver:\n    - https://secret.org/dns",
        ] {
            assert!(Overwrite::parse(text.as_bytes()).is_err());
        }
    }
    #[test]
    fn invalid_input_is_redacted() {
        for text in [
            "rules:\n - DOMAIN,ok.org,DIRECT\n - DOMAIN,private.test,unknown",
            "rules: [MATCH,DIRECT]",
            "rules:\n - IP-CIDR6,192.0.2.0/24,DIRECT",
            "dns: true",
            "rules:\n - DOMAIN-SUFFIX,*,DIRECT",
            "rules:\n - &a DOMAIN,private.test,PROXY\n - *a",
            "rules:\n - IP-CIDR,192.0.2.0/33,DIRECT",
            "rules:\n - DOMAIN,ok.org,PROXY\nproxies: []",
        ] {
            let e = Overwrite::parse(text.as_bytes()).err().unwrap().to_string();
            assert!(!e.contains("private"));
            assert!(e.starts_with("Invalid overwrite at line "));
        }
        assert!(Overwrite::parse(&vec![0; LIMIT + 1]).is_err());
        assert!(Overwrite::parse(b"").unwrap().is_empty());
        assert!(Overwrite::parse(b"rules: []").unwrap().is_empty());
    }
}
