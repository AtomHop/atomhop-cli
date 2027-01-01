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
    pub ignored: Vec<usize>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    rules: Vec<String>,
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
        let mut lines = text
            .lines()
            .enumerate()
            .map(|(i, v)| (i + 1, v.trim()))
            .filter(|(_, v)| !v.is_empty() && !v.starts_with('#') && *v != "---" && *v != "...");
        let mut out = Self::default();
        let Some((first, header)) = lines.next() else {
            return Ok(out);
        };
        if !header.starts_with("rules:") {
            return Err(invalid(first));
        }
        let rows: Vec<_> = lines.collect();
        // Only block sequences of scalar rules. No external rule providers,
        // aliases or folded strings: diagnostics identify a physical line.
        for &(i, s) in &rows {
            let s = s.strip_prefix("- ").ok_or_else(|| invalid(i))?.trim_start();
            if s.starts_with(['&', '*', '!', '|', '>']) || s.is_empty() {
                return Err(invalid(i));
            }
        }
        if rows.len() > 2048 {
            return Err(invalid(rows[2048].0));
        }
        let doc: Document = serde_yaml_ng::from_str(text)
            .map_err(|e| invalid(e.location().map_or(first, |l| l.line())))?;
        if doc.rules.len() != rows.len() {
            return Err(invalid(first));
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
        self.rules.is_empty()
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
