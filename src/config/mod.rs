mod credentials;
pub mod import;
pub(crate) mod node;
pub mod overwrite;
pub(crate) mod tuning;
use crate::target::Target;
use anyhow::{Context, Result, bail, ensure};
use ipnet::IpNet;
pub use node::{Node, Protocol, Reality};
use serde::Serialize;
use serde_yaml_ng::Value as V;
use std::{collections::HashSet, io::Read, path::Path};

#[derive(Serialize, Clone, Debug)]
pub struct Skipped {
    pub index: usize,
    pub field: String,
}
impl Skipped {
    pub(crate) fn summary(items: &[Self]) -> String {
        items
            .iter()
            .take(12)
            .map(|w| format!("{} {}", w.index, w.field))
            .collect::<Vec<_>>()
            .join(", ")
    }
}
#[derive(Debug, PartialEq, Clone, Copy)]
pub enum Decision {
    Direct,
    Reject,
    Group,
    Fixed(usize),
}
enum Matcher {
    All,
    Net(IpNet),
    Domain(String),
    Suffix(String),
    Keyword(String),
    Port(u16),
}
struct Rule {
    test: Matcher,
    action: Decision,
}
#[derive(Clone, PartialEq, Eq, Serialize, Debug, Default)]
pub struct Capture {
    pub scope: Option<String>,
    pub uids: Vec<u32>,
    pub cgroups: Vec<String>,
    #[cfg(target_os = "macos")]
    pub applications: Vec<String>,
    #[cfg(target_os = "macos")]
    pub trial_seconds: Option<u16>,
}

// A scope constrains which applications we may capture. Never normalize a
// malformed subtree to its parent or silently expand it to the cgroup root.
fn valid_subtree(path: &str) -> bool {
    path.strip_prefix("/sys/fs/cgroup/").is_some_and(|suffix| {
        let path = suffix.strip_suffix('/').unwrap_or(suffix);
        path.split('/')
            .all(|part| !matches!(part, "" | "." | "..") && !part.chars().any(char::is_control))
    })
}

impl Capture {
    pub fn transparent(&self) -> bool {
        #[cfg(target_os = "macos")]
        return !self.applications.is_empty();
        #[cfg(target_os = "linux")]
        {
            !self.uids.is_empty() || !self.cgroups.is_empty()
        }
    }
    fn parse(v: &V) -> Result<Self> {
        let mut c = Self::default();
        if v.is_null() {
            return Ok(c);
        }
        ensure!(
            node::allowed(
                v.as_mapping().context("capture")?,
                &["mode", "include", "scope", "trial-seconds"]
            ),
            "unknown capture option"
        );
        match v["mode"].as_str() {
            Some("explicit") => {
                ensure!(
                    v.get("include").is_none()
                        && v.get("scope").is_none()
                        && v.get("trial-seconds").is_none(),
                    "explicit capture cannot specify targets or a trial duration"
                );
                return Ok(c);
            }
            Some("transparent") => {}
            _ => bail!("unknown capture mode"),
        }
        #[cfg(target_os = "linux")]
        ensure!(
            v.get("trial-seconds").is_none(),
            "trial-seconds requires an external provider"
        );
        if let Some(scope) = v.get("scope") {
            let path = scope.as_str().context("capture.scope")?;
            ensure!(valid_subtree(path), "invalid capture scope");
            c.scope = Some(path.into());
        }
        for m in v["include"]
            .as_sequence()
            .context("capture.include required")?
        {
            match m["platform"].as_str() {
                Some("linux") => {
                    ensure!(
                        node::allowed(
                            m.as_mapping().context("capture.include")?,
                            &["platform", "uid", "cgroup"]
                        ),
                        "unknown Linux match"
                    );
                    // Choose by the supplied keys before decoding the value.
                    // A misspelled UID must not select an entire cgroup.
                    ensure!(
                        m.get("uid").is_some() != m.get("cgroup").is_some(),
                        "each Linux match needs exactly one UID or cgroup"
                    );
                    if let Some(raw) = m.get("uid") {
                        let uid = raw.as_u64().context("invalid UID")?;
                        ensure!(uid > 0 && uid < u32::MAX as u64, "invalid UID");
                        c.uids.push(uid as u32);
                    } else {
                        let path = m["cgroup"].as_str().context("capture.cgroup")?;
                        ensure!(
                            valid_subtree(path)
                                && path
                                    .bytes()
                                    .all(|b| b.is_ascii_alphanumeric() || b"-./_:@".contains(&b)),
                            "invalid cgroup"
                        );
                        c.cgroups.push(path.into());
                    }
                }
                Some("macos") => {
                    #[cfg(target_os = "macos")]
                    {
                        ensure!(
                            node::allowed(
                                m.as_mapping().context("capture.include")?,
                                &["platform", "process"]
                            ),
                            "use an exact process selector; identity constraints cannot be translated"
                        );
                        let name = m["process"].as_str().context("capture.process required")?;
                        c.applications.push(name.to_owned());
                    }
                }
                _ => bail!("unknown capture platform (expected linux or macos)"),
            }
        }
        c.uids.sort_unstable();
        c.uids.dedup();
        c.cgroups.sort();
        c.cgroups.dedup();
        #[cfg(target_os = "macos")]
        {
            crate::capture::validate_targets(&c.applications)?;
            c.applications.sort_unstable();
            if let Some(raw) = v.get("trial-seconds") {
                c.trial_seconds = Some(
                    raw.as_u64()
                        .filter(|s| (10..=120).contains(s))
                        .context("trial-seconds must be 10 through 120")?
                        as u16,
                );
            }
            c.uids.clear();
            c.cgroups.clear();
            c.scope = None;
        }
        #[cfg(target_os = "linux")]
        ensure!(c.transparent(), "no Linux capture target");
        ensure!(
            c.uids.len() + c.cgroups.len() <= 32,
            "too many capture selectors"
        );
        Ok(c)
    }
}
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize)]
#[serde(rename_all = "lowercase")]
#[derive(serde::Deserialize)]
#[cfg_attr(feature = "cli", derive(clap::ValueEnum))]
pub enum WarpMode {
    Off,
    Auto,
    Required,
}
pub struct Config {
    pub port: u16,
    pub nodes: Vec<Node>,
    pub skipped: Vec<Skipped>,
    pub members: Vec<usize>,
    pub group: String,
    pub capture: Capture,
    pub warp: WarpMode,
    rules: Vec<Rule>,
}

fn check_keys(val: &V, keys: &[&str], part: &str) -> Result<()> {
    ensure!(
        val.is_null() || val.as_mapping().is_some_and(|m| node::allowed(m, keys)),
        "unknown or invalid {part} option"
    );
    Ok(())
}

impl Config {
    #[cfg(all(target_os = "macos", any(not(feature = "cli"), test)))]
    pub(crate) fn pool(
        port: u16,
        nodes: Vec<Node>,
        group: String,
        members: Vec<usize>,
        warp: WarpMode,
    ) -> Self {
        Self {
            port,
            nodes,
            group,
            members,
            skipped: vec![],
            capture: Capture::default(),
            warp,
            rules: vec![Rule {
                test: Matcher::All,
                action: Decision::Group,
            }],
        }
    }
    pub fn report_skipped(&self) {
        for skip in &self.skipped {
            eprintln!("skipped={} field={}", skip.index, skip.field);
        }
    }
    pub fn read(path: &Path) -> Result<Self> {
        Self::read_limited(path).map_err(crate::error::or(crate::error::INVALID))
    }
    fn read_limited(path: &Path) -> Result<Self> {
        let mut options = std::fs::OpenOptions::new();
        options.read(true);
        // A FIFO passed accidentally during reload must not stall the routing loop.
        std::os::unix::fs::OpenOptionsExt::custom_flags(&mut options, libc::O_NONBLOCK);
        let file = options.open(path).context("cannot open config")?;
        ensure!(file.metadata()?.is_file(), "expected a regular config file");
        let mut data = Vec::new();
        file.take(4 * 1024 * 1024 + 1).read_to_end(&mut data)?;
        ensure!(data.len() <= 4 * 1024 * 1024, "configuration exceeds 4 MiB");
        Self::parse(&data)
    }
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let mut doc: V = serde_yaml_ng::from_slice(bytes).map_err(|e| {
            anyhow::anyhow!(
                "invalid YAML at line {}",
                e.location().map_or(0, |p| p.line())
            )
        })?;
        check_keys(
            &doc,
            &[
                "mixed-port",
                "allow-lan",
                "mode",
                "proxies",
                "proxy-groups",
                "rules",
                "atomhop",
            ],
            "root",
        )?;
        ensure!(
            !node::boolean(&doc["allow-lan"], false)?,
            "allow-lan must be false"
        );
        ensure!(
            doc["mode"].is_null() || doc["mode"].as_str() == Some("rule"),
            "mode must be rule"
        );
        let port = if doc["mixed-port"].is_null() {
            7897
        } else {
            node::number(&doc["mixed-port"])
                .filter(|p| *p > 0)
                .context("mixed-port")?
        };
        let mut nodes = Vec::new();
        let mut skipped = Vec::new();
        let mut names = HashSet::new();
        credentials::preserve(&mut doc, bytes)?;
        let list = doc["proxies"]
            .as_sequence()
            .context("proxies list required")?;
        ensure!(list.len() <= 4096, "too many nodes");
        for (i, row) in list.iter().enumerate() {
            match Node::parse(i + 1, row) {
                Ok(node) => {
                    ensure!(
                        names.insert(node.name.clone()),
                        "duplicate proxy name at item {}",
                        i + 1
                    );
                    nodes.push(node)
                }
                Err(e) => skipped.push(Skipped {
                    index: i + 1,
                    field: e.to_string(),
                }),
            }
        }
        ensure!(
            !nodes.is_empty(),
            "no valid nodes ({})",
            Skipped::summary(&skipped)
        );
        let options = &doc["atomhop"];
        check_keys(options, &["selection", "capture", "warp"], "atomhop")?;
        let sel = &options["selection"];
        check_keys(sel, &["group", "mode"], "selection")?;
        ensure!(
            sel["mode"].is_null() || sel["mode"].as_str() == Some("auto"),
            "selection.mode must be auto"
        );
        check_keys(&options["warp"], &["mode"], "warp")?;
        let warp = match &options["warp"]["mode"] {
            V::Null => WarpMode::Off,
            V::String(s) => match &**s {
                "auto" => WarpMode::Auto,
                "off" => WarpMode::Off,
                "required" => WarpMode::Required,
                _ => bail!("invalid warp.mode"),
            },
            _ => bail!("invalid warp.mode"),
        };
        let capture = Capture::parse(&options["capture"])?;
        let lookup = |name: &str| {
            nodes
                .iter()
                .position(|n| n.name == name)
                .context("unknown or invalid proxy reference")
        };
        let (group, members) = if doc["proxy-groups"].is_null() {
            ("PROXY".to_owned(), (0..nodes.len()).collect::<Vec<_>>())
        } else {
            let groups = doc["proxy-groups"].as_sequence().context("proxy-groups")?;
            ensure!(groups.len() == 1, "expected one managed select group");
            let g = &groups[0];
            check_keys(g, &["type", "name", "proxies"], "group")?;
            ensure!(
                g["type"].as_str() == Some("select"),
                "unsupported group type"
            );
            let name = g["name"].as_str().context("group.name")?;
            let mut members = vec![];
            for entry in g["proxies"].as_sequence().context("group.proxies")? {
                let candidate = entry.as_str().context("group member")?;
                if candidate == "REJECT" {
                    continue;
                }
                let idx = lookup(candidate)?;
                ensure!(!members.contains(&idx), "duplicate group member");
                members.push(idx);
            }
            (name.to_owned(), members)
        };
        ensure!(
            !members.is_empty() && node::valid_name(&group) && !names.contains(&group),
            "invalid or empty group"
        );
        ensure!(
            sel["group"].is_null() || sel["group"].as_str() == Some(&group),
            "selection group missing"
        );
        let action = |token: &str| -> Result<Decision> {
            Ok(match token {
                "DIRECT" => Decision::Direct,
                "REJECT" => Decision::Reject,
                s if s == group => Decision::Group,
                s => Decision::Fixed(lookup(s)?),
            })
        };
        let mut rules = vec![];
        if !doc["rules"].is_null() {
            for (i, row) in doc["rules"]
                .as_sequence()
                .context("rules list required")?
                .iter()
                .enumerate()
            {
                ensure!(
                    !matches!(
                        rules.last(),
                        Some(Rule {
                            test: Matcher::All,
                            ..
                        })
                    ),
                    "rule after MATCH"
                );
                let parts = row
                    .as_str()
                    .context("rule syntax")?
                    .split(',')
                    .map(str::trim)
                    .collect::<Vec<_>>();
                let (test, token) = match &parts[..] {
                    ["MATCH", a] => (Matcher::All, *a),
                    [kind @ ("IP-CIDR" | "IP-CIDR6"), cidr, a]
                    | [kind @ ("IP-CIDR" | "IP-CIDR6"), cidr, a, "no-resolve"] => {
                        let net = cidr.parse::<IpNet>().context("invalid network rule")?;
                        ensure!(
                            net.addr().is_ipv6() == (*kind == "IP-CIDR6"),
                            "wrong IP family in rule"
                        );
                        (Matcher::Net(net), *a)
                    }
                    ["DOMAIN", s, a] if !s.is_empty() => {
                        (Matcher::Domain(s.to_ascii_lowercase()), *a)
                    }
                    ["DOMAIN-SUFFIX", s, a] if !s.is_empty() => {
                        (Matcher::Suffix(s.to_ascii_lowercase()), *a)
                    }
                    ["DOMAIN-KEYWORD", s, a] if !s.is_empty() => {
                        (Matcher::Keyword(s.to_ascii_lowercase()), *a)
                    }
                    ["DST-PORT", p, a] => {
                        let port = p.parse::<u16>().context("invalid port rule")?;
                        ensure!(
                            port > 0 && p.bytes().all(|v| v.is_ascii_digit()),
                            "invalid port rule"
                        );
                        (Matcher::Port(port), *a)
                    }
                    _ => bail!("unsupported rule at item {}", i + 1),
                };
                rules.push(Rule {
                    test,
                    action: action(token)?,
                });
            }
            ensure!(
                matches!(
                    rules.last(),
                    Some(Rule {
                        test: Matcher::All,
                        ..
                    })
                ),
                "rules must end in MATCH"
            );
        }
        #[cfg(target_os = "macos")]
        ensure!(
            !capture.transparent() || port >= 1024,
            "capture needs an unprivileged mixed port"
        );
        Ok(Self {
            port,
            nodes,
            skipped,
            members,
            group,
            capture,
            warp,
            rules,
        })
    }
    pub fn decide(&self, target: &Target) -> Decision {
        let ip = target.ip();
        let name = ip.is_none().then(|| target.host.trim_end_matches('.'));
        self.rules
            .iter()
            .find(|r| r.matches(ip, name, target.port))
            .map_or(Decision::Group, |r| r.action)
    }
}

impl Rule {
    fn matches(&self, ip: Option<std::net::IpAddr>, name: Option<&str>, port: u16) -> bool {
        match &self.test {
            Matcher::All => true,
            Matcher::Net(net) => ip.is_some_and(|addr| net.contains(&addr)),
            Matcher::Domain(s) => name.is_some_and(|n| n == s),
            Matcher::Suffix(s) => name
                .is_some_and(|n| n == s || n.strip_suffix(&**s).is_some_and(|p| p.ends_with('.'))),
            Matcher::Keyword(s) => name.is_some_and(|n| n.contains(&**s)),
            Matcher::Port(p) => port == *p,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn mixed_table() {
        let config = Config::parse(include_bytes!("../../tests/fixtures/mixed.yaml")).unwrap();
        let good = config
            .nodes
            .iter()
            .map(|n| (n.index, n.kind.label()))
            .collect::<Vec<_>>();
        assert_eq!(
            good,
            [
                (1, "hysteria2"),
                (4, "vmess"),
                (7, "anytls"),
                (9, "vless"),
                (11, "trojan")
            ]
        );
        assert_eq!(
            config.skipped.iter().map(|n| n.index).collect::<Vec<_>>(),
            [2, 3, 5, 6, 8, 10]
        );
        let h = &config.nodes[0];
        assert_eq!(h.addr.port, 443);
        assert!(h.udp);
        assert_eq!(h.password, "00045");
        assert_eq!(config.nodes[2].password, "false");
        assert_eq!(config.nodes[4].password, "YES");
        assert!(config.nodes[3].ws.is_some());
        assert!(
            !serde_json::to_string(&config.skipped)
                .unwrap()
                .contains("redacted-fixture")
        );
    }
    #[test]
    fn capture_scope_is_never_inferred_from_bad_input() {
        use serde_yaml_ng::from_str;
        for s in [
            "{mode: explicit, scope: /sys/fs/cgroup/unit}",
            "{mode: explicit, include: []}",
        ] {
            assert!(Capture::parse(&from_str(s).unwrap()).is_err());
        }
        for s in [
            "/sys/fs/cgroup",
            "/sys/fs/cgroup/.",
            "/sys/fs/cgroup//",
            "/sys/fs/cgroup/unit/../unit",
            "/sys/fs/cgroup/unit//child",
        ] {
            assert!(!valid_subtree(s));
        }
        assert!(valid_subtree("/sys/fs/cgroup/system.slice/client.service/"));
        for attrs in [
            "uid: '19001', cgroup: /sys/fs/cgroup/unit",
            "uid: null, cgroup: /sys/fs/cgroup/unit",
            "uid: 19001, cgroup: null",
            "uid: 19001, cgroup: /sys/fs/cgroup/unit",
            "uid: true",
            "uid: 0",
            "uid: 4294967295",
            "cgroup: /sys/fs/cgroup/.",
        ] {
            let value = format!("{{mode: transparent, include: [{{platform: linux, {attrs}}}]}}");
            assert!(Capture::parse(&from_str(&value).unwrap()).is_err());
        }
    }
    #[test]
    fn rule_order_and_bad_group() {
        let yaml = include_str!("../../examples/basic.yaml");
        let c = Config::parse(yaml.as_bytes()).unwrap();
        assert_eq!(c.decide(&"127.1.2.3:80".parse().unwrap()), Decision::Direct);
        assert_eq!(
            c.decide(&"example.invalid:443".parse().unwrap()),
            Decision::Reject
        );
        assert_eq!(
            c.decide(&"notexample.invalid:443".parse().unwrap()),
            Decision::Group
        );
        for bad in [
            yaml.replace("[A, REJECT]", "[B]"),
            yaml.replace("mixed-port: 7897", "mixed-port: false"),
            yaml.replace("MATCH,PROXY", "MATCH,unknown"),
            yaml.replace("type: trojan", "type: ssh"),
            yaml.replace("allow-lan: false", "allow-lan: true"),
        ] {
            assert!(Config::parse(bad.as_bytes()).is_err());
        }
    }
}
