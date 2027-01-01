//! The provider receives a loopback port and exact user selections only.
//! macOS and Windows use incompatible, case-sensitive JSON schemas.
use super::{Capture, Result};
use anyhow::ensure;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashSet;

const LOCAL: &str = concat!(
    "127.*.*.*;10.*.*.*;172.16.0.0-172.31.255.255;192.168.*.*;169.254.*.*;",
    "::1;fc00::-fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff;",
    "fe80::-febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff"
);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Plan {
    pub(super) applications: Vec<String>,
    pub(super) port: u16,
    pub(super) trial: Option<u16>,
}

pub fn validate_targets(targets: &[String]) -> Result<()> {
    ensure!(
        (1..=32).contains(&targets.len()),
        "select 1 to 32 applications for this platform"
    );
    let mut seen = HashSet::new();
    for name in targets {
        let lower = name.to_ascii_lowercase();
        let id = lower.strip_suffix(".exe").unwrap_or(&lower);
        ensure!(
            name.len() <= 180
                && !id.is_empty()
                && id.split('.').all(|part| !part.is_empty()
                    && part
                        .bytes()
                        .all(|v| v.is_ascii_alphanumeric() || b"-_".contains(&v)))
                && !id.starts_with('-')
                && (!cfg!(windows) || lower.ends_with(".exe")),
            "expected one exact application identifier or executable name"
        );
        ensure!(
            ![
                "io.atomhop.",
                "com.apple.",
                "com.interceptsuite.",
                "com.mplab.dihomo"
            ]
            .iter()
            .any(|prefix| id.starts_with(prefix))
                && !matches!(
                    id.rsplit('.').next(),
                    Some(
                        "atomhop"
                            | "atomhop-desktop"
                            | "proxybridge"
                            | "proxybridge_cli"
                            | "proxybridgecore"
                            | "dihomo"
                            | "mihomo"
                            | "sshd"
                            | "ssh"
                            | "scp"
                            | "sftp"
                            | "system"
                            | "svchost"
                            | "launchd"
                            | "configd"
                            | "mdnsresponder"
                            | "warp-svc"
                            | "usque"
                    )
                ),
            "protected application"
        );
        ensure!(seen.insert(lower), "duplicate application selector");
    }
    Ok(())
}

impl Plan {
    pub(super) fn new(c: &Capture, port: u16) -> Self {
        Self {
            applications: c.applications.clone(),
            port,
            trial: c.trial_seconds,
        }
    }
    pub(super) fn count(&self) -> usize {
        self.applications.len() * 3
    }

    pub(super) fn render(&self) -> Result<Value> {
        validate_targets(&self.applications)?;
        ensure!(
            self.port >= 1024 && self.trial.is_none_or(|v| (10..=120).contains(&v)),
            "invalid external provider parameters"
        );
        let mut rules = Vec::with_capacity(self.count());
        for app in &self.applications {
            // Use the same application in every rule. Some provider versions
            // treat a wildcard process specially for UDP, even with a host limit.
            for (label, hosts, ports, proto, proxy) in [
                ("Local", LOCAL, "*", "BOTH", false),
                ("SSH", "*", "22", "TCP", false),
                ("AtomHop", "*", "*", "BOTH", true),
            ] {
                #[cfg(target_os = "macos")]
                rules.push(
                    json!({"name":label,"processNames":app,"targetHosts":hosts,"targetPorts":ports,
                    "protocol":proto,"action":if proxy {"atomhop"} else {"DIRECT"},"enabled":true}),
                );
                #[cfg(windows)]
                rules.push(json!({"Name":label,"ProcessName":app,"TargetHosts":hosts,"TargetPorts":ports,"TargetDomains":"*",
                    "Protocol":proto,"Action":if proxy {"PROXY"} else {"DIRECT"},"IsEnabled":true,
                    "LocalhostViaProxy":false,"ProxyConfigId":if proxy {1} else {0}}));
            }
        }
        #[cfg(target_os = "macos")]
        let doc = json!({"name":"AtomHop","trafficLoggingEnabled":false,"dnsEnabled":false,
            "closeToMenuBar":false,"runAtStartup":false,"defaultProxyId":"atomhop",
            "proxyConfigs":[{"id":"atomhop","name":"AtomHop","type":"socks5","host":"127.0.0.1","port":self.port,"sendDomain":false}],
            "proxyRules":rules});
        #[cfg(windows)]
        let doc = json!({"Name":"AtomHop","IsTrafficLoggingEnabled":false,"NextProxyConfigId":2,"DefaultProxyConfigId":1,
            "ProxyConfigs":[{"Id":1,"Name":"AtomHop","Type":"SOCKS5","Host":"127.0.0.1","Port":self.port.to_string(),"SendDomainToProxy":false}],
            "ProxyRules":rules});
        Ok(doc)
    }
}

pub fn profile(c: &Capture, port: u16) -> Result<Value> {
    Plan::new(c, port).render()
}
