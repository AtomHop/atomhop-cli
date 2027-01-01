//! The provider receives a loopback port and exact user selections only.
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
    #[serde(default)]
    pub(super) desktop: Option<Vec<(Vec<String>, u16)>>,
    #[serde(default)]
    pub(super) approval: bool,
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
                && !id.starts_with('-'),
            "expected one exact application identifier or executable name"
        );
        ensure!(
            ![
                "io.atomhop.",
                "com.apple.",
                "com.cisco.",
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
                            | "vpnagentd"
                            | "vpnui"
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
            desktop: None,
            approval: false,
        }
    }
    pub(super) fn count(&self) -> usize {
        if self.approval {
            return 1;
        }
        self.desktop
            .as_ref()
            .map_or(self.applications.len() * 3, |ports| ports.len() + 3)
    }

    fn system(&self, ports: &[(Vec<String>, u16)]) -> Result<Value> {
        ensure!(
            self.port >= 1024
                && ports.len() <= 24
                && self.applications.is_empty()
                && self.trial.is_none_or(|t| (10..=120).contains(&t)),
            "Invalid desktop ports"
        );
        let proxy = |id: &str, port: u16| json!({"id":id,"name":id,"type":"socks5","host":"127.0.0.1","port":port,"sendDomain":true});
        let rule = |name: &str, process: &str, host: &str, proto: &str, action: &str| json!({"name":name,"processNames":process,"targetHosts":host,"targetPorts":"*","protocol":proto,"action":action,"enabled":true});
        let mut proxies = vec![proxy("system", self.port)];
        // Host restrictions on named BOTH rules would bypass every UDP flow.
        let mut rules = vec![
            rule(
                "Provider",
                concat!(
                    "io.atomhop.desktop;AtomHop;com.interceptsuite.ProxyBridge;ProxyBridge;",
                    "com.cisco.*;/Applications/Cisco/*;/opt/cisco/*;vpnagentd;vpnui;",
                    "mDNSResponder*;nesessionmanager;neagent"
                ),
                "*",
                "BOTH",
                "DIRECT",
            ),
            rule("Local", "*", LOCAL, "TCP", "DIRECT"),
        ];
        let mut seen = HashSet::new();
        let mut bound = HashSet::from([self.port]);
        for (i, (names, port)) in ports.iter().enumerate() {
            ensure!(
                *port >= 1024 && bound.insert(*port) && (1..=12).contains(&names.len()),
                "Invalid application route"
            );
            for name in names {
                ensure!(
                    seen.insert(name.to_ascii_lowercase()),
                    "Conflicting application ownership"
                );
                if name.starts_with('/') {
                    let path = name.strip_suffix(".app/*").unwrap_or(name);
                    ensure!(
                        name.len() <= 768
                            && !path.contains([';', ',', '*', '?'])
                            && !path.contains("/../")
                            && !path.chars().any(char::is_control)
                            && path.len() > 1,
                        "Invalid application path"
                    );
                } else {
                    validate_targets(std::slice::from_ref(name))?;
                    ensure!(
                        !matches!(
                            name.to_ascii_lowercase().as_str(),
                            "node" | "python" | "python3" | "bash" | "zsh" | "sh" | "terminal"
                        ),
                        "Shared executable"
                    );
                }
            }
            let id = format!("agent-{i}");
            proxies.push(proxy(&id, *port));
            rules.push(rule(&id, &names.join(";"), "*", "BOTH", &id));
        }
        rules.push(rule("System Route", "*", "*", "BOTH", "system"));
        Ok(
            json!({"name":"AtomHop","trafficLoggingEnabled":false,"dnsEnabled":true,
            "closeToMenuBar":false,"runAtStartup":false,"defaultProxyId":"system",
            "proxyConfigs":proxies,"proxyRules":rules}),
        )
    }

    pub(super) fn render(&self) -> Result<Value> {
        if self.approval {
            ensure!(
                self.applications.is_empty()
                    && self.port == 0
                    && self.desktop.is_none()
                    && self.trial == Some(10),
                "Invalid authorization request"
            );
            // No remote endpoint or catch-all rule. Release this session
            // immediately after receiving the provider's activation receipt.
            return Ok(
                json!({"name":"AtomHop","trafficLoggingEnabled":false,"dnsEnabled":true,
                "closeToMenuBar":false,"runAtStartup":false,"proxyConfigs":[],
                "proxyRules":[{"name":"Authorization","processNames":"io.atomhop.desktop","targetHosts":"*","targetPorts":"*","protocol":"BOTH","action":"DIRECT","enabled":true}]}),
            );
        }
        if let Some(ports) = &self.desktop {
            return self.system(ports);
        }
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
                rules.push(
                    json!({"name":label,"processNames":app,"targetHosts":hosts,"targetPorts":ports,
                    "protocol":proto,"action":if proxy {"atomhop"} else {"DIRECT"},"enabled":true}),
                );
            }
        }
        let doc = json!({"name":"AtomHop","trafficLoggingEnabled":false,"dnsEnabled":false,
            "closeToMenuBar":false,"runAtStartup":false,"defaultProxyId":"atomhop",
            "proxyConfigs":[{"id":"atomhop","name":"AtomHop","type":"socks5","host":"127.0.0.1","port":self.port,"sendDomain":false}],
            "proxyRules":rules});
        Ok(doc)
    }
}

pub fn profile(c: &Capture, port: u16) -> Result<Value> {
    Plan::new(c, port).render()
}
