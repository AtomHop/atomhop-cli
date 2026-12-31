use crate::target::Target;
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::Serialize;
use serde_yaml_ng::{Mapping, Value as V};
use std::collections::BTreeMap;

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Debug, Hash)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Vless,
    Hysteria2,
    Anytls,
    Trojan,
    Vmess,
}
impl Protocol {
    pub fn label(self) -> &'static str {
        match self {
            Self::Vless => "vless",
            Self::Hysteria2 => "hysteria2",
            Self::Anytls => "anytls",
            Self::Trojan => "trojan",
            Self::Vmess => "vmess",
        }
    }
}

#[derive(Clone)]
pub struct Reality {
    pub public: [u8; 32],
    pub short: [u8; 8],
}
#[derive(Clone)]
pub struct Ws {
    pub path: String,
    pub headers: BTreeMap<String, String>,
}
#[derive(Clone)]
pub struct Node {
    pub index: usize,
    pub name: String,
    pub kind: Protocol,
    pub addr: Target,
    pub family: Option<u8>,
    pub password: String,
    pub uuid: [u8; 16],
    pub tls: bool,
    pub sni: String,
    pub pin: Option<[u8; 32]>,
    pub alpn: Vec<Vec<u8>>,
    pub udp: bool,
    pub ws: Option<Ws>,
    pub reality: Option<Reality>,
    pub vision: bool,
    pub xudp: bool,
    pub salamander: Option<Vec<u8>>,
    pub ports: Vec<u16>,
    pub hop_interval: u64,
    pub cipher: String,
    pub client_hello: Option<String>,
}

pub(super) fn boolean(v: &V, default: bool) -> Result<bool> {
    Ok(match v {
        V::Bool(b) => *b,
        V::Null => default,
        V::Number(n) if n.as_u64() == Some(0) => false,
        V::Number(n) if n.as_u64() == Some(1) => true,
        V::String(s) => match s.trim().to_ascii_lowercase().as_str() {
            "yes" | "true" | "1" | "on" => true,
            "no" | "false" | "0" | "off" => false,
            _ => bail!("boolean"),
        },
        _ => bail!("boolean"),
    })
}
pub(super) fn number(v: &V) -> Option<u16> {
    match v {
        V::Number(n) => n.as_u64()?.try_into().ok(),
        V::String(s) if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) => s.parse().ok(),
        _ => None,
    }
}
pub(super) fn allowed(m: &Mapping, keys: &[&str]) -> bool {
    m.keys()
        .all(|k| k.as_str().is_some_and(|s| keys.contains(&s)))
}
pub fn hex_bytes(s: &str) -> Result<Vec<u8>> {
    ensure!(
        s.len().is_multiple_of(2) && s.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid hex"
    );
    (0..s.len())
        .step_by(2)
        .map(|i| Ok(u8::from_str_radix(&s[i..i + 2], 16)?))
        .collect()
}
pub(super) fn valid_name(s: &str) -> bool {
    !s.trim().is_empty()
        && s.trim() == s
        && s.len() <= 180
        && !s.chars().any(char::is_control)
        && !s.contains([',', '\n'])
        && !s.contains("://")
        && !matches!(s, "REJECT" | "DIRECT" | "auto")
}
fn port_list(s: &str) -> Result<Vec<u16>> {
    let mut out = vec![];
    for item in s.split(',') {
        let (a, b) = item.split_once(['-', ':']).unwrap_or((item, item));
        let low: u16 = a.trim().parse().context("ports")?;
        let high: u16 = b.trim().parse().context("ports")?;
        ensure!(
            low > 0 && low <= high && out.len() + ((high - low) as usize) < 4096,
            "ports"
        );
        out.extend(low..=high);
    }
    out.sort_unstable();
    out.dedup();
    Ok(out)
}

impl Node {
    pub fn parse(index: usize, v: &V) -> Result<Self> {
        let map = v.as_mapping().context("node")?;
        let text = |key: &'static str| -> Result<&str> {
            if v[key].is_null() {
                return Ok("");
            }
            v[key].as_str().context(key)
        };
        let option = |key: &'static str, default| boolean(&v[key], default).context(key);
        let name = text("name")?.to_owned();
        ensure!(valid_name(&name), "name");
        let kind = match text("type")?.to_ascii_lowercase().as_str() {
            "hy2" | "hysteria2" => Protocol::Hysteria2,
            "vless" => Protocol::Vless,
            "anytls" => Protocol::Anytls,
            "trojan" => Protocol::Trojan,
            "vmess" => Protocol::Vmess,
            _ => bail!("type"),
        };
        // Identify common unsupported options by field without echoing an
        // arbitrary key supplied inside a private YAML document.
        for field in [
            "grpc-opts",
            "h2-opts",
            "http-opts",
            "xhttp-opts",
            "reality",
            "ech-opts",
            "ws-path",
            "ws-headers",
            "up",
            "down",
            "up-speed",
            "down-speed",
            "auth-str",
            "dialer-proxy",
            "interface-name",
            "routing-mark",
            "ip",
            "certificate",
            "private-key",
            "encryption",
            "packet-addr",
            "udp-over-tcp",
            "disable-sni",
            "idle-session-check-interval",
            "idle-session-timeout",
            "min-idle-session",
        ] {
            ensure!(!map.contains_key(field), "{field}");
        }
        ensure!(
            allowed(
                map,
                &[
                    "name",
                    "type",
                    "server",
                    "port",
                    "uuid",
                    "password",
                    "udp",
                    "tls",
                    "skip-cert-verify",
                    "sni",
                    "servername",
                    "alpn",
                    "fingerprint",
                    "client-fingerprint",
                    "network",
                    "ws-opts",
                    "flow",
                    "packet-encoding",
                    "reality-opts",
                    "alterId",
                    "alter-id",
                    "cipher",
                    "smux",
                    "obfs",
                    "obfs-password",
                    "ports",
                    "hop-interval",
                    "ip-version",
                    "tfo",
                    "mptcp"
                ]
            ),
            "unknown-option"
        );
        let hostname = text("server")?;
        ensure!(!hostname.is_empty(), "server");
        let port = number(&v["port"]).filter(|&p| p > 0).context("port")?;
        let addr = Target::new(hostname, port).context("server")?;
        let family = match text("ip-version")? {
            "" | "dual" => None,
            "ipv4" => Some(4),
            "ipv6" => Some(6),
            _ => bail!("ip-version"),
        };
        let (mut uuid, mut password) = ([0; 16], String::new());
        match kind {
            Protocol::Vless | Protocol::Vmess => {
                uuid = *uuid::Uuid::parse_str(text("uuid")?)
                    .context("uuid")?
                    .as_bytes()
            }
            _ => {
                password = match &v["password"] {
                    V::String(s) => s.clone(),
                    V::Number(n) => n.to_string(),
                    V::Bool(b) => b.to_string(),
                    _ => bail!("password"),
                };
                ensure!(!password.is_empty() && password.len() <= 4096, "password")
            }
        }
        let mandatory = matches!(
            kind,
            Protocol::Hysteria2 | Protocol::Trojan | Protocol::Anytls
        );
        let tls = option("tls", mandatory)?;
        ensure!(!mandatory || tls, "tls");
        let udp = option("udp", true)?;
        let sni = match (text("servername")?, text("sni")?) {
            ("", "") => hostname,
            (s, "") | ("", s) => s,
            (a, b) if a == b => a,
            _ => bail!("sni"),
        }
        .to_owned();
        if tls {
            crate::tls::name(&sni).context("sni")?;
        }
        let pin = match text("fingerprint")? {
            "" => None,
            s => Some(
                hex_bytes(&s.replace(':', ""))
                    .context("fingerprint")?
                    .try_into()
                    .ok()
                    .context("fingerprint")?,
            ),
        };
        ensure!(
            !option("skip-cert-verify", false)? || pin.is_some(),
            "skip-cert-verify"
        );
        ensure!(tls || pin.is_none(), "fingerprint");
        for field in ["mptcp", "tfo"] {
            ensure!(!option(field, false)?, "{field}");
        }
        if !v["smux"].is_null() {
            ensure!(
                v["smux"].is_mapping() && !boolean(&v["smux"]["enabled"], true).context("smux")?,
                "smux"
            )
        }
        let alpn = match &v["alpn"] {
            V::Null => vec![],
            V::Sequence(seq) => seq
                .iter()
                .map(|s| {
                    s.as_str()
                        .filter(|s| !s.is_empty() && s.len() < 256)
                        .map(|s| s.as_bytes().to_vec())
                        .context("alpn")
                })
                .collect::<Result<Vec<_>>>()?,
            _ => bail!("alpn"),
        };
        let ws = match text("network")? {
            "" | "tcp" if v["ws-opts"].is_null() => None,
            "ws" if matches!(kind, Protocol::Vless | Protocol::Vmess | Protocol::Trojan) => {
                let opts = &v["ws-opts"];
                if !opts.is_null() {
                    ensure!(
                        allowed(
                            opts.as_mapping().context("ws-opts")?,
                            &["path", "headers", "max-early-data"]
                        ),
                        "ws-opts"
                    );
                }
                ensure!(
                    opts["max-early-data"].is_null() || number(&opts["max-early-data"]) == Some(0),
                    "ws-opts.max-early-data"
                );
                let path = if opts["path"].is_null() {
                    "/"
                } else {
                    opts["path"].as_str().context("ws-opts.path")?
                };
                ensure!(
                    path.starts_with('/') && !path.contains(['\r', '\n']),
                    "ws-opts.path"
                );
                let mut headers = BTreeMap::new();
                if !opts["headers"].is_null() {
                    for (k, val) in opts["headers"].as_mapping().context("ws-opts.headers")? {
                        let k = k.as_str().context("ws-opts.headers")?;
                        let val = val.as_str().context("ws-opts.headers")?;
                        http::HeaderName::from_bytes(k.as_bytes()).context("ws-opts.headers")?;
                        http::HeaderValue::from_str(val).context("ws-opts.headers")?;
                        headers.insert(k.to_owned(), val.to_owned());
                    }
                }
                Some(Ws {
                    path: path.into(),
                    headers,
                })
            }
            _ => bail!("network"),
        };
        let reality = if !v["reality-opts"].is_null() {
            ensure!(
                kind == Protocol::Vless && tls && ws.is_none() && pin.is_none(),
                "reality-opts"
            );
            let r = &v["reality-opts"];
            ensure!(
                allowed(
                    r.as_mapping().context("reality-opts")?,
                    &["public-key", "short-id"]
                ),
                "reality-opts"
            );
            let public = URL_SAFE_NO_PAD
                .decode(
                    r["public-key"]
                        .as_str()
                        .context("reality-opts.public-key")?
                        .trim_end_matches('='),
                )
                .context("reality-opts.public-key")?
                .try_into()
                .ok()
                .context("reality-opts.public-key")?;
            let sid = if r["short-id"].is_null() {
                ""
            } else {
                r["short-id"].as_str().context("reality-opts.short-id")?
            };
            let raw = hex_bytes(sid).context("reality-opts.short-id")?;
            ensure!(raw.len() <= 8, "reality-opts.short-id");
            let mut short = [0; 8];
            short[..raw.len()].copy_from_slice(&raw);
            Some(Reality { public, short })
        } else {
            None
        };
        let vision = match text("flow")? {
            "" => false,
            "xtls-rprx-vision" if reality.is_some() => true,
            _ => bail!("flow"),
        };
        let xudp = match text("packet-encoding")? {
            "" => vision,
            "xudp" if kind == Protocol::Vless => true,
            _ => bail!("packet-encoding"),
        };
        let cipher = match text("cipher")? {
            "" => "auto",
            "auto" | "aes-128-gcm" if kind == Protocol::Vmess => text("cipher")?,
            _ => bail!("cipher"),
        }
        .to_string();
        for field in ["alterId", "alter-id"] {
            ensure!(
                v[field].is_null() || kind == Protocol::Vmess && number(&v[field]) == Some(0),
                "alterId"
            );
        }
        let salamander = match text("obfs")? {
            "" if v["obfs-password"].is_null() => None,
            "salamander" if kind == Protocol::Hysteria2 => {
                let key = text("obfs-password")?;
                ensure!(!key.is_empty() && key.len() <= 4096, "obfs-password");
                Some(key.as_bytes().to_owned())
            }
            _ => bail!("obfs"),
        };
        let ports = if !v["ports"].is_null() {
            ensure!(kind == Protocol::Hysteria2, "ports");
            port_list(text("ports")?)?
        } else {
            vec![]
        };
        ensure!(
            v["hop-interval"].is_null() || !ports.is_empty(),
            "hop-interval"
        );
        ensure!(
            kind != Protocol::Hysteria2 || alpn.is_empty() || alpn == [b"h3".to_vec()],
            "alpn"
        );
        ensure!(tls || alpn.is_empty(), "alpn");
        ensure!(
            kind != Protocol::Hysteria2 || http::HeaderValue::from_str(&password).is_ok(),
            "password"
        );
        let hop_interval = if v["hop-interval"].is_null() {
            30
        } else {
            number(&v["hop-interval"])
                .filter(|&n| n >= 5)
                .context("hop-interval")? as u64
        };
        let client_hello = match text("client-fingerprint")? {
            "" => None,
            "chrome" if reality.is_some() => Some("chrome".into()),
            _ => bail!("client-fingerprint"),
        };
        Ok(Self {
            index,
            name,
            kind,
            addr,
            family,
            password,
            uuid,
            tls,
            sni,
            pin,
            alpn,
            udp,
            ws,
            reality,
            vision,
            xudp,
            salamander,
            ports,
            hop_interval,
            cipher,
            client_hello,
        })
    }
}
