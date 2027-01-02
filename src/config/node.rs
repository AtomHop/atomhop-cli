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
    pub tuning: super::tuning::Tuning,
    pub password: String,
    pub uuid: [u8; 16],
    pub tls: bool,
    pub sni: String,
    pub pin: Option<[u8; 32]>,
    /// Disables TLS certificate verification for ordinary TLS/QUIC nodes when no pin or REALITY is set.
    pub skip_cert_verify: bool,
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
    for item in s.split([',', '/']) {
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

// These labels are display-only. Never fetch an icon or keep the labels in a profile.
pub(super) const DISPLAY_FIELDS: &[&str] = &["custom-label", "description", "icon", "remark"];

impl Node {
    pub fn parse(index: usize, v: &V) -> Result<Self> {
        Self::parse_with_defaults(index, v, 4)
    }
    // Keep the defaults that generated each saved identity until it has been validated.
    pub(crate) fn previous(v: &V, version: u8) -> Result<Self> {
        Self::parse_with_defaults(1, v, version)
    }
    fn parse_with_defaults(index: usize, v: &V, version: u8) -> Result<Self> {
        let legacy = version == 1;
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
        ] {
            ensure!(!map.contains_key(field), "{field}");
        }
        for field in DISPLAY_FIELDS {
            if let Some(value) = map.get(*field) {
                ensure!(value.is_string(), "display-metadata");
            }
        }
        const OPTIONS: &[&str] = &[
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
            "mptcp",
            "up",
            "down",
            "udp-mtu",
            "idle-session-check-interval",
            "idle-session-timeout",
            "min-idle-session",
            "disable-reuse",
        ];
        ensure!(
            map.keys().all(|k| k
                .as_str()
                .is_some_and(|s| OPTIONS.contains(&s) || DISPLAY_FIELDS.contains(&s))),
            "unknown-option"
        );
        let hostname = text("server")?;
        ensure!(!hostname.is_empty(), "server");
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
        let port = if v["port"].is_null() && !ports.is_empty() {
            ports[0]
        } else {
            number(&v["port"]).filter(|&p| p > 0).context("port")?
        };
        let (mut tuning, hop_interval) = super::tuning::Tuning::parse(kind, v)?;
        let addr = Target::new(hostname, port).context("server")?;
        let family = match text("ip-version")? {
            "" | "dual" => None,
            "ipv4" => Some(4),
            "ipv6" => Some(6),
            "ipv4-prefer" => {
                tuning.prefer = Some(4);
                None
            }
            "ipv6-prefer" => {
                tuning.prefer = Some(6);
                None
            }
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
        let udp = option("udp", legacy || kind == Protocol::Hysteria2)?;
        let mut sni = match (text("servername")?, text("sni")?) {
            ("", "") => hostname,
            (s, "") | ("", s) => s,
            (a, b) if a == b => a,
            _ => bail!("sni"),
        }
        .to_owned();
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
        let skip_requested = option("skip-cert-verify", false)?;
        ensure!(tls || !skip_requested, "skip-cert-verify");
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
        let mut alpn = match &v["alpn"] {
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
                        // Host is case insensitive. Duplicate spellings must not choose
                        // different destinations for the TLS and HTTP handshakes.
                        let key = if !legacy && k.eq_ignore_ascii_case("host") {
                            "Host"
                        } else {
                            k
                        };
                        ensure!(
                            headers.insert(key.to_owned(), val.to_owned()).is_none(),
                            "ws-opts.headers"
                        );
                    }
                }
                if tls && !legacy {
                    if v["alpn"].is_null() {
                        alpn.push(b"http/1.1".to_vec());
                    }
                    if let Some(host) = headers.get("Host") {
                        if kind != Protocol::Trojan
                            && text("servername")?.is_empty()
                            && text("sni")?.is_empty()
                        {
                            // A Host header may include a port. TLS accepts the name alone.
                            let authority = host
                                .parse::<http::uri::Authority>()
                                .context("ws-opts.headers.Host")?;
                            ensure!(!host.contains('@'), "ws-opts.headers.Host");
                            sni = authority.host().trim_matches(['[', ']']).to_owned();
                        }
                    } else {
                        let host = if kind == Protocol::Trojan {
                            &sni
                        } else {
                            &addr.host
                        };
                        let host = if host.contains(':') {
                            format!("[{host}]")
                        } else {
                            host.clone()
                        };
                        headers.insert("Host".into(), host);
                    }
                }
                Some(Ws {
                    path: path.into(),
                    headers,
                })
            }
            _ => bail!("network"),
        };
        if tls {
            crate::tls::name(&sni).context("sni")?;
        }
        if version >= 3 && kind == Protocol::Trojan && ws.is_none() && v["alpn"].is_null() {
            alpn = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        }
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
            "" => {
                if legacy {
                    vision
                } else {
                    kind == Protocol::Vless
                }
            }
            "xudp" if kind == Protocol::Vless => true,
            _ => bail!("packet-encoding"),
        };
        let cipher = match text("cipher")? {
            "" => "auto",
            // Some exporters add these VMess defaults to VLESS rows.
            "auto" if kind == Protocol::Vless => "auto",
            "auto" | "aes-128-gcm" if kind == Protocol::Vmess => text("cipher")?,
            _ => bail!("cipher"),
        }
        .to_string();
        for field in ["alterId", "alter-id"] {
            ensure!(
                v[field].is_null()
                    || matches!(kind, Protocol::Vmess | Protocol::Vless)
                        && number(&v[field]) == Some(0),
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
        ensure!(
            kind != Protocol::Hysteria2 || alpn.is_empty() || alpn == [b"h3".to_vec()],
            "alpn"
        );
        ensure!(tls || alpn.is_empty(), "alpn");
        ensure!(
            kind != Protocol::Hysteria2 || http::HeaderValue::from_str(&password).is_ok(),
            "password"
        );
        let client_hello = match text("client-fingerprint")? {
            "" => None,
            "chrome" if tls && kind != Protocol::Hysteria2 => Some("chrome".into()),
            _ => bail!("client-fingerprint"),
        };
        Ok(Self {
            index,
            name,
            kind,
            addr,
            family,
            tuning,
            password,
            uuid,
            tls,
            sni,
            pin,
            skip_cert_verify: version >= 4 && skip_requested && pin.is_none() && reality.is_none(),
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

#[cfg(test)]
mod tests {
    use super::*;

    fn row(kind: &str) -> V {
        let mut v =
            serde_yaml_ng::from_str::<V>("{name: demo, server: 127.0.0.1, port: 8443, tls: true}")
                .unwrap();
        v["type"] = kind.into();
        if matches!(kind, "vless" | "vmess") {
            v["uuid"] = "8c02caa2-bcd4-49bc-9e00-f0b939c65c2c".into();
        } else {
            v["password"] = "test".into();
        }
        v
    }

    #[test]
    fn tcp_alpn_families_hopping_and_reuse() {
        let mut v = row("trojan");
        let n = Node::parse(1, &v).unwrap();
        assert_eq!(n.alpn, [b"h2".to_vec(), b"http/1.1".to_vec()]);
        v["alpn"] = V::Sequence(vec![]);
        assert!(Node::parse(1, &v).unwrap().alpn.is_empty());
        v["alpn"] = serde_yaml_ng::from_str("[custom]").unwrap();
        for (text, family, pref) in [
            ("ipv4", Some(4), None),
            ("ipv6", Some(6), None),
            ("ipv4-prefer", None, Some(4)),
            ("ipv6-prefer", None, Some(6)),
            ("dual", None, None),
        ] {
            v["server"] = "example.org".into();
            v["ip-version"] = text.into();
            let n = Node::parse(1, &v).unwrap();
            assert_eq!((n.family, n.tuning.prefer), (family, pref));
            assert_eq!(n.alpn, [b"custom".to_vec()]);
        }
        let mut v = row("hysteria2");
        v.as_mapping_mut().unwrap().remove("port");
        v["ports"] = "443/445-446".into();
        v["hop-interval"] = "2-12".into();
        v["up"] = 50.into();
        v["down"] = "10 MBps".into();
        v["udp-mtu"] = 1000.into();
        let n = Node::parse(1, &v).unwrap();
        assert_eq!(n.ports, [443, 445, 446]);
        assert_eq!(n.addr.port, 443);
        assert_eq!((n.hop_interval, n.tuning.hop_max), (5, Some(12)));
        assert_eq!(
            (n.tuning.up, n.tuning.down, n.tuning.udp_mtu),
            (6250000, 10000000, 1000)
        );
        let mut v = row("anytls");
        v["idle-session-check-interval"] = 5.into();
        v["idle-session-timeout"] = 60.into();
        v["min-idle-session"] = 3.into();
        v["disable-reuse"] = true.into();
        let policy = Node::parse(1, &v).unwrap().tuning.idle;
        assert_eq!(
            (
                policy.check,
                policy.timeout,
                policy.minimum,
                policy.disable_reuse
            ),
            (30, 60, 3, true)
        );
    }
    #[test]
    fn protocol_udp_defaults_and_overrides() {
        for kind in ["anytls", "trojan", "vless", "vmess", "hy2", "hysteria2"] {
            let mut n = row(kind);
            let default = matches!(kind, "hy2" | "hysteria2");
            assert_eq!(Node::parse(1, &n).unwrap().udp, default);
            for (value, expected) in [
                (V::Bool(true), true),
                (V::Bool(false), false),
                (V::Null, default),
                ("0".into(), false),
                ("on".into(), true),
            ] {
                n["udp"] = value;
                let node = Node::parse(1, &n).unwrap();
                assert_eq!(node.udp, expected);
                assert_eq!(node.xudp, kind == "vless");
            }
            n["udp"] = "sometimes".into();
            assert!(Node::parse(1, &n).is_err());
        }
        let mut n = row("vless");
        n["udp"] = true.into();
        assert!(Node::parse(1, &n).unwrap().xudp);
        n["packet-encoding"] = "xudp".into();
        assert!(Node::parse(1, &n).unwrap().xudp);
        n["packet-encoding"] = "other".into();
        assert!(Node::parse(1, &n).is_err());
    }

    #[test]
    fn secure_websocket_names_and_protocols() {
        for kind in ["vless", "vmess", "trojan"] {
            let mut n = row(kind);
            n["network"] = "ws".into();
            let base = Node::parse(1, &n).unwrap();
            assert_eq!(base.alpn, [b"http/1.1".to_vec()]);
            assert_eq!(base.ws.unwrap().headers["Host"], "127.0.0.1");
            n["ws-opts"]["headers"]["hOsT"] = "ws.example.test:8443".into();
            let parsed = Node::parse(1, &n).unwrap();
            assert_eq!(
                parsed.sni,
                if kind == "trojan" {
                    "127.0.0.1"
                } else {
                    "ws.example.test"
                }
            );
            assert_eq!(parsed.ws.unwrap().headers["Host"], "ws.example.test:8443");
            n["servername"] = "tls.example.test".into();
            n["alpn"] = V::Sequence(vec!["custom".into()]);
            let explicit = Node::parse(1, &n).unwrap();
            assert_eq!(explicit.sni, "tls.example.test");
            assert_eq!(explicit.alpn, [b"custom".to_vec()]);
            assert_eq!(explicit.ws.unwrap().headers["Host"], "ws.example.test:8443");
            n["ws-opts"]["headers"]["Host"] = "other.test".into();
            assert!(Node::parse(1, &n).is_err());
            n["ws-opts"] = V::Null;
            n["alpn"] = V::Sequence(vec![]);
            let without = Node::parse(1, &n).unwrap();
            assert!(without.alpn.is_empty());
            assert_eq!(
                without.ws.unwrap().headers["Host"],
                if kind == "trojan" {
                    "tls.example.test"
                } else {
                    "127.0.0.1"
                }
            );
        }
        let mut n = row("vless");
        n["network"] = "ws".into();
        n["ws-opts"]["headers"]["Host"] = "bad@ws.example.test".into();
        assert!(Node::parse(1, &n).is_err());
        n["ws-opts"]["headers"]["Host"] = "[2001:db8::1]:443".into();
        assert_eq!(Node::parse(1, &n).unwrap().sni, "2001:db8::1");
        n["tls"] = false.into();
        let plain = Node::parse(1, &n).unwrap();
        assert!(!plain.tls && plain.alpn.is_empty());
    }

    #[test]
    fn skip_cert_verify_respects_pin_reality_and_tls() {
        let mut n = row("trojan");
        assert!(!Node::parse(1, &n).unwrap().skip_cert_verify);
        n["skip-cert-verify"] = true.into();
        assert!(Node::parse(1, &n).unwrap().skip_cert_verify);
        assert!(!Node::previous(&n, 3).unwrap().skip_cert_verify);
        n["fingerprint"] = "00".repeat(32).into();
        assert!(!Node::parse(1, &n).unwrap().skip_cert_verify);

        let mut reality = row("vless");
        reality["skip-cert-verify"] = true.into();
        reality["reality-opts"] = serde_yaml_ng::from_str(
            "{public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA, short-id: 01020304}",
        )
        .unwrap();
        assert!(!Node::parse(1, &reality).unwrap().skip_cert_verify);

        let mut plain = row("vless");
        plain["tls"] = false.into();
        plain["skip-cert-verify"] = true.into();
        assert!(Node::parse(1, &plain).is_err());
    }
}
