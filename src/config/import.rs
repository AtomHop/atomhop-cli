//! Import only standalone node definitions. Routing, listeners and capture are
//! configured locally, never by a downloaded subscription.
use super::{Config, Node, Skipped, V, WarpMode, credentials, node::DISPLAY_FIELDS};
use crate::{error, state::State};
use anyhow::{Context, Result, ensure};
use futures_util::StreamExt;
use serde_json::{Value, json};
#[cfg(feature = "cli")]
use std::io::Read;
use std::time::Duration;

pub const PROFILE: &str = "profile.json";
const MAX: usize = 4 * 1024 * 1024;

#[cfg_attr(feature = "cli", derive(clap::Args))]
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Options {
    /// Read a single HTTPS subscription URL from stdin instead of YAML.
    #[cfg_attr(feature = "cli", arg(long, conflicts_with = "reuse"))]
    #[serde(rename = "subscription")]
    url_stdin: bool,
    /// Reuse nodes from the previous import, replacing only local settings.
    #[cfg_attr(feature = "cli", arg(long))]
    reuse: bool,
    #[cfg_attr(feature = "cli", arg(long, default_value_t=17897, value_parser=clap::value_parser!(u16).range(1024..)))]
    mixed_port: u16,
    #[cfg_attr(feature = "cli", arg(long, value_enum, default_value = "off"))]
    warp_mode: WarpMode,
    /// Route just these exact applications through the external provider.
    #[cfg(target_os = "macos")]
    #[cfg_attr(feature = "cli", arg(long = "app"))]
    apps: Vec<String>,
    /// Automatically stop the external session after 10–120 seconds.
    #[cfg(target_os = "macos")]
    #[cfg_attr(feature = "cli", arg(long, requires="apps",value_parser=clap::value_parser!(u16).range(10..=120)))]
    trial_seconds: Option<u16>,
}

async fn download(input: &[u8]) -> Result<Vec<u8>> {
    fetch(input, reqwest::Client::builder()).await
}
async fn fetch(input: &[u8], builder: reqwest::ClientBuilder) -> Result<Vec<u8>> {
    request(input, builder, false).await
}
pub(crate) async fn request(
    input: &[u8],
    builder: reqwest::ClientBuilder,
    allow_http: bool,
) -> Result<Vec<u8>> {
    use reqwest::{Url, redirect::Policy};
    let url = std::str::from_utf8(input)
        .ok()
        .map(str::trim)
        .filter(|s| !s.contains(char::is_whitespace))
        .and_then(|s| Url::parse(s).ok())
        .filter(|u| {
            (u.scheme() == "https" || (allow_http && u.scheme() == "http"))
                && u.has_host()
                && u.username().is_empty()
                && u.password().is_none()
                && u.fragment().is_none()
        })
        .context("enter a single HTTPS subscription URL without user info or fragment")?;
    let response = builder
        .https_only(!allow_http)
        .redirect(Policy::none())
        .no_proxy()
        .user_agent(concat!(
            "AtomHop/",
            env!("CARGO_PKG_VERSION"),
            " (Clash-compatible)"
        ))
        .timeout(Duration::from_secs(20))
        .build()?
        .get(url)
        .send()
        .await
        .map_err(|_| anyhow::anyhow!("subscription request failed"))?;
    ensure!(
        response.status().is_success(),
        "subscription refused or redirected"
    );
    ensure!(
        response.content_length().unwrap_or(0) <= MAX as u64,
        "subscription exceeds 4 MiB"
    );
    let mut result = Vec::new();
    let mut body = response.bytes_stream();
    while let Some(part) = body.next().await {
        let bytes = part.map_err(|_| anyhow::anyhow!("subscription download interrupted"))?;
        ensure!(
            result.len() + bytes.len() <= MAX,
            "subscription exceeds 4 MiB"
        );
        result.extend_from_slice(&bytes);
    }
    Ok(result)
}

// Provider lists sometimes encode notices as loopback servers. Never dial
// those literal addresses from a URL import. Explicit local peers stay valid.
fn local_address(row: &V) -> bool {
    let Some(host) = row["server"].as_str() else {
        return false;
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    host == "localhost"
        || host.ends_with(".localhost")
        || host.parse::<std::net::IpAddr>().is_ok_and(|ip| {
            let ip = ip.to_canonical();
            ip.is_unspecified() || ip.is_loopback()
        })
}

pub(crate) struct Rows {
    pub valid: Vec<(Node, V)>,
    pub skipped: Vec<Skipped>,
}
pub(crate) fn rows(input: &[u8], remote: bool) -> Result<Rows> {
    ensure!(input.len() <= MAX, "YAML exceeds 4 MiB");
    let mut doc: V =
        serde_yaml_ng::from_slice(input).map_err(|_| anyhow::anyhow!("Invalid YAML"))?;
    credentials::preserve(&mut doc, input)
        .map_err(|_| anyhow::anyhow!("Invalid YAML credentials"))?;
    let list = doc
        .get_mut("proxies")
        .and_then(V::as_sequence_mut)
        .context("Expected a YAML proxies list")?;
    ensure!(list.len() <= 4096, "Too many servers");
    let mut valid = Vec::new();
    let mut skipped = Vec::new();
    // Keep the original one-based ordinal even when an earlier row was a local notice.
    for (i, mut row) in std::mem::take(list).into_iter().enumerate() {
        let index = i + 1;
        if remote && local_address(&row) {
            skipped.push(Skipped {
                index,
                field: "local-address".into(),
            });
            continue;
        }
        match Node::parse(index, &row) {
            Ok(node) => {
                if let Some(map) = row.as_mapping_mut() {
                    for field in DISPLAY_FIELDS {
                        map.remove(*field);
                    }
                }
                valid.push((node, row));
            }
            Err(err) => skipped.push(Skipped {
                index,
                field: match err.to_string().as_str() {
                    "password" | "uuid" | "obfs-password" => "credentials".into(),
                    field => field.to_owned(),
                },
            }),
        }
    }
    Ok(Rows { valid, skipped })
}

pub fn summary(config: &Config) -> Value {
    let nodes: Vec<_> = config
        .nodes
        .iter()
        .map(|n| json!({"name":n.name,"protocol":n.kind.label()}))
        .collect();
    json!({"schema":1,"nodes":nodes,"mixed_port":config.port,"warp_mode":config.warp,"capture":config.capture,"skipped":config.skipped.len(),"skip_reasons":config.skipped,
        "skip_cert_verify":config.nodes.iter().filter(|n| n.skip_cert_verify).count()})
}

fn prepare(input: &[u8], opts: &Options) -> Result<(Value, Value)> {
    let Rows { valid, skipped } = rows(input, opts.url_stdin)?;
    ensure!(
        !valid.is_empty(),
        "no valid nodes ({})",
        Skipped::summary(&skipped)
    );
    let list: Vec<_> = valid.into_iter().map(|(_, row)| row).collect();
    #[cfg(target_os = "linux")]
    let capture = json!({"mode":"explicit"});
    #[cfg(target_os = "macos")]
    let capture = if opts.apps.is_empty() {
        json!({"mode":"explicit"})
    } else {
        let include: Vec<_> = opts
            .apps
            .iter()
            .map(|name| json!({"platform":std::env::consts::OS,"process":name}))
            .collect();
        let mut c = json!({"mode":"transparent","include":include});
        if let Some(ttl) = opts.trial_seconds {
            c["trial-seconds"] = ttl.into();
        }
        c
    };
    // Avoid json!'s panic on mapping keys that cannot be represented as JSON.
    let proxies =
        serde_json::to_value(list).map_err(|_| anyhow::anyhow!("invalid proxy encoding"))?;
    let profile = json!({"mixed-port":opts.mixed_port,"allow-lan":false,"proxies":proxies,
        "atomhop":{"capture":capture,"warp":{"mode":opts.warp_mode}},
        "rules":["IP-CIDR,127.0.0.0/8,DIRECT","IP-CIDR,10.0.0.0/8,DIRECT","IP-CIDR,172.16.0.0/12,DIRECT",
            "IP-CIDR,192.168.0.0/16,DIRECT","IP-CIDR,169.254.0.0/16,DIRECT","IP-CIDR6,::1/128,DIRECT",
            "IP-CIDR6,fc00::/7,DIRECT","IP-CIDR6,fe80::/10,DIRECT","MATCH,PROXY"]});
    let bytes = serde_json::to_vec(&profile)?;
    ensure!(bytes.len() <= MAX, "generated profile exceeds 4 MiB");
    let config = Config::parse(&bytes)?;
    ensure!(config.skipped.is_empty(), "invalid generated profile");
    let mut info = summary(&config);
    info["skipped"] = skipped.len().into();
    info["skip_reasons"] = json!(skipped);
    Ok((profile, info))
}

#[cfg(feature = "cli")]
pub async fn run(state: &State, opts: Options) -> Result<Value> {
    let mut input = Vec::new();
    if !opts.reuse {
        let limit = if opts.url_stdin { 16384 } else { MAX };
        std::io::stdin()
            .lock()
            .take(limit as u64 + 1)
            .read_to_end(&mut input)?;
        ensure!(input.len() <= limit, "input too large");
    }
    import(state, opts, &input).await
}

/// Import bytes supplied by the host. No arguments, environment or stdin.
pub async fn import(state: &State, opts: Options, bytes: &[u8]) -> Result<Value> {
    ensure!(opts.mixed_port >= 1024, "invalid mixed port");
    ensure!(!(opts.reuse && opts.url_stdin), "conflicting sources");
    #[cfg(target_os = "macos")]
    ensure!(
        opts.trial_seconds.is_none() || !opts.apps.is_empty(),
        "trial needs an application"
    );
    let _lock = state
        .lock("instance.lock")
        .map_err(error::or(error::INSTANCE))?;
    let owned;
    let input = if opts.reuse {
        ensure!(bytes.is_empty(), "unexpected input");
        owned = state.read_profile()?;
        &owned[..]
    } else if opts.url_stdin {
        ensure!(bytes.len() <= 16384, "subscription URL too long");
        owned = download(bytes)
            .await
            .map_err(error::or(error::UNAVAILABLE))?;
        &owned[..]
    } else {
        bytes
    };
    let (profile, info) = prepare(input, &opts).map_err(error::or(error::INVALID))?;
    state.save(PROFILE, &profile)?;
    Ok(info)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::PrivatePkcs8KeyDer;
    use std::sync::Arc;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };
    use tokio_rustls::TlsAcceptor;

    #[tokio::test]
    async fn subscription_tls_redirect_and_truncated_download() -> Result<()> {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
        let cert = rcgen::CertificateParams::new(vec!["127.0.0.1".into()])?.self_signed(&key)?;
        let tls = rustls::ServerConfig::builder_with_provider(crate::tls::provider())
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
            )?;
        let server = TlsAcceptor::from(Arc::new(tls));
        let trust = reqwest::Certificate::from_der(cert.der().as_ref())?;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let url = format!(
            "https://{}/nodes?fixture=not-a-real-token",
            listener.local_addr()?
        );
        let h = tokio::spawn(async move {
            for reply in [
                "200 OK\r\nContent-Length: 11\r\n\r\nproxies: []",
                "307 Temporary Redirect\r\nLocation: /private\r\nContent-Length: 0\r\n\r\n",
                "200 OK\r\nContent-Length: 8\r\n\r\nno",
                "200 OK\r\nContent-Length: 4194305\r\n\r\n",
            ] {
                let (socket, _) = listener.accept().await.unwrap();
                let mut stream = server.accept(socket).await.unwrap();
                let mut header = Vec::new();
                while !header.ends_with(b"\r\n\r\n") {
                    header.push(stream.read_u8().await.unwrap());
                    assert!(header.len() < 4096);
                }
                assert!(header.starts_with(b"GET /nodes?fixture="));
                stream
                    .write_all(format!("HTTP/1.1 {reply}").as_bytes())
                    .await
                    .unwrap();
                stream.shutdown().await.unwrap();
            }
        });
        for i in 0..4 {
            let out = fetch(
                url.as_bytes(),
                reqwest::Client::builder().add_root_certificate(trust.clone()),
            )
            .await;
            if i == 0 {
                assert_eq!(out?, b"proxies: []");
            } else {
                assert!(!out.unwrap_err().to_string().contains("not-a-real-token"));
            }
        }
        h.await?;
        Ok(())
    }

    fn options(url_stdin: bool) -> Options {
        Options {
            url_stdin,
            reuse: false,
            mixed_port: 17897,
            warp_mode: WarpMode::Off,
            #[cfg(target_os = "macos")]
            apps: vec![],
            #[cfg(target_os = "macos")]
            trial_seconds: None,
        }
    }

    #[test]
    fn remote_import_preserves_verification_and_filters_local_notices() {
        let data = br#"proxies:
  - {name: a, type: anytls, server: a.test, port: 443, password: 00013, client-fingerprint: chrome, skip-cert-verify: true}
  - {name: b, type: vless, server: b.test, port: 443, uuid: 8c02caa2-bcd4-49bc-9e00-f0b939c65c2c, tls: true, cipher: auto, alterId: '0', flow: null, network: ws, ws-opts: {path: /ws, headers: {Host: c.test}}, client-fingerprint: chrome}
  - {name: c, type: trojan, server: c.test, port: 443, password: demo, client-fingerprint: chrome, skip-cert-verify: yes}
  - {name: d, type: hy2, server: d.test, port: 443, password: demo, skip-cert-verify: 1}
  - {name: notice, type: vmess, server: 127.0.0.1, port: 20003, uuid: 8c02caa2-bcd4-49bc-9e00-f0b939c65c2c}
  - {name: broken, type: invalid}
"#;
        let (profile, info) = prepare(data, &options(true)).unwrap();
        assert_eq!(info["skipped"], 2);
        assert_eq!(info["skip_cert_verify"], 3);
        assert_eq!(profile["proxies"][0]["password"], "00013");
        let cfg = Config::parse(&serde_json::to_vec(&profile).unwrap()).unwrap();
        assert_eq!(cfg.nodes.len(), 4);
        assert!(cfg.nodes.iter().all(|n| n.tls && n.pin.is_none()));
        assert!(cfg.nodes[0].skip_cert_verify);
        assert!(!cfg.nodes[1].skip_cert_verify);
        assert!(cfg.nodes[2].skip_cert_verify);
        assert!(cfg.nodes[3].skip_cert_verify);
        assert_eq!(cfg.nodes[1].ws.as_ref().unwrap().path, "/ws");
        assert!(!info.to_string().contains("00013"));
        for host in [
            "127.1.2.3",
            "::1",
            "::ffff:127.0.0.1",
            "LOCALHOST.",
            "x.localhost",
            "0.0.0.0",
            "::",
        ] {
            let input = format!(
                "proxies: [{{name: test, type: trojan, server: '{host}', port: 443, password: abc}}]"
            );
            assert!(prepare(input.as_bytes(), &options(true)).is_err());
            assert!(prepare(input.as_bytes(), &options(false)).is_ok());
        }
        for bad in ["null", "42", "[]", "proxies: 12"] {
            assert!(prepare(bad.as_bytes(), &options(true)).is_err());
        }
    }

    #[test]
    fn vless_rejects_non_defaults_and_bad_tls_hints() {
        for extra in [
            "cipher: aes-128-gcm",
            "alterId: 1",
            "alter-id: -1",
            "client-fingerprint: no-such-client",
            "fingerprint: chrome",
            "skip-cert-verify: maybe",
        ] {
            let input = format!(
                "proxies: [{{name: test, type: vless, server: v.test, port: 443, uuid: 8c02caa2-bcd4-49bc-9e00-f0b939c65c2c, tls: true, {extra}}}]"
            );
            assert!(prepare(input.as_bytes(), &options(true)).is_err());
        }
    }

    #[test]
    fn imported_resolvers_cannot_override_local_dns() {
        let input = br#"dns:
  enable: true
  proxy-server-nameserver: [https://untrusted.example.org/resolve]
  nameserver: [192.0.2.123]
proxies:
  - {name: node, type: trojan, server: server.example.org, port: 443, password: demo}
rules: [MATCH,DIRECT]"#;
        for remote in [false, true] {
            let (profile, report) = prepare(input, &options(remote)).unwrap();
            assert!(profile.get("dns").is_none());
            assert_eq!(profile["proxies"][0]["server"], "server.example.org");
            assert!(!format!("{profile}{report}").contains("untrusted"));
        }
    }
    #[test]
    fn nodes_only_preserves_scalar_spelling() {
        let opts = options(false);
        let (out, info) =
            prepare(include_bytes!("../../tests/fixtures/mixed.yaml"), &opts).unwrap();
        assert_eq!(info["skipped"], 6);
        assert_eq!(out["proxies"].as_array().unwrap().len(), 5);
        assert_eq!(out["proxies"][0]["password"], "00045");
        assert_eq!(out["proxies"][2]["password"], "false");
        assert!(!info.to_string().contains("password"));
    }

    #[test]
    fn metadata_is_never_stored_and_skips_use_source_positions() {
        let yaml = br#"proxies:
  - {name: notice, type: trojan, server: localhost, port: 443, password: secret}
  - {name: valid, type: trojan, server: example.test, port: 443, password: secret, icon: 'https://img.example.test/?token=private', custom-label: private, remark: private, description: private}
  - {name: bad, type: trojan, server: example.test, port: 444, password: secret, private-key-unknown: private}
  - {name: bad2, type: trojan, server: example.test, port: 445, password: secret, custom-label: {network: ws}}
  - {name: bad3, type: trojan, server: example.test, port: 446, password: secret, dialer-proxy: private}
"#;
        let (profile, info) = prepare(yaml, &options(true)).unwrap();
        assert_eq!(profile["proxies"].as_array().unwrap().len(), 1);
        assert!(!profile.to_string().contains("private"));
        assert_eq!(info["skipped"], 4);
        assert_eq!(
            info["skip_reasons"],
            json!([
                {"index":1,"field":"local-address"},{"index":3,"field":"unknown-option"},
                {"index":4,"field":"display-metadata"},{"index":5,"field":"dialer-proxy"}
            ])
        );
        for value in ["secret", "private", "token"] {
            assert!(!info.to_string().contains(value));
        }
        let bad = b"proxies: [{name: test, type: trojan, private-secret: private}]";
        let error = prepare(bad, &options(false)).unwrap_err().to_string();
        assert!(error.contains("1 unknown-option") && !error.contains("private"));
    }
}
