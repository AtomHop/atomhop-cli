//! WARP device registration. A durably recorded intent precedes the only POST.
//! A lost POST response must not turn a restart into a second device.
use crate::state::{State, epoch};
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use p256::pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey};
use reqwest::{Client, Method, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    net::{Ipv4Addr, Ipv6Addr},
    time::Duration,
};
use zeroize::Zeroizing;

const FILE: &str = "warp-device.json";
const API: &str = "https://api.cloudflareclient.com/v0a4471/reg";
pub const TERMS: &str = "https://www.cloudflare.com/application/terms/";

#[derive(Serialize, Deserialize)]
#[serde(tag = "stage", rename_all = "kebab-case")]
enum Journal {
    Creating {
        accepted: u64,
    },
    RateLimited {
        retry_after: u64,
    },
    Rejected {
        status: u16,
    },
    Enrolling {
        account: Account,
        secret: String,
        accepted: u64,
        retry_after: u64,
    },
    Ready {
        device: Device,
    },
}

#[derive(Serialize, Deserialize)]
struct Account {
    id: String,
    token: String,
}

#[derive(Serialize, Deserialize)]
pub struct Device {
    accepted: u64,
    account: Account,
    secret: String,
    pub pin: Vec<u8>,
    pub endpoint: Ipv4Addr,
    pub ipv4: Ipv4Addr,
    pub ipv6: Option<Ipv6Addr>,
}

impl Device {
    pub fn pkcs8(&self) -> Result<Zeroizing<Vec<u8>>> {
        let bytes = Zeroizing::new(
            B64.decode(&self.secret)
                .context("invalid device key encoding")?,
        );
        p256::SecretKey::from_pkcs8_der(&bytes)
            .map_err(|_| anyhow::anyhow!("invalid device key"))?;
        Ok(bytes)
    }
    pub fn tag(&self) -> Result<String> {
        let key = p256::SecretKey::from_pkcs8_der(&self.pkcs8()?)?;
        Ok(format!(
            "{:x}",
            Sha256::digest(key.public_key().to_public_key_der()?.as_bytes())
        )[..12]
            .to_owned())
    }
    fn validate(&self) -> Result<()> {
        self.pkcs8()?;
        p256::PublicKey::from_public_key_der(&self.pin)
            .map_err(|_| anyhow::anyhow!("invalid WARP peer pin"))?;
        ensure!(
            !self.endpoint.is_unspecified() && !self.ipv4.is_unspecified() && self.accepted > 0,
            "invalid WARP device state"
        );
        Ok(())
    }
}

struct Registrar<'a> {
    api: &'a str,
    client: Client,
}
struct Reply {
    code: StatusCode,
    value: Value,
    retry_after: u64,
}

impl<'a> Registrar<'a> {
    fn new(api: &'a str) -> Result<Self> {
        let client = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(6))
            .timeout(Duration::from_secs(15))
            .retry(reqwest::retry::never())
            .build()?;
        Ok(Self { api, client })
    }
    async fn request(&self, account: Option<&Account>, body: Value) -> Result<Reply> {
        let mut request = match account {
            None => self.client.request(Method::POST, self.api),
            Some(a) => {
                ensure!(
                    uuid::Uuid::parse_str(&a.id).is_ok(),
                    "invalid enrollment id"
                );
                self.client
                    .request(Method::PATCH, format!("{}/{}", self.api, a.id))
                    .bearer_auth(&a.token)
            }
        };
        request = request
            .header("CF-Client-Version", "a-6.35-4471")
            .header("User-Agent", "WARP for Android")
            .header("Content-Type", "application/json; charset=UTF-8")
            .json(&body);
        let mut resp = request.send().await.map_err(|e| {
            anyhow::anyhow!(
                "WARP registration {}",
                if e.is_timeout() {
                    "timed out"
                } else if e.is_connect() {
                    "connection failed"
                } else {
                    "transport error"
                }
            )
        })?;
        let code = resp.status();
        let retry_after = epoch().saturating_add(
            resp.headers()
                .get("retry-after")
                .and_then(|s| s.to_str().ok())
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(300)
                .max(60),
        );
        let mut bytes = Zeroizing::new(Vec::new());
        if code.is_success() {
            while let Some(chunk) = resp
                .chunk()
                .await
                .map_err(|_| anyhow::anyhow!("incomplete WARP registration response"))?
            {
                ensure!(
                    bytes.len() + chunk.len() <= 256 * 1024,
                    "oversize WARP registration response"
                );
                bytes.extend_from_slice(&chunk);
            }
        }
        let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        Ok(Reply {
            code,
            value,
            retry_after,
        })
    }

    async fn register(&self, s: &State, consent: bool) -> Result<Device> {
        let _guard = s.lock("warp.lock")?;
        let mut stage = s.load::<Journal>(FILE)?;
        match stage {
            Some(Journal::Ready { device }) => {
                device.validate()?;
                return Ok(device);
            }
            Some(Journal::Creating { .. }) => {
                bail!("WARP creation outcome unknown; verify existing registration before retrying")
            }
            Some(Journal::Rejected { status }) => {
                bail!("WARP registration rejected (HTTP {status})")
            }
            Some(Journal::RateLimited { retry_after }) if epoch() < retry_after => {
                bail!("WARP rate limited until {retry_after}")
            }
            _ => {}
        }
        if !matches!(stage, Some(Journal::Enrolling { .. })) {
            ensure!(
                consent,
                "WARP requires explicit acceptance of {TERMS} (--accept-warp-terms)"
            );
            // A definite local routing failure precedes the durable intent.
            // Any uncertainty *after* sending the request keeps that intent.
            if self.api == API && crate::target::route_source().is_none() {
                return Err(crate::error::message(
                    crate::error::UNAVAILABLE,
                    "WARP registration needs a network route",
                ));
            }
            let accepted = epoch();
            let now = time::OffsetDateTime::now_utc();
            let tos = format!(
                "{}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}+00:00",
                now.year(),
                u8::from(now.month()),
                now.day(),
                now.hour(),
                now.minute(),
                now.second(),
                now.millisecond()
            );
            let initial = x25519_dalek::EphemeralSecret::random_from_rng(rand::rngs::OsRng);
            let body = json!({
                "key":B64.encode(x25519_dalek::PublicKey::from(&initial).as_bytes()),
                "key_type":"curve25519","tunnel_type":"wireguard","tos":tos,
                "model":"PC","locale":"en_US","install_id":"","fcm_token":"","os_version":"",
                "serial_number":format!("{:016x}",rand::random::<u64>())
            });
            let key = p256::SecretKey::random(&mut rand::rngs::OsRng);
            let secret = B64.encode(key.to_pkcs8_der()?.as_bytes());
            s.save(FILE, &Journal::Creating { accepted })?;
            let reply = self.request(None, body).await?;
            if !reply.code.is_success() {
                if reply.code == StatusCode::TOO_MANY_REQUESTS {
                    s.save(
                        FILE,
                        &Journal::RateLimited {
                            retry_after: reply.retry_after,
                        },
                    )?;
                } else if reply.code.is_client_error() {
                    s.save(
                        FILE,
                        &Journal::Rejected {
                            status: reply.code.as_u16(),
                        },
                    )?;
                }
                bail!("WARP registration failed (HTTP {})", reply.code.as_u16());
            }
            let account: Account = serde_json::from_value(reply.value)
                .map_err(|_| anyhow::anyhow!("missing WARP registration receipt"))?;
            ensure!(!account.token.is_empty(), "invalid WARP receipt");
            let next = Journal::Enrolling {
                account,
                secret,
                accepted,
                retry_after: 0,
            };
            s.save(FILE, &next)?;
            stage = Some(next);
        }
        let Some(Journal::Enrolling {
            account,
            secret,
            accepted,
            retry_after,
        }) = stage
        else {
            unreachable!()
        };
        ensure!(
            epoch() >= retry_after,
            "WARP enrollment deferred until {retry_after}"
        );
        let key = p256::SecretKey::from_pkcs8_der(&Zeroizing::new(B64.decode(&secret)?))?;
        let body = json!({"key":B64.encode(key.public_key().to_public_key_der()?.as_bytes()),"key_type":"secp256r1","tunnel_type":"masque","name":"AtomHop"});
        let reply = self.request(Some(&account), body).await?;
        if !reply.code.is_success() {
            s.save(
                FILE,
                &Journal::Enrolling {
                    account,
                    secret,
                    accepted,
                    retry_after: reply.retry_after,
                },
            )?;
            bail!("WARP enrollment failed (HTTP {})", reply.code.as_u16());
        }
        let data = &reply.value;
        ensure!(
            data["id"].as_str() == Some(&account.id),
            "unexpected WARP account"
        );
        let peer = &data["config"]["peers"][0];
        let addresses = &data["config"]["interface"]["addresses"];
        let endpoint = peer["endpoint"]["v4"]
            .as_str()
            .and_then(|s| s.split(':').next()?.parse().ok())
            .context("missing WARP endpoint")?;
        let pin = peer["public_key"]
            .as_str()
            .context("missing WARP endpoint pin")?;
        let (_, pem) = x509_parser::pem::parse_x509_pem(pin.trim().as_bytes())
            .map_err(|_| anyhow::anyhow!("invalid WARP endpoint pin"))?;
        let ipv4 = addresses["v4"]
            .as_str()
            .and_then(|v| v.split('/').next()?.parse().ok())
            .context("missing WARP IPv4")?;
        let ipv6 = addresses["v6"]
            .as_str()
            .and_then(|v| v.split('/').next()?.parse().ok());
        let device = Device {
            account,
            secret,
            accepted,
            pin: pem.contents,
            endpoint,
            ipv4,
            ipv6,
        };
        device.validate()?;
        s.save(FILE, &Journal::Ready { device })?;
        load(s)?.context("failed to re-open WARP device")
    }
}

pub fn load(s: &State) -> Result<Option<Device>> {
    if let Some(Journal::Ready { device }) = s.load::<Journal>(FILE)? {
        device.validate()?;
        return Ok(Some(device));
    }
    Ok(None)
}

/// A shell pipe, a service manager and an empty line cannot grant consent.
/// Never prompt while a receipt or an interrupted enrollment exists.
pub fn confirm(s: &State, accepted: bool) -> bool {
    use std::io::{IsTerminal, Write};
    if accepted || s.path(FILE).try_exists().unwrap_or(true) {
        return accepted;
    }
    let input = std::io::stdin();
    let mut err = std::io::stderr().lock();
    if !input.is_terminal() || !err.is_terminal() {
        return false;
    }
    if write!(err,"WARP needs a new device for this account.\nRead the Cloudflare Application Terms at {TERMS}\nType yes to accept the terms and register this device [default no] ").and_then(|()|err.flush()).is_err() {
        return false;
    }
    accepted_line(input.lock())
}

fn accepted_line(r: impl std::io::BufRead) -> bool {
    use std::io::BufRead;
    let mut line = String::new();
    r.take(16).read_line(&mut line).is_ok()
        && line.ends_with('\n')
        && line.trim().eq_ignore_ascii_case("yes")
}

pub async fn prepare(s: &State, consent: bool) -> Result<Device> {
    Registrar::new(API)?.register(s, consent).await
}

/// Only the isolated test daemon uses this synthetic enrollment receipt.
#[cfg(test)]
pub(super) fn lab_receipt(s: &State, pin: Vec<u8>) -> Result<()> {
    ensure!(
        !s.path(FILE).exists(),
        "refusing to replace any existing identity"
    );
    let secret = p256::SecretKey::random(&mut rand::rngs::OsRng);
    let device = Device {
        accepted: epoch(),
        secret: B64.encode(secret.to_pkcs8_der()?.as_bytes()),
        account: Account {
            id: uuid::Uuid::new_v4().to_string(),
            token: "disposable-fixture".into(),
        },
        pin,
        endpoint: Ipv4Addr::LOCALHOST,
        ipv4: Ipv4Addr::new(192, 0, 2, 11),
        ipv6: None,
    };
    device.validate()?;
    s.save(FILE, &Journal::Ready { device })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::tests::Scratch;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    async fn server(
        responses: Vec<(u16, Value)>,
    ) -> (String, tokio::task::JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/reg", listener.local_addr().unwrap());
        let task = tokio::spawn(async move {
            let mut methods = Vec::new();
            for (code, body) in responses {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut h = Vec::new();
                while !h.ends_with(b"\r\n\r\n") && h.len() < 4096 {
                    h.push(stream.read_u8().await.unwrap());
                }
                let h = String::from_utf8(h).unwrap();
                let n = h
                    .lines()
                    .find_map(|l| {
                        l.to_lowercase()
                            .strip_prefix("content-length: ")?
                            .parse::<usize>()
                            .ok()
                    })
                    .unwrap();
                let mut data = vec![0; n];
                stream.read_exact(&mut data).await.unwrap();
                let payload: Value = serde_json::from_slice(&data).unwrap();
                if h.starts_with("PATCH") {
                    assert_eq!(payload["key_type"], "secp256r1");
                    assert!(
                        h.to_lowercase()
                            .contains("authorization: bearer local-test-only")
                    );
                } else {
                    assert_eq!(payload["tunnel_type"], "wireguard");
                }
                methods.push(h.split_whitespace().next().unwrap().to_owned());
                if code == 0 {
                    continue;
                }
                let response = format!(
                    "HTTP/1.1 {code} Test\r\nConnection: close\r\nContent-Length: {}\r\nRetry-After: 800\r\n\r\n{body}",
                    body.to_string().len()
                );
                stream.write_all(response.as_bytes()).await.unwrap();
            }
            methods
        });
        (url, task)
    }

    #[test]
    fn prompt_needs_an_explicit_complete_answer() {
        for input in [
            "",
            "\n",
            "y\n",
            "no\n",
            "yes",
            "yes no\n",
            "yes                                    \n",
        ] {
            assert!(!accepted_line(input.as_bytes()));
        }
        assert!(accepted_line(&b" YES\r\n"[..]));
    }

    #[tokio::test]
    async fn consent_receipt_restart_and_redaction() {
        let s = Scratch::new();
        let id = uuid::Uuid::new_v4().to_string();
        let key = p256::SecretKey::random(&mut rand::rngs::OsRng);
        let pem = format!(
            "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
            B64.encode(key.public_key().to_public_key_der().unwrap().as_bytes())
        );
        let (url,h)=server(vec![
            (200,json!({"id":id,"token":"local-test-only"})),
            (200,json!({"id":id,"config":{"peers":[{"public_key":pem,"endpoint":{"v4":"192.0.2.3:0"}}],"interface":{"addresses":{"v4":"192.0.2.4","v6":"2001:db8::4"}}}})),
        ]).await;
        let client = Registrar::new(&url).unwrap();
        assert!(client.register(&s.0, false).await.is_err());
        assert!(!s.0.path(FILE).exists());
        let (a, b) = tokio::join!(client.register(&s.0, true), client.register(&s.0, true));
        assert!(a.is_ok() != b.is_ok());
        let tag = a.or(b).unwrap().tag().unwrap();
        assert_eq!(h.await.unwrap(), ["POST", "PATCH"]);
        assert_eq!(
            client.register(&s.0, false).await.unwrap().tag().unwrap(),
            tag
        );
        std::fs::write(s.0.path(FILE), "invalid-private-state").unwrap();
        let e = client.register(&s.0, true).await.err().unwrap().to_string();
        assert!(e.contains("corrupt") && !e.contains("invalid-private"));
    }

    #[tokio::test]
    async fn uncertain_creation_is_never_replayed() {
        for code in [0, 403, 429, 503] {
            let s = Scratch::new();
            let (url, h) = server(vec![(code, json!({"token":"not-for-logs"}))]).await;
            let c = Registrar::new(&url).unwrap();
            let error = c.register(&s.0, true).await.err().unwrap().to_string();
            assert!(!error.contains("not-for-logs"));
            assert_eq!(h.await.unwrap(), ["POST"]);
            let second = c.register(&s.0, true).await.err().unwrap().to_string();
            assert!(second.contains(match code {
                403 => "rejected",
                429 => "rate limited",
                _ => "unknown",
            }));
        }
    }

    #[tokio::test]
    async fn interrupted_enrollment_only_retries_patch() {
        let s = Scratch::new();
        let id = uuid::Uuid::new_v4().to_string();
        let (url, h) = server(vec![
            (200, json!({"id":id,"token":"local-test-only"})),
            (0, json!({})),
            (429, json!({})),
        ])
        .await;
        let c = Registrar::new(&url).unwrap();
        assert!(c.register(&s.0, true).await.is_err());
        assert!(c.register(&s.0, false).await.is_err());
        assert_eq!(h.await.unwrap(), ["POST", "PATCH", "PATCH"]);
        assert!(
            c.register(&s.0, false)
                .await
                .err()
                .unwrap()
                .to_string()
                .contains("deferred")
        );
    }
}
