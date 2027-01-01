//! Per-flow loopback IPC. Never expose an unauthenticated redirect port or
//! accept clients on the mixed proxy as proof of system capture.
use crate::{
    config::{Application, Capture},
    inbound::{self, UdpSessions},
    service::App,
    target::Target,
};
use anyhow::{Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use bytes::Bytes;
use ring::hmac;
use serde::{Deserialize, Serialize};
use std::{net::IpAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::watch,
    task::JoinSet,
    time::timeout,
};
use zeroize::Zeroize;

#[derive(Serialize)]
pub(super) struct Policy {
    version: u8,
    session: String,
    uid: u32,
    port: u16,
    #[serde(serialize_with = "key_data")]
    key: [u8; 32],
    applications: Vec<Application>,
    trial_seconds: Option<u16>,
}
fn key_data<S: serde::Serializer>(key: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&STANDARD.encode(key))
}
impl Drop for Policy {
    fn drop(&mut self) {
        self.key.zeroize()
    }
}
impl Policy {
    pub(super) fn new(c: &Capture, port: u16) -> Self {
        Self {
            version: 1,
            session: uuid::Uuid::new_v4().to_string(),
            uid: unsafe { libc::geteuid() },
            port,
            key: rand::random(),
            applications: c.applications.clone(),
            trial_seconds: c.trial_seconds,
        }
    }
    fn destination(&self, host: String, port: u16, udp: bool) -> Result<Target> {
        let ip = host.parse::<IpAddr>()?.to_canonical();
        let protected = match ip {
            IpAddr::V4(v) => v.octets()[0] == 0 || v.is_link_local() || v.is_broadcast(),
            IpAddr::V6(v) => v.is_unicast_link_local(),
        };
        ensure!(
            !protected
                && !ip.is_loopback()
                && !ip.is_multicast()
                && !ip.is_unspecified()
                && port != 22
                && port != 0,
            "protected destination"
        );
        if self.trial_seconds.is_some() {
            ensure!(
                matches!(host.as_str(), "192.0.2.76" | "2001:db8::76")
                    && port == if udp { 53535 } else { 443 },
                "outside trial scope"
            );
        }
        Target::new(host, port)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    version: u8,
    uid: u32,
    signing_id: String,
    team_id: String,
    udp: bool,
    host: String,
    port: u16,
    hostname: Option<String>,
}

struct Request {
    target: Target,
    hostname: Option<String>,
    udp: bool,
}

impl Header {
    fn validate(self, policy: &Policy) -> Result<Request> {
        ensure!(
            self.version == policy.version
                && self.uid == policy.uid
                && self.team_id.len() == 10
                && self
                    .team_id
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
                && policy
                    .applications
                    .iter()
                    .any(|a| a.signing_id == self.signing_id
                        && a.team_id.as_ref().is_none_or(|team| team == &self.team_id)),
            "source mismatch"
        );
        let target = policy.destination(self.host, self.port, self.udp)?;
        let hostname = self
            .hostname
            .and_then(|name| Target::new(name, self.port).ok())
            .filter(|t| t.ip().is_none())
            .map(|t| t.host);
        Ok(Request {
            target,
            hostname,
            udp: self.udp,
        })
    }
}

async fn authenticate(socket: &mut TcpStream, policy: &Policy) -> Result<Request> {
    let mut client = [0; 32];
    socket.read_exact(&mut client).await?;
    let server: [u8; 32] = rand::random();
    let key = hmac::Key::new(hmac::HMAC_SHA256, &policy.key);
    let mut message = Vec::with_capacity(2113);
    message.push(b'S');
    message.extend(client);
    message.extend(server);
    let tag = hmac::sign(&key, &message);
    socket.write_all(&server).await?;
    socket.write_all(tag.as_ref()).await?;
    let len = socket.read_u16().await? as usize;
    ensure!((1..=2048).contains(&len), "invalid header size");
    message[0] = b'C';
    message.resize(65 + len, 0);
    socket.read_exact(&mut message[65..]).await?;
    let mut proof = [0; 32];
    socket.read_exact(&mut proof).await?;
    hmac::verify(&key, &message, &proof).map_err(|_| anyhow::anyhow!("invalid proof"))?;
    serde_json::from_slice::<Header>(&message[65..])?.validate(policy)
}

async fn packet<R: AsyncRead + Unpin>(r: &mut R, p: &Policy) -> Result<(Target, Bytes)> {
    let mut raw = vec![0; r.read_u8().await? as usize];
    ensure!((1..=45).contains(&raw.len()), "invalid UDP address length");
    r.read_exact(&mut raw).await?;
    let target = p.destination(String::from_utf8(raw)?, r.read_u16().await?, true)?;
    let length = r.read_u16().await? as usize;
    ensure!(length <= 65507, "datagram exceeds maximum");
    let mut data = vec![0; length];
    r.read_exact(&mut data).await?;
    Ok((target, Bytes::from(data)))
}

async fn datagrams(
    mut socket: TcpStream,
    p: &Policy,
    app: Arc<App>,
    initial: Request,
) -> Result<()> {
    let source = socket.peer_addr()?;
    let (mut rx, mut tx) = socket.split();
    let mut sessions = UdpSessions::new(app, true);
    loop {
        // A reply arriving between fragments must not cancel a partly read frame.
        let frame = timeout(Duration::from_secs(90), packet(&mut rx, p));
        tokio::pin!(frame);
        loop {
            tokio::select! {
                result=&mut frame=>{
                    let (target,data)=result??;
                    let name=if target==initial.target { initial.hostname.as_deref() } else { None };
                    sessions.send_named(source,target,0,data,name);
                    break
                }
                Some((_,target,_,data))=sessions.replies.recv()=>{
                    if data.len()>65507{continue}
                    let mut response=Vec::with_capacity(50+data.len());
                    response.push(target.host.len() as u8);
                    response.extend(target.host.as_bytes());
                    response.extend(target.port.to_be_bytes());
                    response.extend((data.len() as u16).to_be_bytes());
                    response.extend(data);
                    timeout(Duration::from_secs(10),tx.write_all(&response)).await??;
                }
            }
        }
    }
}

async fn handle(mut socket: TcpStream, policy: Arc<Policy>, app: Arc<App>) -> Result<()> {
    ensure!(socket.peer_addr()?.ip() == inbound::LOCAL, "loopback only");
    socket.set_nodelay(true)?;
    let req = timeout(Duration::from_secs(3), authenticate(&mut socket, &policy)).await??;
    if req.udp {
        // UDP flows may send to more than one endpoint. Revalidate and route
        // every datagram, including the first, using the current generation.
        socket.write_u8(0).await?;
        return datagrams(socket, &policy, app, req).await;
    }
    let route = app.route_named(&req.target, None, req.hostname.as_deref())?;
    let remote = timeout(Duration::from_secs(12), route.tcp(&req.target)).await??;
    socket.write_u8(0).await?;
    inbound::relay(socket, remote, route, &app, false, true).await
}

pub(super) async fn serve(
    listener: TcpListener,
    policy: Policy,
    app: Arc<App>,
    mut stop: watch::Receiver<bool>,
) -> Result<()> {
    let policy = Arc::new(policy);
    let mut flows = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _=stop.changed()=>return Ok(()),
            Some(_)=flows.join_next(),if !flows.is_empty()=>{},
            incoming=listener.accept()=>{
                let (socket,_)=incoming?;
                if flows.len()<512 {
                    flows.spawn(handle(socket,policy.clone(),app.clone()));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, Decision};

    fn parse(capture: &str) -> Result<Config> {
        Config::parse(format!("mixed-port: 28123\nproxies: [{{name: A, type: trojan, server: 127.0.0.1, port: 1025, password: dummy}}]\natomhop:\n  capture: {capture}").as_bytes())
    }

    #[test]
    fn strict_targets() {
        let options = "mode: transparent, include: [{platform: linux, uid: 1200}, {platform: macos, signing-id: org.example.client, team-id: ABCDEFGHIJ}]";
        let c = parse(&format!("{{{options}}}")).unwrap();
        assert!(c.capture.transparent());
        assert!(c.capture.uids.is_empty());
        assert_eq!(c.capture.applications.len(), 1);
        assert_eq!(
            c.capture.applications[0].team_id.as_deref(),
            Some("ABCDEFGHIJ")
        );
        for invalid in [
            "*",
            "org.*",
            "myapp",
            "org..client",
            "org.example.ssh",
            "com.apple.osascript",
            "io.atomhop.cli",
            "org.example.MiHoMo",
            "com.openai.codex",
            "com.mplab.dihomo",
            "com.interceptsuite.ProxyBridge",
            "io.atomhop.capture.probe",
        ] {
            assert!(
                parse(&format!(
                    "{{{}}}",
                    options.replace("org.example.client", invalid)
                ))
                .is_err()
            );
        }
        for team in ["null", "123", "ABCDE.FGHI", "abc12345xx"] {
            assert!(parse(&format!("{{{}}}", options.replace("ABCDEFGHIJ", team))).is_err());
        }
        for invalid in [
            "{mode: transparent, include: []}",
            "{mode: transparent, include: [{platform: linux, uid: 1200}]}",
            "{mode: transparent, include: [{platform: macos, signing-id: org.example.app, extra: 1}]}",
            "{mode: transparent, include: [{platform: macos, signing-id: org.example.app}, {platform: macos, signing-id: org.example.app}]}",
            "{mode: transparent, include: [{platform: macos, signing-id: org.example.app}], trial-seconds: 30}",
            "{mode: explicit, trial-seconds: 25}",
        ] {
            assert!(parse(invalid).is_err())
        }
        for duration in [0, 9, 10, 30, 120, 121, 65535] {
            let c = parse(&format!(
                "{{mode: transparent, include: [{{platform: macos, signing-id: io.atomhop.capture.probe}}], trial-seconds: {duration}}}"
            ));
            assert_eq!(c.is_ok(), (10..=120).contains(&duration));
        }
    }

    #[test]
    fn protected_endpoints_and_trial() {
        let mut p = Policy::new(&Capture::default(), 1);
        for host in [
            "::",
            "::1",
            "127.0.0.1",
            "::ffff:127.0.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "ff02::1",
            "169.254.169.254",
            "fe80::1",
            "localhost",
            "foo\u{0}",
        ] {
            assert!(p.destination(host.into(), 443, false).is_err());
        }
        assert!(p.destination("192.0.2.5".into(), 22, false).is_err());
        p.trial_seconds = Some(10);
        for ip in ["192.0.2.76", "2001:db8::76"] {
            assert!(p.destination(ip.into(), 443, false).is_ok());
            assert!(p.destination(ip.into(), 53535, true).is_ok());
            assert!(p.destination(ip.into(), 443, true).is_err());
            assert!(p.destination(ip.into(), 53, true).is_err());
        }
        assert!(p.destination("192.0.2.77".into(), 443, false).is_err());
    }

    #[test]
    fn domain_metadata_respects_rule_order_and_original_ip() {
        let cfg = Config::parse(include_bytes!("../../../examples/basic.yaml")).unwrap();
        let dst = "192.0.2.4:443".parse().unwrap();
        assert_eq!(
            cfg.decide_named(&dst, Some("a.example.invalid")),
            Decision::Reject
        );
        assert_eq!(
            cfg.decide_named(&"127.0.0.1:443".parse().unwrap(), Some("a.example.invalid")),
            Decision::Direct
        );
        assert_eq!(cfg.decide(&dst), Decision::Group);
        assert_eq!(dst.host, "192.0.2.4");
    }
}
