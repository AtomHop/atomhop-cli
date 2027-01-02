//! Wire-format DNS for proxy endpoints only. The caller owns network scope,
//! routing, bootstrap addresses and timeouts. Never return unrelated records.
use crate::{protocol::BoxIo, tls, workspace::coverage::local};
use anyhow::{Context, Result, bail, ensure};
use hickory_proto::{
    op::{Message, MessageType, Query, ResponseCode},
    rr::{Name, RData, RecordType},
};
use std::{net::IpAddr, sync::Arc, time::Duration};
use tokio::time::Instant;

const LIMIT: usize = 16384;
#[derive(Clone)]
pub(crate) struct Answer {
    pub ips: Vec<IpAddr>,
    pub until: Instant,
}
pub(crate) fn fqdn(name: &str) -> bool {
    name.len() <= 253
        && name.contains('.')
        && name.split('.').all(|s| {
            (1..=63).contains(&s.len())
                && !s.starts_with('-')
                && !s.ends_with('-')
                && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
        && name.rsplit('.').next().is_some_and(|s| {
            s.bytes().any(|c| c.is_ascii_alphabetic())
                && !matches!(
                    s,
                    "localhost"
                        | "local"
                        | "internal"
                        | "lan"
                        | "corp"
                        | "home"
                        | "arpa"
                        | "onion"
                        | "test"
                        | "invalid"
                        | "example"
                )
        })
}

pub(crate) fn public(ip: IpAddr) -> bool {
    if local(ip) {
        return false;
    }
    match ip {
        IpAddr::V4(a) => {
            !a.is_documentation()
                && !matches!(
                    a.octets(),
                    [0 | 224..=255, ..] | [100, 64..=127, ..] | [198, 18..=19, ..] | [192, 0, 0, _]
                )
        }
        IpAddr::V6(a) => {
            matches!(a.segments()[0], 0x2000..=0x3fff)
                && !matches!(a.segments(), [0x2001, 0xdb8, ..])
        }
    }
}
fn query(name: &str, kind: RecordType) -> Result<Message> {
    let mut msg = Message::new();
    msg.set_recursion_desired(true)
        .add_query(Query::query(Name::from_ascii(format!("{name}."))?, kind));
    Ok(msg)
}
pub(super) fn answer(q: &Message, body: &[u8]) -> Result<Answer> {
    ensure!(body.len() <= LIMIT, "oversized DNS response");
    let reply = Message::from_vec(body)?;
    ensure!(
        reply.message_type() == MessageType::Response
            && reply.op_code() == q.op_code()
            && reply.response_code() == ResponseCode::NoError
            && !reply.truncated()
            && reply.id() == q.id()
            && reply.queries() == q.queries()
            && reply.answers().len() <= 128,
        "invalid DNS response"
    );
    let question = &q.queries()[0];
    let mut owner = question.name().clone();
    let mut ttl = 300u32;
    for _ in 0..=8 {
        let mut ips = Vec::new();
        let mut alias = None;
        for rr in reply
            .answers()
            .iter()
            .filter(|r| r.name() == &owner && r.dns_class() == question.query_class())
        {
            let ip = match rr.data() {
                RData::CNAME(c) => {
                    ensure!(alias.is_none(), "conflicting DNS aliases");
                    alias = Some(c.0.clone());
                    ttl = ttl.min(rr.ttl());
                    continue;
                }
                RData::A(a) if question.query_type() == RecordType::A => IpAddr::V4(a.0),
                RData::AAAA(a) if question.query_type() == RecordType::AAAA => IpAddr::V6(a.0),
                _ => continue,
            };
            if public(ip) && !ips.contains(&ip) && ips.len() < 16 {
                ips.push(ip);
                ttl = ttl.min(rr.ttl());
            }
        }
        if let Some(next) = alias {
            ensure!(ips.is_empty(), "conflicting DNS response");
            owner = next;
        } else {
            ensure!(!ips.is_empty(), "empty DNS response");
            return Ok(Answer {
                ips,
                until: Instant::now() + Duration::from_secs(ttl.into()),
            });
        }
    }
    bail!("DNS alias limit")
}

async fn request(
    mut client: h2::client::SendRequest<bytes::Bytes>,
    uri: http::Uri,
    q: Message,
) -> Result<Answer> {
    client = client.ready().await?;
    let bytes = q.to_vec()?;
    let req = http::Request::post(uri)
        .header("content-type", "application/dns-message")
        .header("accept", "application/dns-message")
        .header("content-length", bytes.len())
        .body(())?;
    let (response, mut send) = client.send_request(req, false)?;
    send.send_data(bytes.into(), true)?;
    let response = response.await?;
    ensure!(
        response.status() == 200
            && response
                .headers()
                .get("content-type")
                .and_then(|h| h.to_str().ok())
                .and_then(|s| s.split(';').next())
                .is_some_and(|s| s.trim().eq_ignore_ascii_case("application/dns-message")),
        "unexpected DoH response"
    );
    let mut stream = response.into_body();
    let mut data = Vec::new();
    while let Some(chunk) = stream.data().await {
        let b = chunk?;
        ensure!(data.len() + b.len() <= LIMIT, "oversized DoH response");
        data.extend_from_slice(&b);
        stream.flow_control().release_capacity(b.len())?;
    }
    answer(&q, &data)
}

async fn exchange<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    io: T,
    uri: &http::Uri,
    name: &str,
    family: Option<u8>,
) -> Result<Answer> {
    let (client, driver) = h2::client::handshake(io).await?;
    let job = async {
        let lookup = async |kind| request(client.clone(), uri.clone(), query(name, kind)?).await;
        if family == Some(4) {
            return lookup(RecordType::A).await;
        }
        if family == Some(6) {
            return lookup(RecordType::AAAA).await;
        }
        let a = lookup(RecordType::A);
        let b = lookup(RecordType::AAAA);
        tokio::pin!(a, b);
        let (first, other) = tokio::select! {r=&mut a=>(r,b),r=&mut b=>(r,a)};
        let Ok(mut found) = first else {
            return other.await;
        };
        if let Ok(Ok(second)) = tokio::time::timeout(Duration::from_millis(80), other).await {
            found.ips.extend(second.ips);
            found.until = found.until.min(second.until);
        }
        Ok(found)
    };
    tokio::select! { biased; r=job=>r,_=driver=>bail!("DoH disconnected") }
}

pub(crate) async fn doh(
    io: BoxIo,
    uri: &http::Uri,
    name: &str,
    family: Option<u8>,
) -> Result<Answer> {
    ensure!(fqdn(name), "invalid proxy name");
    let host = uri.host().context("DoH host")?.trim_matches(['[', ']']);
    let mut cfg = tls::config(None);
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    let stream = tokio_rustls::TlsConnector::from(Arc::new(cfg))
        .connect(tls::name(host)?, io)
        .await?;
    ensure!(
        stream.get_ref().1.alpn_protocol() == Some(b"h2"),
        "DoH requires HTTP/2"
    );
    exchange(stream, uri, name, family).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::rr::{
        Record,
        rdata::{A, AAAA, CNAME},
    };
    fn response(q: &Message) -> Message {
        let mut m = q.clone();
        m.set_message_type(MessageType::Response);
        let original = q.queries()[0].name().clone();
        let canonical = Name::from_ascii("edge.example.org.").unwrap();
        m.add_answer(Record::from_rdata(
            original,
            9,
            RData::CNAME(CNAME(canonical.clone())),
        ));
        if q.queries()[0].query_type() == RecordType::A {
            for ip in ["1.1.1.1", "1.1.1.1", "10.0.0.1", "1.0.0.1"] {
                m.add_answer(Record::from_rdata(
                    canonical.clone(),
                    480,
                    RData::A(A(ip.parse().unwrap())),
                ));
            }
            m.add_answer(Record::from_rdata(
                Name::from_ascii("elsewhere.net.").unwrap(),
                1,
                RData::A(A("8.8.8.8".parse().unwrap())),
            ));
        } else {
            m.add_answer(Record::from_rdata(
                canonical,
                600,
                RData::AAAA(AAAA("2606:4700:4700::1111".parse().unwrap())),
            ));
        }
        m
    }
    #[test]
    fn wire_guards_and_ttl() {
        for name in [
            "localhost",
            "x.home",
            "a.LAN",
            "a.onion",
            "a.arpa",
            "host.local",
            "host.internal",
            "test",
            "a..org",
            "-a.com",
            "1.1.1.1",
        ] {
            assert!(!fqdn(&name.to_lowercase()));
        }
        for ip in [
            "192.0.2.1",
            "127.0.0.1",
            "::1",
            "::ffff:127.0.0.1",
            "100.64.1.5",
            "169.254.1.1",
            "ff02::1",
            "fc00::1",
            "10.1.1.2",
            "198.18.1.1",
        ] {
            assert!(!public(ip.parse().unwrap()))
        }
        let q = query("n.example.org", RecordType::A).unwrap();
        let m = response(&q);
        let a = answer(&q, &m.to_vec().unwrap()).unwrap();
        assert_eq!(
            a.ips,
            vec![
                "1.1.1.1".parse::<IpAddr>().unwrap(),
                "1.0.0.1".parse().unwrap()
            ]
        );
        assert!(a.until <= Instant::now() + Duration::from_secs(9));
        assert!(a.until > Instant::now() + Duration::from_secs(7));
        let mut bad = m.clone();
        bad.set_id(1);
        assert!(answer(&q, &bad.to_vec().unwrap()).is_err());
        bad = m.clone();
        bad.set_truncated(true);
        assert!(answer(&q, &bad.to_vec().unwrap()).is_err());
        bad = m.clone();
        bad.set_response_code(ResponseCode::NXDomain);
        assert!(answer(&q, &bad.to_vec().unwrap()).is_err());
        let other = query("other.example.org", RecordType::A).unwrap();
        assert!(answer(&other, &m.to_vec().unwrap()).is_err());
        let other = query("n.example.org", RecordType::AAAA).unwrap();
        assert!(answer(&other, &m.to_vec().unwrap()).is_err());
        assert!(answer(&q, &vec![0; LIMIT + 1]).is_err());
        let mut cycle = q.clone();
        cycle.set_message_type(MessageType::Response);
        let name = q.queries()[0].name().clone();
        cycle.add_answer(Record::from_rdata(
            name.clone(),
            1,
            RData::CNAME(CNAME(name)),
        ));
        assert!(answer(&q, &cycle.to_vec().unwrap()).is_err());
    }
    #[tokio::test]
    async fn multiplexed_post_two_families() {
        let (a, b) = tokio::io::duplex(16384);
        let peer = tokio::spawn(async move {
            let mut h = h2::server::handshake(b).await.unwrap();
            let mut queries = 0;
            while let Some(Ok((r, mut s))) = h.accept().await {
                assert_eq!(r.method(), http::Method::POST);
                assert_eq!(r.uri().path(), "/dns-query");
                assert_eq!(r.headers()["content-type"], "application/dns-message");
                let bytes = r.into_body().data().await.unwrap().unwrap();
                let q = Message::from_vec(&bytes).unwrap();
                let reply = http::Response::builder()
                    .status(200)
                    .header("content-type", "application/dns-message")
                    .body(())
                    .unwrap();
                let mut out = s.send_response(reply, false).unwrap();
                out.send_data(response(&q).to_vec().unwrap().into(), true)
                    .unwrap();
                queries += 1;
            }
            queries
        });
        let uri = "https://resolver.example.org/dns-query".parse().unwrap();
        let a = tokio::time::timeout(
            Duration::from_secs(2),
            exchange(a, &uri, "node.example.org", None),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(a.ips.len(), 3);
        assert_eq!(peer.await.unwrap(), 2);
    }
}
