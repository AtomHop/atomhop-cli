pub mod enroll;
mod h2;
pub(crate) mod resolver;
#[derive(Default, Clone, Copy, Debug, PartialEq)]
#[cfg_attr(feature = "cli", derive(clap::ValueEnum))]
pub enum Transport {
    #[default]
    Auto,
    H3,
    H2,
}

pub mod masque;

pub mod stack;

// Keep diagnostics independent of the device, endpoint address and error
// text. A cancelled attempt leaves its last completed stage visible.
fn progress(transport: &'static str, port: u16, event: &'static str, start: std::time::Instant) {
    if crate::probe::diagnostic_enabled() {
        eprintln!(
            "probe stage=masque_connect transport={transport} port={port} event={event} elapsed_ms={}",
            start.elapsed().as_millis()
        );
    }
}

pub async fn verify(d: &enroll::Device, transport: Transport) -> anyhow::Result<()> {
    use std::time::{Duration, Instant};
    use tokio::time::timeout;
    let t = Instant::now();
    let stack = stack::Stack::connect(d, transport).await?;
    println!(
        "masque connected transport={} port={} elapsed_ms={} mtu=1280",
        stack.transport,
        stack.port,
        t.elapsed().as_millis()
    );
    // One lost UDP packet must not suppress the independent HTTPS
    // evidence. Require every applicable check to pass for exit code 0.
    let udp = async {
        timeout(Duration::from_secs(4), dns(&stack))
            .await
            .map_err(|_| anyhow::anyhow!("WARP UDP response timeout"))??;
        println!("warp udp dns ok");
        Ok::<_, anyhow::Error>(())
    };
    let ipv6 = async {
        if d.ipv6.is_some() {
            check_https(&stack, "[2606:4700:4700::1111]:443").await?;
        }
        Ok::<_, anyhow::Error>(())
    };
    let (datagram, v4, v6) = tokio::join!(udp, check_https(&stack, "1.1.1.1:443"), ipv6);
    if crate::probe::diagnostic_enabled() {
        eprintln!(
            "probe stage=masque_verify udp={} ipv4={} ipv6={}",
            datagram.is_ok(),
            v4.is_ok(),
            if d.ipv6.is_none() {
                "absent"
            } else if v6.is_ok() {
                "true"
            } else {
                "false"
            }
        );
        stack.counters();
    }
    datagram.and(v4).and(v6)
}

async fn check_https(stack: &stack::Stack, address: &str) -> anyhow::Result<()> {
    use std::time::{Duration, Instant};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let remote: std::net::SocketAddr = address.parse()?;
    let started = Instant::now();
    tokio::time::timeout(Duration::from_secs(6), async {
        let tcp = stack.tcp(remote).await?;
        let connector =
            tokio_rustls::TlsConnector::from(std::sync::Arc::new(crate::tls::config(None)));
        let mut tls = connector
            .connect(crate::tls::name("one.one.one.one")?, tcp)
            .await?;
        tls.write_all(
            b"GET /cdn-cgi/trace HTTP/1.1\r\nHost: one.one.one.one\r\nConnection: close\r\n\r\n",
        )
        .await?;
        let mut bytes = Vec::new();
        tls.take(16 * 1024).read_to_end(&mut bytes).await?;
        let response = String::from_utf8_lossy(&bytes);
        anyhow::ensure!(
            response.starts_with("HTTP/1.1 200 ")
                && response
                    .lines()
                    .any(|l| matches!(l, "warp=on" | "warp=plus")),
            "WARP egress not confirmed"
        );
        Ok::<_, anyhow::Error>(())
    })
    .await
    .map_err(|_| anyhow::anyhow!("WARP TCP response timeout"))??;
    println!(
        "warp tcp ipv{} https=200 warp=on elapsed_ms={}",
        if remote.is_ipv4() { 4 } else { 6 },
        started.elapsed().as_millis()
    );
    Ok(())
}

async fn dns(stack: &stack::Stack) -> anyhow::Result<()> {
    let udp = stack.udp("1.1.1.1:53".parse()?).await?;
    dns_exchange(udp, std::time::Duration::from_millis(700)).await
}

// Both callers enforce a deadline. Send at most three copies, using
// the same socket and transaction ID so late replies still count.
async fn dns_exchange(
    mut udp: crate::datagram::Datagram,
    retry: std::time::Duration,
) -> anyhow::Result<()> {
    use hickory_proto::{
        op::{Message, Query},
        rr::{Name, RecordType},
    };
    let mut query = Message::new();
    query
        .set_id(rand::random())
        .set_recursion_desired(true)
        .add_query(Query::query(
            Name::from_ascii("example.com.")?,
            RecordType::A,
        ));
    let wire = bytes::Bytes::from(query.to_vec()?);
    udp.tx.send(wire.clone()).await?;
    for wait in [retry, retry * 2] {
        match tokio::time::timeout(wait, udp.rx.recv()).await {
            Ok(Some(packet)) => return resolver::answer(&query, &packet).map(|_| ()),
            Ok(None) => anyhow::bail!("WARP UDP closed"),
            Err(_) => udp.tx.send(wire.clone()).await?,
        }
    }
    let packet = udp
        .rx
        .recv()
        .await
        .ok_or_else(|| anyhow::anyhow!("WARP UDP closed"))?;
    resolver::answer(&query, &packet).map(|_| ())
}

#[cfg(test)]
mod health_tests {
    use super::dns_exchange;
    use crate::datagram::Datagram;
    use hickory_proto::{
        op::{Message, MessageType},
        rr::{Name, RData, Record, rdata::A},
    };
    use std::time::Duration;

    #[tokio::test]
    async fn lost_packet_retries_same_query_and_checks_question() {
        for valid in [true, false] {
            let (channel, mut peer) = Datagram::pair("127.0.0.1:1234".parse().unwrap());
            let server = async move {
                let first = peer.rx.recv().await.unwrap();
                assert_eq!(peer.rx.recv().await.unwrap(), first);
                let mut reply = Message::from_vec(&first).unwrap();
                reply.set_message_type(MessageType::Response);
                if !valid {
                    reply.take_queries();
                }
                reply.add_answer(Record::from_rdata(
                    Name::from_ascii("example.com.").unwrap(),
                    60,
                    RData::A(A::new(1, 1, 1, 1)),
                ));
                peer.tx.send(reply.to_vec().unwrap().into()).await.unwrap();
            };
            let both =
                async { tokio::join!(dns_exchange(channel, Duration::from_millis(10)), server) };
            let (result, _) = tokio::time::timeout(Duration::from_secs(1), both)
                .await
                .unwrap();
            assert_eq!(result.is_ok(), valid);
        }
    }

    #[tokio::test]
    async fn silence_does_not_trigger_unbounded_retransmissions() {
        let (channel, mut peer) = Datagram::pair("127.0.0.1:1234".parse().unwrap());
        let query = dns_exchange(channel, Duration::from_millis(2));
        let count = async move {
            let mut n = 0;
            while peer.rx.recv().await.is_some() {
                n += 1;
            }
            n
        };
        let (result, sent) = tokio::join!(
            tokio::time::timeout(Duration::from_millis(150), query),
            count
        );
        assert!(result.is_err());
        assert_eq!(sent, 3);
    }
}
