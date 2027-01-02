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

pub async fn verify(d: &enroll::Device, transport: Transport) -> anyhow::Result<()> {
    use std::time::{Duration, Instant};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        time::timeout,
    };
    let t = Instant::now();
    let stack = stack::Stack::connect(d, transport).await?;
    println!(
        "masque connected transport={} port={} elapsed_ms={} mtu=1280",
        stack.transport,
        stack.port,
        t.elapsed().as_millis()
    );
    timeout(Duration::from_secs(4), dns(&stack))
        .await
        .map_err(|_| anyhow::anyhow!("WARP UDP response timeout"))??;
    println!("warp udp dns ok");
    for address in ["1.1.1.1:443", "[2606:4700:4700::1111]:443"] {
        let remote: std::net::SocketAddr = address.parse()?;
        if remote.is_ipv6() && d.ipv6.is_none() {
            continue;
        }
        let started = Instant::now();
        timeout(Duration::from_secs(6),async {
            let tcp=stack.tcp(remote).await?;
            let connector=tokio_rustls::TlsConnector::from(std::sync::Arc::new(crate::tls::config(None)));
            let mut tls=connector.connect(crate::tls::name("one.one.one.one")?,tcp).await?;
            tls.write_all(b"GET /cdn-cgi/trace HTTP/1.1\r\nHost: one.one.one.one\r\nConnection: close\r\n\r\n").await?;
            let mut bytes=Vec::new();
            tls.take(16*1024).read_to_end(&mut bytes).await?;
            let response=String::from_utf8_lossy(&bytes);
            anyhow::ensure!(response.starts_with("HTTP/1.1 200 ")&& response.lines().any(|l|matches!(l,"warp=on"|"warp=plus")),"WARP egress not confirmed");
            Ok::<_,anyhow::Error>(())
        }).await.map_err(|_|anyhow::anyhow!("WARP TCP response timeout"))??;
        println!(
            "warp tcp ipv{} https=200 warp=on elapsed_ms={}",
            if remote.is_ipv4() { 4 } else { 6 },
            started.elapsed().as_millis()
        );
    }
    Ok(())
}

async fn dns(stack: &stack::Stack) -> anyhow::Result<()> {
    let mut dns = Vec::from(rand::random::<u16>().to_be_bytes());
    dns.extend_from_slice(
        b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\0\0\x01\0\x01",
    );
    let mut udp = stack.udp("1.1.1.1:53".parse()?).await?;
    udp.tx.send(dns.clone().into()).await?;
    let packet = udp
        .rx
        .recv()
        .await
        .ok_or_else(|| anyhow::anyhow!("WARP UDP closed"))?;
    anyhow::ensure!(
        packet.len() >= dns.len()
            && packet[..2] == dns[..2]
            && packet[2] & 128 != 0
            && packet[3] & 15 == 0
            && packet[6..8] != [0, 0],
        "invalid UDP DNS response"
    );
    Ok(())
}
