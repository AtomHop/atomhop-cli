use crate::{
    protocol::{BoxIo, Gateway, Path},
    target::Target,
};
use anyhow::{Context, Result, ensure};
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    time::Instant,
};
pub static DIAGNOSTIC: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
#[cfg(not(test))]
pub const HOSTS: [&str; 2] = ["cp.cloudflare.com", "www.gstatic.com"];
#[cfg(test)]
pub const HOSTS: [&str; 2] = ["primary.test", "secondary.test"];
pub fn diagnostic_enabled() -> bool {
    DIAGNOSTIC.load(std::sync::atomic::Ordering::Relaxed)
}

pub async fn https(io: BoxIo, host: &str) -> Result<()> {
    #[cfg(test)]
    let pin = std::env::var("ATOMHOP_TEST_PIN").ok().map(|h| {
        crate::tls::Pin::Certificate(
            crate::config::node::hex_bytes(&h)
                .unwrap()
                .try_into()
                .unwrap(),
        )
    });
    #[cfg(not(test))]
    let pin = None;
    let connector = tokio_rustls::TlsConnector::from(Arc::new(crate::tls::config(pin)));
    let mut tls = connector
        .connect(crate::tls::name(host)?, io)
        .await
        .context("target TLS")?;
    tls.write_all(
        format!("GET /generate_204 HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n")
            .as_bytes(),
    )
    .await?;
    tls.flush().await?;
    let mut line = String::new();
    BufReader::new(tls.take(8192))
        .read_line(&mut line)
        .await
        .context("target response")?;
    ensure!(
        line.starts_with("HTTP/1.") && line.split_whitespace().nth(1) == Some("204"),
        "target expected HTTP 204"
    );
    Ok(())
}

pub async fn via(g: &Gateway, path: Path, site: usize, cold: bool) -> Result<()> {
    let host = HOSTS[site];
    let target = Target::new(host, 443)?;
    let start = Instant::now();
    let io = g.tcp(path, &target, cold).await?;
    if diagnostic_enabled() {
        eprintln!(
            "probe stage=node index={} ingress={} site={} elapsed_ms={}",
            g.cfg.nodes[path.index].index,
            path.ingress(),
            site,
            start.elapsed().as_millis()
        );
    }
    https(io, host).await
}

pub async fn udp(g: &Gateway, path: Path) -> Result<()> {
    let mut pipe = g.udp(path, &"8.8.8.8:53".parse()?, false).await?;
    let mut query = Vec::from(rand::random::<u16>().to_be_bytes());
    query.extend_from_slice(
        b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\0\0\x01\0\x01",
    );
    pipe.tx.send(query.clone().into()).await?;
    let reply = loop {
        match tokio::time::timeout(Duration::from_millis(700), pipe.rx.recv()).await {
            Ok(data) => break data.context("UDP closed")?,
            Err(_) => pipe.tx.send(query.clone().into()).await?,
        }
    };
    ensure!(
        reply.len() >= query.len()
            && reply[..2] == query[..2]
            && reply[2] & 128 != 0
            && reply[3] & 15 == 0
            && reply[6..8] != [0, 0],
        "invalid UDP DNS reply"
    );
    Ok(())
}
pub async fn diagnostic(g: &Gateway, path: Path, budget: u64, datagrams: bool) -> Result<()> {
    let n = &g.cfg.nodes[path.index];
    if path.warp {
        let t = Instant::now();
        let stack = g.warp.tunnel().await?;
        println!(
            "masque=ready transport={} port={} elapsed_ms={}",
            stack.transport,
            stack.port,
            t.elapsed().as_millis()
        );
    }
    let mut failed = false;
    for kind in if datagrams {
        &["https", "udp"][..]
    } else {
        &["https"][..]
    } {
        let t = Instant::now();
        let result = tokio::time::timeout(Duration::from_millis(budget), async {
            if *kind == "https" {
                via(g, path, 1, false).await
            } else {
                udp(g, path).await
            }
        })
        .await;
        let elapsed = t.elapsed().as_millis();
        let status = match &result {
            Ok(Ok(())) => "ok",
            Ok(Err(_)) => "failed",
            Err(_) => "timeout",
        };
        println!(
            "node={} type={} ingress={} kind={kind} status={status} elapsed_ms={elapsed} within_2s={}",
            n.index,
            n.kind.label(),
            path.ingress(),
            status == "ok" && elapsed < 2000
        );
        match result {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                let label = match e.to_string().as_str() {
                    "target TLS" => "target_tls",
                    "target expected HTTP 204" => "status_not_204",
                    "REALITY peer or handshake rejected" => "reality_peer",
                    "Hysteria authentication rejected" => "hysteria_auth",
                    _ => "path_failure",
                };
                eprintln!("node={} error={label}", n.index);
                failed = true
            }
            Err(_) => failed = true,
        }
    }
    ensure!(!failed, "path verification failed");
    Ok(())
}
