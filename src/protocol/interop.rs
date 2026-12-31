//! Opt-in tests with an independent loopback server in a network namespace.
//! See tests/fixtures/make_lab.py. No user subscription or remote access.
use super::*;
use anyhow::ensure;
use bytes::Bytes;
use std::{path::Path as FilePath, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
    time::timeout,
};

#[test]
fn active_quic_lease_outlives_ten_minutes() {
    use std::time::Instant;
    let start = Instant::now();
    let mut slot = Cached {
        value: Arc::new(0),
        used: start,
    };
    let stream = slot.get();
    let t = start + Duration::from_secs(601);
    assert!(!slot.idle(t));
    drop(stream);
    assert!(!slot.idle(t + Duration::from_secs(119)));
    assert!(slot.idle(t + Duration::from_secs(120)));
}

async fn tcp_check(g: &Gateway, path: Path, ip: &str, cold: bool) -> Result<()> {
    let listener = TcpListener::bind((ip, 0)).await?;
    let addr = listener.local_addr()?;
    let mut client = g.tcp(path, &addr.into(), cold).await?;
    let payload = vec![path.index as u8 + 3; 160 * 1024 + 5];
    let server = async {
        let (mut io, _) = listener.accept().await?;
        let mut bytes = vec![0; payload.len()];
        io.read_exact(&mut bytes).await?;
        ensure!(bytes == payload, "forward bytes differ");
        io.write_all(&bytes).await?;
        Ok::<_, anyhow::Error>(())
    };
    let application = async {
        client.write_all(&payload).await?;
        client.flush().await?;
        let mut answer = vec![0; payload.len()];
        client.read_exact(&mut answer).await?;
        ensure!(answer == payload, "reverse bytes differ");
        Ok::<_, anyhow::Error>(())
    };
    tokio::try_join!(server, application)?;
    Ok(())
}

async fn udp_check(g: &Gateway, path: Path, ip: &str, n: usize) -> Result<()> {
    let socket = UdpSocket::bind((ip, 0)).await?;
    let addr = socket.local_addr()?;
    let mut stream = g.udp(path, &addr.into(), false).await?;
    let payload = Bytes::from(vec![49; n]);
    stream.tx.send(payload.clone()).await?;
    let mut data = vec![0; 8192];
    let (len, sender) = socket.recv_from(&mut data).await?;

    ensure!(data[..len] == payload[..], "UDP forward mismatch");
    socket.send_to(&data[..len], sender).await?;
    let answer = stream.rx.recv().await.context("UDP closed early")?;
    ensure!(answer == payload, "UDP reply mismatch");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires private loopback reference fixture"]
async fn independent_servers() {
    let path = std::env::var("ATOMHOP_TEST_CONFIG").unwrap_or("/state/interop.yaml".into());
    let c = Config::read(FilePath::new(&path)).unwrap();
    assert_eq!(c.nodes.len(), 8);
    assert!(c.nodes.iter().all(|n| n.addr.host == "127.0.0.1"));
    let g = Arc::new(Gateway::new(c.into(), Arc::new(Warp::new(None))));
    let mut tasks = tokio::task::JoinSet::new();
    for i in 0..g.cfg.nodes.len() {
        let g = g.clone();
        let path = Path::plain(i);
        tasks.spawn(async move {
            let mut failed = vec![];
            for (kind, ip, cold) in [
                ("tcp4", "127.0.0.1", false),
                ("tcp6", "::1", false),
                ("cold", "127.0.0.1", true),
            ] {
                let result = timeout(Duration::from_secs(4), tcp_check(&g, path, ip, cold)).await;
                if !matches!(result, Ok(Ok(()))) {
                    failed.push(kind)
                }
            }
            for (kind, ip, n) in [
                ("udp4", "127.0.0.1", 41),
                ("udp4b", "127.0.0.1", 41),
                ("udp4c", "127.0.0.1", 80),
                ("udp6", "::1", 162),
                ("fragment", "127.0.0.1", 3000),
            ] {
                let result = timeout(Duration::from_secs(3), udp_check(&g, path, ip, n)).await;
                if !matches!(result, Ok(Ok(()))) {
                    failed.push(kind)
                }
            }
            if g.cfg.nodes[i].kind == Protocol::Vmess {
                let now = crate::state::epoch();
                for clock in [now - 600, now + 600] {
                    let skewed =
                        vmess::TEST_CLOCK.scope(clock, tcp_check(&g, path, "127.0.0.1", true));
                    // A timeout alone cannot prove the server rejected the
                    // request. Require an explicit failure and a good control.
                    if !matches!(timeout(Duration::from_secs(5), skewed).await, Ok(Err(_))) {
                        failed.push("clock-skew");
                    }
                }
                let control = tcp_check(&g, path, "127.0.0.1", true);
                if !matches!(timeout(Duration::from_secs(4), control).await, Ok(Ok(()))) {
                    failed.push("clock-recovery");
                }
            }
            println!("{} failed={failed:?}", g.cfg.nodes[i].name);
            failed.len()
        });
    }
    let mut failed = 0;
    while let Some(r) = tasks.join_next().await {
        failed += r.unwrap()
    }
    assert_eq!(failed, 0);
}
