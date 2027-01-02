//! HTTP/2 fallback for networks where MASQUE over UDP is unavailable.
//! Cloudflare uses an ordinary CONNECT and bare IP in type-0 capsules.
use super::enroll::Device;
use anyhow::{Context, Result, ensure};
use bytes::{Buf, Bytes, BytesMut};
use quinn::VarInt;
use quinn_proto::coding::Codec;
use std::sync::Arc;
use tokio::sync::mpsc;

pub struct H2 {
    outbound: mpsc::Sender<Bytes>,
    inbound: mpsc::Receiver<Bytes>,
    _workers: Workers,
}
#[derive(Default)]
struct Workers(Vec<tokio::task::JoinHandle<()>>);
impl Drop for Workers {
    fn drop(&mut self) {
        for t in &self.0 {
            t.abort();
        }
    }
}

fn parse(buf: &mut BytesMut) -> Result<Option<(u64, Bytes)>> {
    let mut data = &buf[..];
    let Ok(kind) = VarInt::decode(&mut data) else {
        return Ok(None);
    };
    let Ok(len) = VarInt::decode(&mut data) else {
        return Ok(None);
    };
    let len = len.into_inner() as usize;
    ensure!(len <= 65535, "WARP capsule too large");
    if data.len() < len {
        return Ok(None);
    }
    let header = buf.len() - data.len();
    buf.advance(header);
    Ok(Some((kind.into_inner(), buf.split_to(len).freeze())))
}
pub(super) async fn read(mut rx: h2::RecvStream, push: mpsc::Sender<Bytes>) -> Result<()> {
    let mut buf = BytesMut::new();
    while let Some(part) = rx.data().await {
        let chunk = part?;
        buf.extend_from_slice(&chunk);
        rx.flow_control().release_capacity(chunk.len())?;
        while let Some((kind, value)) = parse(&mut buf)? {
            if kind == 0 && !value.is_empty() && value.len() <= 1500 {
                push.send(value).await?;
            }
        }
    }
    Ok(())
}

pub(super) async fn write(
    mut tx: h2::SendStream<Bytes>,
    mut pop: mpsc::Receiver<Bytes>,
) -> Result<()> {
    while let Some(data) = pop.recv().await {
        let mut b = BytesMut::with_capacity(3 + data.len());
        VarInt::from_u32(0).encode(&mut b);
        VarInt::from_u32(data.len() as u32).encode(&mut b);
        b.extend_from_slice(&data);
        let mut chunk = b.freeze();
        while !chunk.is_empty() {
            tx.reserve_capacity(chunk.len());
            let n = std::future::poll_fn(|cx| tx.poll_capacity(cx))
                .await
                .context("WARP HTTP/2 send closed")??;
            if n > 0 {
                tx.send_data(chunk.split_to(n.min(chunk.len())), false)?;
            }
        }
    }
    Ok(())
}
impl H2 {
    pub async fn connect(device: &Device) -> Result<Self> {
        let addr = std::net::SocketAddr::from(([162, 159, 198, 2], 443));
        #[cfg(test)]
        let addr = super::stack::lab::ENDPOINT.get().copied().unwrap_or(addr);
        let started = std::time::Instant::now();
        super::progress("h2", addr.port(), "start", started);
        let socket = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            tokio::net::TcpStream::connect(addr),
        )
        .await
        .context("WARP HTTP/2 TCP timeout")??;
        super::progress("h2", addr.port(), "tcp", started);
        socket.set_nodelay(true)?;
        let mut crypto = super::masque::crypto(device)?;
        crypto.alpn_protocols = vec![b"h2".to_vec()];
        let tls = tokio_rustls::TlsConnector::from(Arc::new(crypto))
            .connect(
                crate::tls::name("consumer-masque.cloudflareclient.com")?,
                socket,
            )
            .await
            .context("WARP HTTP/2 mTLS")?;
        super::progress("h2", addr.port(), "tls", started);
        let (mut client, driver) = h2::client::Builder::new()
            .initial_window_size(1024 * 1024)
            .initial_connection_window_size(2 * 1024 * 1024)
            .handshake::<_, Bytes>(tls)
            .await?;
        let mut workers = Workers::default();
        workers.0.push(tokio::spawn(async move {
            let _ = driver.await;
        }));
        let request = http::Request::builder()
            .method(http::Method::CONNECT)
            .uri("https://cloudflareaccess.com/")
            .header("cf-connect-proto", "cf-connect-ip")
            .header("capsule-protocol", "?1")
            .header("user-agent", "")
            .body(())?;
        let (response, tx) = client.send_request(request, false)?;
        let response = response.await.context("WARP HTTP/2 CONNECT-IP")?;
        ensure!(
            response.status() == 200,
            "WARP HTTP/2 rejected ({})",
            response.status().as_u16()
        );
        super::progress("h2", addr.port(), "accepted", started);
        let (outbound, pop) = mpsc::channel(512);
        let (push, inbound) = mpsc::channel(512);
        workers.0.push(tokio::spawn(async move {
            tokio::select! {_=read(response.into_body(),push)=>{},_=write(tx,pop)=>{}}
            drop(client);
        }));
        Ok(Self {
            outbound,
            inbound,
            _workers: workers,
        })
    }
    pub fn send(&self, data: &[u8]) -> Result<()> {
        self.outbound
            .try_send(Bytes::copy_from_slice(data))
            .map_err(|_| anyhow::anyhow!("WARP HTTP/2 flow unavailable"))
    }
    pub async fn receive(&mut self) -> Result<Bytes> {
        self.inbound.recv().await.context("WARP HTTP/2 closed")
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fragmented_and_coalesced_capsules() {
        let mut b = BytesMut::from(&b"\x00\x03a"[..]);
        assert!(parse(&mut b).unwrap().is_none());
        b.extend_from_slice(b"bc\x01\x01x");
        assert_eq!(
            parse(&mut b).unwrap().unwrap(),
            (0, Bytes::from_static(b"abc"))
        );
        assert_eq!(
            parse(&mut b).unwrap().unwrap(),
            (1, Bytes::from_static(b"x"))
        );
        assert!(b.is_empty());
    }
}
