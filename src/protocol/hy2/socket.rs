//! Datagram adapter shared by the ordinary and CONNECT-IP paths.
//! Bounded queues model UDP loss; Quinn retransmits reliable stream frames.
use crate::datagram::Datagram;
use blake2::{Blake2b, Digest, digest::consts::U32};
use bytes::Bytes;
use quinn::{
    AsyncUdpSocket, UdpPoller,
    udp::{RecvMeta, Transmit},
};
use std::{
    io::{self, IoSliceMut},
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
};
use tokio::sync::mpsc;

#[derive(Default)]
struct Counts {
    sent: usize,
    recv: usize,
    largest_tx: usize,
    largest_rx: usize,
    large_recv: usize,
    small_recv: usize,
    small_sent: usize,
}
pub struct Socket {
    pub(super) rate: Arc<super::rate::Rate>,
    counts: Mutex<Counts>,
    dst: SocketAddr,
    local: SocketAddr,
    secret: Option<Vec<u8>>,
    tx: mpsc::Sender<Bytes>,
    rx: Mutex<mpsc::Receiver<Bytes>>,
}
impl Socket {
    pub fn new(pipe: Datagram, dst: SocketAddr, secret: Option<Vec<u8>>) -> Self {
        Self {
            rate: Default::default(),
            counts: Mutex::default(),
            dst,
            local: pipe.local,
            secret,
            tx: pipe.tx,
            rx: Mutex::new(pipe.rx),
        }
    }
}

fn mask(key: &[u8], packet: &mut [u8]) {
    let (salt, body) = packet.split_at_mut(8);
    let stream = Blake2b::<U32>::new()
        .chain_update(key)
        .chain_update(salt)
        .finalize();
    for (i, b) in body.iter_mut().enumerate() {
        *b ^= stream[i % 32];
    }
}

impl std::fmt::Debug for Socket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Hy2Udp")
    }
}

#[derive(Debug)]
struct Ready {
    rate: Arc<super::rate::Rate>,
    timer: Option<Pin<Box<tokio::time::Sleep>>>,
}
impl UdpPoller for Ready {
    fn poll_writable(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(t) = self
            .rate
            .deadline()
            .filter(|&t| t > tokio::time::Instant::now())
        {
            let timer = self
                .timer
                .get_or_insert_with(|| Box::pin(tokio::time::sleep_until(t)));
            if timer.deadline() != t {
                timer.as_mut().reset(t)
            }
            if timer.as_mut().poll(cx).is_pending() {
                return Poll::Pending;
            }
        }
        Poll::Ready(Ok(()))
    }
}
impl AsyncUdpSocket for Socket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Ready {
            rate: self.rate.clone(),
            timer: None,
        })
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local)
    }
    fn try_send(&self, tx: &Transmit<'_>) -> io::Result<()> {
        if tx.destination != self.dst {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        if !self.rate.permit(tx.contents.len()) {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let data = if let Some(key) = &self.secret {
            let mut b = Vec::with_capacity(8 + tx.contents.len());
            b.extend(rand::random::<[u8; 8]>());
            b.extend(tx.contents);
            mask(key, &mut b);
            Bytes::from(b)
        } else {
            Bytes::copy_from_slice(tx.contents)
        };
        {
            let mut c = self.counts.lock().unwrap();
            c.sent += 1;
            c.small_sent += usize::from(data.len() < 1200);
            c.largest_tx = c.largest_tx.max(data.len());
        }
        if let Err(mpsc::error::TrySendError::Closed(_)) = self.tx.try_send(data) {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        Ok(())
    }
    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut queue = self.rx.lock().unwrap();
        loop {
            let packet = match std::task::ready!(queue.poll_recv(cx)) {
                Some(p) => p,
                None => return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            };
            {
                let mut c = self.counts.lock().unwrap();
                c.recv += 1;
                c.large_recv += usize::from(packet.len() >= 1200);
                c.small_recv += usize::from(packet.len() < 1200);
                c.largest_rx = c.largest_rx.max(packet.len());
            }
            let content = if let Some(key) = &self.secret {
                if packet.len() <= 8 {
                    continue;
                }
                let mut v = packet.to_vec();
                mask(key, &mut v);
                Bytes::from(v).slice(8..)
            } else {
                packet
            };
            let n = content.len();
            if n > bufs[0].len() || n == 0 {
                continue;
            }
            bufs[0][..n].copy_from_slice(&content);
            meta[0] = RecvMeta {
                addr: self.dst,
                len: n,
                stride: n,
                ecn: None,
                dst_ip: None,
            };
            return Poll::Ready(Ok(1));
        }
    }
}

impl Drop for Socket {
    fn drop(&mut self) {
        if crate::probe::DIAGNOSTIC.load(std::sync::atomic::Ordering::Relaxed) {
            let c = self.counts.lock().unwrap();
            eprintln!(
                "quic family={} sent={} recv={} max_sent={} max_recv={} tiny_tx={} tiny_rx={} large_rx={}",
                if self.dst.is_ipv4() { 4 } else { 6 },
                c.sent,
                c.recv,
                c.largest_tx,
                c.largest_rx,
                c.small_sent,
                c.small_recv,
                c.large_recv
            )
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn salamander_codec_roundtrip() {
        let mut a = [9; 1208];
        let key = b"example-only";
        mask(key, &mut a);
        assert_eq!(&a[..8], &[9; 8]);
        assert_ne!(&a[8..], &[9; 1200]);
        mask(key, &mut a);
        assert_eq!(a, [9; 1208]);
    }
}
