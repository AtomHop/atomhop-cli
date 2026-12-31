//! Connected UDP endpoints. The same bounded interface is used for OS UDP
//! sockets and the userspace IP stack. No relay listener is exposed.
use anyhow::Result;
use bytes::Bytes;
use std::net::SocketAddr;
use tokio::sync::mpsc;

pub struct Datagram {
    pub local: SocketAddr,
    pub tx: mpsc::Sender<Bytes>,
    pub rx: mpsc::Receiver<Bytes>,
}
pub struct Peer {
    pub tx: mpsc::Sender<Bytes>,
    pub rx: mpsc::Receiver<Bytes>,
}
impl Datagram {
    pub fn pair(local: SocketAddr) -> (Self, Peer) {
        let (out, read) = mpsc::channel(128);
        let (input, recv) = mpsc::channel(128);
        (
            Self {
                local,
                tx: out,
                rx: recv,
            },
            Peer {
                tx: input,
                rx: read,
            },
        )
    }
    pub async fn direct(remote: SocketAddr) -> Result<Self> {
        let socket = tokio::net::UdpSocket::bind(if remote.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        })
        .await?;
        socket.connect(remote).await?;
        let (app, mut peer) = Self::pair(socket.local_addr()?);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            loop {
                tokio::select! {
                    packet=peer.rx.recv()=>match packet{
                        Some(data)=>if socket.send(&data).await.is_err(){break},
                        None=>break,
                    },
                    packet=socket.recv(&mut buf)=>match packet{
                        Ok(n)=>{let _=peer.tx.try_send(Bytes::copy_from_slice(&buf[..n]));}
                        Err(_)=>break,
                    },
                    _=peer.tx.closed()=>break,
                }
            }
        });
        Ok(app)
    }
}
