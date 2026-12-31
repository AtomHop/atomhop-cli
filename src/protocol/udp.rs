use super::BoxIo;
use crate::{datagram::Datagram, target::Target};
use anyhow::{Result, ensure};
use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Clone, Copy)]
pub enum Framing {
    Length,
    Trojan,
    Xudp,
}
pub fn tunnel(io: BoxIo, target: &Target, format: Framing) -> Result<Datagram> {
    let (app, mut peer) = Datagram::pair("127.0.0.1:0".parse()?);
    let target = target.clone();
    let (mut recv, mut send) = tokio::io::split(io);
    tokio::spawn(async move {
        let upload = async move {
            let mut first = true;
            while let Some(body) = peer.rx.recv().await {
                ensure!(body.len() <= 65507, "oversize UDP datagram");
                let mut b = Vec::with_capacity(body.len() + 48);
                match format {
                    Framing::Trojan => b.extend(target.encode(false)),
                    Framing::Length => {}
                    Framing::Xudp => {
                        let address = target.encode(true);
                        b.extend(((address.len() + 5) as u16).to_be_bytes());
                        b.extend([0, 0, if first { 1 } else { 2 }, 1, 2]);
                        b.extend(address);
                        first = false;
                    }
                }
                b.extend((body.len() as u16).to_be_bytes());
                if matches!(format, Framing::Trojan) {
                    b.extend(b"\r\n");
                }
                b.extend(body);
                send.write_all(&b).await?;
                send.flush().await?;
            }
            Ok::<_, anyhow::Error>(())
        };
        let download = async move {
            loop {
                match format {
                    Framing::Trojan => {
                        Target::read_socks(&mut recv).await?;
                    }
                    Framing::Length => {}
                    Framing::Xudp => {
                        let n = recv.read_u16().await? as usize;
                        ensure!((4..=1024).contains(&n), "invalid XUDP header");
                        let mut meta = vec![0; n];
                        recv.read_exact(&mut meta).await?;
                        ensure!(
                            meta[0..2] == [0, 0] && matches!(meta[2], 2 | 4) && meta[3] & 2 == 0,
                            "XUDP session closed"
                        );
                        if meta[3] & 1 == 0 {
                            continue;
                        }
                    }
                }
                let n = recv.read_u16().await? as usize;
                if matches!(format, Framing::Trojan) {
                    ensure!(recv.read_u16().await? == 0x0d0a, "invalid Trojan delimiter");
                }
                let mut body = vec![0; n];
                recv.read_exact(&mut body).await?;
                if peer.tx.send(Bytes::from(body)).await.is_err() {
                    break;
                }
            }
            Ok::<_, anyhow::Error>(())
        };
        tokio::select! {_=upload=>{},_=download=>{}}
    });
    Ok(app)
}
