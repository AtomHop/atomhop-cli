//! VLESS request, response and Vision framing. Uplink stays inside the
//! authenticated outer transport after ending the initial padding block.
//! Read-side command 2 is handled at the exact next record boundary.
use super::{BoxIo, bridge};
use crate::{config::Node, target::Target};
use anyhow::{Result, ensure};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub async fn open(
    mut io: BoxIo,
    node: &Node,
    target: &Target,
    udp: bool,
    direct: Arc<AtomicBool>,
) -> Result<BoxIo> {
    let id = node.uuid;
    let vision = node.vision;
    let mut header = Vec::with_capacity(100);
    header.push(0);
    header.extend_from_slice(&id);
    if vision {
        let name = b"xtls-rprx-vision";
        header.extend([2 + name.len() as u8, 10, name.len() as u8]);
        header.extend(name);
    } else {
        header.push(0)
    }
    if udp && node.xudp {
        header.push(3)
    } else {
        header.push(if udp { 2 } else { 1 });
        header.extend(target.encode(true))
    }
    io.write_all(&header).await?;
    io.flush().await?;
    let (mut incoming, mut outgoing) = tokio::io::split(io);
    Ok(bridge(move |mut input, mut output| async move {
        let up = async move {
            if vision {
                let mut first = [0u8; 8192];
                let n = input.read(&mut first).await?;
                if n == 0 {
                    return Ok::<_, anyhow::Error>(outgoing.shutdown().await?);
                }
                let pad = 32 + rand::random::<u8>() as usize;
                let mut frame = Vec::with_capacity(n + 21 + pad);
                frame.extend(id);
                frame.push(1); // End Vision padding, retain the TLS channel.
                frame.extend((n as u16).to_be_bytes());
                frame.extend((pad as u16).to_be_bytes());
                frame.extend(&first[..n]);
                frame.resize(frame.len() + pad, 0);
                outgoing.write_all(&frame).await?;
                outgoing.flush().await?;
            }
            tokio::io::copy(&mut input, &mut outgoing).await?;
            outgoing.shutdown().await?;
            Ok::<_, anyhow::Error>(())
        };
        let down = async move {
            ensure!(
                incoming.read_u8().await? == 0,
                "invalid VLESS response version"
            );
            let len = incoming.read_u8().await? as usize;
            incoming.read_exact(&mut vec![0; len]).await?;
            if vision {
                let mut first = [0; 16];
                incoming.read_exact(&mut first).await?;
                ensure!(first == id, "invalid Vision response");
                loop {
                    let cmd = incoming.read_u8().await?;
                    let n = incoming.read_u16().await? as usize;
                    let pad = incoming.read_u16().await? as usize;
                    ensure!(cmd <= 2 && n + pad <= 65535, "invalid Vision block");
                    let mut data = vec![0; n + pad];
                    incoming.read_exact(&mut data).await?;
                    output.write_all(&data[..n]).await?;
                    if cmd == 2 {
                        direct.store(true, Ordering::Release)
                    }
                    if cmd != 0 {
                        break;
                    }
                }
            }
            tokio::io::copy(&mut incoming, &mut output).await?;
            output.shutdown().await?;
            Ok::<_, anyhow::Error>(())
        };
        tokio::try_join!(up, down)?;
        Ok(())
    }))
}
