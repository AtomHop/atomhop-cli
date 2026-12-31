use super::BoxIo;
use crate::{config::Node, target::Target};
use anyhow::Result;
use sha2::{Digest, Sha224};
use tokio::io::AsyncWriteExt;

pub async fn open(mut io: BoxIo, n: &Node, target: &Target, udp: bool) -> Result<BoxIo> {
    let mut request = format!("{:x}\r\n", Sha224::digest(n.password.as_bytes())).into_bytes();
    request.push(if udp { 3 } else { 1 });
    request.extend(target.encode(false));
    request.extend(b"\r\n");
    io.write_all(&request).await?;
    io.flush().await?;
    Ok(io)
}
