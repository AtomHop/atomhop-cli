//! VMess AEAD (alterId 0). Auto selects AES-128-GCM. This codec never
//! negotiates the legacy, unauthenticated stream cipher.
use super::{BoxIo, bridge};
use crate::{config::Node, target::Target};
use aes::cipher::BlockEncrypt;
use aes_gcm::{
    Aes128Gcm, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use anyhow::{Result, bail, ensure};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};

fn kdf(input: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    // VMess defines a chain of HMAC hash constructors. Each additional
    // label is the key of an outer HMAC using the previous hash.
    fn hash(data: &[u8], path: &[&[u8]]) -> [u8; 32] {
        use hmac::{Hmac, Mac};
        let Some((label, parent)) = path.split_last() else {
            let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(b"VMess AEAD KDF").unwrap();
            mac.update(data);
            return mac.finalize().into_bytes().into();
        };
        debug_assert!(label.len() <= 64);
        let mut inner = vec![0x36; 64];
        let mut outer = vec![0x5c; 64];
        for (i, &b) in label.iter().enumerate() {
            inner[i] ^= b;
            outer[i] ^= b;
        }
        inner.extend(data);
        outer.extend(hash(&inner, parent));
        hash(&outer, parent)
    }
    hash(input, parts)
}
fn cipher(key: &[u8]) -> Aes128Gcm {
    Aes128Gcm::new_from_slice(&key[..16]).unwrap()
}
fn seal(key: &[u8], iv: &[u8], data: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    cipher(key)
        .encrypt(
            &Nonce::from(<[u8; 12]>::try_from(&iv[..12]).expect("fixed VMess nonce")),
            Payload { msg: data, aad },
        )
        .map_err(|_| anyhow::anyhow!("VMess encoding error"))
}
fn unseal(key: &[u8], iv: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    cipher(key)
        .decrypt(
            &Nonce::from(<[u8; 12]>::try_from(&iv[..12]).expect("fixed VMess nonce")),
            data,
        )
        .map_err(|_| anyhow::anyhow!("invalid VMess authentication tag"))
}
struct Body {
    key: [u8; 16],
    iv: [u8; 16],
    seq: u32,
}
impl Body {
    fn fresh() -> Self {
        Self {
            key: rand::random(),
            iv: rand::random(),
            seq: 0,
        }
    }
    fn reverse(&self) -> Self {
        let digest = |s: &[u8]| Sha256::digest(s)[..16].try_into().unwrap();
        Self {
            key: digest(&self.key),
            iv: digest(&self.iv),
            seq: 0,
        }
    }
    fn next(&mut self) -> Result<[u8; 12]> {
        ensure!(self.seq <= u16::MAX as u32, "VMess chunk limit");
        let mut out: [u8; 12] = self.iv[..12].try_into().unwrap();
        out[..2].copy_from_slice(&(self.seq as u16).to_be_bytes());
        self.seq += 1;
        Ok(out)
    }
    fn request(&self, uuid: [u8; 16], marker: u8, target: &Target, udp: bool) -> Result<Vec<u8>> {
        let command = md5::Md5::new()
            .chain_update(uuid)
            .chain_update(b"c48619fe-8f02-49e0-b9e9-edf763e17e21")
            .finalize();
        let mut id = rand::random::<[u8; 16]>();
        let timestamp = crate::state::epoch();
        #[cfg(test)]
        let timestamp = TEST_CLOCK.try_with(|t| *t).unwrap_or(timestamp);
        id[..8].copy_from_slice(&timestamp.to_be_bytes());
        let crc = crc32fast::hash(&id[..12]);
        id[12..].copy_from_slice(&crc.to_be_bytes());
        let auth_key = kdf(&command, &[b"AES Auth ID Encryption"]);
        aes::Aes128::new_from_slice(&auth_key[..16])
            .unwrap()
            .encrypt_block((&mut id).into());
        let nonce = rand::random::<[u8; 8]>();
        let mut plain = vec![1];
        plain.extend(self.iv);
        plain.extend(self.key);
        plain.extend([marker, 1, 3, 0, if udp { 2 } else { 1 }]);
        plain.extend(target.encode(true));
        let check = plain.iter().fold(2166136261u32, |a, b| {
            (a ^ u32::from(*b)).wrapping_mul(16777619)
        });
        plain.extend(check.to_be_bytes());
        let derive = |label: &[u8]| kdf(&command, &[label, &id, &nonce]);
        let mut out = id.to_vec();
        out.extend(seal(
            &derive(b"VMess Header AEAD Key_Length"),
            &derive(b"VMess Header AEAD Nonce_Length"),
            &(plain.len() as u16).to_be_bytes(),
            &id,
        )?);
        out.extend(nonce);
        out.extend(seal(
            &derive(b"VMess Header AEAD Key"),
            &derive(b"VMess Header AEAD Nonce"),
            &plain,
            &id,
        )?);
        Ok(out)
    }
    async fn response<R: AsyncRead + Unpin>(&self, reader: &mut R, marker: u8) -> Result<()> {
        let mut len = [0; 18];
        reader.read_exact(&mut len).await?;
        let n = unseal(
            &kdf(&self.key, &[b"AEAD Resp Header Len Key"]),
            &kdf(&self.iv, &[b"AEAD Resp Header Len IV"]),
            &len,
        )?;
        let n = u16::from_be_bytes([n[0], n[1]]) as usize;
        ensure!((4..=4096).contains(&n), "invalid VMess header size");
        let mut bytes = vec![0; n + 16];
        reader.read_exact(&mut bytes).await?;
        let header = unseal(
            &kdf(&self.key, &[b"AEAD Resp Header Key"]),
            &kdf(&self.iv, &[b"AEAD Resp Header IV"]),
            &bytes,
        )?;
        ensure!(
            header[0] == marker && header[2] == 0,
            "unexpected VMess response"
        );
        Ok(())
    }
}
pub async fn open(mut io: BoxIo, n: &Node, target: &Target, udp: bool) -> Result<BoxIo> {
    if !matches!(&*n.cipher, "auto" | "aes-128-gcm") {
        bail!("unsupported VMess cipher")
    }
    let mut request = Body::fresh();
    let mut response = request.reverse();
    let marker = rand::random();
    io.write_all(&request.request(n.uuid, marker, target, udp)?)
        .await?;
    io.flush().await?;
    let (mut recv, mut send) = tokio::io::split(io);
    Ok(bridge(move |mut input, mut output| async move {
        let up = async move {
            let mut buf = vec![0; if udp { 65507 } else { 8192 }];
            loop {
                let n = if udp {
                    let size = input.read_u16().await? as usize;
                    ensure!(size <= buf.len(), "oversize VMess datagram");
                    input.read_exact(&mut buf[..size]).await?;
                    size
                } else {
                    input.read(&mut buf).await?
                };
                let iv = request.next()?;
                let data = seal(&request.key, &iv, &buf[..n], &[])?;
                send.write_u16(data.len() as u16).await?;
                send.write_all(&data).await?;
                send.flush().await?;
                if n == 0 {
                    break;
                }
            }
            send.shutdown().await?;
            Ok::<_, anyhow::Error>(())
        };
        let down = async move {
            response.response(&mut recv, marker).await?;
            loop {
                let len = recv.read_u16().await? as usize;
                ensure!(len >= 16, "truncated VMess chunk");
                let mut chunk = vec![0; len];
                recv.read_exact(&mut chunk).await?;
                let iv = response.next()?;
                let body = unseal(&response.key, &iv, &chunk)?;
                if body.is_empty() {
                    break;
                }
                if udp {
                    output.write_u16(body.len() as u16).await?;
                }
                output.write_all(&body).await?;
            }
            output.shutdown().await?;
            Ok::<_, anyhow::Error>(())
        };
        tokio::try_join!(up, down)?;
        Ok(())
    }))
}

// A task-local clock lets the independent interoperability fixture test
// time skew without changing the host, its other tests or the TLS clock.
#[cfg(test)]
tokio::task_local! { pub(super) static TEST_CLOCK: u64; }

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn v2fly_interoperability_vector() {
        // v2fly/v2ray-core proxy/vmess/aead/kdf_test.go
        let k = kdf(
            b"Demo Key for KDF Value Test",
            &[
                b"Demo Path for KDF Value Test",
                b"Demo Path for KDF Value Test2",
                b"Demo Path for KDF Value Test3",
            ],
        );
        assert_eq!(
            k.map(|b| format!("{b:02x}")).concat(),
            "53e9d7e1bd7bd25022b71ead07d8a596efc8a845c7888652fd684b4903dc8892"
        );
    }
    #[test]
    fn refuses_nonce_wrap_and_bad_tag() {
        let mut b = Body::fresh();
        b.seq = 65535;
        let iv = b.next().unwrap();
        assert!(b.next().is_err());
        let mut sealed = seal(&b.key, &iv, b"test", &[]).unwrap();
        sealed[0] ^= 1;
        assert!(unseal(&b.key, &iv, &sealed).is_err());
    }
}
