use anyhow::{Context, Result, ensure};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use quinn::VarInt;
use quinn_proto::coding::Codec;
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

pub fn split(id: u32, address: &str, payload: &[u8], mtu: usize) -> Result<Vec<Bytes>> {
    ensure!(
        !address.is_empty() && address.len() <= 512 && payload.len() <= 65507,
        "invalid UDP size"
    );
    let mut name = BytesMut::new();
    VarInt::from_u32(address.len() as u32).encode(&mut name);
    name.extend_from_slice(address.as_bytes());
    let space = mtu
        .checked_sub(8 + name.len())
        .filter(|s| *s > 0)
        .context("UDP MTU")?;
    let count = payload.len().max(1).div_ceil(space);
    ensure!(count <= 255, "excessive fragment count");
    let packet = if count > 1 {
        rand::random::<u16>().max(1)
    } else {
        0
    };
    let mut output = Vec::with_capacity(count);
    for i in 0..count {
        let mut buf = BytesMut::with_capacity(mtu);
        buf.put_u32(id);
        buf.put_u16(packet);
        buf.put_u8(i as u8);
        buf.put_u8(count as u8);
        buf.extend_from_slice(&name);
        buf.extend_from_slice(&payload[i * space..((i + 1) * space).min(payload.len())]);
        output.push(buf.freeze());
    }
    Ok(output)
}

struct Partial {
    start: Instant,
    parts: Vec<Option<Bytes>>,
    total: usize,
    received: usize,
}
#[derive(Default)]
pub struct Joiner(HashMap<(u32, u16), Partial>);
impl Joiner {
    pub fn push(&mut self, mut data: Bytes) -> Option<(u32, Bytes)> {
        if data.len() < 9 {
            return None;
        }
        let id = data.get_u32();
        let packet = data.get_u16();
        let index = data.get_u8() as usize;
        let count = data.get_u8() as usize;
        let n = VarInt::decode(&mut data).ok()?.into_inner() as usize;
        if index >= count || (n == 0 && index == 0) || n > 512 || n > data.len() {
            return None;
        }
        let _address = data.split_to(n);
        if count == 1 {
            return Some((id, data));
        }
        self.0
            .retain(|_, p| p.start.elapsed() < Duration::from_secs(4));
        let key = (id, packet);
        if self.0.len() >= 64 && !self.0.contains_key(&key) {
            return None;
        }
        let p = self.0.entry(key).or_insert_with(|| Partial {
            start: Instant::now(),
            parts: vec![None; count],
            total: 0,
            received: 0,
        });
        if p.parts.len() != count || p.parts[index].is_some() || p.total + data.len() > 65507 {
            return None;
        }
        p.total += data.len();
        p.received += 1;
        p.parts[index] = Some(data);
        if p.received != count {
            return None;
        }
        let mut buf = BytesMut::with_capacity(p.total);
        for part in self.0.remove(&key)?.parts {
            buf.extend_from_slice(&part?)
        }
        Some((id, buf.freeze()))
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reordered_duplicates_loss_and_malformed() {
        let bytes = vec![42; 4096];
        let parts = split(18, "example.com:9999", &bytes, 1180).unwrap();
        assert_eq!(parts.len(), 4);
        let mut join = Joiner::default();
        assert!(join.push(Bytes::from(vec![255; 12])).is_none());
        for i in [2, 1, 1, 0] {
            assert!(join.push(parts[i].clone()).is_none());
        }
        assert_eq!(
            join.push(parts[3].clone()).unwrap(),
            (18, Bytes::from(bytes))
        );
        assert!(join.0.is_empty());
    }
}
