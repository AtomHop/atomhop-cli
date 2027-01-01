use anyhow::{Context, Result, bail, ensure};
use std::{
    fmt,
    net::{IpAddr, SocketAddr},
    str::FromStr,
};
use tokio::io::{AsyncRead, AsyncReadExt};

pub(crate) type Sources = [Option<IpAddr>; 2];

pub(crate) fn route_source() -> Option<Sources> {
    use std::net::UdpSocket;
    #[cfg(all(test, target_os = "macos"))]
    if std::env::var("ATOMHOP_LOOPBACK_LAB").as_deref() == Ok("1") {
        return Some([Some(std::net::Ipv4Addr::LOCALHOST.into()), None]);
    }
    // UDP connect performs a kernel route lookup without sending a packet.
    let sources = [
        ("0.0.0.0:0", "1.1.1.1:443"),
        ("[::]:0", "[2606:4700:4700::1111]:443"),
    ]
    .map(|(local, remote)| {
        let s = UdpSocket::bind(local).ok()?;
        s.connect(remote).ok()?;
        Some(s.local_addr().ok()?.ip())
    });
    sources.iter().any(Option::is_some).then_some(sources)
}
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Target {
    pub host: String,
    pub port: u16,
}

impl Target {
    pub fn new(host: impl Into<String>, port: u16) -> Result<Self> {
        let mut host = host.into();
        ensure!(
            port != 0 && !host.is_empty() && host.len() <= 255,
            "invalid destination"
        );
        if let Ok(ip) = host.parse::<IpAddr>() {
            host = ip.to_string();
        } else {
            ensure!(
                host.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".-_".contains(&b))
                    && !host.contains(".."),
                "invalid domain name"
            );
            host.make_ascii_lowercase();
        }
        Ok(Self { host, port })
    }

    pub fn ip(&self) -> Option<IpAddr> {
        self.host.parse().ok()
    }

    pub async fn resolve(&self, family: Option<u8>) -> Result<Vec<SocketAddr>> {
        if let Some(ip) = self.ip() {
            ensure!(
                !matches!(
                    (ip, family),
                    (IpAddr::V4(_), Some(6)) | (IpAddr::V6(_), Some(4))
                ),
                "no address for requested family"
            );
            return Ok(vec![SocketAddr::new(ip, self.port)]);
        }
        let mut all: Vec<_> = tokio::net::lookup_host((self.host.as_str(), self.port))
            .await
            .context("name resolution failed")?
            .filter(|addr| match family {
                Some(4) => addr.is_ipv4(),
                Some(6) => addr.is_ipv6(),
                _ => true,
            })
            .collect();
        all.sort_by_key(SocketAddr::is_ipv6);
        all.dedup();
        ensure!(!all.is_empty(), "no address for requested family");
        Ok(all)
    }
    pub fn encode(&self, vless: bool) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.host.len() + 4);
        if vless {
            out.extend(self.port.to_be_bytes())
        }
        match self.ip() {
            Some(IpAddr::V4(a)) => {
                out.push(1);
                out.extend(a.octets());
            }
            Some(IpAddr::V6(a)) => {
                out.push(if vless { 3 } else { 4 });
                out.extend(a.octets());
            }
            None => {
                out.extend([if vless { 2 } else { 3 }, self.host.len() as u8]);
                out.extend(self.host.as_bytes());
            }
        }
        if !vless {
            out.extend(self.port.to_be_bytes())
        }
        out
    }
    pub async fn read_socks<R: AsyncRead + Unpin>(r: &mut R) -> Result<Self> {
        let host = match r.read_u8().await? {
            1 => std::net::Ipv4Addr::from(r.read_u32().await?).to_string(),
            4 => std::net::Ipv6Addr::from(r.read_u128().await?).to_string(),
            3 => {
                let n = r.read_u8().await?;
                let mut b = vec![0; n as usize];
                r.read_exact(&mut b).await?;
                String::from_utf8(b)?
            }
            _ => bail!("unsupported address type"),
        };
        let port = r.read_u16().await?;
        Self::new(host, port)
    }
}
impl From<SocketAddr> for Target {
    fn from(addr: SocketAddr) -> Self {
        Self {
            host: addr.ip().to_string(),
            port: addr.port(),
        }
    }
}
impl FromStr for Target {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> Result<Self> {
        if let Ok(addr) = s.parse::<SocketAddr>() {
            ensure!(addr.port() != 0, "invalid port");
            return Ok(addr.into());
        }
        let (host, port) = s.rsplit_once(':').context("missing port")?;
        ensure!(!host.contains(':'), "IPv6 address requires brackets");
        Self::new(host, port.parse()?)
    }
}
impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.host.contains(':') {
            write!(f, "[{}]:{}", self.host, self.port)
        } else {
            write!(f, "{}:{}", self.host, self.port)
        }
    }
}
