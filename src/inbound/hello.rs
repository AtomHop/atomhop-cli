//! The macOS provider can send an IP even when the application used a
//! hostname. Recover a public name for routing from a clear TLS ClientHello.
//! Do not terminate TLS, write to a log, or consume bytes without replaying them.
use super::*;
use rustls::server::Acceptor;

const MAX_PREFIX: usize = 16 * 1024;
const WAIT: Duration = Duration::from_millis(400);

pub(super) fn eligible(target: &Target) -> bool {
    target.port == 443
        && target
            .ip()
            .is_some_and(|ip| !crate::workspace::coverage::local(ip))
}

fn hostname(name: &str) -> Option<Target> {
    let name = name.trim_end_matches('.');
    let dst = Target::new(name, 443).ok()?;
    let (_, tld) = dst.host.rsplit_once('.')?;
    if dst.ip().is_some()
        || !tld.bytes().any(|c| c.is_ascii_alphabetic())
        || matches!(
            tld,
            "localhost" | "local" | "internal" | "arpa" | "lan" | "home"
        )
    {
        return None;
    }
    Some(dst)
}

async fn read_name<R: AsyncRead + Unpin>(r: &mut R, prefix: &mut Vec<u8>) -> Option<Target> {
    let mut parser = Acceptor::default();
    let mut chunk = [0u8; 2048];
    while prefix.len() < MAX_PREFIX {
        let len = chunk.len().min(MAX_PREFIX - prefix.len());
        let n = r.read(&mut chunk[..len]).await.ok()?;
        if n == 0 {
            return None;
        }
        prefix.extend_from_slice(&chunk[..n]);
        if prefix[0] != 0x16 {
            return None;
        }
        let mut src = &chunk[..n];
        while !src.is_empty() {
            if parser.read_tls(&mut src).ok()? == 0 {
                return None;
            }
            if let Some(accepted) = parser.accept().ok()? {
                return hostname(accepted.client_hello().server_name()?);
            }
        }
    }
    None
}

pub(super) async fn connect(
    mut client: BufReader<TcpStream>,
    app: Arc<App>,
    ip: Target,
) -> Result<()> {
    // The provider waits for the SOCKS acknowledgement before passing
    // the first TLS record. Subsequent failures close this socket.
    client.write_all(&super::SOCKS_OK).await?;
    let mut prefix = Vec::with_capacity(2048);
    let hint = timeout(WAIT, read_name(&mut client, &mut prefix))
        .await
        .ok()
        .flatten();
    let app = app.effective();
    let (route, target) = app.provider_route(&ip, hint.as_ref())?;
    let mut remote = timeout(SETUP, route.tcp(target)).await??;
    // SOCKS ports do not authenticate their caller, so do not mark
    // application ownership verified merely because a handshake arrived.
    app.opened(&route, false, false);
    let mut observed = app.observe(&route, false, false, &mut remote);
    observed.write_all(&prefix).await?;
    drop(prefix);
    tokio::io::copy_bidirectional_with_sizes(&mut client, &mut observed, 16 * 1024, 32 * 1024)
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn hello(name: &str) -> Vec<u8> {
        let mut c = rustls::ClientConnection::new(
            Arc::new(crate::tls::config(None)),
            crate::tls::name(name).unwrap(),
        )
        .unwrap();
        let mut data = vec![];
        c.write_tls(&mut data).unwrap();
        data
    }
    #[tokio::test]
    async fn replay_exact_bytes_after_inspection() {
        for (data, name) in [
            (hello("www.example.com"), Some("www.example.com")),
            (hello("127.0.0.1"), None),
            (hello("server.local"), None),
            (vec![22, 3, 1, 0, 20, 1, 2], None),
            (vec![0x31; 3072], None),
        ] {
            for chunk in [1, 29, 2048] {
                let (mut tx, mut client) = tokio::io::duplex(chunk);
                let bytes = data.clone();
                let sender = tokio::spawn(async move { tx.write_all(&bytes).await.unwrap() });
                let mut prefix = Vec::new();
                let result = read_name(&mut client, &mut prefix).await;
                assert_eq!(result.as_ref().map(|d| d.host.as_str()), name);
                client.read_to_end(&mut prefix).await.unwrap();
                sender.await.unwrap();
                assert_eq!(prefix, data);
            }
        }
    }
    #[tokio::test]
    async fn partial_record_timeout_preserves_the_buffer() {
        let (mut tx, mut rx) = tokio::io::duplex(32);
        let mut prefix = vec![];
        tx.write_all(&[22, 3, 1]).await.unwrap();
        assert!(
            timeout(Duration::from_millis(15), read_name(&mut rx, &mut prefix))
                .await
                .is_err()
        );
        assert_eq!(prefix, [22, 3, 1]);
    }
    #[test]
    fn exclude_local_and_non_tls_targets() {
        for addr in [
            "127.0.0.1:443",
            "10.0.0.1:443",
            "169.254.169.254:443",
            "[::ffff:127.0.0.1]:443",
            "[fe80::1]:443",
            "8.8.8.8:80",
            "example.com:443",
        ] {
            assert!(!eligible(&addr.parse().unwrap()));
        }
        for name in [
            "1.2.3.4",
            "intranet",
            "a.home.arpa",
            "host.localhost.",
            "h.local",
            "h.internal",
        ] {
            assert!(hostname(name).is_none());
        }
        assert!(eligible(&"8.8.8.8:443".parse().unwrap()));
    }
}
