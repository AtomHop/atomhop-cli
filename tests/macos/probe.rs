//! Build twice and sign under two distinct identifiers. This is not a CLI
//! module, is never shipped, and can contact only the documented trial peers.
use std::{
    io::{self, Read, Write},
    net::{IpAddr, Shutdown, SocketAddr, TcpStream, UdpSocket},
    process::ExitCode,
    time::Duration,
};

fn trial() -> io::Result<()> {
    let arg = std::env::args().collect::<Vec<_>>();
    if arg.len() != 3 || std::env::var("ATOMHOP_SIGNED_TRIAL").as_deref() != Ok("1") {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let ip: IpAddr = match arg[2].as_str() {
        "4" => "192.0.2.76",
        "6" => "2001:db8::76",
        _ => return Err(io::ErrorKind::InvalidInput.into()),
    }
    .parse()
    .unwrap();
    let budget = Duration::from_secs(3);
    match arg[1].as_str() {
        "tcp" | "control" => {
            let attempt = TcpStream::connect_timeout(&SocketAddr::new(ip, 443), budget);
            if arg[1] == "control" {
                // Negative control: never send application data to the native network.
                if attempt.is_ok() {
                    return Err(io::Error::other("unexpected native connection"));
                }
                return Ok(());
            }
            let mut stream = attempt?;
            stream.set_read_timeout(Some(budget))?;
            stream.set_write_timeout(Some(budget))?;
            let mut tx = stream.try_clone()?;
            std::thread::spawn(move || {
                let _ = io::copy(&mut io::stdin().lock(), &mut tx);
                let _ = tx.shutdown(Shutdown::Write);
            });
            let mut stdout = io::stdout().lock();
            let mut bytes = [0; 16384];
            loop {
                let n = stream.read(&mut bytes)?;
                if n == 0 {
                    break;
                }
                stdout.write_all(&bytes[..n])?;
                stdout.flush()?;
            }
        }
        "udp" => {
            let mut query = Vec::new();
            io::stdin().take(512).read_to_end(&mut query)?;
            let endpoint = UdpSocket::bind(if ip.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" })?;
            endpoint.set_read_timeout(Some(budget))?;
            endpoint.connect(SocketAddr::new(ip, 53535))?;
            endpoint.send(&query)?;
            let mut answer = [0; 1024];
            let n = endpoint.recv(&mut answer)?;
            io::stdout().write_all(&answer[..n])?;
        }
        _ => return Err(io::ErrorKind::InvalidInput.into()),
    }
    Ok(())
}

fn main() -> ExitCode {
    if trial().is_ok() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
