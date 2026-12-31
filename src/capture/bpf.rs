//! Linux UAPI subset for in-memory cgroup socket address programs.
//! No pinning or global firewall changes. Every handle is owned by this process.
use anyhow::{Context, Result, bail, ensure};
use std::{
    fs::File,
    io,
    mem::size_of,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
};

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Insn {
    pub code: u8,
    pub regs: u8,
    pub off: i16,
    pub imm: i32,
}
const _: () = assert!(size_of::<Insn>() == 8);
#[repr(C)]
#[derive(Default)]
struct Create {
    kind: u32,
    key_size: u32,
    value_size: u32,
    capacity: u32,
    flags: u32,
}
#[repr(C)]
#[derive(Default)]
struct Element {
    map: u32,
    _pad: u32,
    key: u64,
    value: u64,
    flags: u64,
}
#[repr(C)]
#[derive(Default)]
struct Load {
    kind: u32,
    count: u32,
    code: u64,
    license: u64,
    log_level: u32,
    log_size: u32,
    log_buf: u64,
    kern_version: u32,
    flags: u32,
    name: [u8; 16],
    ifindex: u32,
    attach: u32,
}
#[repr(C)]
struct Link {
    prog: u32,
    cgroup: u32,
    attach: u32,
    flags: u32,
}
#[repr(C)]
#[derive(Default, Copy, Clone, Debug)]
struct Original {
    addr: [u8; 16],
    port: u32,
    uid: u32,
    cookie: u64,
}
const _: () = assert!(size_of::<Original>() == 32);

/// Pointers in these private attribute types always reference buffers held
/// across the synchronous syscall. The kernel does not retain userspace pointers.
fn bpf<T>(cmd: u32, data: &T) -> io::Result<i32> {
    let rc = unsafe { libc::syscall(libc::SYS_bpf, cmd, data as *const T, size_of::<T>()) };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(rc as i32)
    }
}
fn fd<T>(cmd: u32, data: &T) -> io::Result<OwnedFd> {
    let raw = bpf(cmd, data)?;
    // CREATE, PROG_LOAD and LINK_CREATE return a new close-on-exec descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}
pub struct Maps {
    pub routes: OwnedFd,
    pub gate: OwnedFd,
}
impl Maps {
    pub fn create() -> Result<Self> {
        let routes = fd(
            0,
            &Create {
                kind: 9,
                key_size: 8,
                value_size: 32,
                capacity: 16384,
                flags: 0,
            },
        )
        .context("cannot create cgroup route table")?;
        let gate = fd(
            0,
            &Create {
                kind: 2,
                key_size: 4,
                value_size: 4,
                capacity: 1,
                flags: 0,
            },
        )
        .context("cannot create capture gate")?;
        Ok(Self { routes, gate })
    }
    pub fn enable(&self, on: bool) -> Result<()> {
        let key = 0u32;
        let value = on as u32;
        bpf(
            2,
            &Element {
                map: self.gate.as_raw_fd() as u32,
                key: (&key as *const u32) as u64,
                value: (&value as *const u32) as u64,
                ..Default::default()
            },
        )?;
        Ok(())
    }
    pub fn lookup(&self, peer: SocketAddr, port: u16) -> Result<(SocketAddr, u32, u64)> {
        ensure!(peer.ip().is_loopback(), "capture peer is not loopback");
        let key = [u32::from(peer.port()), u32::from(port.to_be())];
        let mut orig = Original::default();
        bpf(
            1,
            &Element {
                map: self.routes.as_raw_fd() as u32,
                key: key.as_ptr() as u64,
                value: (&mut orig as *mut Original) as u64,
                ..Default::default()
            },
        )
        .context("original destination unavailable")?;
        let address = if peer.is_ipv4() {
            IpAddr::V4(Ipv4Addr::new(
                orig.addr[0],
                orig.addr[1],
                orig.addr[2],
                orig.addr[3],
            ))
        } else {
            IpAddr::V6(Ipv6Addr::from(orig.addr)).to_canonical()
        };
        ensure!(
            orig.port != 0 && orig.port <= 65535 && orig.cookie != 0,
            "invalid original destination"
        );
        Ok((
            SocketAddr::new(address, u16::from_be(orig.port as u16)),
            orig.uid,
            orig.cookie,
        ))
    }
}

pub fn attach(group: &File, kind: u32, code: &[Insn]) -> Result<OwnedFd> {
    let mut log = vec![0u8; 65536];
    let name = b"atomhop_addr";
    let mut load = Load {
        kind: 18,
        count: code.len() as u32,
        code: code.as_ptr() as u64,
        license: c"Dual MIT/GPL".as_ptr() as u64,
        attach: kind,
        ..Default::default()
    };
    load.name[..name.len()].copy_from_slice(name);
    let prog = match fd(5, &load) {
        Ok(p) => p,
        Err(err) => {
            if std::env::var_os("ATOMHOP_BPF_LOG").is_some() {
                load.log_level = 1;
                load.log_size = log.len() as u32;
                load.log_buf = log.as_mut_ptr() as u64;
                let _ = fd(5, &load);
                let end = log.iter().position(|&c| c == 0).unwrap_or(log.len());
                let v = String::from_utf8_lossy(&log[..end]);
                let lines = v.lines().rev().take(9).collect::<Vec<_>>();
                for l in lines.iter().rev() {
                    eprintln!("{l}");
                }
            }
            bail!("cgroup hook {kind} rejected by kernel: {err}")
        }
    };
    let data = Link {
        prog: prog.as_raw_fd() as u32,
        cgroup: group.as_raw_fd() as u32,
        attach: kind,
        flags: 0,
    };
    fd(28, &data).with_context(|| format!("cannot attach cgroup hook {kind}"))
}

pub fn map_number(fd: &OwnedFd) -> RawFd {
    fd.as_raw_fd()
}
