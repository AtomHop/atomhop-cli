//! Generate a bounded socket-address filter from typed Linux capture selectors.
//! Context offsets follow linux/bpf.h (struct bpf_sock_addr and bpf_sock).
//! R6=context, R7=UID, R8=original network-order port, R9=source port.
//! [fp-40..-32] = {source, listener}; [fp-32..fp] = Original in bpf.rs.
use super::bpf::{Insn, Maps, map_number};
use anyhow::{Context, Result};
use std::os::fd::RawFd;
const IP4: i16 = 4;
const IP6: i16 = 8;
const PORT: i16 = 24;
const PROTO: i16 = 36;
const SOCK: i16 = 64;
const SRC_PORT: i16 = 44;
const KEY: i16 = -40;
const VALUE: i16 = -32;
const SA: i16 = -80;

#[derive(Default)]
struct Program {
    code: Vec<Insn>,
    labels: Vec<Option<usize>>,
    fixes: Vec<(usize, usize)>,
}
impl Program {
    fn emit(&mut self, code: u8, d: u8, s: u8, off: i16, imm: i32) {
        self.code.push(Insn {
            code,
            regs: d | (s << 4),
            off,
            imm,
        })
    }
    fn mov(&mut self, d: u8, s: u8) {
        self.emit(0xbf, d, s, 0, 0)
    }
    fn imm(&mut self, d: u8, v: i32) {
        self.emit(0xb7, d, 0, 0, v)
    }
    fn constant(&mut self, d: u8, value: u64) {
        self.emit(0x18, d, 0, 0, value as i32);
        self.emit(0, 0, 0, 0, (value >> 32) as i32);
    }
    fn word(&mut self, d: u8, b: u8, off: i16) {
        self.emit(0x61, d, b, off, 0)
    }
    fn long(&mut self, d: u8, b: u8, off: i16) {
        self.emit(0x79, d, b, off, 0)
    }
    fn put(&mut self, b: u8, off: i16, r: u8) {
        self.emit(0x63, b, r, off, 0)
    }
    fn store(&mut self, off: i16, v: i32) {
        self.emit(0x62, 10, 0, off, v)
    }
    fn put64(&mut self, off: i16, r: u8) {
        self.emit(0x7b, 10, r, off, 0)
    }
    fn call(&mut self, id: i32) {
        self.emit(0x85, 0, 0, 0, id)
    }
    fn and(&mut self, r: u8, n: i32) {
        self.emit(0x57, r, 0, 0, n)
    }
    fn label(&mut self) -> usize {
        self.labels.push(None);
        self.labels.len() - 1
    }
    fn mark(&mut self, name: usize) {
        self.labels[name] = Some(self.code.len())
    }
    fn jump(&mut self, op: u8, d: u8, s: u8, v: i32, label: usize) {
        self.fixes.push((self.code.len(), label));
        self.emit(op, d, s, 0, v)
    }
    fn jmp(&mut self, label: usize) {
        self.jump(0x05, 0, 0, 0, label)
    }
    fn eq(&mut self, r: u8, v: i32, label: usize) {
        self.jump(0x15, r, 0, v, label)
    }
    fn ne(&mut self, r: u8, v: i32, label: usize) {
        self.jump(0x55, r, 0, v, label)
    }
    fn fp(&mut self, r: u8, off: i16) {
        self.mov(r, 10);
        self.emit(0x07, r, 0, 0, off as i32)
    }
    fn map(&mut self, r: u8, fd: RawFd) {
        self.emit(0x18, r, 1, 0, fd);
        self.emit(0, 0, 0, 0, 0)
    }
    fn lookup(&mut self, fd: RawFd, key: i16) {
        self.map(1, fd);
        self.fp(2, key);
        self.call(1)
    }
    fn ret(&mut self, v: i32) {
        self.imm(0, v);
        self.emit(0x95, 0, 0, 0, 0)
    }
    fn finish(mut self) -> Result<Vec<Insn>> {
        for (at, label) in self.fixes {
            let end = self.labels[label].context("unset BPF branch")?;
            self.code[at].off = (end as isize - at as isize - 1)
                .try_into()
                .context("BPF branch too far")?;
        }
        Ok(self.code)
    }
    fn port(&mut self, fail: usize) {
        self.long(1, 6, SOCK);
        self.eq(1, 0, fail);
        self.word(9, 1, SRC_PORT);
    }
    // No system routing changes. The local bind makes the flow identifiable
    // before connect(2) returns. Explicitly bound source ports are preserved.
    fn bind(&mut self, v6: bool, deny: usize) {
        let bound = self.label();
        self.ne(9, 0, bound);
        self.store(SA, if v6 { 10 } else { 2 });
        for o in (4..32).step_by(4) {
            self.store(SA + o, 0)
        }
        for _ in 0..6 {
            self.call(7); // get_prandom_u32
            self.and(0, 0x3fff);
            self.emit(0x07, 0, 0, 0, 40000);
            self.mov(9, 0);
            self.emit(0xdc, 0, 0, 0, 16); // htobe16
            self.emit(0x6b, 10, 0, SA + 2, 0);
            self.mov(1, 6);
            self.fp(2, SA);
            self.imm(3, if v6 { 28 } else { 16 });
            self.call(64);
            self.eq(0, 0, bound);
        }
        self.jmp(deny);
        self.mark(bound);
    }
    fn skip4(&mut self, at: i16, pass: usize) {
        self.word(1, 6, at);
        self.mov(2, 1);
        self.and(2, 255);
        self.eq(2, 127, pass);
        self.eq(2, 0, pass);
        self.jump(0x35, 2, 0, 224, pass);
        self.and(1, 65535);
        self.eq(1, 0xfea9, pass);
    }
    fn skip6(&mut self, pass: usize) {
        let public = self.label();
        self.word(1, 6, IP6);
        self.mov(2, 1);
        self.and(2, 255);
        self.eq(2, 255, pass);
        self.mov(2, 1);
        self.and(2, 0xc0ff);
        self.eq(2, 0x80fe, pass);
        self.ne(1, 0, public);
        self.word(1, 6, IP6 + 4);
        self.ne(1, 0, public);
        self.word(1, 6, IP6 + 8);
        let mapped = self.label();
        self.ne(1, 0, mapped);
        self.word(1, 6, IP6 + 12);
        self.eq(1, 0, pass);
        self.eq(1, 0x01000000, pass);
        self.jmp(public);
        self.mark(mapped);
        self.jump(0x56, 1, 0, 0xffff0000u32 as i32, public);
        self.skip4(IP6 + 12, pass);
        self.mark(public);
    }
}

pub struct Filters<'a> {
    pub uids: &'a [u32],
    pub groups: &'a [u64],
    pub maps: &'a Maps,
    pub tcp: u16,
    pub udp: &'a [u16],
}

pub fn intercept(f: &Filters<'_>, v6: bool, sendmsg: bool) -> Result<Vec<Insn>> {
    let mut p = Program::default();
    let (pass, deny, include, chosen) = (p.label(), p.label(), p.label(), p.label());
    let ip = if v6 { IP6 } else { IP4 };
    let len = if v6 { 16 } else { 4 };
    p.mov(6, 1);
    p.call(15);
    p.emit(0xbc, 7, 0, 0, 0); // uid from uid_gid
    for &uid in f.uids {
        p.jump(0x16, 7, 0, uid as i32, include);
    }
    if !f.groups.is_empty() {
        p.call(80);
        for &id in f.groups {
            p.constant(1, id);
            p.jump(0x1d, 0, 1, 0, include);
        }
    }
    p.jmp(pass);
    p.mark(include);
    p.call(14);
    p.emit(0x77, 0, 0, 0, 32);
    p.eq(0, std::process::id() as i32, pass);
    p.word(8, 6, PORT);
    p.eq(8, i32::from(22u16.to_be()), pass);
    p.eq(8, 0, pass);
    if v6 {
        p.skip6(pass)
    } else {
        p.skip4(ip, pass)
    }
    p.store(-88, 0);
    p.lookup(map_number(&f.maps.gate), -88);
    p.eq(0, 0, pass);
    p.word(1, 0, 0);
    p.eq(1, 0, pass);
    p.word(1, 6, PROTO);
    if sendmsg {
        p.ne(1, 17, pass)
    } else {
        let good = p.label();
        p.eq(1, 6, good);
        p.ne(1, 17, pass);
        p.mark(good);
    }
    p.port(deny);
    if sendmsg {
        p.eq(9, 0, deny);
    } else {
        p.bind(v6, deny);
    }
    p.put(10, KEY, 9);
    for off in (0..16).step_by(4) {
        if off < len {
            p.word(1, 6, ip + off);
            p.put(10, VALUE + off, 1);
        } else {
            p.store(VALUE + off, 0);
        }
    }
    p.put(10, VALUE + 16, 8);
    p.put(10, VALUE + 20, 7);
    p.mov(1, 6);
    p.call(46);
    p.eq(0, 0, deny);
    p.put64(VALUE + 24, 0);
    if !sendmsg {
        let udp = p.label();
        p.word(1, 6, PROTO);
        p.eq(1, 17, udp);
        p.store(KEY + 4, i32::from(f.tcp.to_be()));
        p.jmp(chosen);
        p.mark(udp);
    }
    // A UDP descriptor can use sendto for more than one remote. Pick a
    // separate relay port for each destination, never guess on collision.
    for port in f.udp {
        let next = p.label();
        p.store(KEY + 4, i32::from(port.to_be()));
        p.lookup(map_number(&f.maps.routes), KEY);
        p.eq(0, 0, chosen);
        p.long(1, 0, 24);
        p.long(2, 10, VALUE + 24);
        p.jump(0x5d, 1, 2, 0, chosen);
        p.word(1, 0, 16);
        p.jump(0x5d, 1, 8, 0, next);
        for off in (0..len).step_by(4) {
            p.word(1, 0, off);
            p.word(2, 10, VALUE + off);
            p.jump(0x5d, 1, 2, 0, next);
        }
        p.jmp(chosen);
        p.mark(next);
    }
    p.jmp(deny);
    p.mark(chosen);
    p.map(1, map_number(&f.maps.routes));
    p.fp(2, KEY);
    p.fp(3, VALUE);
    p.imm(4, 0);
    p.call(2);
    p.ne(0, 0, deny);
    if v6 {
        p.imm(1, 0);
        p.put(6, ip, 1);
        p.put(6, ip + 4, 1);
        p.put(6, ip + 8, 1);
        p.imm(1, 0x01000000);
        p.put(6, ip + 12, 1);
    } else {
        p.imm(1, 0x0100007f);
        p.put(6, ip, 1);
    }
    p.word(1, 10, KEY + 4);
    p.put(6, PORT, 1);
    p.mark(pass);
    p.ret(1);
    p.mark(deny);
    p.ret(0);
    p.finish()
}

/// Restore the application's peer address for getpeername(2) and recvmsg(2).
/// A fresh socket reusing an old port never inherits that socket's destination.
pub fn peer(maps: &Maps, v6: bool) -> Result<Vec<Insn>> {
    let mut p = Program::default();
    let pass = p.label();
    p.mov(6, 1);
    let ip = if v6 { IP6 } else { IP4 };
    if v6 {
        for off in [0, 4, 8] {
            p.word(1, 6, ip + off);
            p.ne(1, 0, pass)
        }
        p.word(1, 6, ip + 12);
        p.ne(1, 0x01000000, pass)
    } else {
        p.word(1, 6, ip);
        p.ne(1, 0x0100007f, pass)
    }
    p.port(pass);
    p.put(10, KEY, 9);
    p.word(8, 6, PORT);
    p.put(10, KEY + 4, 8);
    p.mov(1, 6);
    p.call(46);
    p.mov(7, 0);
    p.lookup(map_number(&maps.routes), KEY);
    p.eq(0, 0, pass);
    p.long(1, 0, 24);
    p.jump(0x5d, 1, 7, 0, pass);
    for off in (0..if v6 { 16 } else { 4 }).step_by(4) {
        p.word(1, 0, off);
        p.put(6, ip + off, 1);
    }
    p.word(1, 0, 16);
    p.put(6, PORT, 1);
    p.mark(pass);
    p.ret(1);
    p.finish()
}
