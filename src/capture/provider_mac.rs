//! Verify the installed application itself, never a script found on PATH.
use super::supervisor::Session;
use anyhow::{Context, Result, bail, ensure};
use std::{
    io::Write,
    process::{Child, Command, Stdio},
    sync::atomic::{AtomicBool, Ordering::Relaxed},
};

#[cfg(not(test))]
use crate::error;
#[cfg(not(test))]
const APP: &str = "/Applications/ProxyBridge.app";
#[cfg(not(test))]
const EXE: &str = "/Applications/ProxyBridge.app/Contents/MacOS/ProxyBridge";
static STOP: AtomicBool = AtomicBool::new(false);
extern "C" fn signal(_: libc::c_int) {
    STOP.store(true, Relaxed);
}
pub(super) fn interrupted() -> bool {
    STOP.load(Relaxed)
}

#[cfg(not(test))]
pub(super) fn preflight() -> Result<()> {
    use std::path::Path;
    if unsafe { libc::geteuid() } == 0 {
        return Err(error::message(
            error::PERMISSION,
            "run the macOS provider as the logged-in user",
        ));
    }
    if !Path::new(EXE).is_file() {
        return Err(error::message(
            error::UNSUPPORTED,
            "install the official ProxyBridge macOS app in /Applications",
        ));
    }
    let clients = concat!(
        "(dihomo|mihomo|proxybridge|proxybridge-cli|proxybridgecore|",
        "clash|clashx|clash-verge|surge|warp-svc|sing-box|usque)"
    );
    let status = Command::new("/usr/bin/pgrep")
        .args(["-ix", clients])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    if status.code() != Some(1) {
        return Err(error::message(
            error::INSTANCE,
            "existing network client or unknown process state; use explicit mode",
        ));
    }
    let settings = Command::new("/usr/sbin/scutil").arg("--proxy").output()?;
    if !settings.status.success()
        || String::from_utf8_lossy(&settings.stdout)
            .lines()
            .any(|s| s.trim().ends_with("Enable : 1"))
    {
        return Err(error::message(
            error::INSTANCE,
            "system proxy in use or unavailable; use explicit mode",
        ));
    }
    let requirement = r#"=anchor apple generic and identifier "com.interceptsuite.ProxyBridge" and certificate leaf[subject.OU] = "L4HJT32Z59""#;
    let verified = Command::new("/usr/bin/codesign")
        .args(["--verify", "--strict", "--deep", "-R", requirement, APP])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    if !verified.success() {
        return Err(error::message(
            error::PERMISSION,
            "unexpected ProxyBridge signature",
        ));
    }
    let output = Command::new("/usr/bin/plutil")
        .args([
            "-extract",
            "CFBundleShortVersionString",
            "raw",
            "-o",
            "-",
            &format!("{APP}/Contents/Info.plist"),
        ])
        .output()?;
    let version = String::from_utf8_lossy(&output.stdout);
    if !output.status.success() || !supported_provider(version.trim()) {
        return Err(error::message(
            error::UNSUPPORTED,
            "Use ProxyBridge 4.1.3 or version 4.3 and later in the 4.x series",
        ));
    }
    Ok(())
}

#[cfg(test)]
pub(super) fn preflight() -> Result<()> {
    ensure!(
        std::env::var("ATOMHOP_LOOPBACK_LAB").as_deref() == Ok("1"),
        "fixture missing"
    );
    Ok(())
}

pub(super) fn launch(bytes: &[u8]) -> Result<Session> {
    for sig in [libc::SIGTERM, libc::SIGHUP, libc::SIGINT] {
        // SAFETY: the handler only flips a process-local lock-free atomic.
        ensure!(
            unsafe { libc::signal(sig, signal as *const () as libc::sighandler_t) }
                != libc::SIG_ERR,
            "signal handler"
        );
    }
    #[cfg(not(test))]
    let mut cmd = Command::new(EXE);
    #[cfg(test)]
    let mut cmd = {
        let mut c = Command::new("python3");
        c.arg("-I").arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/macos/provider.py"
        ));
        c
    };
    // Do not leak proxy credentials, subscription variables or debugging
    // overrides from the calling shell into the independent client.
    #[cfg(not(test))]
    {
        cmd.env_clear().env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin");
        for key in ["HOME", "USER", "LOGNAME", "TMPDIR", "LANG"] {
            if let Some(value) = std::env::var_os(key) {
                cmd.env(key, value);
            }
        }
    }
    let mut child = cmd
        .args(["--cli", "--profile", "-", "--verbose", "0"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("cannot launch ProxyBridge CLI")?;
    let mut input = child.stdin.take().expect("piped profile");
    let bytes = bytes.to_vec();
    std::thread::spawn(move || {
        let _ = input.write_all(&bytes);
    });
    Ok(Session { child })
}

pub(super) fn request_stop(child: &mut Child) -> Result<()> {
    // The supervisor exclusively owns the unreaped child. Its PID cannot
    // be reused until wait/try_wait collects it.
    let pid = i32::try_from(child.id())?;
    ensure!(
        pid > 1 && unsafe { libc::kill(pid, libc::SIGTERM) } == 0,
        "provider signal failed"
    );
    Ok(())
}

#[derive(Default)]
pub(super) struct Progress {
    active: bool,
    dns_ok: bool,
    applied: bool,
    ready: bool,
    cleared: bool,
}
impl Progress {
    pub(super) fn accept(
        &mut self,
        line: &str,
        count: usize,
        proxies: usize,
        dns: bool,
    ) -> Result<()> {
        if line == "Extension: active" {
            self.active = true;
        } else if (!dns && line.starts_with("DNS proxy: off")) || (dns && line == "DNS proxy: on") {
            self.dns_ok = true;
        } else if line.starts_with("DNS proxy:") {
            bail!("unexpected DNS setting");
        } else if line.starts_with("Profile ") {
            self.applied = true;
            ensure!(
                line == format!("Profile \"AtomHop\": {proxies} proxies, {count} rules applied"),
                "provider rejected a rule"
            );
        } else if line.starts_with("Redirecting traffic.") {
            ensure!(
                self.active && self.dns_ok && self.applied,
                "incomplete provider receipt"
            );
            self.ready = true;
        } else if line == "Rules cleared, tunnel stopped." {
            self.cleared = true;
        }
        Ok(())
    }
    pub(super) fn ready(&self) -> bool {
        self.ready
    }
    pub(super) fn applied(&self) -> bool {
        self.applied
    }
    pub(super) fn cleared(&self) -> bool {
        self.cleared
    }
}

pub(crate) fn supported_provider(version: &str) -> bool {
    if version == "4.1.3" {
        return true;
    }
    let mut parts = version.split('.');
    parts.next() == Some("4")
        && parts
            .next()
            .and_then(|v| v.parse::<u32>().ok())
            .is_some_and(|v| v >= 3)
        && parts.all(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
}
#[test]
fn supported_releases_are_explicit() {
    for version in ["4.1.3", "4.3", "4.3.0", "4.4.0", "4.10.0"] {
        assert!(supported_provider(version));
    }
    for version in [
        "",
        "4.1.2",
        "4.1.3-dev",
        "4.2.0",
        "4.3b",
        "4.3.",
        "4.3.rc",
        "5.0.0",
    ] {
        assert!(!supported_provider(version));
    }
}
