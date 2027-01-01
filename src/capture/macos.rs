//! A signed, separately installed system extension owns the OS flows. This
//! process owns all routing, upstream credentials and policy decisions.
#[path = "macos/bridge.rs"]
mod bridge;

use crate::{config::Capture, error, service::App};
use anyhow::{Context, Result, bail, ensure};
use std::{path::Path, process::Stdio, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpListener,
    process::{Child, Command},
    sync::watch,
    task::JoinHandle,
    time::{Instant, timeout},
};
use zeroize::Zeroizing;

pub const FEATURES: &str = "network_extension=separate-signed-host";
const BUNDLE: &str = "/Applications/AtomHop Capture.app";
const HOST: &str = "/Applications/AtomHop Capture.app/Contents/MacOS/atomhop";
const REQUIREMENT: &str = r#"=identifier "io.atomhop.capture" and anchor apple generic and certificate leaf[field.1.2.840.113635.100.6.1.13] exists"#;

#[derive(Clone, Copy, clap::ValueEnum)]
pub enum Action {
    /// Show extension readiness, without installing or changing preferences.
    Inspect,
    /// Ask macOS to activate the bundled extension. Does not start a proxy.
    Install,
    /// Remove AtomHop's disconnected, stale manager after an interrupted stop.
    Recover,
    /// Deactivate the installed extension only when no session is running.
    Uninstall,
}

#[cfg(test)]
fn fixture() -> bool {
    std::env::var("ATOMHOP_LOOPBACK_LAB").as_deref() == Ok("1")
        && std::env::var_os("ATOMHOP_FLOW_FIXTURE").is_some()
}

pub fn backend(c: &Capture) -> &'static str {
    if !c.transparent() {
        return "explicit-only";
    }
    #[cfg(test)]
    if fixture() {
        return "macos-flow-fixture";
    }
    "macos-network-extension"
}

async fn host() -> Result<Command> {
    if !cfg!(feature = "macos-capture")
        || std::env::current_exe()?.canonicalize()?.as_path() != Path::new(HOST)
        || !Path::new(HOST).is_file()
    {
        return Err(error::message(
            error::UNSUPPORTED,
            "macOS capture requires the CLI inside the signed AtomHop Capture application in /Applications",
        ));
    }
    if unsafe { libc::geteuid() } == 0 {
        return Err(error::message(
            error::PERMISSION,
            "run capture as the signed-in macOS user",
        ));
    }
    let verify = Command::new("/usr/bin/codesign")
        .args(["--verify", "--strict", "--deep", "-R", REQUIREMENT, BUNDLE])
        .env_clear()
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(Stdio::null())
        .kill_on_drop(true)
        .spawn()?;
    if !timeout(Duration::from_secs(8), verify.wait_with_output())
        .await
        .context("signature check timed out")??
        .status
        .success()
    {
        return Err(error::message(
            error::PERMISSION,
            "macOS capture signature check failed",
        ));
    }
    let mut cmd = Command::new(HOST);
    cmd.arg("--capture-host");
    cmd.env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .current_dir("/");
    for name in ["HOME", "TMPDIR", "USER", "LOGNAME"] {
        if let Some(v) = std::env::var_os(name) {
            cmd.env(name, v);
        }
    }
    Ok(cmd)
}

pub async fn manage(action: Action) -> Result<()> {
    let (operation, deadline) = match action {
        Action::Inspect => ("inspect", 15),
        Action::Install => ("install", 120),
        Action::Recover => ("recover", 20),
        Action::Uninstall => ("uninstall", 120),
    };
    let child = host()
        .await?
        .arg(operation)
        .stdin(Stdio::null())
        .kill_on_drop(true)
        .spawn()?;
    let status = timeout(Duration::from_secs(deadline), child.wait_with_output())
        .await
        .context("macOS extension request timed out; inspect its state before retrying")??
        .status;
    match status.code() {
        Some(0) => Ok(()),
        Some(3) => Err(error::message(
            error::UNSUPPORTED,
            "AtomHop extension is missing or incompatible",
        )),
        Some(4) => Err(error::message(
            error::PERMISSION,
            "macOS extension approval or signing is required",
        )),
        Some(6) => Err(error::message(
            error::INSTANCE,
            "macOS capture conflict; existing network settings left unchanged",
        )),
        _ => Err(error::message(
            error::UNAVAILABLE,
            "macOS extension request failed",
        )),
    }
}

pub async fn doctor(c: &Capture) -> Result<()> {
    if c.transparent() {
        manage(Action::Inspect).await?;
    }
    Ok(())
}

struct Channel {
    write: Box<dyn AsyncWrite + Send + Unpin>,
    read: Box<dyn AsyncRead + Send + Unpin>,
    child: Option<Child>,
}
impl Channel {
    async fn start() -> Result<Self> {
        #[cfg(test)]
        if fixture() {
            let socket =
                tokio::net::UnixStream::connect(std::env::var_os("ATOMHOP_FLOW_FIXTURE").unwrap())
                    .await?;
            ensure!(
                socket.peer_cred()?.uid() == unsafe { libc::geteuid() },
                "fixture owner mismatch"
            );
            let (r, w) = socket.into_split();
            return Ok(Self {
                write: Box::new(w),
                read: Box::new(r),
                child: None,
            });
        }
        // The host and its independent reaper must outlive the CLI on
        // abnormal exits. EOF on the private pipe requests immediate teardown.
        let mut child = host()
            .await?
            .arg("serve")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let write = Box::new(child.stdin.take().context("missing host input")?);
        let read = Box::new(child.stdout.take().context("missing host output")?);
        Ok(Self {
            read,
            write,
            child: Some(child),
        })
    }
    async fn finish(mut self) -> Result<()> {
        let _ = self.write.write_all(b"X").await;
        drop(self.write);
        // A heartbeat, a late ready or a trial expiry can race with stop.
        for _ in 0..4 {
            match self.read.read_u8().await? {
                b'C' => {
                    if let Some(mut child) = self.child {
                        ensure!(child.wait().await?.success(), "capture cleanup failed");
                    }
                    return Ok(());
                }
                b'P' | b'R' | b'T' => continue,
                _ => break,
            }
        }
        bail!("no capture cleanup receipt")
    }
}

pub struct Controller {
    config: Capture,
    io: Option<Channel>,
    worker: Option<JoinHandle<Result<()>>>,
    deadline: Option<Instant>,
}
impl Controller {
    pub async fn prepare(config: &Capture) -> Result<Self> {
        #[cfg(test)]
        let check = !fixture();
        #[cfg(not(test))]
        let check = true;
        if check {
            doctor(config).await?;
        }
        Ok(Self {
            config: config.clone(),
            io: None,
            worker: None,
            deadline: None,
        })
    }
    pub fn is_system(&self) -> bool {
        backend(&self.config) == "macos-network-extension" && self.io.is_some()
    }

    pub async fn attach(&mut self, app: Arc<App>, mut stop: watch::Receiver<bool>) -> Result<()> {
        if !self.config.transparent() {
            return Ok(());
        }
        if *stop.borrow_and_update() {
            bail!("capture cancelled")
        }
        let listener = TcpListener::bind((crate::inbound::LOCAL, 0)).await?;
        let policy = bridge::Policy::new(&self.config, listener.local_addr()?.port());
        let data = Zeroizing::new(serde_json::to_vec(&policy)?);
        self.io = Some(Channel::start().await?);
        let io = self.io.as_mut().unwrap();
        self.deadline = self
            .config
            .trial_seconds
            .map(|t| Instant::now() + Duration::from_secs(t.into()));
        self.worker = Some(tokio::spawn(bridge::serve(listener, policy, app, stop)));
        let connect = async {
            io.write.write_all(&data).await?;
            io.write.write_all(b"\n").await?;
            io.read.read_u8().await
        };
        let limit = Duration::from_secs(28);
        let budget = self.deadline.map_or(limit, |end| {
            end.saturating_duration_since(Instant::now()).min(limit)
        });
        let ready = timeout(budget, connect)
            .await
            .map_err(|_| error::message(error::UNAVAILABLE, "capture approval timed out"))?
            .context("capture host exited before activation")?;
        match ready {
            b'R' => Ok(()),
            b'B' => Err(error::message(
                error::INSTANCE,
                "existing capture session or conflicting network client",
            )),
            b'D' => Err(error::message(
                error::PERMISSION,
                "network extension permission refused",
            )),
            _ => Err(error::message(
                error::UNAVAILABLE,
                "extension failed to acknowledge activation",
            )),
        }
    }

    pub async fn monitor(&mut self) -> Result<()> {
        let (Some(io), Some(worker)) = (&mut self.io, &mut self.worker) else {
            return std::future::pending().await;
        };
        let expiry = async {
            if let Some(deadline) = self.deadline {
                tokio::time::sleep_until(deadline).await
            } else {
                std::future::pending().await
            }
        };
        tokio::pin!(expiry);
        loop {
            let heartbeat = async {
                tokio::time::sleep(Duration::from_secs(1)).await;
                io.write.write_all(b"P").await?;
                io.read.read_u8().await
            };
            tokio::select! {
                _=&mut expiry=>return Ok(()),
                outcome=&mut *worker=>{
                    self.worker=None;
                    // The listener returns success only when it received the
                    // service's own stop signal. Either receiver may wake first.
                    return outcome.context("capture listener task failed")?.context("capture listener stopped")
                }
                response=timeout(Duration::from_secs(4),heartbeat)=>match response {
                    Ok(Ok(b'P'))=>{},
                    Ok(Ok(b'T')) if self.deadline.is_some()=>return Ok(()),
                    _=>return Err(error::message(error::UNAVAILABLE,"capture heartbeat lost")),
                },
            }
        }
    }

    pub fn detach(&mut self) {
        if let Some(task) = &self.worker {
            task.abort()
        }
    }
    pub async fn drain(&mut self) -> Result<()> {
        if let Some(task) = self.worker.take() {
            let _ = task.await;
        }
        if let Some(channel) = self.io.take()
            && !matches!(
                timeout(Duration::from_secs(12), channel.finish()).await,
                Ok(Ok(()))
            )
        {
            return Err(error::message(
                error::UNAVAILABLE,
                "macOS capture cleanup unconfirmed; check macos inspect or macos recover",
            ));
        }
        Ok(())
    }
}
