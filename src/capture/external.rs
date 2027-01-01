//! On macOS, AtomHop is a supervisor and a loopback SOCKS server.
//! Only the separately installed official client touches OS network settings.
use crate::{config::Capture, service::App};
use anyhow::{Context, Result, bail, ensure};
use std::{
    process::{ExitCode, Stdio},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    process::Command,
    sync::{oneshot, watch},
    task::JoinHandle,
    time::{interval, sleep, timeout},
};

#[path = "profile.rs"]
mod profile;
#[path = "provider_mac.rs"]
mod provider;
#[cfg(not(feature = "cli"))]
pub(crate) use provider::supported_provider;
#[path = "supervisor.rs"]
mod supervisor;
use profile::Plan;
pub use profile::{profile, validate_targets};

pub const FEATURES: &str = "provider=external";
pub fn backend(c: &Capture) -> &'static str {
    if !c.transparent() {
        "explicit-only"
    } else if cfg!(test) {
        "proxybridge-fixture"
    } else {
        "proxybridge-cli"
    }
}

pub async fn doctor(c: &Capture) -> Result<()> {
    if c.transparent() {
        validate_targets(&c.applications)?;
        #[cfg(not(test))]
        tokio::task::spawn_blocking(provider::preflight).await??;
        #[cfg(test)]
        ensure!(
            std::env::var("ATOMHOP_LOOPBACK_LAB").as_deref() == Ok("1"),
            "requires provider fixture"
        );
    }
    Ok(())
}

pub struct Controller {
    active: bool,
    cancel: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<Result<()>>>,
}

impl Controller {
    pub async fn prepare(c: &Capture) -> Result<Self> {
        doctor(c).await?;
        Ok(Self {
            active: c.transparent(),
            cancel: None,
            task: None,
        })
    }
    pub fn is_system(&self) -> bool {
        self.active && !cfg!(test)
    }
    pub async fn attach(&mut self, app: Arc<App>, mut stop: watch::Receiver<bool>) -> Result<()> {
        if !self.active {
            return Ok(());
        }
        // Do not change the selected application's path until the local
        // listener has proved a new connection through a verified node.
        let plan = loop {
            if let Some(config) = app.verified_config() {
                break Plan::new(&config.capture, config.port);
            }
            tokio::select! {
                _=stop.changed()=>return Ok(()),
                _=sleep(Duration::from_millis(100))=>{}
            }
        };
        self.start_plan(plan).await
    }
    #[cfg(any(not(feature = "cli"), test))]
    pub(crate) async fn desktop(
        port: u16,
        agents: Vec<(Vec<String>, u16)>,
        trial: Option<u16>,
    ) -> Result<Self> {
        let plan = Plan {
            port,
            applications: vec![],
            trial,
            desktop: Some(agents),
            approval: false,
        };
        Self::checked(plan, if trial.is_some() { 30 } else { 60 }).await
    }
    #[cfg(any(not(feature = "cli"), test))]
    pub(crate) async fn authorize() -> Result<()> {
        let plan = Plan {
            port: 0,
            applications: vec![],
            trial: Some(10),
            desktop: None,
            approval: true,
        };
        let mut provider = Self::checked(plan, 120).await?;
        provider.detach();
        provider.drain().await
    }
    #[cfg(any(not(feature = "cli"), test))]
    async fn checked(plan: Plan, limit: u64) -> Result<Self> {
        plan.render()?;
        ensure!(
            serde_json::to_vec(&plan)?.len() < 16384,
            "Too many application paths"
        );
        #[cfg(not(test))]
        tokio::task::spawn_blocking(provider::preflight).await??;
        #[cfg(test)]
        ensure!(
            std::env::var("ATOMHOP_LOOPBACK_LAB").as_deref() == Ok("1"),
            "Isolated test only"
        );
        let mut c = Self {
            active: true,
            cancel: None,
            task: None,
        };
        match timeout(Duration::from_secs(limit), c.start_plan(plan)).await {
            Ok(result) => result?,
            Err(_) => {
                c.detach();
                c.drain().await?;
                bail!("ProxyBridge approval timed out")
            }
        }
        Ok(c)
    }
    async fn start_plan(&mut self, plan: Plan) -> Result<()> {
        let (cancel, closed) = oneshot::channel();
        self.cancel = Some(cancel);
        let (ready, rx) = oneshot::channel();
        self.task = Some(tokio::spawn(lease(plan, closed, ready)));
        if rx.await.is_err() {
            self.drain().await?;
            bail!("provider stopped before rules were applied");
        }
        Ok(())
    }
    pub fn detach(&mut self) {
        self.cancel.take();
    }
    pub async fn monitor(&mut self) -> Result<()> {
        if !self.active {
            return std::future::pending().await;
        }
        let result = self
            .task
            .as_mut()
            .context("missing provider supervisor")?
            .await;
        self.task.take();
        result?
    }
    pub async fn drain(&mut self) -> Result<()> {
        if let Some(task) = self.task.take() {
            timeout(Duration::from_secs(16), task)
                .await
                .context("provider cleanup not confirmed")???;
        }
        Ok(())
    }
}

// The worker is a fresh invocation of the same executable, in its own
// process group. EOF covers crashes, a missing heartbeat covers hangs.
async fn lease(
    plan: Plan,
    mut closed: oneshot::Receiver<()>,
    ready: oneshot::Sender<()>,
) -> Result<()> {
    let mut command = Command::new(std::env::current_exe()?);
    #[cfg(not(test))]
    command.arg("--bridge-supervisor");
    #[cfg(test)]
    command.args([
        "--exact",
        "capture::supervisor_fixture",
        "--ignored",
        "--nocapture",
        "--test-threads=1",
    ]);
    #[cfg(not(test))]
    command.process_group(0);
    let mut worker = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()?;
    let mut feed = worker.stdin.take().context("provider lease pipe")?;
    let mut logs = BufReader::new(worker.stdout.take().context("provider status pipe")?).lines();
    let mut init = serde_json::to_vec(&plan)?;
    init.push(b'\n');
    feed.write_all(&init).await?;
    let mut heartbeat = interval(Duration::from_secs(2));
    let mut ready = Some(ready);
    let mut stop_requested = false;
    loop {
        tokio::select! {
            biased;
            _=&mut closed=> {stop_requested=true;break},
            line=logs.next_line()=>match line? {
                Some(line) if line=="ATOMHOP_READY"=>{
                    if let Some(tx)=ready.take(){let _=tx.send(());}
                }
                Some(_)=>{}
                None=>break
            },
            _=heartbeat.tick()=>{
                if feed.write_all(b".").await.is_err(){break}
            }
        }
    }
    drop(feed);
    // Keep the read side open until the worker has completed its cleanup.
    let status = timeout(Duration::from_secs(13), worker.wait())
        .await
        .context("external cleanup timed out")??;
    ensure!(
        status.success(),
        "ProxyBridge failed or cleanup was not confirmed"
    );
    ensure!(
        stop_requested || plan.trial.is_some(),
        "provider stopped unexpectedly"
    );
    Ok(())
}

#[cfg(not(test))]
pub fn supervise() -> ExitCode {
    match supervisor::run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("atomhop: {e}");
            ExitCode::from(crate::error::classify(&e))
        }
    }
}
#[cfg(test)]
pub fn supervise() -> ExitCode {
    ExitCode::FAILURE
}

#[cfg(test)]
#[test]
#[ignore = "child of a guarded provider fixture"]
fn supervisor_fixture() {
    assert_eq!(std::env::var("ATOMHOP_LOOPBACK_LAB").as_deref(), Ok("1"));
    println!();
    supervisor::run().unwrap();
}
