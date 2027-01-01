//! One native session owns one runtime. No CLI arguments, IPC listener,
//! standard input, signal handlers or process-wide runtime are required.
use super::{App, Command, control, run};
use crate::{config::import::PROFILE, state::State, warp};
use anyhow::{Context, Result};
use serde_json::Value;
use std::{
    sync::{Arc, Mutex, Weak, mpsc as channel},
    thread,
    time::Duration,
};
use tokio::{
    runtime::Builder,
    sync::{mpsc, watch},
};

#[derive(Clone)]
struct Control {
    app: Weak<App>,
    tx: mpsc::Sender<control::Task>,
}
type Link = Arc<Mutex<Option<Control>>>;

pub(super) struct Host {
    pub stop: watch::Receiver<bool>,
    pub events: channel::SyncSender<Value>,
    link: Link,
}
impl Host {
    pub(super) fn connect(&self, app: &Arc<App>, tx: mpsc::Sender<control::Task>) {
        *self.link.lock().unwrap() = Some(Control {
            app: Arc::downgrade(app),
            tx,
        });
    }
}

pub struct Session {
    stop: watch::Sender<bool>,
    events: Mutex<channel::Receiver<Value>>,
    worker: Mutex<Option<thread::JoinHandle<Result<()>>>>,
    link: Link,
}

impl Session {
    /// Wait for the first snapshot to confirm that the instance is running.
    pub fn start(state: State, consent: bool) -> Result<Self> {
        let (stop, cancel) = watch::channel(false);
        let (sender, events) = channel::sync_channel(1);
        let link = Link::default();
        let host = Host {
            stop: cancel,
            events: sender,
            link: link.clone(),
        };
        let worker = thread::Builder::new()
            .name("atomhop-session".into())
            .spawn(move || {
                let runtime = Builder::new_multi_thread()
                    .enable_all()
                    .worker_threads(2)
                    .thread_name("atomhop-core")
                    .build()?;
                let result = runtime.block_on(run(
                    state.path(PROFILE),
                    state,
                    consent,
                    warp::Transport::Auto,
                    super::Host::Native(host),
                ));
                runtime.shutdown_timeout(Duration::from_secs(2));
                result
            })?;
        Ok(Self {
            stop,
            events: Mutex::new(events),
            worker: Mutex::new(Some(worker)),
            link,
        })
    }

    /// One blocking reader, always off the UI thread. End-of-stream waits
    /// for the lock, listener and any application rules to be released.
    pub fn next_event(&self) -> Result<Option<Value>> {
        if let Ok(value) = self.events.lock().unwrap().recv() {
            return Ok(Some(value));
        }
        if let Some(thread) = self.worker.lock().unwrap().take() {
            thread
                .join()
                .map_err(|_| anyhow::anyhow!("engine worker failed"))??;
        }
        Ok(None)
    }

    /// Target this session exclusively, even when a new instance reuses the state directory.
    pub async fn select(&self, node: String, warp: bool) -> Result<()> {
        let ctrl = self
            .link
            .lock()
            .unwrap()
            .clone()
            .context("service not ready")?;
        let app = ctrl.app.upgrade().context("service stopped")?;
        control::dispatch(&app, &ctrl.tx, Command::Use { node, warp }).await
    }

    pub fn stop(&self) {
        let _ = self.stop.send(true);
    }
}
impl Drop for Session {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::tests::Scratch;
    use serde_json::json;
    use std::net::TcpListener;

    #[test]
    fn independent_host_does_not_own_a_control_socket() -> Result<()> {
        let Scratch(ref state) = Scratch::new();
        let port = TcpListener::bind(("127.0.0.1", 0))?.local_addr()?.port();
        state.save(
            PROFILE,
            &json!({
                "mixed-port":port, "proxies":[{"name":"loopback", "type":"trojan",
                    "server":"127.0.0.1", "port":9, "password":"fixture-only"}],
                "atomhop":{"warp":{"mode":"off"}}
            }),
        )?;
        let sentinel = state.path("control.sock");
        std::fs::write(&sentinel, b"unrelated")?;
        for _ in 0..2 {
            let session = Session::start(state.clone(), false)?;
            let snapshot = session.next_event()?.unwrap();
            assert_eq!(snapshot["mixed_port"], port);
            assert_eq!(snapshot["capture"]["requested"], false);
            let other = Session::start(state.clone(), false)?;
            assert!(other.next_event().is_err());
            other.stop();
            assert!(TcpListener::bind(("127.0.0.1", port)).is_err());
            assert_eq!(std::fs::read(&sentinel)?, b"unrelated");
            session.stop();
            session.stop();
            while session.next_event()?.is_some() {}
            assert_eq!(std::fs::read(&sentinel)?, b"unrelated");
            TcpListener::bind(("127.0.0.1", port))?;
        }
        Ok(())
    }
}
