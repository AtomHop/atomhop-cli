use super::{
    App, Arc, Context, Duration, Relaxed, Result, State, Value, ensure, json, mpsc, oneshot, watch,
};
use crate::error;
use serde::{Deserialize, Serialize};
const SCHEMA: u8 = 1;
const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    schema: u8,
    client: String,
    command: Command,
}
#[cfg(unix)]
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};
#[cfg(unix)]
pub(super) type Connection = UnixStream;
#[cfg(windows)]
pub(super) type Connection = tokio::net::windows::named_pipe::NamedPipeServer;
#[cfg(windows)]
use crate::windows::Listener;
#[cfg(unix)]
type Listener = UnixListener;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    time::timeout,
};

#[derive(Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "lowercase", deny_unknown_fields)]
pub enum Command {
    Status,
    Stop,
    Reload,
    Use { node: String, warp: bool },
}

pub struct Task {
    pub command: Command,
    pub epoch: u64,
    pub reply: oneshot::Sender<Result<()>>,
}

#[cfg(windows)]
pub fn bind(state: &State) -> Result<Listener> {
    Listener::bind(state)
}
#[cfg(unix)]
pub fn bind(state: &State) -> Result<Listener> {
    let path = state.path("control.sock");
    if let Ok(m) = std::fs::symlink_metadata(&path) {
        ensure!(m.file_type().is_socket(), "unsafe control path");
        std::fs::remove_file(&path)?;
    }
    let listener = UnixListener::bind(&path)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}
async fn read<R: tokio::io::AsyncRead + Unpin, T: serde::de::DeserializeOwned>(
    input: R,
    limit: u64,
) -> Result<T> {
    let mut bytes = Vec::new();
    BufReader::new(input.take(limit))
        .read_until(b'\n', &mut bytes)
        .await?;
    ensure!(bytes.last() == Some(&b'\n'), "control frame too long");
    serde_json::from_slice(&bytes).map_err(|_| anyhow::anyhow!("invalid control frame"))
}
async fn write<W: tokio::io::AsyncWrite + Unpin, T: Serialize>(mut out: W, data: T) -> Result<()> {
    let mut frame = serde_json::to_vec(&data)?;
    frame.push(b'\n');
    out.write_all(&frame).await?;
    Ok(())
}
async fn client(
    mut socket: Connection,
    app: Arc<App>,
    tx: mpsc::Sender<Task>,
    stop: watch::Sender<bool>,
) -> Result<()> {
    #[cfg(unix)]
    ensure!(
        socket.peer_cred()?.uid() == unsafe { libc::geteuid() },
        "unauthorized control peer"
    );
    let request: Request = timeout(Duration::from_secs(3), read(&mut socket, 4096)).await??;
    if request.schema != SCHEMA || request.client != VERSION {
        write(
            &mut socket,
            json!({"error":"controller version mismatch","code":error::UNSUPPORTED}),
        )
        .await?;
        return Ok(());
    }
    let command = request.command;
    let data = match command {
        Command::Status => app.status(),
        Command::Stop => {
            // A released instance lock is not proof the OS configuration
            // was removed. Hold the command until capture.drain acknowledges.
            let mut waiting = app.stop_receipts.lock().unwrap();
            ensure!(waiting.len() < 32, "too many pending stops");
            waiting.push(socket);
            let _ = stop.send(true);
            return Ok(());
        }
        _ => {
            let (reply, rx) = oneshot::channel();
            let slot = tx.try_reserve().context("controller busy")?;
            {
                // Queue order and publication order must agree even when
                // two client threads submit commands concurrently.
                let _gate = app.view.write().unwrap();
                let epoch = app.epoch.fetch_add(1, Relaxed) + 1;
                slot.send(Task {
                    command,
                    epoch,
                    reply,
                });
            }
            match rx.await? {
                Ok(()) => app.status(),
                Err(e) => json!({"error":e.to_string(),"code":error::classify(&e)}),
            }
        }
    };
    write(&mut socket, &data).await?;
    Ok(())
}

pub(super) async fn finish(app: &App, result: &Result<()>) {
    let pending = std::mem::take(&mut *app.stop_receipts.lock().unwrap());
    let receipt = match result {
        Ok(()) => json!({"service":"stopped"}),
        Err(e) => json!({"error":e.to_string(),"code":error::classify(e)}),
    };
    for client in pending {
        let _ = timeout(Duration::from_millis(250), write(client, &receipt)).await;
    }
}
pub async fn listen(
    listener: Listener,
    app: Arc<App>,
    tx: mpsc::Sender<Task>,
    stop: watch::Sender<bool>,
) {
    #[cfg(windows)]
    let mut listener = listener;
    let permits = Arc::new(tokio::sync::Semaphore::new(32));
    loop {
        let Ok((socket, _)) = listener.accept().await else {
            break;
        };
        let Ok(p) = permits.clone().try_acquire_owned() else {
            continue;
        };
        let (a, t, s) = (app.clone(), tx.clone(), stop.clone());
        tokio::spawn(async move {
            let _p = p;
            let _ = client(socket, a, t, s).await;
        });
    }
}
pub async fn send(state: &State, command: Command) -> Result<Value> {
    #[cfg(windows)]
    let mut socket = crate::windows::connect(state).await?;
    #[cfg(unix)]
    let mut socket = UnixStream::connect(state.path("control.sock"))
        .await
        .context("AtomHop is not running")?;
    #[cfg(unix)]
    ensure!(
        socket.peer_cred()?.uid() == unsafe { libc::geteuid() },
        "wrong daemon user"
    );
    let stopping = matches!(command, Command::Stop);
    write(
        &mut socket,
        Request {
            schema: SCHEMA,
            client: VERSION.into(),
            command,
        },
    )
    .await?;
    let value: Value = timeout(Duration::from_secs(65), read(&mut socket, 262144)).await??;
    if let Some(s) = value["error"].as_str() {
        let code = value["code"]
            .as_u64()
            .and_then(|n| u8::try_from(n).ok())
            .filter(|c| *c > 0)
            .unwrap_or(error::GENERAL);
        return Err(error::message(code, s));
    }
    if stopping {
        ensure!(
            value["service"] == "stopped",
            "missing service stop receipt"
        );
        // The external provider stops asynchronously and has its own receipt.
        let budget = if cfg!(target_os = "linux") { 8 } else { 18 };
        timeout(Duration::from_secs(budget), async {
            loop {
                if state.lock("instance.lock").is_ok() {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
        })
        .await
        .context("timeout waiting for service shutdown")?;
        return Ok(json!({"service":"stopped"}));
    }
    ensure!(
        value["schema"] == SCHEMA && value["version"] == VERSION,
        "unexpected service version"
    );
    Ok(value)
}
