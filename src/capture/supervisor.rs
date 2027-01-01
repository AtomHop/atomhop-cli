//! This process owns exactly one child. It can terminate that child with
//! its normal shutdown signal even if the routing process hangs or dies.
use super::{Plan, provider};
use anyhow::{Context, Result, bail, ensure};
use std::{
    io::{self, BufRead, BufReader, Read, Write},
    process::Child,
    sync::mpsc::{self, SyncSender},
    thread,
    time::{Duration, Instant},
};

pub(super) struct Session {
    pub child: Child,
}

enum Event {
    Heartbeat,
    Closed,
    Output(String),
    End,
    Fault,
}

fn read_lines(reader: impl Read, tx: SyncSender<Event>, errors: bool) {
    let mut lines = BufReader::new(reader);
    let mut buffer = Vec::with_capacity(256);
    loop {
        buffer.clear();
        match Read::by_ref(&mut lines)
            .take(8193)
            .read_until(b'\n', &mut buffer)
        {
            Ok(0) => break,
            Ok(n) if n <= 8192 => {
                let line = String::from_utf8_lossy(&buffer).trim().to_owned();
                let msg = if errors {
                    if !line.contains("ERROR:")
                        && !line.contains("WARNING:")
                        && !line.contains("warning:")
                    {
                        continue;
                    }
                    Event::Fault
                } else {
                    Event::Output(line)
                };
                if tx.send(msg).is_err() {
                    return;
                }
            }
            _ => {
                let _ = tx.send(Event::Fault);
                break;
            }
        }
    }
    if !errors {
        let _ = tx.send(Event::End);
    }
}

pub(super) fn run() -> Result<()> {
    let mut record = Vec::new();
    // Use the same buffered reader for the header and heartbeat bytes.
    let mut input = BufReader::new(io::stdin());
    Read::by_ref(&mut input)
        .take(16384)
        .read_until(b'\n', &mut record)?;
    ensure!(record.last() == Some(&b'\n'), "invalid provider request");
    let plan: Plan = serde_json::from_slice(&record).context("invalid provider arguments")?;
    let bytes = serde_json::to_vec(&plan.render()?)?;
    let (tx, rx) = mpsc::sync_channel(64);
    let parent = tx.clone();
    thread::spawn(move || {
        let mut buf = [0; 32];
        while let Ok(n) = input.read(&mut buf) {
            if n == 0 || buf[..n].iter().any(|b| *b != b'.') {
                break;
            }
            if parent.send(Event::Heartbeat).is_err() {
                return;
            }
        }
        let _ = parent.send(Event::Closed);
    });
    provider::preflight()?;
    ensure!(
        matches!(
            rx.recv_timeout(Duration::from_secs(8)),
            Ok(Event::Heartbeat)
        ),
        "expired provider request"
    );
    ensure!(
        !rx.try_iter().any(|e| matches!(e, Event::Closed)),
        "provider request cancelled"
    );
    let mut session = provider::launch(&bytes)?;
    let child = &mut session.child;
    let stdout = child.stdout.take().expect("piped stdout");
    let stderr = child.stderr.take().expect("piped stderr");
    let output = tx.clone();
    thread::spawn(move || read_lines(stdout, output, false));
    thread::spawn(move || read_lines(stderr, tx, true));
    let mut transcript = provider::Progress::default();
    let mut heartbeat = Instant::now();
    let mut start = Instant::now();
    let mut ready = false;
    let mut failed = false;
    let mut stopping = None;
    let mut eof = false;
    let mut exit = None;

    loop {
        let event = rx.recv_timeout(Duration::from_millis(100));
        let mut stop = provider::interrupted();
        match event {
            Ok(Event::Heartbeat) => heartbeat = Instant::now(),
            Ok(Event::Closed) => stop = true,
            Ok(Event::Fault) => failed = true,
            Ok(Event::Output(line)) => {
                if transcript
                    .accept(
                        &line,
                        plan.count(),
                        if plan.approval {
                            0
                        } else {
                            1 + plan.desktop.as_ref().map_or(0, Vec::len)
                        },
                        plan.approval || plan.desktop.is_some(),
                    )
                    .is_err()
                {
                    failed = true;
                }
                if !ready && transcript.ready() && !failed && stopping.is_none() {
                    ready = true;
                    start = Instant::now();
                    if writeln!(io::stdout().lock(), "ATOMHOP_READY").is_err() {
                        stop = true;
                    }
                }
            }
            Ok(Event::End) => {
                eof = true;
                if stopping.is_none() {
                    failed = true;
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                thread::sleep(Duration::from_millis(20));
                stop = true;
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
        if exit.is_none() {
            exit = child.try_wait()?;
        }
        if let Some(status) = exit
            && eof
        {
            ensure!(
                status.success()
                    && !failed
                    && stopping.is_some()
                    && (!transcript.applied() || transcript.cleared()),
                "ProxyBridge exited without confirmed cleanup or rejected the session"
            );
            return Ok(());
        }
        if let Some(at) = stopping {
            if Instant::now().duration_since(at) > Duration::from_secs(9) {
                bail!("ProxyBridge cleanup timed out; check the provider before restarting")
            }
            continue;
        }
        if !ready && start.elapsed() >= Duration::from_secs(330) {
            failed = true;
        }
        let expired = ready
            && plan
                .trial
                .is_some_and(|n| start.elapsed() >= Duration::from_secs(n.into()));
        if stop || expired || failed || heartbeat.elapsed() > Duration::from_secs(9) {
            stopping = Some(Instant::now());
            // A hard kill of the provider can leave its rules active. Reap
            // only this direct child, and require its own cleanup receipt.
            if exit.is_none() && provider::request_stop(child).is_err() {
                failed = true;
            }
        }
    }
}
