#[cfg(target_os = "macos")]
use atomhop_core::capture;
use atomhop_core::{config, error, probe, protocol, selection, service, state, warp};
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    /// Accept the Cloudflare Application Terms for this device.
    /// https://www.cloudflare.com/application/terms/
    #[arg(long, global = true)]
    accept_warp_terms: bool,
    /// Emit only probe stages, ordinal node numbers and timing information.
    #[arg(long, global = true)]
    verbose: bool,
    #[arg(long, global = true, default_value = "auto", value_enum)]
    warp_transport: warp::Transport,
    #[arg(short, long, global = true, default_value = "config.yaml")]
    config: std::path::PathBuf,
    #[arg(long, global = true)]
    state_dir: Option<std::path::PathBuf>,
    /// Apply local rules and node DNS to check, probe, run or startup. Reload rereads this file.
    #[arg(long, global = true)]
    overwrite: Option<std::path::PathBuf>,
    #[command(subcommand)]
    command: Option<Command>,
}
#[derive(Subcommand)]
enum Command {
    Version,
    Check,
    Doctor,
    /// Import a YAML document from stdin. Save only nodes and local settings.
    Import(config::import::Options),
    /// Print the last imported node names and settings, without credentials.
    Profile,
    /// Start the last successful import.
    Run {
        /// Shut down this instance when the parent closes standard input.
        #[arg(long)]
        watch_stdin: bool,
        /// Stream newline-delimited status snapshots for a native client.
        #[arg(long)]
        events: bool,
    },
    /// Print the external provider's temporary profile without starting it.
    #[cfg(target_os = "macos")]
    BridgeProfile,
    /// Diagnose one path without changing the running selector.
    Probe {
        node: String,
        #[arg(long)]
        warp: bool,
        #[arg(long)]
        udp: bool,
        /// Measure named nodes concurrently. The limit is six.
        #[arg(long)]
        parallel: bool,
        #[arg(long, default_value_t = 2000, value_parser=clap::value_parser!(u64).range(1..=60000))]
        timeout_ms: u64,
    },
    Warp {
        #[command(subcommand)]
        command: WarpCommand,
    },
    Status {
        #[arg(long)]
        json: bool,
    },
    Use {
        node: String,
        #[arg(long)]
        warp: bool,
    },
    Reload,
    Stop,
}

#[derive(Subcommand)]
enum WarpCommand {
    Init,
    Info,
    Verify,
}

fn main() -> std::process::ExitCode {
    #[cfg(target_os = "macos")]
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("--bridge-supervisor")) {
        return capture::supervise();
    }
    cli_main()
}

#[tokio::main]
async fn cli_main() -> std::process::ExitCode {
    match run(Cli::parse()).await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("atomhop: {e}");
            std::process::ExitCode::from(error::classify(&e))
        }
    }
}

fn location(path: Option<std::path::PathBuf>, create: bool) -> anyhow::Result<state::State> {
    let path = match path {
        Some(p) => p,
        None => state::default_path()?,
    };
    state::State::open(path, create).map_err(error::or(error::INSTANCE))
}

async fn run(args: Cli) -> anyhow::Result<()> {
    probe::DIAGNOSTIC.store(args.verbose, std::sync::atomic::Ordering::Relaxed);
    if args.overwrite.is_some()
        && !matches!(
            &args.command,
            None | Some(Command::Check | Command::Probe { .. } | Command::Run { .. })
        )
    {
        return Err(error::message(
            error::INVALID,
            "Use --overwrite with check, probe, run or startup",
        ));
    }
    match args.command {
        Some(Command::Version) => println!("atomhop {}", env!("CARGO_PKG_VERSION")),
        Some(Command::Check) => {
            let c = config::Config::read(&args.config)?;
            println!(
                "valid={} skipped={} mixed_port={} group={}",
                c.nodes.len(),
                c.skipped.len(),
                c.port,
                c.group
            );
            if let Some(path) = args.overwrite.as_deref() {
                let prefix = config::overwrite::Overwrite::read(Some(path))?;
                println!(
                    "overwrite={} ignored={}",
                    prefix.len(),
                    prefix.ignored.len()
                );
                println!("node_dns={}", prefix.dns_len());
            }
            c.report_skipped();
            for node in c.nodes {
                println!("node={} protocol={}", node.index, node.kind.label());
                if node.client_hello.is_some() {
                    eprintln!(
                        "node={} client-fingerprint is a compatibility hint, using native TLS",
                        node.index
                    );
                }
                if node.ignored_skip_verify {
                    eprintln!(
                        "node={} skip-cert-verify ignored, a trusted server certificate is required",
                        node.index
                    );
                }
            }
        }
        Some(Command::Probe {
            node,
            warp,
            udp,
            timeout_ms,
            parallel,
        }) => {
            probe::DIAGNOSTIC.store(true, std::sync::atomic::Ordering::Relaxed);
            let cfg = config::Config::read(&args.config)?;
            let indices = node
                .split(',')
                .map(|name| {
                    cfg.nodes
                        .iter()
                        .position(|n| n.name == name)
                        .ok_or_else(|| error::message(error::INVALID, "unknown node"))
                })
                .collect::<anyhow::Result<Vec<_>>>()?;
            if warp && cfg.warp == config::WarpMode::Off
                || !warp && cfg.warp == config::WarpMode::Required
            {
                return Err(error::message(
                    error::INVALID,
                    "probe is not permitted by warp.mode",
                ));
            }
            let device = if warp {
                let dir = location(args.state_dir, false)?;
                warp::enroll::load(&dir)?
            } else if cfg.warp == config::WarpMode::Auto {
                // A DNS-only fallback can reuse an enrolled identity. Probes
                // must never create a device or require state for plain DNS.
                location(args.state_dir, false)
                    .ok()
                    .and_then(|dir| warp::enroll::load(&dir).ok().flatten())
            } else {
                None
            };
            let mut warp_client = protocol::Warp::new(device);
            warp_client.transport = args.warp_transport;
            let prefix = config::overwrite::Overwrite::read(args.overwrite.as_deref())?;
            let g = service::probe_gateway(cfg.into(), warp_client.into(), prefix.into()).await?;
            if warp {
                let now = std::time::Instant::now();
                let stack = g
                    .warp
                    .tunnel()
                    .await
                    .map_err(error::or(error::UNAVAILABLE))?;
                println!(
                    "masque={} port={} startup_ms={}",
                    stack.transport,
                    stack.port,
                    now.elapsed().as_millis()
                );
            }
            use futures_util::{StreamExt, stream};
            let mut failed = false;
            let mut stream = stream::iter(indices)
                .map(|index| probe::diagnostic(&g, protocol::Path { index, warp }, timeout_ms, udp))
                .buffer_unordered(if parallel { selection::FANOUT } else { 1 });
            while let Some(result) = stream.next().await {
                if let Err(e) = result {
                    failed = true;
                    eprintln!("probe failed: {e}");
                }
            }
            if warp {
                g.warp.diagnose().await;
            }
            if failed {
                return Err(error::message(
                    error::UNAVAILABLE,
                    "one or more probes failed",
                ));
            }
        }
        Some(Command::Warp { command }) => {
            let dir = location(args.state_dir, matches!(command, WarpCommand::Init))?;
            let old = warp::enroll::load(&dir)?;
            let existed = old.is_some();
            let device = match command {
                WarpCommand::Init => {
                    let consent = warp::enroll::confirm(&dir, args.accept_warp_terms);
                    warp::enroll::prepare(&dir, consent).await?
                }
                WarpCommand::Info | WarpCommand::Verify => {
                    old.ok_or_else(|| error::message(error::UNAVAILABLE, "no ready WARP device"))?
                }
            };
            println!(
                "warp identity ready tag={} reused={existed} ipv6={}",
                device.tag()?,
                device.ipv6.is_some()
            );
            if matches!(command, WarpCommand::Verify) {
                warp::verify(&device, args.warp_transport)
                    .await
                    .map_err(error::or(error::UNAVAILABLE))?;
            }
        }
        Some(Command::Doctor) => service::doctor(&config::Config::read(&args.config)?).await?,
        Some(Command::Import(options)) => {
            let dir = location(args.state_dir, true)?;
            println!("{}", config::import::run(&dir, options).await?);
        }
        Some(Command::Profile) => {
            let dir = location(args.state_dir, false)?;
            let cfg = config::Config::parse(&dir.read_profile()?)?;
            println!("{}", config::import::summary(&cfg));
        }
        #[cfg(target_os = "macos")]
        Some(Command::BridgeProfile) => {
            let c = config::Config::read(&args.config)?;
            println!("{}", capture::profile(&c.capture, c.port)?);
        }
        Some(Command::Run { .. }) | None => {
            let dir = location(args.state_dir, true)?;
            let (file, supervised, events) = if let Some(Command::Run {
                watch_stdin,
                events,
            }) = args.command
            {
                dir.read_profile()?;
                (dir.path(config::import::PROFILE), watch_stdin, events)
            } else {
                (args.config, false, false)
            };
            service::serve(
                file,
                dir,
                args.accept_warp_terms,
                args.warp_transport,
                supervised,
                events,
                args.overwrite,
            )
            .await?;
        }
        Some(cmd) => {
            let dir = location(args.state_dir, false)?;
            let json = matches!(cmd, Command::Status { json: true });
            let op = match cmd {
                Command::Status { .. } => service::Command::Status,
                Command::Use { node, warp } => service::Command::Use { node, warp },
                Command::Reload => service::Command::Reload,
                Command::Stop => service::Command::Stop,
                _ => unreachable!(),
            };
            let info = service::send(&dir, op)
                .await
                .map_err(error::or(error::INSTANCE))?;
            if json {
                println!("{info}")
            } else if info["service"] == "stopped" {
                println!("stopped")
            } else {
                println!(
                    "AtomHop {}  {}  127.0.0.1:{}  nodes={}",
                    env!("CARGO_PKG_VERSION"),
                    info["service"].as_str().unwrap_or("unknown"),
                    info["mixed_port"],
                    info["nodes"]
                );
                println!(
                    "{} via {}  {}  WARP {}  capture {}",
                    info["node"].as_str().unwrap_or("REJECT"),
                    info["ingress"].as_str().unwrap_or("none"),
                    info["switch_reason"].as_str().unwrap_or("none"),
                    info["warp"]["state"].as_str().unwrap_or("unknown"),
                    info["capture"]["phase"].as_str().unwrap_or("unknown")
                );
            }
        }
    }
    Ok(())
}
