//! `mlvpnd`, the daemon binary: command-line parsing, logging setup and
//! startup of the tunnel (see `tunnel.rs`). Also hosts operator subcommands
//! such as key generation, firewall setup, link control and self-tests.

use clap::{Parser, Subcommand, ValueEnum};
use mlvpn::config::{self, Config};
use mlvpn::error::{MlvpnError, Result};
use mlvpn::firewall;
use mlvpn::ipc::{Command as SocketCommand, CommandResult};
use mlvpn::logbuf::{LogRing, LogRingLayer};
use mlvpn::{control, crypto, link, privilege, tunnel};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::prelude::*;

/// Command-line arguments for `mlvpnd`.
#[derive(Parser)]
#[command(name = "mlvpnd", version = env!("APP_VERSION"), about = "Multi-link VPN bonding daemon")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

/// Subcommands of `mlvpnd`.
#[derive(Subcommand)]
enum Command {
    /// Run the daemon using the given configuration file.
    Run {
        #[arg(short, long, default_value = "/etc/mlvpn/mlvpn.toml")]
        config: PathBuf,
    },
    /// Generate a new Curve25519 static keypair and print both halves as
    /// base64. Save the private half to a 0600 file referenced by this
    /// link's `private_key_file` in the config, and share the public half
    /// with the peer for their matching `[[links]]` entry's `peer_public_key`.
    Genkey {
        /// Which [[links]] entry this keypair is for (matches that
        /// link's `name` in the config) -- printed in the output so it's
        /// obvious which link's config to paste the generated keys into.
        #[arg(short, long)]
        link: String,
        /// Write the private key to this file (mode 0600) instead of
        /// printing it to stdout.
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
    /// Detect the active firewall backend (firewalld, ufw, nftables, or
    /// iptables) and open inbound UDP access for every [[links]] port in
    /// the given config. Always try --dry-run first: this inspects and
    /// modifies live firewall state, unlike every other subcommand here.
    FirewallSetup {
        #[arg(short, long, default_value = "/etc/mlvpn/mlvpn.toml")]
        config: PathBuf,
        /// Print the commands this would run without executing them.
        #[arg(long)]
        dry_run: bool,
        /// Close the ports instead of opening them.
        #[arg(long)]
        remove: bool,
        /// Skip auto-detection and use this backend instead: firewalld,
        /// ufw, nftables, or iptables.
        #[arg(long)]
        backend: Option<String>,
    },
    /// Pin a link enabled or disabled on a *running* mlvpnd, without
    /// editing the config and restarting. Talks to the command socket
    /// (`[command]` in the config -- must have `enabled = true` there
    /// first; off by default, see `mlvpn.toml.example`).
    SetLink {
        #[arg(short, long, default_value = "/etc/mlvpn/mlvpn.toml")]
        config: PathBuf,
        /// Link name, matching a [[links]] `name` in the config.
        link: String,
        /// Enable or disable the link for scheduling. A disabled link's
        /// real quality stats keep updating (visible via the control
        /// socket) -- it's just excluded from picking, same as if it
        /// were probe-Down, until re-enabled.
        #[arg(value_enum)]
        state: LinkEnableState,
    },
    /// Rebind one link's socket from scratch on a *running* mlvpnd (what the daemon does by itself
    /// after repeated failures), leaving every other link alone. Talks to the command socket, same
    /// as `set-link`.
    ReconnectLink {
        #[arg(short, long, default_value = "/etc/mlvpn/mlvpn.toml")]
        config: PathBuf,
        /// Link name, matching a [[links]] `name` in the config.
        link: String,
    },
    /// Run an on-demand throughput self-test against a running mlvpnd's
    /// peer, without needing a separate tool like iperf3. Talks to the
    /// command socket, same as `set-link` (`[command] enabled = true`
    /// required first). Sends a real, MTU-sized packet stream for
    /// `--duration` seconds and reports the achieved rate; add
    /// `--bidirectional` to also measure the reverse direction
    /// (sequentially, so this roughly doubles the total time). By
    /// default this tests each configured link's own raw capacity
    /// directly, bypassing the TUN device/outbound queue/scheduler
    /// entirely -- pass `--tunnel --peer-addr <IP>` instead to test the
    /// real bonded tunnel (real UDP through the TUN device, the actual
    /// outbound queue, and the real scheduler splitting traffic across
    /// links), which can also help diagnose queue/buffer issues the
    /// per-link mode can't see.
    SelfTest {
        #[arg(short, long, default_value = "/etc/mlvpn/mlvpn.toml")]
        config: PathBuf,
        /// Test only this link (matching a [[links]] `name`). Omit to
        /// test every configured link with a currently-known peer
        /// address, one at a time. Ignored when `--tunnel` is set.
        #[arg(short, long)]
        link: Option<String>,
        /// How long to run each direction's stream, in seconds.
        #[arg(short, long, default_value_t = 10)]
        duration: u32,
        /// Also measure the reverse direction (the peer sends to us) --
        /// runs after the forward direction completes, not
        /// concurrently, so this roughly doubles the total time per
        /// link tested.
        #[arg(short, long)]
        bidirectional: bool,
        /// Test the real bonded tunnel (TUN device/outbound queue/
        /// scheduler) instead of one link's own raw capacity -- requires
        /// `--peer-addr`. See this command's own doc comment.
        #[arg(short, long)]
        tunnel: bool,
        /// The peer's tunnel-internal address (e.g. "10.200.0.2", not a
        /// link's WAN address) -- required, and only meaningful, when
        /// `--tunnel` is set.
        #[arg(short, long)]
        peer_addr: Option<String>,
        /// Which wire protocol to use for `--tunnel` mode. `tcp` (the
        /// default) gives numbers directly comparable to `iperf3`, since
        /// real TCP reacts to loss the way real application traffic
        /// does. `udp` preserves the original raw, unpaced measurement
        /// -- useful as a diagnostic comparison point, not
        /// representative of real traffic. Ignored when `--tunnel` is
        /// not set.
        #[arg(long, default_value = "tcp")]
        protocol: mlvpn::ipc::Protocol,
    },
    /// Capture a diagnostic dump for a running mlvpnd: every link's
    /// health, daemon/session state, and recent log lines (via the
    /// command socket, same `[command] enabled = true` requirement as
    /// `set-link`/`self-test`), plus -- run from this CLI process
    /// directly, not the sandboxed daemon -- kernel-level UDP
    /// diagnostics (`nstat -az`, `ss -lu -n -a`, `/proc/net/udp`).
    /// Meant to be run the moment loss is observed (e.g. mid-`iperf3`
    /// test) and the resulting file attached to a bug report.
    DiagDump {
        #[arg(short, long, default_value = "/etc/mlvpn/mlvpn.toml")]
        config: PathBuf,
        /// Write the dump to this file instead of an auto-named one
        /// (`mlvpn-diag-<tunnel>-<unix-seconds>.txt`) in the current
        /// directory.
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Also submit this dump to https://software-support.jpps.us
        /// as a real, trackable support ticket. The local file is
        /// still written either way.
        #[arg(long)]
        submit: bool,
        /// Optional note to attach to the submitted report. Only
        /// meaningful alongside --submit.
        #[arg(long)]
        message: Option<String>,
    },
}

/// Target state for the link enable/disable subcommand.
#[derive(Clone, Copy, ValueEnum)]
enum LinkEnableState {
    Enable,
    Disable,
}

/// Entry point: parses arguments and runs the chosen subcommand. `run`
/// starts the daemon on a multi-threaded Tokio runtime.
fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Command::Genkey { link, out } => genkey(&link, out),
        Command::Run { config } => {
            let cfg = Config::load(&config)?;
            let log_ring = init_logging(&cfg.logging.level);
            // Opt-in only -- see `DiagnosticsConfig::crash_report_enabled`.
            if cfg.diagnostics.crash_report_enabled {
                install_crash_report_hook(log_ring.clone());
            }
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?;
            rt.block_on(run(cfg, log_ring))
        }
        Command::FirewallSetup {
            config,
            dry_run,
            remove,
            backend,
        } => {
            let cfg = Config::load(&config)?;
            let action = if remove {
                firewall::Action::Remove
            } else {
                firewall::Action::Add
            };
            firewall::run(&cfg, dry_run, action, backend.as_deref())?;
            Ok(())
        }
        Command::SetLink {
            config,
            link,
            state,
        } => set_link(&config, &link, matches!(state, LinkEnableState::Enable)),
        Command::ReconnectLink { config, link } => reconnect_link(&config, &link),
        Command::SelfTest {
            config,
            link,
            duration,
            bidirectional,
            tunnel,
            peer_addr,
            protocol,
        } => {
            if tunnel {
                let Some(peer_addr) = peer_addr else {
                    anyhow::bail!("--tunnel requires --peer-addr <the peer's tunnel-internal IP>");
                };
                run_tunnel_throughput_selftest(
                    &config,
                    &peer_addr,
                    duration,
                    bidirectional,
                    protocol,
                )
            } else {
                run_throughput_selftest(&config, link, duration, bidirectional)
            }
        }
        Command::DiagDump {
            config,
            output,
            submit,
            message,
        } => run_diag_dump(&config, output, submit, message.as_deref()),
    }
}

/// Connects to `config_path`'s command socket and sends `cmd`, returning
/// the daemon's `CommandResult` reply. Shared by `set_link` and
/// `run_throughput_selftest` -- plain blocking `std` I/O rather than
/// spinning up a tokio runtime for it, since this is a one-shot
/// request/reply over an already-local Unix socket, not something that
/// benefits from async (true even for `RunThroughputTest`, whose reply
/// can take many seconds: `read_line` below just blocks for however
/// long that takes, no different in kind from any other slow blocking
/// call this CLI could make).
fn send_command(config_path: &Path, cmd: &SocketCommand) -> anyhow::Result<CommandResult> {
    let cfg = Config::load(config_path)?;
    if !cfg.command.enabled {
        anyhow::bail!(
            "[command] is not enabled in {}; set `[command] enabled = true` in the config and \
             restart mlvpnd before this will work",
            config_path.display()
        );
    }
    let path = cfg
        .command
        .socket_path
        .clone()
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(format!("/run/mlvpn/{}.command.sock", cfg.tunnel.name)));

    let mut stream = UnixStream::connect(&path).map_err(|e| {
        anyhow::anyhow!(
            "connecting to command socket {}: {e} (is mlvpnd running with [command] enabled?)",
            path.display()
        )
    })?;

    let mut line = serde_json::to_vec(cmd)?;
    line.push(b'\n');
    stream.write_all(&line)?;
    // Half-close our write side so the server's read loop sees EOF after
    // this one line instead of waiting on a second line that never
    // comes -- matches `serve_command_client`'s "read exactly one line"
    // contract.
    stream.shutdown(std::net::Shutdown::Write)?;

    let mut reply = String::new();
    BufReader::new(&stream).read_line(&mut reply)?;
    Ok(serde_json::from_str(reply.trim_end())?)
}

/// Send a `ReconnectLink` command to a running daemon's command socket and print the result.
fn reconnect_link(config_path: &Path, link: &str) -> anyhow::Result<()> {
    let result = send_command(
        config_path,
        &SocketCommand::ReconnectLink {
            link: link.to_string(),
        },
    )?;
    if result.ok {
        println!("ok: link '{link}' reconnected");
        Ok(())
    } else {
        anyhow::bail!(
            "mlvpnd rejected the command: {}",
            result
                .error
                .unwrap_or_else(|| "(no error detail)".to_string())
        );
    }
}

/// Send a `SetLinkEnabled` command to a running daemon's command socket
/// and print the result.
fn set_link(config_path: &Path, link: &str, enabled: bool) -> anyhow::Result<()> {
    let cmd = SocketCommand::SetLinkEnabled {
        link: link.to_string(),
        enabled,
    };
    let result = send_command(config_path, &cmd)?;

    if result.ok {
        println!(
            "ok: link '{link}' {}",
            if enabled { "enabled" } else { "disabled" }
        );
        Ok(())
    } else {
        anyhow::bail!(
            "mlvpnd rejected the command: {}",
            result
                .error
                .unwrap_or_else(|| "(no error detail)".to_string())
        );
    }
}

/// Send a `RunThroughputTest` command to a running daemon's command
/// socket and print each tested link's result. See `send_command`'s
/// doc comment for why this stays plain blocking I/O even though the
/// reply can take many seconds to arrive.
fn run_throughput_selftest(
    config_path: &Path,
    link: Option<String>,
    duration_secs: u32,
    bidirectional: bool,
) -> anyhow::Result<()> {
    println!(
        "running throughput self-test ({duration_secs}s per direction{}) -- this will take a \
         while...",
        if bidirectional { ", bidirectional" } else { "" }
    );
    let cmd = SocketCommand::RunThroughputTest {
        link,
        duration_secs,
        bidirectional,
    };
    let result = send_command(config_path, &cmd)?;

    if !result.ok {
        anyhow::bail!(
            "mlvpnd rejected the command: {}",
            result
                .error
                .unwrap_or_else(|| "(no error detail)".to_string())
        );
    }
    if result.throughput_results.is_empty() {
        println!("no links were tested");
        return Ok(());
    }
    for r in &result.throughput_results {
        let upload = r
            .upload_mbps
            .map(|v| format!("{v:.1} Mbps"))
            .unwrap_or_else(|| "no result (timed out or peer doesn't support this)".to_string());
        if bidirectional {
            let download = r
                .download_mbps
                .map(|v| format!("{v:.1} Mbps"))
                .unwrap_or_else(|| {
                    "no result (timed out or peer doesn't support this)".to_string()
                });
            println!("{}: upload {upload}, download {download}", r.link);
        } else {
            println!("{}: upload {upload}", r.link);
        }
        if !r.upload_steps.is_empty() {
            print!("  ramp steps:");
            for (target, achieved) in &r.upload_steps {
                match achieved {
                    Some(a) => print!(" {target:.0}->{a:.1}"),
                    None => print!(" {target:.0}->none"),
                }
            }
            println!();
        }
    }
    print_peer_version_report(&result.peer_version);
    Ok(())
}

/// Prints the peer's last-known `mlvpnd` version and flags a mismatch
/// against this build's own `mlvpn::wire_version()`. Shared by both self-test
/// CLI paths (link-level and tunnel-level): the version comes from the
/// periodic wire `VersionInfo` exchange (`CommandResult::peer_version`),
/// not from the self-test's own round trip, so it's still available to
/// report even when the test itself times out with "no result" --
/// exactly the case where knowing whether a version skew might explain
/// the failure is most useful.
fn print_peer_version_report(peer_version: &Option<String>) {
    // The peer sends its wire form (a dated Beta without its suffix): compare like with like.
    let local_version = mlvpn::wire_version();
    match peer_version {
        Some(v) if *v == local_version => {
            println!("peer version: {v} (matches this host)");
        }
        Some(v) => {
            println!(
                "peer version: {v} -- WARNING: this host is running {local_version}, versions differ"
            );
        }
        None => {
            println!(
                "peer version: unknown (no version info received from the peer yet -- session \
                 may not be established, or the peer predates this feature)"
            );
        }
    }
}

/// Send a `RunTunnelThroughputTest` command to a running daemon's
/// command socket and print the result -- see `tunneltest.rs`'s module
/// doc comment for what makes this different from
/// `run_throughput_selftest` above (real UDP through the TUN device,
/// outbound queue, and scheduler, not one link's own raw socket).
fn run_tunnel_throughput_selftest(
    config_path: &Path,
    peer_addr: &str,
    duration_secs: u32,
    bidirectional: bool,
    protocol: mlvpn::ipc::Protocol,
) -> anyhow::Result<()> {
    let protocol_str = match protocol {
        mlvpn::ipc::Protocol::Tcp => "tcp",
        mlvpn::ipc::Protocol::Udp => "udp",
    };
    println!(
        "running tunnel-level self-test against {peer_addr} ({duration_secs}s per direction{}, \
         {protocol_str}) -- this will take a while...",
        if bidirectional { ", bidirectional" } else { "" }
    );
    let cmd = SocketCommand::RunTunnelThroughputTest {
        peer_addr: peer_addr.to_string(),
        duration_secs,
        bidirectional,
        protocol,
    };
    let result = send_command(config_path, &cmd)?;

    if !result.ok {
        anyhow::bail!(
            "mlvpnd rejected the command: {}",
            result
                .error
                .unwrap_or_else(|| "(no error detail)".to_string())
        );
    }
    let Some(tt) = result.tunnel_test_result else {
        anyhow::bail!("mlvpnd accepted the command but returned no result");
    };

    let no_result = || "no result (timed out or peer doesn't support this)".to_string();
    let upload = tt
        .upload_mbps
        .map(|v| format!("{v:.1} Mbps"))
        .unwrap_or_else(no_result);
    println!("upload: {upload}");
    match protocol {
        mlvpn::ipc::Protocol::Tcp => {
            if let Some(retrans) = tt.upload_retransmits {
                println!("  real TCP goodput, retransmits: {retrans}");
            }
        }
        mlvpn::ipc::Protocol::Udp => {
            if tt.local_outbound_queue_dropped_delta > 0 {
                println!(
                    "  our own outbound queue dropped {} packet(s) during this leg",
                    tt.local_outbound_queue_dropped_delta
                );
            } else {
                println!("  our own outbound queue dropped 0 packets during this leg");
            }
        }
    }

    if bidirectional {
        let download = tt
            .download_mbps
            .map(|v| format!("{v:.1} Mbps"))
            .unwrap_or_else(no_result);
        println!("download: {download}");
        match protocol {
            mlvpn::ipc::Protocol::Tcp => {
                // `download_retransmits` is always `None` by design --
                // see `TunnelTestOutcome::download_retransmits`'s doc
                // comment (Finding 1, 2026-09-16 final review): a
                // receiver-side retransmit reading is structurally
                // always 0 and would be actively misleading, and the
                // real sender-side (peer's own) measurement has no
                // wire path back to us. Say so explicitly instead of
                // silently printing nothing or a wrong number.
                if tt.download_mbps.is_some() {
                    println!(
                        "  retransmits: unavailable for the download leg -- the peer is the \
                         real sender for this leg and has no way to report its own TCP_INFO \
                         reading back to us (see docs/monitoring.md)"
                    );
                }
                if let Some(retrans) = tt.download_retransmits {
                    println!("  real TCP goodput, retransmits: {retrans}");
                }
            }
            mlvpn::ipc::Protocol::Udp => match tt.peer_outbound_queue_dropped_delta {
                Some(0) => println!("  peer's outbound queue dropped 0 packets during this leg"),
                Some(n) => {
                    println!("  peer's outbound queue dropped {n} packet(s) during this leg")
                }
                None => println!("  peer's outbound queue drop count unavailable (no result)"),
            },
        }
    }
    print_peer_version_report(&result.peer_version);
    Ok(())
}

/// Sends `Command::DiagDump` and writes the combined dump (the daemon's
/// own text, plus this CLI process's own kernel-level UDP diagnostics --
/// see `capture_kernel_udp_diagnostics`) to `output`, or an auto-named
/// file in the current directory when `output` is `None`.
fn run_diag_dump(
    config_path: &Path,
    output: Option<PathBuf>,
    submit: bool,
    message: Option<&str>,
) -> anyhow::Result<()> {
    let cfg = Config::load(config_path)?;
    let result = send_command(config_path, &SocketCommand::DiagDump)?;

    if !result.ok {
        anyhow::bail!(
            "mlvpnd rejected the command: {}",
            result
                .error
                .unwrap_or_else(|| "(no error detail)".to_string())
        );
    }
    let daemon_dump = result
        .diag_dump
        .unwrap_or_else(|| "(daemon returned no dump text)".to_string());
    let kernel_dump = capture_kernel_udp_diagnostics();
    let combined = format!("{daemon_dump}\n{kernel_dump}");

    let path = output.unwrap_or_else(|| {
        let unix_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        PathBuf::from(format!("mlvpn-diag-{}-{unix_secs}.txt", cfg.tunnel.name))
    });
    std::fs::write(&path, &combined)?;
    println!("wrote diagnostic dump to {}", path.display());

    if submit {
        match mlvpn::diagnostics::submit_report_blocking(&combined, "manual", message) {
            Ok(ticket_id) => {
                println!("submitted to software-support: ticket {ticket_id}");
                println!("status: https://software-support.jpps.us/status/{ticket_id}");
            }
            Err(e) => {
                eprintln!("warning: could not submit report to software-support: {e}");
            }
        }
    }

    Ok(())
}

/// Installs a panic hook that best-effort-submits a crash report to
/// software-support before the default hook prints its usual backtrace
/// to stderr.
///
/// Only called when `[diagnostics] crash_report_enabled = true` -- the
/// daemon never phones home about a panic unless an operator has asked
/// it to, matching `auto_submit_enabled`'s consent reasoning. Without
/// that flag a panic just prints its backtrace as it always did.
///
/// Blocks briefly (bounded by `submit_report_blocking`'s own
/// ~10s client timeout, `SUBMIT_TIMEOUT` in diagnostics.rs) to give the
/// crash report a real chance to actually leave the process before it
/// exits -- a detached, unjoined thread here loses the race against
/// process exit in practice and the report never leaves. No config
/// snapshot is gathered -- reaching into shared daemon state from a
/// panic hook risks a second panic instead of this best-effort send;
/// the log lines are what actually explain a crash anyway.
fn install_crash_report_hook(log_ring: Arc<LogRing>) {
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let message = info.to_string();
        let logs = log_ring.recent_lines_snapshot();
        let handle = std::thread::spawn(move || {
            let _ = mlvpn::diagnostics::submit_report_blocking(&logs, "crash", Some(&message));
        });
        let _ = handle.join();
        default_hook(info);
    }));
}

/// Captures kernel-level UDP diagnostics from *this* CLI process --
/// running as whatever account/privileges invoked `mlvpnd diag-dump`,
/// not the (systemd-sandboxed by default) daemon -- rather than having
/// the daemon shell out to external tools on its own. Mirrors the
/// specific commands recommended for chasing this project's own
/// still-open real-world loss investigation: `nstat -az` (filtered to
/// UDP-related lines, same reasoning as the `| grep -i udp` in that
/// recommendation, just done in Rust instead of depending on `grep`
/// being on `PATH` too), `ss -lu -n -a` (UDP socket receive-queue
/// depth), and `/proc/net/udp`'s own drops column. Every source degrades
/// gracefully (a missing binary or unreadable file becomes a note in
/// the output, not a hard failure) since this is best-effort diagnostic
/// context, not something the dump should fail over.
fn capture_kernel_udp_diagnostics() -> String {
    let mut out = String::new();
    out.push_str("--- Kernel UDP diagnostics (captured here, not by the daemon) ---\n\n");
    out.push_str(&run_and_capture_filtered("nstat", &["-az"], Some("udp")));
    out.push_str(&run_and_capture_filtered("ss", &["-lu", "-n", "-a"], None));
    out.push_str("$ /proc/net/udp\n");
    match std::fs::read_to_string("/proc/net/udp") {
        Ok(s) => out.push_str(&s),
        Err(e) => out.push_str(&format!("(could not read /proc/net/udp: {e})\n")),
    }
    out.push('\n');
    out
}

/// Runs `cmd args...` and captures stdout+stderr, optionally keeping
/// only lines whose lowercased form contains `needle` (plus the output's
/// first line, so column headers survive the filter too). `None` keeps
/// every line unfiltered.
fn run_and_capture_filtered(cmd: &str, args: &[&str], needle: Option<&str>) -> String {
    let mut out = format!("$ {cmd} {}\n", args.join(" "));
    match std::process::Command::new(cmd).args(args).output() {
        Ok(o) => {
            let combined = format!(
                "{}{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            );
            match needle {
                Some(needle) => {
                    for (i, line) in combined.lines().enumerate() {
                        if i == 0 || line.to_lowercase().contains(needle) {
                            out.push_str(line);
                            out.push('\n');
                        }
                    }
                }
                None => out.push_str(&combined),
            }
        }
        Err(e) => out.push_str(&format!(
            "(could not run {cmd}: {e} -- is it installed and on PATH?)\n"
        )),
    }
    out.push('\n');
    out
}

/// Builds the process-wide `tracing` subscriber as a `Registry` of two
/// composed layers rather than the single `tracing_subscriber::fmt()`
/// call this used to be: the existing fmt/journald output (`fmt_layer`,
/// filtered by the operator's own `[logging].level`/`RUST_LOG`), plus a
/// new `LogRingLayer` (`ring_layer`, independently filtered to INFO+
/// regardless of the operator's own filter -- see its doc comment) that
/// feeds the in-memory ring `mlvpn-tui`'s Logs tab streams from over the
/// control socket. Returns the `Arc<LogRing>` so the caller can thread
/// it into `tunnel::run`.
fn init_logging(level: &str) -> Arc<LogRing> {
    let filter = EnvFilter::try_new(level).unwrap_or_else(|_| EnvFilter::new("info"));
    // `with_ansi(false)`: mlvpnd is a background daemon whose stdout/stderr
    // normally lands in journald or a log file, not an interactive
    // terminal -- `tracing_subscriber::fmt()`'s ANSI color coding defaults
    // to *on* unconditionally (it doesn't auto-detect a non-tty writer),
    // so without this every log line carries embedded color escape codes
    // that pollute journal/file output invisibly (a real terminal renders
    // them away, so this goes unnoticed until something reads the raw
    // bytes). Concretely surfaced by `tests/support/mod.rs`'s
    // `LogCapture`: it re-prints each captured line via `println!` (which
    // renders the escapes away again under `--nocapture`, so the test's
    // own terminal output looks completely normal), but stores the *raw*
    // string -- including the invisible escape sequences -- for
    // `wait_for_line_containing`/`find_line_containing` to search.
    // tracing_subscriber colors field keys/values distinctly from the
    // message text, so a needle spanning a `key=value` pair (as
    // `tests/veth_active_bandwidth_probing.rs`'s does) can straddle an
    // embedded escape sequence and silently never match, even though the
    // exact same text is plainly visible on screen. Existing log-based
    // tests happened to only search the plain message text and never hit
    // this.
    let fmt_layer = tracing_subscriber::fmt::layer()
        .with_ansi(false)
        .with_filter(filter);

    let log_ring = Arc::new(LogRing::new());
    let ring_layer = LogRingLayer::new(log_ring.clone());

    tracing_subscriber::registry()
        .with(fmt_layer)
        .with(ring_layer)
        .init();

    log_ring
}

/// Generates a link keypair and prints the public key. The private key goes
/// to `out` (created mode 0600) if given, otherwise it is printed to stdout.
fn genkey(link: &str, out: Option<PathBuf>) -> anyhow::Result<()> {
    let kp = crypto::StaticKeypair::generate()?;
    match out {
        Some(path) => {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&path)?;
            f.write_all(kp.private_base64().as_bytes())?;
            println!(
                "private key for link '{link}' written to {}",
                path.display()
            );
            println!(
                "public key for link '{link}' (share with peer): {}",
                kp.public_base64()
            );
        }
        None => {
            println!("private key for link '{link}': {}", kp.private_base64());
            println!("public key for link '{link}':  {}", kp.public_base64());
            eprintln!(
                "\nwarning: private key printed to stdout; prefer --out to write it \
                 straight to a 0600 file instead of letting it touch your shell history \
                 or terminal scrollback."
            );
        }
    }
    Ok(())
}

/// Daemon startup: privileged setup first (TUN device, link sockets), then the
/// tunnel data path via `tunnel::run`.
async fn run(cfg: Config, log_ring: Arc<LogRing>) -> anyhow::Result<()> {
    tracing::info!(mode = ?cfg.mode, tunnel = %cfg.tunnel.name, "starting mlvpnd");

    // --- Privileged setup phase -------------------------------------
    // Links are bound *before* the TUN device is created (deliberately
    // reversed from the more obvious ordering) so we can query each
    // bind_interface's real kernel MTU first and pick a safe effective
    // tunnel MTU -- see effective_tunnel_mtu() below -- before the TUN
    // device is ever built with a fixed value. Both still happen before
    // privileges are dropped, since both need CAP_NET_RAW/root-level
    // access on the systems that require it.
    let mut links = Vec::with_capacity(cfg.links.len());
    for (i, link_cfg) in cfg.links.iter().enumerate() {
        let id =
            u8::try_from(i).map_err(|_| MlvpnError::Config("too many links (max 255)".into()))?;
        let is_initiator = cfg.mode == config::Mode::Client;
        let link =
            link::Link::bind(id, link_cfg.clone(), cfg.scheduler.ewma_alpha, is_initiator).await?;
        tracing::info!(
            link = %link_cfg.name,
            interface = %link_cfg.bind_interface,
            port = link_cfg.local_port,
            physical_mtu = ?link.physical_mtu,
            "link bound"
        );
        links.push(link);
    }

    let effective_mtu = control::effective_tunnel_mtu(
        &cfg.tunnel,
        &links.iter().map(|l| l.physical_mtu).collect::<Vec<_>>(),
        // Holds back room for FEC parity frames, which are larger than
        // the Data frames they cover; zero unless scheduler.fec_enabled.
        mlvpn::fec::mtu_reservation_bytes(&cfg.scheduler),
        // No Scheduler exists yet at startup -- always the bonded
        // min-across-all-links computation here; primary-aware selection
        // only applies once mtu_monitor_loop is running (see Task 3).
        None,
    );
    let tun = open_tun(&cfg.tunnel, effective_mtu)?;

    // --- Drop privileges before touching the network further ---------
    privilege::drop_privileges(&privilege::DropTarget::default())?;
    privilege::assert_unprivileged()?;

    // Spawned *here*, and nowhere earlier, on purpose: Linux
    // capabilities are per-thread, and only a thread created after the
    // drop above inherits the `CAP_NET_ADMIN` that `drop_privileges`
    // retains. Every tokio worker thread was created back at
    // `Builder::new_multi_thread().build()` while this process was still
    // root, so none of them holds it, and `control::mtu_monitor_loop`
    // (which runs on one of those workers) would get EPERM on every
    // `SIOCSIFMTU`. This thread owns that ioctl instead. See
    // `link::MtuResizer`.
    let mtu_resizer = link::MtuResizer::spawn()?;

    // The control socket exposes live link/traffic stats to `mlvpn-tui`
    // (and anything else that wants to read newline-delimited JSON off a
    // Unix socket -- see `control.rs`). `None` disables it entirely.
    let control_socket = if cfg.control.enabled {
        Some(
            cfg.control
                .socket_path
                .clone()
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from(format!("/run/mlvpn/{}.sock", cfg.tunnel.name))),
        )
    } else {
        None
    };

    // Off by default -- see `config::CommandConfig::enabled`'s doc
    // comment for why this one doesn't default on the way
    // `control_socket` above does. Default path deliberately uses a
    // different filename (`.command.sock` vs `.sock`) so the two are
    // never confusable at a glance even though they share a directory.
    let command_socket = if cfg.command.enabled {
        Some(
            cfg.command
                .socket_path
                .clone()
                .map(PathBuf::from)
                .unwrap_or_else(|| {
                    PathBuf::from(format!("/run/mlvpn/{}.command.sock", cfg.tunnel.name))
                }),
        )
    } else {
        None
    };

    // Off by default -- see `config::DiagnosticsConfig::auto_dump_enabled`'s
    // doc comment. `dump_dir` defaults to `/var/log/mlvpn`, matching
    // where most other services on the system log to (and already
    // writable under the shipped systemd unit's `LogsDirectory=mlvpn`
    // -- unlike `/run/mlvpn`, this persists across restarts/reboots,
    // which matters for evidence of a loss event caught automatically).
    let diagnostics_watch = if cfg.diagnostics.auto_dump_enabled {
        Some(tunnel::DiagnosticsWatchParams {
            degraded_open_pct: cfg.diagnostics.degraded_open_pct,
            degraded_open_misses: cfg.diagnostics.degraded_open_misses,
            degraded_close_pct: cfg.diagnostics.degraded_close_pct,
            cooldown: std::time::Duration::from_secs(cfg.diagnostics.cooldown_secs),
            window: std::time::Duration::from_secs(cfg.diagnostics.window_secs),
            min_probes: cfg.diagnostics.min_probes,
            clear: std::time::Duration::from_secs(cfg.diagnostics.clear_secs),
            outage: std::time::Duration::from_secs(cfg.diagnostics.outage_secs),
            warmup: std::time::Duration::from_secs(cfg.diagnostics.warmup_secs),
            degraded_ticket_gap: std::time::Duration::from_secs(
                cfg.diagnostics.degraded_ticket_gap_secs,
            ),
            flap_downs: cfg.diagnostics.flap_downs,
            max_dump_files: cfg.diagnostics.max_dump_files,
            dump_dir: cfg
                .diagnostics
                .dump_dir
                .clone()
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("/var/log/mlvpn")),
            auto_submit: cfg.diagnostics.auto_submit_enabled,
        })
    } else {
        None
    };

    // Same string `open_tun` above already parsed to build the TUN
    // device itself -- see `TunnelParams::tunnel_local_addr`'s doc
    // comment for why the tunnel-level self-test listener needs it.
    let (tunnel_local_addr_str, _) = parse_cidr(&cfg.tunnel.address)?;
    let tunnel_local_addr: std::net::IpAddr = tunnel_local_addr_str.parse().map_err(|e| {
        MlvpnError::Config(format!(
            "tunnel.address '{}' has an unparseable address: {e}",
            cfg.tunnel.address
        ))
    })?;

    let params = tunnel::TunnelParams {
        mode: cfg.mode,
        mtu: effective_mtu,
        clamp_mss: cfg.tunnel.clamp_mss,
        scheduler_cfg: cfg.scheduler.clone(),
        tunnel_name: cfg.tunnel.name.clone(),
        control_socket,
        control_group_access: cfg.control.group_access,
        command_socket,
        diagnostics_watch,
        tunnel_local_addr,
        tunnel_cfg: cfg.tunnel.clone(),
        bind_interfaces: cfg.links.iter().map(|l| l.bind_interface.clone()).collect(),
        mtu_resizer,
    };

    // `tunnel::run` races SIGINT/SIGTERM against the tunnel's own tasks
    // internally (rather than this caller racing a bare `ctrl_c()`
    // against it from outside), specifically so it can send a
    // best-effort `Disconnect` frame to the peer before exiting -- that
    // needs access to the live links/session, which only exists inside
    // `tunnel::run` itself. See `tunnel.rs`'s `Shutdown` doc comment.
    tunnel::run(tun, links, params, log_ring)
        .await
        .map_err(anyhow::Error::from)
}

/// Creates the TUN device with the configured name, addresses, MTU and TX queue length.
fn open_tun(cfg: &config::TunnelConfig, mtu: u16) -> Result<tun_rs::AsyncDevice> {
    let (addr, prefix) = parse_cidr(&cfg.address)?;
    let mut builder = tun_rs::DeviceBuilder::new()
        .name(cfg.name.as_str())
        .ipv4(addr.as_str(), prefix, None)
        .mtu(mtu)
        .tx_queue_len(cfg.tx_queue_len);

    if let Some(address6) = &cfg.address6 {
        let (addr6, prefix6) = parse_cidr(address6)?;
        builder = builder.ipv6(addr6.as_str(), prefix6);
    }

    let dev = builder
        .build_async()
        .map_err(|e| MlvpnError::Tun(format!("creating device '{}': {e}", cfg.name)))?;
    tracing::info!(
        name = %cfg.name,
        address = %cfg.address,
        address6 = ?cfg.address6,
        mtu,
        "tun device created"
    );
    Ok(dev)
}

/// Splits `addr/prefix` into the address string and prefix length.
fn parse_cidr(s: &str) -> Result<(String, u8)> {
    let (addr, prefix) = s.split_once('/').ok_or_else(|| {
        MlvpnError::Config(format!(
            "tunnel.address '{s}' must be in CIDR form, e.g. 10.0.0.1/30"
        ))
    })?;
    let prefix: u8 = prefix.parse().map_err(|_| {
        MlvpnError::Config(format!("invalid prefix length in tunnel.address '{s}'"))
    })?;
    Ok((addr.to_string(), prefix))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn genkey_requires_a_link_name() {
        // clap's Parser derive rejects missing required args at parse time --
        // verify `mlvpnd genkey` with no --link fails to parse.
        let result = Cli::try_parse_from(["mlvpnd", "genkey"]);
        assert!(
            result.is_err(),
            "genkey without --link should fail to parse"
        );

        let result = Cli::try_parse_from(["mlvpnd", "genkey", "--link", "comcast"]);
        assert!(result.is_ok(), "genkey with --link should parse");
    }
}
