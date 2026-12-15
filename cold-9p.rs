//! cold-9p — serve a cold layer stack over 9P2000.L, on a unix socket and/or TCP.
//!
//!   cold-9p --root DIR [--unix PATH] [--tcp HOST:PORT] [--ready-file PATH]
//!   cold-9p --layer SPEC... [--unix PATH] [--tcp HOST:PORT] [--ready-file PATH]
//!
//! The served tree is the [`LayerStack`] built from the same `--layer` specs the guest side
//! uses, so an overlay can itself be served; `--root DIR` is shorthand for
//! `--layer dir:DIR:rw`. With neither flag the current directory is served read-write (a
//! standalone server is useful for exactly that; say `--layer dir:DIR:ro` to serve it RO).
//! One line per bound socket goes to stdout (`unix PATH` / `tcp HOST:PORT`); `--tcp` port 0
//! picks a free port. `--ready-file` is written once every socket is bound — the line
//! `ready`, plus one `tcp PORT` line per TCP listener — so a test waits on the file instead
//! of a fixed port or a sleep.

use std::io::{self, Write};
use std::net::{TcpListener, ToSocketAddrs};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::thread;

use clap::Parser;

use cold::layer::{parse_layer_spec, LayerSpec, LayerStack};
use cold::p9server::P9Server;

/// The first line of the ready file; one `tcp PORT` line follows per TCP listener.
const READY_LINE: &str = "ready";
/// The per-TCP-listener ready-file line prefix.
const TCP_READY_PREFIX: &str = "tcp";

/// Serve a cold layer stack over 9P2000.L
#[derive(Parser)]
#[command(name = "cold-9p", version, about)]
struct Cli {
    /// host directory to serve read-write (shorthand for `--layer dir:DIR:rw`)
    #[arg(long, value_name = "DIR", conflicts_with = "layer")]
    root: Option<PathBuf>,
    /// a layer spec, repeatable, in stack order (first = topmost) — the same grammar as cold's
    /// `--layer`: `proc` | `dir:PATH[:ro|:rw]` | `overlay:BASE:RW` | `9p:unix:SOCK[:ro|:rw]` |
    /// `9p:tcp:HOST:PORT[:ro|:rw]`
    #[arg(long = "layer", value_name = "SPEC")]
    layer: Vec<String>,
    /// unix socket to listen on
    #[arg(long, value_name = "PATH")]
    unix: Option<PathBuf>,
    /// TCP listen address; port 0 picks a free port, reported on stdout and in --ready-file
    #[arg(long, value_name = "HOST:PORT")]
    tcp: Option<String>,
    /// written once every socket is bound: `ready`, plus one `tcp PORT` line per TCP listener
    #[arg(long, value_name = "PATH")]
    ready_file: Option<PathBuf>,
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("cold-9p: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<(), String> {
    let specs: Vec<String> = if let Some(root) = &cli.root {
        vec![format!("dir:{}:rw", root.display())]
    } else if !cli.layer.is_empty() {
        cli.layer.clone()
    } else {
        // The standalone default: the current directory, read-write (see the module doc).
        let cwd = std::env::current_dir().map_err(|e| format!("cannot read cwd: {e}"))?;
        vec![format!("dir:{}:rw", cwd.display())]
    };
    let parsed: Vec<LayerSpec> = specs
        .iter()
        .map(|s| parse_layer_spec(s))
        .collect::<Result<_, _>>()?;
    let stack = LayerStack::from_specs(&parsed)?;
    if cli.unix.is_none() && cli.tcp.is_none() {
        return Err("nothing to listen on: pass --unix PATH and/or --tcp HOST:PORT".into());
    }
    let server = Arc::new(P9Server::new(stack));

    let mut ready = format!("{READY_LINE}\n");
    let mut accepts = Vec::new();
    if let Some(path) = &cli.unix {
        let listener = bind_unix(path)
            .map_err(|e| format!("cannot bind unix socket {}: {e}", path.display()))?;
        println!("unix {}", path.display());
        let srv = Arc::clone(&server);
        accepts.push(thread::spawn(move || srv.serve_unix(listener)));
    }
    if let Some(spec) = &cli.tcp {
        let listener = bind_tcp(spec)?;
        let bound = listener
            .local_addr()
            .map_err(|e| format!("cannot read the bound address of {spec}: {e}"))?;
        println!("tcp {bound}");
        ready.push_str(&format!("{TCP_READY_PREFIX} {}\n", bound.port()));
        let srv = Arc::clone(&server);
        accepts.push(thread::spawn(move || srv.serve_tcp(listener)));
    }
    // The bound-socket lines are the server's "up" signal on stdout; flush before the
    // ready file so a reader that sees the file also sees the lines.
    let _ = io::stdout().flush();
    if let Some(path) = &cli.ready_file {
        std::fs::write(path, &ready)
            .map_err(|e| format!("cannot write ready file {}: {e}", path.display()))?;
    }
    for accept in accepts {
        if let Err(e) = accept.join().expect("accept thread panicked") {
            return Err(format!("accept loop failed: {e}"));
        }
    }
    Ok(())
}

/// Bind a unix listener, replacing a stale socket file (refusing to remove anything else).
fn bind_unix(path: &Path) -> io::Result<UnixListener> {
    if let Ok(md) = std::fs::metadata(path) {
        use std::os::unix::fs::FileTypeExt;
        if md.file_type().is_socket() {
            std::fs::remove_file(path)?;
        } else {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("{} exists and is not a socket", path.display()),
            ));
        }
    }
    UnixListener::bind(path)
}

/// Parse `HOST:PORT` (the host may itself contain `:`) and bind it; port 0 is allowed.
fn bind_tcp(spec: &str) -> Result<TcpListener, String> {
    let mut parts = spec.rsplitn(2, ':');
    let (Some(port), Some(host)) = (parts.next(), parts.next()) else {
        return Err(format!("--tcp wants HOST:PORT: {spec:?}"));
    };
    let port: u16 = port
        .parse()
        .map_err(|_| format!("--tcp port is not a u16: {spec:?}"))?;
    if host.is_empty() {
        return Err(format!("--tcp wants a host: {spec:?}"));
    }
    let addr = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("cannot resolve {spec}: {e}"))?
        .next()
        .ok_or_else(|| format!("{spec} resolved to no address"))?;
    TcpListener::bind(addr).map_err(|e| format!("cannot bind {spec}: {e}"))
}
