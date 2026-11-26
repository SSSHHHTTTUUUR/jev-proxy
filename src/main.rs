use std::io::Write;
use std::process::exit;

use jev_proxy::{
    default_config_path, load_or_create, parse_cli, CliParse, ProxyApp, Settings, USAGE,
};

#[tokio::main]
async fn main() {
    let cli = match parse_cli(std::env::args()) {
        Ok(CliParse::Help) => {
            print!("{USAGE}");
            return;
        }
        Ok(CliParse::Run(cli)) => cli,
        Err(err) => {
            eprintln!("jev-proxy: {err}");
            exit(2);
        }
    };
    if let Err(err) = run(cli).await {
        eprintln!("jev-proxy: {err:#}");
        exit(1);
    }
}

async fn run(cli: jev_proxy::Cli) -> anyhow::Result<()> {
    let config_path = match &cli.config {
        Some(path) => path.clone(),
        None => default_config_path()?,
    };
    let file = load_or_create(&config_path)?;
    let worker_key = std::env::var("OPENCODE_GO_API_KEY").unwrap_or_default();
    let router_key = std::env::var("OPENROUTER_API_KEY").unwrap_or_default();
    if worker_key.trim().is_empty() || router_key.trim().is_empty() {
        anyhow::bail!("OPENCODE_GO_API_KEY and OPENROUTER_API_KEY must both be set and non-empty");
    }
    let settings = Settings::from_file(file, &cli, worker_key, router_key)?;
    let app = ProxyApp::new(settings.clone())?;
    // Fail closed before accepting clients. A dead sing-box must not become
    // a direct connection on the first request.
    app.ensure_upstream().await?;
    let listener = tokio::net::TcpListener::bind(settings.listen).await?;
    let addr = listener.local_addr()?;
    if let Some(path) = &settings.port_file {
        write_port_file(path, addr)?;
    }
    eprintln!("jev-proxy: listening on {addr}");
    eprintln!("jev-proxy: upstream proxy {}", settings.upstream_proxy);
    eprintln!("jev-proxy: mode {}", settings.mode);
    arm_signals();
    axum::serve(listener, app.router()).await?;
    Ok(())
}

fn write_port_file(path: &std::path::Path, addr: std::net::SocketAddr) -> anyhow::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let mut file = std::fs::File::create(path)?;
    writeln!(file, "{addr}")?;
    file.sync_all()?;
    Ok(())
}

fn arm_signals() {
    tokio::spawn(async {
        use tokio::signal::unix::{signal, SignalKind};
        let mut term = match signal(SignalKind::terminate()) {
            Ok(term) => term,
            Err(err) => {
                eprintln!("jev-proxy: could not install SIGTERM handler: {err}");
                exit(1);
            }
        };
        tokio::select! {
            result = tokio::signal::ctrl_c() => {
                if let Err(err) = result {
                    eprintln!("jev-proxy: SIGINT handler failed: {err}");
                    exit(1);
                }
            }
            _ = term.recv() => {}
        }
        // Do not drain the SSE body or the judge task. Both die with us.
        exit(0);
    });
}
