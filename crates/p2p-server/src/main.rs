use clap::Parser;
use p2p_server::{start_server, ServerConfig};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use tracing_subscriber::EnvFilter;

#[derive(Parser, Debug)]
#[command(name = "p2p-server", about = "P2Premote signaling, address-probe, UDP & TCP/TLS 1.3 relay server")]
struct Args {
    #[arg(long, default_value = "0.0.0.0:7000")]
    signal_bind: SocketAddr,

    #[arg(long, default_value = "0.0.0.0:7001")]
    probe_bind: SocketAddr,

    #[arg(long)]
    probe_v6_bind: Option<SocketAddr>,

    #[arg(long, default_value = "0.0.0.0:7002")]
    relay_udp_bind: SocketAddr,

    #[arg(long, default_value = "0.0.0.0:7003")]
    relay_tcp_bind: SocketAddr,

    #[arg(long)]
    public_ip: Option<IpAddr>,

    /// Directory to persist Ed25519 TLS 1.3 certificate & private key across restarts.
    #[arg(long)]
    cert_dir: Option<PathBuf>,

    /// Optional 64-char hex relay HMAC secret (also reads P2P_RELAY_SECRET env var).
    #[arg(long)]
    relay_secret_hex: Option<String>,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .init();

    let args = Args::parse();
    let mut cfg = ServerConfig::default();
    cfg.signal_bind = args.signal_bind;
    cfg.probe_bind = args.probe_bind;
    cfg.probe_v6_bind = args.probe_v6_bind;
    cfg.relay_udp_bind = args.relay_udp_bind;
    cfg.relay_tcp_bind = args.relay_tcp_bind;
    cfg.public_ip = args.public_ip;
    cfg.cert_dir = args.cert_dir;

    let secret_hex = args
        .relay_secret_hex
        .or_else(|| std::env::var("P2P_RELAY_SECRET").ok());
    if let Some(hex_str) = secret_hex {
        let bytes = hex::decode(hex_str.trim())?;
        anyhow::ensure!(
            bytes.len() == 32,
            "relay_secret_hex / P2P_RELAY_SECRET must be exactly 64 hex chars (32 bytes)"
        );
        cfg.relay_secret.copy_from_slice(&bytes);
    }

    let handle = start_server(cfg).await?;
    println!("p2p-server running:");
    println!("  signal    : {}", handle.signal_addr);
    println!("  probe-v4  : {}", handle.probe_addr);
    if let Some(v6) = handle.probe_v6_addr {
        println!("  probe-v6  : {}", v6);
    }
    println!("  relay-udp : {}", handle.relay_udp_addr);
    println!("  relay-tcp : {}", handle.relay_tcp_addr);
    println!("  tls-fp    : {}", handle.tls_cert_fp);
    println!("Press Ctrl+C to stop.");

    wait_for_shutdown_signal().await?;
    handle.shutdown();
    Ok(())
}

async fn wait_for_shutdown_signal() -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate())?;
        tokio::select! {
            res = tokio::signal::ctrl_c() => res?,
            _ = sigterm.recv() => {},
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c().await?;
        Ok(())
    }
}
