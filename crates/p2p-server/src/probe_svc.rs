use crate::ServerStats;
use p2p_proto::probe::AddressProbePacket;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use tokio::net::UdpSocket;
use tokio::sync::watch;
use tracing::debug;

pub async fn run_probe_service(
    socket: Arc<UdpSocket>,
    stats: Arc<ServerStats>,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut buf = [0u8; 512];
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            res = socket.recv_from(&mut buf) => {
                let (n, src) = match res {
                    Ok(v) => v,
                    Err(_) => continue,
                };
                if let Ok(AddressProbePacket::Request { tx_id }) = AddressProbePacket::decode(&buf[..n]) {
                    let resp = AddressProbePacket::Response {
                        tx_id,
                        observed: src,
                    };
                    let _ = socket.send_to(&resp.encode(), src).await;
                    stats.addr_probes_answered.fetch_add(1, Ordering::Relaxed);
                    debug!(%src, tx_id, "answered address probe");
                }
            }
        }
    }
}
