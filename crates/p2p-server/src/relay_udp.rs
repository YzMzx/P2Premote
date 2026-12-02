use crate::ServerStats;
use p2p_proto::crypto::{unix_timestamp_secs, verify_relay_auth_tag, SessionId};
use p2p_proto::probe::AddressProbePacket;
use p2p_proto::relay::{
    decode_udp_relay_packet, encode_observed_addr, encode_udp_relay_packet, RelayHeader, RelayKind,
    RelayRole,
};
use p2p_proto::MAGIC_ADDR_PROBE;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use tokio::net::UdpSocket;
use tokio::sync::watch;
use tracing::trace;

struct UdpRelayPair {
    initiator: Option<SocketAddr>,
    responder: Option<SocketAddr>,
    expires_unix_sec: u64,
}

impl UdpRelayPair {
    fn set_addr(&mut self, role: RelayRole, addr: SocketAddr) {
        match role {
            RelayRole::Initiator => self.initiator = Some(addr),
            RelayRole::Responder => self.responder = Some(addr),
        }
    }

    fn peer_addr(&self, role: RelayRole) -> Option<SocketAddr> {
        match role {
            RelayRole::Initiator => self.responder,
            RelayRole::Responder => self.initiator,
        }
    }
}

pub async fn run_udp_relay(
    socket: Arc<UdpSocket>,
    relay_secret: [u8; 32],
    stats: Arc<ServerStats>,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut pairs: HashMap<SessionId, UdpRelayPair> = HashMap::new();
    let mut buf = [0u8; 2048];
    let mut gc_interval = tokio::time::interval(std::time::Duration::from_secs(30));

    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            _ = gc_interval.tick() => {
                let now = unix_timestamp_secs();
                pairs.retain(|_, p| p.expires_unix_sec >= now);
            }
            res = socket.recv_from(&mut buf) => {
                let (n, src) = match res {
                    Ok(v) => v,
                    Err(_) => continue,
                };
                // Also answer AddressProbe (0x10) on the UDP relay port so clients get free
                // dual-port NAT mapping & stride detection without opening an extra firewall port.
                if buf.first() == Some(&MAGIC_ADDR_PROBE) {
                    if let Ok(AddressProbePacket::Request { tx_id }) =
                        AddressProbePacket::decode(&buf[..n])
                    {
                        let resp = AddressProbePacket::Response {
                            tx_id,
                            observed: src,
                        };
                        let _ = socket.send_to(&resp.encode(), src).await;
                        stats.addr_probes_answered.fetch_add(1, Ordering::Relaxed);
                        trace!(%src, tx_id, "answered secondary address probe on relay_udp port");
                    }
                    continue;
                }

                let (hdr, payload) = match decode_udp_relay_packet(&buf[..n]) {
                    Ok(v) => v,
                    Err(_) => continue,
                };

                let now = unix_timestamp_secs();
                if hdr.expires_unix_sec < now {
                    continue;
                }
                if !verify_relay_auth_tag(
                    &relay_secret,
                    &hdr.session_id,
                    hdr.role,
                    hdr.expires_unix_sec,
                    &hdr.auth_tag,
                ) {
                    continue;
                }

                let entry = pairs.entry(hdr.session_id).or_insert(UdpRelayPair {
                    initiator: None,
                    responder: None,
                    expires_unix_sec: hdr.expires_unix_sec,
                });
                entry.expires_unix_sec = entry.expires_unix_sec.max(hdr.expires_unix_sec);
                entry.set_addr(hdr.role, src);

                match hdr.kind {
                    RelayKind::Bind => {
                        let ack = RelayHeader {
                            kind: RelayKind::BindAck,
                            flags: 0,
                            session_id: hdr.session_id,
                            role: hdr.role,
                            auth_tag: hdr.auth_tag,
                            expires_unix_sec: hdr.expires_unix_sec,
                        };
                        let obs_payload = encode_observed_addr(src);
                        if let Ok(encoded) = encode_udp_relay_packet(&ack, &obs_payload) {
                            let _ = socket.send_to(&encoded, src).await;
                            stats.udp_relay_binds.fetch_add(1, Ordering::Relaxed);
                            trace!(session = ?hdr.session_id, role = ?hdr.role, %src, "UDP relay bind");
                        }
                    }
                    RelayKind::Data => {
                        if let Some(peer_addr) = entry.peer_addr(hdr.role) {
                            let _ = socket.send_to(&buf[..n], peer_addr).await;
                            stats.udp_relay_packets_forwarded.fetch_add(1, Ordering::Relaxed);
                            stats
                                .udp_relay_bytes_forwarded
                                .fetch_add(payload.len() as u64, Ordering::Relaxed);
                        }
                    }
                    RelayKind::BindAck => {}
                }
            }
        }
    }
}
