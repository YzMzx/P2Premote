use crate::ServerStats;
use p2p_proto::crypto::{unix_timestamp_secs, verify_relay_auth_tag, SessionId};
use p2p_proto::probe::AddressProbePacket;
use p2p_proto::relay::{
    decode_udp_relay_packet, encode_observed_addr, encode_udp_relay_into, RelayHeader, RelayKind,
    RelayRole, RELAY_HEADER_LEN,
};
use p2p_proto::MAGIC_ADDR_PROBE;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use tokio::net::UdpSocket;
use tokio::sync::watch;
use tracing::trace;

/// Constant-time 16-byte tag comparison for cached verified relay grants.
#[inline]
fn ct_eq_16(a: &[u8; 16], b: &[u8; 16]) -> bool {
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

#[derive(Clone, Copy)]
struct VerifiedAuthCache {
    tag: [u8; 16],
    expires_unix_sec: u64,
}

struct UdpRelayPair {
    initiator: Option<SocketAddr>,
    responder: Option<SocketAddr>,
    initiator_auth: Option<VerifiedAuthCache>,
    responder_auth: Option<VerifiedAuthCache>,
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

    #[inline]
    fn matches_cached_auth(&self, role: RelayRole, tag: &[u8; 16], expires: u64) -> bool {
        let cached = match role {
            RelayRole::Initiator => self.initiator_auth,
            RelayRole::Responder => self.responder_auth,
        };
        matches!(
            cached,
            Some(c) if c.expires_unix_sec == expires && ct_eq_16(&c.tag, tag)
        )
    }

    #[inline]
    fn store_cached_auth(&mut self, role: RelayRole, tag: [u8; 16], expires_unix_sec: u64) {
        let entry = Some(VerifiedAuthCache {
            tag,
            expires_unix_sec,
        });
        match role {
            RelayRole::Initiator => self.initiator_auth = entry,
            RelayRole::Responder => self.responder_auth = entry,
        }
    }
}

#[inline]
async fn send_udp_fast(socket: &UdpSocket, data: &[u8], dst: SocketAddr) {
    match socket.try_send_to(data, dst) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
            let _ = socket.send_to(data, dst).await;
        }
        Err(_) => {}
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
    let mut ack_buf = [0u8; RELAY_HEADER_LEN + 32];
    let mut now_unix = unix_timestamp_secs();
    let mut tick_1s = tokio::time::interval(std::time::Duration::from_secs(1));
    tick_1s.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut gc_ticks: u32 = 0;

    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            _ = tick_1s.tick() => {
                now_unix = unix_timestamp_secs();
                gc_ticks = gc_ticks.wrapping_add(1);
                if gc_ticks % 30 == 0 {
                    pairs.retain(|_, p| p.expires_unix_sec >= now_unix);
                }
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
                        send_udp_fast(&socket, &resp.encode(), src).await;
                        stats.addr_probes_answered.fetch_add(1, Ordering::Relaxed);
                        trace!(%src, tx_id, "answered secondary address probe on relay_udp port");
                    }
                    continue;
                }

                let (hdr, payload) = match decode_udp_relay_packet(&buf[..n]) {
                    Ok(v) => v,
                    Err(_) => continue,
                };

                if hdr.expires_unix_sec < now_unix {
                    continue;
                }

                // Fast-path: check cached verified HMAC tag for active sessions before running SHA-256.
                let cached_ok = pairs
                    .get(&hdr.session_id)
                    .is_some_and(|p| p.matches_cached_auth(hdr.role, &hdr.auth_tag, hdr.expires_unix_sec));
                if !cached_ok {
                    if !verify_relay_auth_tag(
                        &relay_secret,
                        &hdr.session_id,
                        hdr.role,
                        hdr.expires_unix_sec,
                        &hdr.auth_tag,
                    ) {
                        continue;
                    }
                }

                let entry = pairs.entry(hdr.session_id).or_insert(UdpRelayPair {
                    initiator: None,
                    responder: None,
                    initiator_auth: None,
                    responder_auth: None,
                    expires_unix_sec: hdr.expires_unix_sec,
                });
                entry.expires_unix_sec = entry.expires_unix_sec.max(hdr.expires_unix_sec);
                if !cached_ok {
                    entry.store_cached_auth(hdr.role, hdr.auth_tag, hdr.expires_unix_sec);
                }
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
                        if let Ok(total) = encode_udp_relay_into(&ack, &obs_payload, &mut ack_buf) {
                            send_udp_fast(&socket, &ack_buf[..total], src).await;
                            stats.udp_relay_binds.fetch_add(1, Ordering::Relaxed);
                            trace!(session = ?hdr.session_id, role = ?hdr.role, %src, "UDP relay bind");
                        }
                    }
                    RelayKind::Data => {
                        if let Some(peer_addr) = entry.peer_addr(hdr.role) {
                            send_udp_fast(&socket, &buf[..n], peer_addr).await;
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
