use crate::mux_socket::MuxSocket;
use crate::path_manager::{PathManager, PathRoute, PathState};
use p2p_proto::crypto::{CertFingerprint, SessionId};
use p2p_proto::punch::{PathControlKind, PathControlPacket};
use p2p_proto::relay::{RelayHeader, RelayKind};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::watch;
use tracing::trace;

/// Launches parallel multi-path probing across ALL tiers P0..P5 simultaneously,
/// plus continuous keepalives, late direct-path promotion, and dead-path failover.
pub fn spawn_session_prober(
    mux: Arc<MuxSocket>,
    path_manager: Arc<PathManager>,
    session_id: SessionId,
    relay_tls_cert_fp: Option<CertFingerprint>,
    start_delay: Duration,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    // 1. Immediately spawn P5 TCP/TLS Relay tunnel in parallel (does not block UDP paths!)
    if let Some((_, relay, _)) = path_manager.paths_for_probe(session_id) {
        if let Some(tcp_addr) = relay.relay_tcp_addr {
            mux.spawn_tcp_relay_tunnel(
                session_id,
                tcp_addr,
                relay_tls_cert_fp,
                relay.role,
                relay.auth_tag,
                relay.expires_unix_sec,
                shutdown_rx.clone(),
            );
        }
    }

    // 2. Parallel probe + keepalive + failover loop for ALL paths (P0..P5)
    tokio::spawn(async move {
        if !start_delay.is_zero() {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() { return; }
                }
                _ = tokio::time::sleep(start_delay) => {}
            }
        }

        let start = Instant::now();
        let mut tick_count: u64 = 0;
        let mut predictive_cursor: usize = 0;

        loop {
            let Some((session_key, relay, paths)) = path_manager.paths_for_probe(session_id) else {
                break;
            };

            let elapsed_ms = start.elapsed().as_millis() as u64;

            // Keep P4 UDP Relay bound (rapid at startup, then every ~1s)
            if let Some(udp_relay) = relay.relay_udp_addr {
                if !relay.udp_bound || tick_count % 4 == 0 {
                    let bind_hdr = RelayHeader {
                        kind: RelayKind::Bind,
                        flags: 0,
                        session_id,
                        role: relay.role,
                        auth_tag: relay.auth_tag,
                        expires_unix_sec: relay.expires_unix_sec,
                    };
                    mux.send_udp_relay(udp_relay, &bind_hdr, &[]);
                }
            }

            // Probe ALL candidate paths in parallel!
            for (path_id, priority, route, state) in paths {
                // During startup burst (first 15 ticks), probe every tick.
                // Afterwards:
                // - Active/Verified paths: keepalive every 2 ticks (~500ms)
                // - Unverified/Dead direct paths: keep retrying every 2 ticks so delayed NAT punch / late recovery promotes!
                let should_send = if tick_count < 15 {
                    true
                } else {
                    match state {
                        PathState::Active | PathState::Verified => tick_count % 2 == 0,
                        PathState::Probing | PathState::Dead => tick_count % 2 == 0,
                    }
                };

                if !should_send {
                    continue;
                }

                // Skip P5 ping until TCP/TLS tunnel is bound; skip P4 ping until UDP bind acked (still send once UDP bind sent for speed).
                if route == PathRoute::TcpTlsRelay && !relay.tcp_bound {
                    continue;
                }

                let nonce: u64 = rand::random();
                let ping = PathControlPacket {
                    kind: PathControlKind::PunchPing,
                    priority,
                    session_id,
                    path_id,
                    nonce,
                    timestamp_ms: elapsed_ms,
                };
                let bytes = ping.encode_signed(&session_key).to_vec();
                if mux.send_via_route(session_id, route, &relay, bytes) {
                    path_manager.record_ping_sent(session_id, path_id, nonce);
                    trace!(?session_id, path_id, %priority, ?route, "sent PunchPing");
                }
            }

            // Multi-port predictive NAT punch spray (activates after 160ms if exact-port direct hasn't verified)
            if tick_count >= 4 && (tick_count < 28 || tick_count % 2 == 0) {
                let batch = path_manager.predictive_batch(session_id, predictive_cursor, 8);
                if !batch.is_empty() {
                    predictive_cursor = predictive_cursor.wrapping_add(batch.len());
                    for target in batch {
                        let nonce: u64 = rand::random();
                        let ping = PathControlPacket {
                            kind: PathControlKind::PunchPing,
                            priority: p2p_proto::priority::PathPriority::UdpNatPunch,
                            session_id,
                            path_id: 0,
                            nonce,
                            timestamp_ms: elapsed_ms,
                        };
                        let bytes = ping.encode_signed(&session_key).to_vec();
                        if mux.send_udp_raw(target, bytes) {
                            path_manager.record_predictive_ping(session_id, nonce);
                        }
                    }
                }
            }

            // Check for dead paths and trigger instant failover
            path_manager.check_timeouts(session_id);

            tick_count += 1;
            let interval = if tick_count < 12 {
                // Rapid initial simultaneous-open hole-punch burst
                Duration::from_millis(40)
            } else {
                Duration::from_millis(250)
            };

            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() { break; }
                }
                _ = tokio::time::sleep(interval) => {}
            }
        }
    });
}
