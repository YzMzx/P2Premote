use crate::mux_socket::MuxSocket;
use crate::path_manager::{PathManager, PathRoute, PathState, PunchStrategy};
use p2p_proto::crypto::{CertFingerprint, SessionId};
use p2p_proto::priority::PathPriority;
use p2p_proto::punch::{PathControlKind, PathControlPacket};
use p2p_proto::relay::{RelayHeader, RelayKind};
use p2p_proto::signaling::{PunchSyncMode, SignalMessage};
use rand::Rng;
use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, watch, Notify};
use tracing::{debug, info, trace};

const BIRTHDAY_SYM_SOCKETS: u16 = 256;
const BIRTHDAY_ROUND1_PROBES: u16 = 384;
const BIRTHDAY_ROUND2_PROBES: u16 = 512;

/// Launches parallel multi-path probing across direct & UDP relay tiers (P0..P4),
/// on-demand delayed P5 TCP/TLS Relay launch (with idle reclaim once direct stabilizes),
/// NAT-aware bounded predictive/cross-slope scanning, coordinated Birthday Paradox
/// multi-socket rounds, CandidateTrickle flushing, keepalives, and dead-path failover.
#[allow(clippy::too_many_arguments)]
pub fn spawn_session_prober(
    mux: Arc<MuxSocket>,
    path_manager: Arc<PathManager>,
    session_id: SessionId,
    relay_tls_cert_fp: Option<CertFingerprint>,
    start_delay: Duration,
    p5_launch_delay: Duration,
    p5_reclaim_delay: Duration,
    signal_tx: mpsc::Sender<SignalMessage>,
    signal_rtt_ms: u32,
    probe_wakeup: Arc<Notify>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    // Parallel probe + NAT-aware punch + on-demand P5 + keepalive + failover loop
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
        // Scale initial rapid punch burst with signaling RTT so high-RTT WAN peers
        // stay in rapid simultaneous-open mode across at least 2 full signaling RTTs.
        let rapid_ticks: u64 = (((signal_rtt_ms as u64) * 2 + 600) / 40).clamp(15, 45);
        // Scale P5 on-demand launch delay with signaling RTT so high-RTT WAN peers don't waste a
        // P5 TCP/TLS socket before P0..P4 have had 3 RTTs to verify.
        let effective_p5_delay =
            p5_launch_delay.max(Duration::from_millis((signal_rtt_ms as u64).saturating_mul(3).min(2000)));
        let mut predictive_cursor: usize = 0;
        let mut last_pred_version: u64 = u64::MAX;
        let mut last_burst_seq: u64 = path_manager.rapid_burst_seq(session_id);
        let mut reburst_ticks_left: u64 = 0;
        let mut birthday_rounds_sent: u32 = 0;
        let mut p5_shutdown_tx: Option<watch::Sender<bool>> = None;
        let mut non_tcp_stable_since: Option<Instant> = None;
        let mut ever_verified_non_tcp = false;

        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            let Some((session_key, relay, paths)) = path_manager.paths_for_probe(session_id) else {
                break;
            };

            // Detect if a previously launched P5 tunnel exited on its own.
            if let Some(ref tx) = p5_shutdown_tx {
                if tx.is_closed() {
                    p5_shutdown_tx = None;
                }
            }

            let non_tcp_healthy = path_manager.has_non_tcp_verified(session_id);
            if non_tcp_healthy {
                ever_verified_non_tcp = true;
            }

            // On-demand P5 TCP/TLS Relay management:
            // 1. Delay startup by effective_p5_delay (RTT-scaled) so P0..P4 paths never waste a server TCP/TLS socket.
            // 2. If P0..P4 fail to verify by effective_p5_delay, OR later all die mid-session, spin up P5 immediately.
            // 3. Once ANY strictly higher tier (P0..P4) stays continuously active for p5_reclaim_delay, close & reclaim P5.
            if let Some(tcp_addr) = relay.relay_tcp_addr {
                let elapsed = start.elapsed();
                let need_p5 = (!non_tcp_healthy && elapsed >= effective_p5_delay)
                    || (ever_verified_non_tcp && !non_tcp_healthy);
                if need_p5 && p5_shutdown_tx.is_none() {
                    let (tx, rx) = watch::channel(false);
                    info!(
                        ?session_id,
                        %tcp_addr,
                        elapsed_ms = elapsed.as_millis(),
                        failover = ever_verified_non_tcp,
                        "launching P5 TCP/TLS relay tunnel on demand"
                    );
                    mux.spawn_tcp_relay_tunnel(
                        session_id,
                        tcp_addr,
                        relay_tls_cert_fp,
                        relay.role,
                        relay.auth_tag,
                        relay.expires_unix_sec,
                        rx,
                    );
                    p5_shutdown_tx = Some(tx);
                }

                if path_manager.active_is_non_tcp(session_id) {
                    let since = *non_tcp_stable_since.get_or_insert_with(Instant::now);
                    if p5_shutdown_tx.is_some() && since.elapsed() >= p5_reclaim_delay {
                        info!(
                            ?session_id,
                            stable_ms = since.elapsed().as_millis(),
                            "reclaiming idle P5 TCP/TLS relay tunnel after higher-tier path stabilized"
                        );
                        if let Some(tx) = p5_shutdown_tx.take() {
                            let _ = tx.send(true);
                        }
                    }
                } else {
                    non_tcp_stable_since = None;
                }
            }

            // Flush any newly discovered local reflexive candidates (e.g. from Relay BindAck)
            for (cand, nat_hint) in path_manager.take_pending_trickles(session_id) {
                debug!(?session_id, ?cand, ?nat_hint, "sending CandidateTrickle");
                let _ = signal_tx.try_send(SignalMessage::CandidateTrickle {
                    session_id,
                    candidate: cand,
                    nat_hint,
                });
            }

            let elapsed_ms = start.elapsed().as_millis() as u64;
            let (strategy, pred_version, _max_passes, _pred_len, defer_lan_probes) =
                match path_manager.punch_meta(session_id) {
                    Some(m) => m,
                    None => break,
                };
            if pred_version != last_pred_version {
                predictive_cursor = 0;
                last_pred_version = pred_version;
            }
            let cur_burst_seq = path_manager.rapid_burst_seq(session_id);
            if cur_burst_seq != last_burst_seq {
                last_burst_seq = cur_burst_seq;
                reburst_ticks_left = 12;
            }
            let in_reburst = reburst_ticks_left > 0;
            if in_reburst {
                reburst_ticks_left -= 1;
            }

            // Probe candidate paths in parallel (Direct paths BEFORE Relay Bind on tick 0
            // so Symmetric NATs allocate their cleanest initial port to direct P3 first).
            for &(path_id, priority, route, state) in &paths {
                // Defer unreachable P0 LAN probes on Symmetric NATs when public IPs differ,
                // avoiding wasted NAT port allocations during the critical P3 burst.
                if defer_lan_probes && priority == PathPriority::LanDirect && elapsed_ms < 2_000 {
                    continue;
                }

                let should_send = if tick_count < rapid_ticks {
                    true
                } else if in_reburst && priority.is_direct() {
                    // Immediate rapid re-punch burst after mid-session CandidateTrickle or direct loss!
                    true
                } else {
                    match state {
                        PathState::Active | PathState::Verified => tick_count % 2 == 0,
                        PathState::Probing | PathState::Dead => {
                            if tick_count < 52 {
                                // First ~10s: fast 500ms retries for rapid P4 -> P3 hot-upgrade
                                tick_count % 2 == 0
                            } else if tick_count < 252 {
                                // 10s..60s: moderate 2s backoff
                                tick_count % 8 == 0
                            } else {
                                // >60s: low-noise 10s keep-trying backoff
                                tick_count % 40 == 0
                            }
                        }
                    }
                };

                if !should_send {
                    continue;
                }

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
                let bytes = ping.encode_signed(&session_key);
                if mux.send_via_route_slice(session_id, route, &relay, &bytes) {
                    path_manager.record_ping_sent(session_id, path_id, nonce);
                    trace!(?session_id, path_id, %priority, ?route, "sent PunchPing");
                }
            }

            // Keep P4 UDP Relay bound (rapid until bound, then every ~2s to keep NAT pinhole warm)
            if let Some(udp_relay) = relay.relay_udp_addr {
                if !relay.udp_bound || tick_count % 8 == 0 {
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

            // NAT-aware bounded predictive / cross-slope scan (automatically stops once exhausted or verified!)
            let (spray_start_tick, batch_size) = match strategy {
                PunchStrategy::SymmetricSequentialCross => (0u64, 12usize),
                PunchStrategy::ConeToSymmetricSequential => (1u64, 12usize),
                PunchStrategy::UnknownBoundedFallback => (4u64, 8usize),
                PunchStrategy::ExactOnly | PunchStrategy::ConeToSymmetricRandomBirthday => (u64::MAX, 0usize),
            };
            if tick_count >= spray_start_tick && batch_size > 0 {
                let batch = path_manager.predictive_batch(session_id, predictive_cursor, batch_size);
                if !batch.is_empty() {
                    predictive_cursor = predictive_cursor.saturating_add(batch.len());
                    for target in batch {
                        let nonce: u64 = rand::random();
                        let ping = PathControlPacket {
                            kind: PathControlKind::PunchPing,
                            priority: PathPriority::UdpNatPunch,
                            session_id,
                            path_id: 0,
                            nonce,
                            timestamp_ms: elapsed_ms,
                        };
                        let bytes = ping.encode_signed(&session_key);
                        if mux.send_udp_raw_slice(target, &bytes) {
                            path_manager.record_predictive_ping(session_id, nonce);
                        }
                    }
                }
            }

            // Coordinated Birthday Paradox multi-socket rounds (Cone <-> Symmetric-Random only).
            // Round 1 fires at ~280ms (using inferred ephemeral range); Round 2 at ~2400ms (widened full range).
            let should_trigger_birthday = match birthday_rounds_sent {
                0 => elapsed_ms >= 280,
                1 => elapsed_ms >= 2_400,
                _ => false,
            };
            if should_trigger_birthday {
                // Allow Unknown-local -> SymmetricRandom fallback after 600ms (e.g. secondary probe dropped on lossy WAN).
                if let Some(plan) = path_manager.birthday_plan_with_fallback(session_id, elapsed_ms >= 600) {
                    birthday_rounds_sent += 1;
                    let round = birthday_rounds_sent;
                    let (port_min, port_max, cone_probes) = if round == 1 {
                        (plan.range_min, plan.range_max, BIRTHDAY_ROUND1_PROBES)
                    } else {
                        (1024, 65535, BIRTHDAY_ROUND2_PROBES)
                    };
                    info!(
                        ?session_id,
                        round,
                        cone_addr = %plan.cone_addr,
                        sym_ip = %plan.sym_ip,
                        port_min,
                        port_max,
                        sym_sockets = BIRTHDAY_SYM_SOCKETS,
                        cone_probes,
                        "triggering coordinated Birthday Paradox P3 punch round"
                    );
                    let _ = signal_tx.try_send(SignalMessage::PunchSync {
                        session_id,
                        round,
                        mode: PunchSyncMode::Birthday {
                            cone_addr: plan.cone_addr,
                            sym_ip: plan.sym_ip,
                            port_min,
                            port_max,
                            sym_sockets: BIRTHDAY_SYM_SOCKETS,
                            cone_probes,
                        },
                        delay_ms: 0,
                    });
                    // Wait for PunchSync to arrive + Symmetric peer to open its ephemeral pinholes first!
                    let cone_wait = Duration::from_millis((signal_rtt_ms as u64 + 120).clamp(90, 450));
                    spawn_cone_birthday_spray(
                        Arc::clone(&mux),
                        Arc::clone(&path_manager),
                        session_id,
                        plan.sym_ip,
                        port_min,
                        port_max,
                        cone_probes,
                        cone_wait,
                        shutdown_rx.clone(),
                    );
                }
            }

            // Check for dead paths and trigger instant failover
            path_manager.check_timeouts(session_id);

            tick_count += 1;
            let interval = if tick_count < rapid_ticks {
                // Rapid initial simultaneous-open hole-punch burst
                Duration::from_millis(40)
            } else if reburst_ticks_left > 0 {
                // Rapid mid-session re-punch burst after CandidateTrickle or NAT rebind
                Duration::from_millis(50)
            } else {
                Duration::from_millis(250)
            };

            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() { break; }
                }
                _ = probe_wakeup.notified() => {}
                _ = tokio::time::sleep(interval) => {}
            }
        }

        // Ensure any active on-demand P5 tunnel shuts down when the session prober exits.
        if let Some(tx) = p5_shutdown_tx.take() {
            let _ = tx.send(true);
        }
    });
}

/// Cone-side paced random-port sprayer for a coordinated Birthday Paradox round.
#[allow(clippy::too_many_arguments)]
fn spawn_cone_birthday_spray(
    mux: Arc<MuxSocket>,
    path_manager: Arc<PathManager>,
    session_id: SessionId,
    sym_ip: IpAddr,
    port_min: u16,
    port_max: u16,
    probe_count: u16,
    initial_wait: Duration,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    tokio::spawn(async move {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() { return; }
            }
            _ = tokio::time::sleep(initial_wait) => {}
        }
        if *shutdown_rx.borrow() || path_manager.has_verified_direct(session_id) {
            return;
        }
        let Some(session_key) = path_manager.session_key(session_id) else {
            return;
        };

        let lo = port_min.max(1024);
        let hi = port_max.max(lo);
        let span = (hi - lo) as usize + 1;
        let count = (probe_count as usize).min(span);
        let mut ports = Vec::with_capacity(count);
        let mut seen = HashSet::with_capacity(count * 2);
        {
            let mut rng = rand::thread_rng();
            while ports.len() < count {
                let p = rng.gen_range(lo..=hi);
                if seen.insert(p) {
                    ports.push(p);
                }
            }
        }

        // Paced batches of 32 packets every 5ms (~60-80ms total) to prevent router queue drops.
        for chunk in ports.chunks(32) {
            if *shutdown_rx.borrow() || path_manager.has_verified_direct(session_id) {
                return;
            }
            for &port in chunk {
                let nonce: u64 = rand::random();
                let ping = PathControlPacket {
                    kind: PathControlKind::PunchPing,
                    priority: PathPriority::UdpNatPunch,
                    session_id,
                    path_id: 0,
                    nonce,
                    timestamp_ms: 0,
                };
                let bytes = ping.encode_signed(&session_key);
                if mux.send_udp_raw_slice(SocketAddr::new(sym_ip, port), &bytes) {
                    path_manager.record_predictive_ping(session_id, nonce);
                }
            }
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() { return; }
                }
                _ = tokio::time::sleep(Duration::from_millis(5)) => {}
            }
        }
    });
}

/// Symmetric-side multi-socket executor for a coordinated Birthday Paradox round.
///
/// Opens up to `sym_sockets` temporary ephemeral IPv4 UDP sockets behind the Symmetric NAT,
/// fires 1 signed PunchPing from each toward `cone_addr` to open `N` outbound pinholes,
/// and promotes the FIRST socket receiving an authenticated peer packet into `MuxSocket`
/// while immediately closing all remaining `N - 1` temporary sockets.
pub fn spawn_symmetric_birthday_round(
    mux: Arc<MuxSocket>,
    path_manager: Arc<PathManager>,
    session_id: SessionId,
    cone_addr: SocketAddr,
    sym_sockets: u16,
    session_shutdown: watch::Receiver<bool>,
) {
    tokio::spawn(async move {
        if *session_shutdown.borrow() || path_manager.has_verified_direct(session_id) {
            return;
        }
        let Some(session_key) = path_manager.session_key(session_id) else {
            return;
        };

        let target_n = (sym_sockets as usize).clamp(16, 256);
        let won = Arc::new(AtomicBool::new(false));
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let mut opened = 0usize;

        for i in 0..target_n {
            if won.load(Ordering::Acquire)
                || *session_shutdown.borrow()
                || path_manager.has_verified_direct(session_id)
            {
                break;
            }
            let sock = match mux.spawn_ephemeral_v4().await {
                Ok(Some(s)) => s,
                Ok(None) => return,
                Err(err) => {
                    debug!(?session_id, opened, %err, "stopped opening ephemeral Birthday sockets");
                    break;
                }
            };
            opened += 1;

            let nonce: u64 = rand::random();
            let ping = PathControlPacket {
                kind: PathControlKind::PunchPing,
                priority: PathPriority::UdpNatPunch,
                session_id,
                path_id: 0,
                nonce,
                timestamp_ms: 0,
            };
            let bytes = ping.encode_signed(&session_key);
            if sock.send_to(&bytes, cone_addr).await.is_ok() {
                path_manager.record_predictive_ping(session_id, nonce);
            }

            // Spawn short-lived listener for this ephemeral socket; drops immediately upon win or timeout.
            let mux_c = Arc::clone(&mux);
            let pm_c = Arc::clone(&path_manager);
            let won_c = Arc::clone(&won);
            let cancel_tx_c = cancel_tx.clone();
            let mut cancel_rx_c = cancel_rx.clone();
            let mut sess_shut_c = session_shutdown.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let deadline = tokio::time::Instant::now() + Duration::from_millis(1_800);
                loop {
                    let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                    if rem.is_zero() || won_c.load(Ordering::Acquire) || *cancel_rx_c.borrow() {
                        break;
                    }
                    tokio::select! {
                        _ = cancel_rx_c.changed() => {
                            if *cancel_rx_c.borrow() { break; }
                        }
                        _ = sess_shut_c.changed() => {
                            if *sess_shut_c.borrow() { break; }
                        }
                        _ = tokio::time::sleep(rem) => {
                            break;
                        }
                        res = sock.recv_from(&mut buf) => {
                            let Ok((n, src)) = res else { continue; };
                            let Ok(pkt) = PathControlPacket::decode_and_verify(&buf[..n], &session_key) else {
                                continue;
                            };
                            if pkt.session_id != session_id {
                                continue;
                            }
                            if !won_c.swap(true, Ordering::AcqRel) {
                                let _ = cancel_tx_c.send(true);
                                info!(
                                    ?session_id,
                                    %src,
                                    local = ?sock.local_addr(),
                                    "Birthday Paradox ephemeral socket HIT! Promoting to session direct transport"
                                );
                                // Promote winning socket first so Triggered Check / PunchPong go out on it!
                                mux_c.attach_session_direct_transport(
                                    session_id,
                                    Arc::clone(&sock),
                                    sess_shut_c.clone(),
                                );
                                mux_c.inject_inbound_udp(&buf[..n], src);
                            }
                            let _ = &pm_c;
                            break;
                        }
                    }
                }
            });

            // Gentle pacing every 32 sockets (4ms) to avoid overwhelming home NAT conntrack insertion rate.
            if (i + 1) % 32 == 0 {
                tokio::time::sleep(Duration::from_millis(4)).await;
            }
        }
        debug!(?session_id, opened, %cone_addr, "Symmetric Birthday round sockets opened");
    });
}
