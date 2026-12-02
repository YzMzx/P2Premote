use p2p_proto::crypto::{
    compute_relay_auth_tag, unix_timestamp_secs, CertFingerprint, SessionId, SessionKey,
};
use p2p_proto::relay::RelayRole;
use p2p_proto::signaling::{read_signal_msg, write_signal_msg, RelayGrant, SignalMessage};
use parking_lot::RwLock;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};
use tokio_rustls::TlsAcceptor;
use tracing::{debug, info};

#[derive(Clone)]
pub struct SignalingContext {
    pub relay_secret: [u8; 32],
    pub relay_token_ttl_secs: u64,
    pub advertised_udp: Option<SocketAddr>,
    pub advertised_tcp: Option<SocketAddr>,
    pub advertised_probe_v4_addrs: Vec<SocketAddr>,
    pub advertised_probe_v6_addrs: Vec<SocketAddr>,
    pub tls_cert_fp: CertFingerprint,
    pub punch_start_delay_ms: u32,
}

struct OnlinePeer {
    conn_id: u64,
    cert_fp: CertFingerprint,
    tx: mpsc::Sender<SignalMessage>,
    rtt_ms: Option<u32>,
}

struct PendingSession {
    initiator_id: String,
    responder_id: String,
    session_key: SessionKey,
    expires_unix_sec: u64,
    created_at: Instant,
}

struct ActiveSessionEntry {
    initiator_id: String,
    responder_id: String,
    expires_unix_sec: u64,
}

#[derive(Default)]
struct SignalingState {
    peers: HashMap<String, OnlinePeer>,
    pending: HashMap<SessionId, PendingSession>,
    active_sessions: HashMap<SessionId, ActiveSessionEntry>,
}

pub async fn run_signaling_server(
    listener: TcpListener,
    tls_acceptor: TlsAcceptor,
    ctx: SignalingContext,
    mut shutdown: watch::Receiver<bool>,
) {
    let state = Arc::new(RwLock::new(SignalingState::default()));
    let next_conn_id = AtomicU64::new(1);
    let mut gc_interval = tokio::time::interval(Duration::from_secs(60));
    gc_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            _ = gc_interval.tick() => {
                let now_unix = unix_timestamp_secs();
                let mut guard = state.write();
                guard.pending.retain(|_, p| p.created_at.elapsed() < Duration::from_secs(60));
                guard.active_sessions.retain(|_, s| s.expires_unix_sec >= now_unix);
            }
            res = listener.accept() => {
                let (stream, peer_addr) = match res {
                    Ok(v) => v,
                    Err(_) => continue,
                };
                let _ = stream.set_nodelay(true);
                let conn_id = next_conn_id.fetch_add(1, Ordering::Relaxed);
                let acceptor = tls_acceptor.clone();
                let state = Arc::clone(&state);
                let ctx = ctx.clone();
                let conn_shut = shutdown.clone();
                tokio::spawn(async move {
                    if let Err(err) = handle_signal_conn(conn_id, stream, peer_addr.ip(), acceptor, state, ctx, conn_shut).await {
                        debug!(%peer_addr, %err, "signaling connection ended");
                    }
                });
            }
        }
    }
}

fn make_relay_grant(
    ctx: &SignalingContext,
    session_id: &SessionId,
    role: RelayRole,
    expires_unix_sec: u64,
) -> RelayGrant {
    let tag = compute_relay_auth_tag(&ctx.relay_secret, session_id, role, expires_unix_sec);
    RelayGrant {
        relay_udp_addr: ctx.advertised_udp,
        relay_tcp_addr: ctx.advertised_tcp,
        relay_tls_cert_fp: Some(ctx.tls_cert_fp),
        expires_unix_sec,
        role,
        auth_tag_hex: hex::encode(tag),
    }
}

async fn handle_signal_conn(
    conn_id: u64,
    stream: tokio::net::TcpStream,
    observed_ip: IpAddr,
    acceptor: TlsAcceptor,
    state: Arc<RwLock<SignalingState>>,
    ctx: SignalingContext,
    mut shutdown: watch::Receiver<bool>,
) -> anyhow::Result<()> {
    let tls_stream = acceptor.accept(stream).await?;
    let (mut reader, mut writer) = tokio::io::split(tls_stream);

    let (out_tx, mut out_rx) = mpsc::channel::<SignalMessage>(64);
    let writer_task = tokio::spawn(async move {
        while let Some(msg) = out_rx.recv().await {
            if write_signal_msg(&mut writer, &msg).await.is_err() {
                break;
            }
        }
    });

    let mut registered_peer_id: Option<String> = None;
    let mut registered_sent_at: Option<Instant> = None;

    loop {
        let msg = tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() { break; }
                continue;
            }
            res = read_signal_msg(&mut reader) => {
                match res {
                    Ok(m) => m,
                    Err(_) => break,
                }
            }
        };
        match msg {
            SignalMessage::Register { peer_id, cert_fp } => {
                state.write().peers.insert(
                    peer_id.clone(),
                    OnlinePeer {
                        conn_id,
                        cert_fp,
                        tx: out_tx.clone(),
                        rtt_ms: None,
                    },
                );
                registered_peer_id = Some(peer_id.clone());
                registered_sent_at = Some(Instant::now());
                info!(%peer_id, %observed_ip, "peer registered");
                let _ = out_tx
                    .send(SignalMessage::Registered {
                        peer_id,
                        observed_ip,
                        probe_v4_addrs: ctx.advertised_probe_v4_addrs.clone(),
                        probe_v6_addrs: ctx.advertised_probe_v6_addrs.clone(),
                    })
                    .await;
            }
            SignalMessage::Heartbeat => {
                // The client sends an immediate Heartbeat right after Registered so we learn its
                // exact signaling RTT with zero extra latency during ConnectRequest.
                if let (Some(sent_at), Some(ref pid)) = (registered_sent_at.take(), &registered_peer_id) {
                    let measured_rtt = sent_at.elapsed().as_millis().min(2000) as u32;
                    if let Some(peer) = state.write().peers.get_mut(pid) {
                        peer.rtt_ms = Some(measured_rtt);
                    }
                    debug!(peer_id = %pid, rtt_ms = measured_rtt, "measured signaling RTT");
                }
                let _ = out_tx.send(SignalMessage::HeartbeatAck).await;
            }
            SignalMessage::ConnectRequest {
                target_peer_id,
                candidates,
                nat_hint,
            } => {
                let Some(ref from_peer_id) = registered_peer_id else {
                    let _ = out_tx
                        .send(SignalMessage::Error {
                            code: "not_registered".into(),
                            message: "register before sending connect_request".into(),
                        })
                        .await;
                    continue;
                };

                let lookup = {
                    let guard = state.read();
                    let from_info = guard.peers.get(from_peer_id).map(|p| (p.cert_fp, p.rtt_ms));
                    let target_info = guard
                        .peers
                        .get(&target_peer_id)
                        .map(|p| (p.tx.clone(), p.rtt_ms));
                    (from_info, target_info)
                };

                let (Some((from_cert_fp, init_rtt)), Some((target_tx, resp_rtt))) = lookup else {
                    let _ = out_tx
                        .send(SignalMessage::Error {
                            code: "peer_offline".into(),
                            message: format!("target peer '{target_peer_id}' is not online"),
                        })
                        .await;
                    continue;
                };

                // Compensate Responder (the earlier starter) by half of the combined signaling RTT
                // so Initiator (starting at 0ms on SessionReady) and Responder fire simultaneously.
                let responder_punch_delay_ms = match (init_rtt, resp_rtt) {
                    (Some(a), Some(b)) => ((a + b) / 2).min(400),
                    (Some(r), None) | (None, Some(r)) => r.min(400),
                    (None, None) => ctx.punch_start_delay_ms,
                };

                let session_id = SessionId::random();
                let session_key = SessionKey::random();
                let expires = unix_timestamp_secs() + ctx.relay_token_ttl_secs;

                state.write().pending.insert(
                    session_id,
                    PendingSession {
                        initiator_id: from_peer_id.clone(),
                        responder_id: target_peer_id.clone(),
                        session_key,
                        expires_unix_sec: expires,
                        created_at: Instant::now(),
                    },
                );

                let responder_grant =
                    make_relay_grant(&ctx, &session_id, RelayRole::Responder, expires);
                let _ = target_tx
                    .send(SignalMessage::IncomingSession {
                        session_id,
                        from_peer_id: from_peer_id.clone(),
                        peer_cert_fp: from_cert_fp,
                        session_key_hex: session_key.to_hex(),
                        peer_candidates: candidates,
                        relay_grant: responder_grant,
                        peer_nat_hint: nat_hint,
                        responder_punch_delay_ms,
                    })
                    .await;
            }
            SignalMessage::SessionAccept {
                session_id,
                candidates,
                nat_hint,
            } => {
                let Some(ref my_id) = registered_peer_id else {
                    continue;
                };
                let ready_payload = {
                    let mut guard = state.write();
                    let Some(pending) = guard.pending.remove(&session_id) else {
                        continue;
                    };
                    if &pending.responder_id != my_id {
                        continue;
                    }
                    let responder_fp = match guard.peers.get(my_id) {
                        Some(p) => p.cert_fp,
                        None => continue,
                    };
                    let init_tx = match guard.peers.get(&pending.initiator_id) {
                        Some(p) => p.tx.clone(),
                        None => continue,
                    };
                    guard.active_sessions.insert(
                        session_id,
                        ActiveSessionEntry {
                            initiator_id: pending.initiator_id.clone(),
                            responder_id: pending.responder_id.clone(),
                            expires_unix_sec: pending.expires_unix_sec,
                        },
                    );
                    let init_grant = make_relay_grant(
                        &ctx,
                        &session_id,
                        RelayRole::Initiator,
                        pending.expires_unix_sec,
                    );
                    (
                        init_tx,
                        SignalMessage::SessionReady {
                            session_id,
                            peer_id: pending.responder_id,
                            peer_cert_fp: responder_fp,
                            session_key_hex: pending.session_key.to_hex(),
                            peer_candidates: candidates,
                            relay_grant: init_grant,
                            // Initiator is the later peer: start immediately (0ms) so it aligns with Responder!
                            punch_start_delay_ms: 0,
                            peer_nat_hint: nat_hint,
                        },
                    )
                };
                let _ = ready_payload.0.send(ready_payload.1).await;
            }
            SignalMessage::SessionReject { session_id, reason } => {
                let init_tx = {
                    let mut guard = state.write();
                    guard
                        .pending
                        .remove(&session_id)
                        .and_then(|p| guard.peers.get(&p.initiator_id).map(|peer| peer.tx.clone()))
                };
                if let Some(tx) = init_tx {
                    let _ = tx
                        .send(SignalMessage::Error {
                            code: "session_rejected".into(),
                            message: reason,
                        })
                        .await;
                }
            }
            SignalMessage::CandidateTrickle {
                session_id,
                candidate,
                nat_hint,
            } => {
                let Some(ref my_id) = registered_peer_id else {
                    continue;
                };
                let peer_tx = {
                    let guard = state.read();
                    guard.active_sessions.get(&session_id).and_then(|entry| {
                        let target = if &entry.initiator_id == my_id {
                            &entry.responder_id
                        } else if &entry.responder_id == my_id {
                            &entry.initiator_id
                        } else {
                            return None;
                        };
                        guard.peers.get(target).map(|p| p.tx.clone())
                    })
                };
                if let Some(tx) = peer_tx {
                    let _ = tx
                        .send(SignalMessage::CandidateTrickle {
                            session_id,
                            candidate,
                            nat_hint,
                        })
                        .await;
                }
            }
            SignalMessage::PunchSync {
                session_id,
                round,
                mode,
                delay_ms,
            } => {
                let Some(ref my_id) = registered_peer_id else {
                    continue;
                };
                let peer_tx = {
                    let guard = state.read();
                    guard.active_sessions.get(&session_id).and_then(|entry| {
                        let target = if &entry.initiator_id == my_id {
                            &entry.responder_id
                        } else if &entry.responder_id == my_id {
                            &entry.initiator_id
                        } else {
                            return None;
                        };
                        guard.peers.get(target).map(|p| p.tx.clone())
                    })
                };
                if let Some(tx) = peer_tx {
                    let _ = tx
                        .send(SignalMessage::PunchSync {
                            session_id,
                            round,
                            mode,
                            delay_ms: delay_ms.min(1000),
                        })
                        .await;
                }
            }
            _ => {}
        }
    }

    if let Some(peer_id) = registered_peer_id {
        let failed_initiators: Vec<mpsc::Sender<SignalMessage>> = {
            let mut guard = state.write();
            // Only remove if this connection is still the registered live peer (never evict a newer reconnect!).
            let removed = if guard.peers.get(&peer_id).is_some_and(|p| p.conn_id == conn_id) {
                guard.peers.remove(&peer_id);
                true
            } else {
                false
            };
            if removed {
                let mut waiting_ids = Vec::new();
                guard.pending.retain(|_, p| {
                    if p.responder_id == peer_id {
                        waiting_ids.push(p.initiator_id.clone());
                        false
                    } else {
                        p.initiator_id != peer_id
                    }
                });
                waiting_ids
                    .into_iter()
                    .filter_map(|id| guard.peers.get(&id).map(|p| p.tx.clone()))
                    .collect()
            } else {
                Vec::new()
            }
        };
        for tx in failed_initiators {
            let _ = tx
                .send(SignalMessage::Error {
                    code: "peer_offline".into(),
                    message: format!("target peer '{peer_id}' disconnected before accepting"),
                })
                .await;
        }
        info!(%peer_id, conn_id, "peer disconnected");
    }
    writer_task.abort();
    Ok(())
}
