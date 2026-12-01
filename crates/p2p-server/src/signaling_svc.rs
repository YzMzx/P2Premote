use p2p_proto::crypto::{
    compute_relay_auth_tag, unix_timestamp_secs, CertFingerprint, SessionId, SessionKey,
};
use p2p_proto::relay::RelayRole;
use p2p_proto::signaling::{read_signal_msg, write_signal_msg, RelayGrant, SignalMessage};
use parking_lot::RwLock;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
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
    pub tls_cert_fp: CertFingerprint,
    pub punch_start_delay_ms: u32,
}

struct OnlinePeer {
    cert_fp: CertFingerprint,
    tx: mpsc::Sender<SignalMessage>,
}

struct PendingSession {
    initiator_id: String,
    responder_id: String,
    session_key: SessionKey,
    expires_unix_sec: u64,
}

#[derive(Default)]
struct SignalingState {
    peers: HashMap<String, OnlinePeer>,
    pending: HashMap<SessionId, PendingSession>,
    active_sessions: HashMap<SessionId, (String, String)>,
}

pub async fn run_signaling_server(
    listener: TcpListener,
    tls_acceptor: TlsAcceptor,
    ctx: SignalingContext,
    mut shutdown: watch::Receiver<bool>,
) {
    let state = Arc::new(RwLock::new(SignalingState::default()));

    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            res = listener.accept() => {
                let (stream, peer_addr) = match res {
                    Ok(v) => v,
                    Err(_) => continue,
                };
                let _ = stream.set_nodelay(true);
                let acceptor = tls_acceptor.clone();
                let state = Arc::clone(&state);
                let ctx = ctx.clone();
                tokio::spawn(async move {
                    if let Err(err) = handle_signal_conn(stream, peer_addr.ip(), acceptor, state, ctx).await {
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
    stream: tokio::net::TcpStream,
    observed_ip: IpAddr,
    acceptor: TlsAcceptor,
    state: Arc<RwLock<SignalingState>>,
    ctx: SignalingContext,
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

    while let Ok(msg) = read_signal_msg(&mut reader).await {
        match msg {
            SignalMessage::Register { peer_id, cert_fp } => {
                state.write().peers.insert(
                    peer_id.clone(),
                    OnlinePeer {
                        cert_fp,
                        tx: out_tx.clone(),
                    },
                );
                registered_peer_id = Some(peer_id.clone());
                info!(%peer_id, %observed_ip, "peer registered");
                let _ = out_tx
                    .send(SignalMessage::Registered {
                        peer_id,
                        observed_ip,
                    })
                    .await;
            }
            SignalMessage::Heartbeat => {
                let _ = out_tx.send(SignalMessage::HeartbeatAck).await;
            }
            SignalMessage::ConnectRequest {
                target_peer_id,
                candidates,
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
                    let from_fp = guard.peers.get(from_peer_id).map(|p| p.cert_fp);
                    let target = guard.peers.get(&target_peer_id).map(|p| p.tx.clone());
                    (from_fp, target)
                };

                let (Some(from_cert_fp), Some(target_tx)) = lookup else {
                    let _ = out_tx
                        .send(SignalMessage::Error {
                            code: "peer_offline".into(),
                            message: format!("target peer '{target_peer_id}' is not online"),
                        })
                        .await;
                    continue;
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
                    })
                    .await;
            }
            SignalMessage::SessionAccept {
                session_id,
                candidates,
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
                        (pending.initiator_id.clone(), pending.responder_id.clone()),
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
                            punch_start_delay_ms: ctx.punch_start_delay_ms,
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
            } => {
                let Some(ref my_id) = registered_peer_id else {
                    continue;
                };
                let peer_tx = {
                    let guard = state.read();
                    guard.active_sessions.get(&session_id).and_then(|(a, b)| {
                        let target = if a == my_id { b } else { a };
                        guard.peers.get(target).map(|p| p.tx.clone())
                    })
                };
                if let Some(tx) = peer_tx {
                    let _ = tx
                        .send(SignalMessage::CandidateTrickle {
                            session_id,
                            candidate,
                        })
                        .await;
                }
            }
            _ => {}
        }
    }

    if let Some(peer_id) = registered_peer_id {
        state.write().peers.remove(&peer_id);
        info!(%peer_id, "peer disconnected");
    }
    writer_task.abort();
    Ok(())
}
