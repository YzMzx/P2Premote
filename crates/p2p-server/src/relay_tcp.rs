use crate::ServerStats;
use p2p_proto::crypto::{unix_timestamp_secs, verify_relay_auth_tag, SessionId};
use p2p_proto::relay::{
    append_tcp_relay_frame, read_tcp_relay_frame, write_tcp_relay_frame, RelayHeader, RelayKind,
    RelayRole,
};
use tokio::io::AsyncWriteExt;
use parking_lot::RwLock;
use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};
use tokio_rustls::TlsAcceptor;
use tracing::{debug, trace};

type RelayTable = Arc<RwLock<HashMap<(SessionId, RelayRole), mpsc::Sender<Vec<u8>>>>>;

pub async fn run_tcp_relay(
    listener: TcpListener,
    tls_acceptor: TlsAcceptor,
    relay_secret: [u8; 32],
    stats: Arc<ServerStats>,
    mut shutdown: watch::Receiver<bool>,
) {
    let table: RelayTable = Arc::new(RwLock::new(HashMap::new()));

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
                let table = Arc::clone(&table);
                let stats = Arc::clone(&stats);
                tokio::spawn(async move {
                    if let Err(err) = handle_tcp_relay_conn(stream, acceptor, relay_secret, table, stats).await {
                        debug!(%peer_addr, %err, "TCP/TLS relay connection closed");
                    }
                });
            }
        }
    }
}

async fn handle_tcp_relay_conn(
    stream: tokio::net::TcpStream,
    acceptor: TlsAcceptor,
    relay_secret: [u8; 32],
    table: RelayTable,
    stats: Arc<ServerStats>,
) -> anyhow::Result<()> {
    let tls_stream = acceptor.accept(stream).await?;
    let (mut reader, mut writer) = tokio::io::split(tls_stream);

    // First frame must be a valid RelayHeader with Bind.
    let first_frame = read_tcp_relay_frame(&mut reader).await?;
    let hdr = RelayHeader::decode(&first_frame)?;
    if hdr.kind != RelayKind::Bind {
        anyhow::bail!("expected RelayBind as first TCP relay frame");
    }
    if hdr.expires_unix_sec < unix_timestamp_secs() {
        anyhow::bail!("expired relay grant");
    }
    if !verify_relay_auth_tag(
        &relay_secret,
        &hdr.session_id,
        hdr.role,
        hdr.expires_unix_sec,
        &hdr.auth_tag,
    ) {
        anyhow::bail!("invalid relay auth tag");
    }

    let ack = RelayHeader {
        kind: RelayKind::BindAck,
        flags: 0,
        session_id: hdr.session_id,
        role: hdr.role,
        auth_tag: hdr.auth_tag,
        expires_unix_sec: hdr.expires_unix_sec,
    };
    write_tcp_relay_frame(&mut writer, &ack.encode()).await?;
    stats.tcp_relay_binds.fetch_add(1, Ordering::Relaxed);
    trace!(session = ?hdr.session_id, role = ?hdr.role, "TCP/TLS relay bound");

    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(256);
    let my_key = (hdr.session_id, hdr.role);
    let peer_key = (hdr.session_id, hdr.role.peer_role());
    table.write().insert(my_key, tx);

    let writer_task = tokio::spawn(async move {
        // Coalesce queued frames up to one full TLS 1.3 record (~16 KiB) per write + flush.
        const MAX_TLS_BATCH_BYTES: usize = 16 * 1024;
        let mut batch = Vec::with_capacity(MAX_TLS_BATCH_BYTES);
        while let Some(first) = rx.recv().await {
            batch.clear();
            if append_tcp_relay_frame(&mut batch, &first).is_err() {
                continue;
            }
            while batch.len() < MAX_TLS_BATCH_BYTES {
                match rx.try_recv() {
                    Ok(next) => {
                        let _ = append_tcp_relay_frame(&mut batch, &next);
                    }
                    Err(_) => break,
                }
            }
            if writer.write_all(&batch).await.is_err() || writer.flush().await.is_err() {
                break;
            }
        }
    });

    while let Ok(frame) = read_tcp_relay_frame(&mut reader).await {
        if hdr.expires_unix_sec < unix_timestamp_secs() {
            break;
        }
        let peer_tx = table.read().get(&peer_key).cloned();
        if let Some(peer_tx) = peer_tx {
            // Bounded non-blocking enqueue (tail-drop on congestion).
            if peer_tx.try_send(frame.clone()).is_ok() {
                stats.tcp_relay_packets_forwarded.fetch_add(1, Ordering::Relaxed);
                stats
                    .tcp_relay_bytes_forwarded
                    .fetch_add(frame.len() as u64, Ordering::Relaxed);
            }
        }
    }

    table.write().remove(&my_key);
    writer_task.abort();
    Ok(())
}
