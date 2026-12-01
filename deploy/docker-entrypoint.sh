#!/usr/bin/env bash
set -euo pipefail

ARGS=(
  --signal-bind "${P2P_SIGNAL_BIND:-0.0.0.0:7000}"
  --probe-bind "${P2P_PROBE_BIND:-0.0.0.0:7001}"
  --relay-udp-bind "${P2P_RELAY_UDP_BIND:-0.0.0.0:7002}"
  --relay-tcp-bind "${P2P_RELAY_TCP_BIND:-0.0.0.0:7003}"
  --cert-dir "${P2P_CERT_DIR:-/var/lib/p2premote/certs}"
)

if [[ -n "${P2P_PROBE_V6_BIND:-}" ]]; then
  ARGS+=(--probe-v6-bind "${P2P_PROBE_V6_BIND}")
fi

if [[ -n "${P2P_PUBLIC_IP:-}" ]]; then
  ARGS+=(--public-ip "${P2P_PUBLIC_IP}")
fi

exec /usr/local/bin/p2p-server "${ARGS[@]}" "$@"
