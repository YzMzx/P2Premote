#!/usr/bin/env bash
# P2Premote Linux VPS One-Click systemd Deployment Script
# Usage:
#   sudo P2P_REPO="YzMzx/P2Premote" bash deploy/install-server.sh
#   sudo bash deploy/install-server.sh --from-source
#   sudo bash deploy/install-server.sh --status
#   sudo bash deploy/install-server.sh --uninstall

set -euo pipefail

SERVICE_NAME="p2p-server"
SERVICE_USER="p2premote"
BIN_DIR="/usr/local/bin"
CONFIG_DIR="/etc/p2premote"
ENV_FILE="${CONFIG_DIR}/server.env"
DATA_DIR="/var/lib/p2premote"
CERT_DIR="${DATA_DIR}/certs"
UNIT_FILE="/etc/systemd/system/${SERVICE_NAME}.service"
LAUNCHER="${BIN_DIR}/p2p-server-launch"

P2P_REPO="${P2P_REPO:-YzMzx/P2Premote}"
P2P_VERSION="${P2P_VERSION:-latest}"
PUBLIC_IP="${P2P_PUBLIC_IP:-}"
SIGNAL_PORT="${P2P_SIGNAL_PORT:-7000}"
PROBE_PORT="${P2P_PROBE_PORT:-7001}"
RELAY_UDP_PORT="${P2P_RELAY_UDP_PORT:-7002}"
RELAY_TCP_PORT="${P2P_RELAY_TCP_PORT:-7003}"
ENABLE_IPV6_PROBE="${P2P_ENABLE_IPV6_PROBE:-1}"
FROM_SOURCE=0
CONFIGURE_FIREWALL=1
ACTION="install"

log()  { printf '\033[1;32m[p2premote]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[p2premote]\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31m[p2premote] ERROR:\033[0m %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<EOF
P2Premote Linux VPS One-Click Installer

Options:
  --from-source              Build p2p-server & p2p-cli from local source repository
  --repo <owner/repo>        GitHub repository for release downloads (or env P2P_REPO)
  --version <tag|latest>     Release version tag to install (default: latest)
  --public-ip <ipv4>         Public IPv4 advertised in relay grants (auto-detected if omitted)
  --signal-port <port>       TLS 1.3 signaling TCP port (default: 7000)
  --probe-port <port>        Address probe UDP port (default: 7001)
  --relay-udp-port <port>    UDP relay port (default: 7002)
  --relay-tcp-port <port>    TCP/TLS 1.3 relay port (default: 7003)
  --enable-ipv6-probe        Enable IPv6 UDP probe listener on [::]:<probe-port> (default: enabled)
  --disable-ipv6-probe       Disable IPv6 UDP probe listener
  --no-firewall              Skip automatic ufw/firewalld port configuration
  --status                   Show running service status and TLS 1.3 fingerprint
  --uninstall                Stop and remove p2p-server systemd service & binaries
  -h, --help                 Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --from-source)       FROM_SOURCE=1; shift ;;
    --repo)              P2P_REPO="${2:-}"; shift 2 ;;
    --version)           P2P_VERSION="${2:-latest}"; shift 2 ;;
    --public-ip)         PUBLIC_IP="${2:-}"; shift 2 ;;
    --signal-port)       SIGNAL_PORT="${2:-7000}"; shift 2 ;;
    --probe-port)        PROBE_PORT="${2:-7001}"; shift 2 ;;
    --relay-udp-port)    RELAY_UDP_PORT="${2:-7002}"; shift 2 ;;
    --relay-tcp-port)    RELAY_TCP_PORT="${2:-7003}"; shift 2 ;;
    --enable-ipv6-probe) ENABLE_IPV6_PROBE=1; shift ;;
    --disable-ipv6-probe) ENABLE_IPV6_PROBE=0; shift ;;
    --no-firewall)       CONFIGURE_FIREWALL=0; shift ;;
    --status)            ACTION="status"; shift ;;
    --uninstall)         ACTION="uninstall"; shift ;;
    -h|--help)           usage; exit 0 ;;
    *)                   die "Unknown option: $1 (use --help)" ;;
  esac
done

require_root() {
  if [[ "${EUID}" -ne 0 ]]; then
    die "Please run as root (e.g. sudo bash $0 ...)"
  fi
}

detect_arch() {
  local raw
  raw="$(uname -m)"
  case "${raw}" in
    x86_64|amd64)   echo "x86_64" ;;
    aarch64|arm64)  echo "aarch64" ;;
    *)              die "Unsupported Linux architecture: ${raw}" ;;
  esac
}

generate_secret_hex() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex 32
  else
    od -An -tx1 -N32 /dev/urandom | tr -d ' \n'
  fi
}

detect_public_ip() {
  if [[ -n "${PUBLIC_IP}" ]]; then
    echo "${PUBLIC_IP}"
    return
  fi
  local ip=""
  for url in "https://api.ipify.org" "https://ifconfig.me/ip" "https://ipv4.icanhazip.com"; do
    if command -v curl >/dev/null 2>&1; then
      ip="$(curl -4fsS --max-time 4 "${url}" 2>/dev/null | tr -d '[:space:]' || true)"
    elif command -v wget >/dev/null 2>&1; then
      ip="$(wget -qO- --timeout=4 "${url}" 2>/dev/null | tr -d '[:space:]' || true)"
    fi
    if [[ "${ip}" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
      echo "${ip}"
      return
    fi
  done
  echo ""
}

show_status() {
  systemctl status "${SERVICE_NAME}" --no-pager || true
  echo ""
  local fp
  fp="$(journalctl -u "${SERVICE_NAME}" -n 50 --no-pager 2>/dev/null | grep -oE 'tls-fp[[:space:]]*:[[:space:]]*[0-9a-fA-F:]+' | tail -n 1 || true)"
  if [[ -n "${fp}" ]]; then
    log "Active TLS 1.3 Server Fingerprint -> ${fp}"
  fi
}

do_uninstall() {
  require_root
  log "Stopping and removing ${SERVICE_NAME}..."
  systemctl disable --now "${SERVICE_NAME}" 2>/dev/null || true
  rm -f "${UNIT_FILE}" "${LAUNCHER}" "${BIN_DIR}/p2p-server" "${BIN_DIR}/p2p-cli"
  systemctl daemon-reload
  log "Removed service and binaries. Persistent config (${CONFIG_DIR}) and certs (${DATA_DIR}) were preserved."
  log "To wipe keys/config as well: rm -rf ${CONFIG_DIR} ${DATA_DIR}"
}

install_from_source() {
  local script_dir repo_root
  script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  repo_root="$(cd "${script_dir}/.." && pwd)"
  if [[ ! -f "${repo_root}/Cargo.toml" ]]; then
    die "Cargo.toml not found at ${repo_root}; run --from-source from the P2Premote repository."
  fi

  local cargo_bin
  cargo_bin="$(command -v cargo || true)"
  if [[ -z "${cargo_bin}" && -n "${SUDO_USER:-}" ]]; then
    local sudo_home
    sudo_home="$(getent passwd "${SUDO_USER}" | cut -d: -f6)"
    if [[ -x "${sudo_home}/.cargo/bin/cargo" ]]; then
      export PATH="${sudo_home}/.cargo/bin:${PATH}"
      cargo_bin="${sudo_home}/.cargo/bin/cargo"
    fi
  fi
  [[ -n "${cargo_bin}" ]] || die "Rust/Cargo not found. Install rustup (https://rustup.rs) or omit --from-source to download a prebuilt release."

  log "Building p2p-server and p2p-cli from source in ${repo_root}..."
  (cd "${repo_root}" && "${cargo_bin}" build --release -p p2p-server -p p2p-cli)
  install -m 0755 "${repo_root}/target/release/p2p-server" "${BIN_DIR}/p2p-server"
  install -m 0755 "${repo_root}/target/release/p2p-cli" "${BIN_DIR}/p2p-cli"
}

install_from_release() {
  [[ -n "${P2P_REPO}" ]] || die "GitHub repo not specified. Pass --repo owner/P2Premote (or set P2P_REPO), or use --from-source."
  command -v curl >/dev/null 2>&1 || die "curl is required to download release packages."
  command -v tar >/dev/null 2>&1 || die "tar is required to extract release packages."

  local arch tag asset_name base_url tmp_dir
  arch="$(detect_arch)"
  if [[ "${P2P_VERSION}" == "latest" ]]; then
    log "Resolving latest release tag from github.com/${P2P_REPO}..."
    tag="$(curl -fsSL "https://api.github.com/repos/${P2P_REPO}/releases/latest" 2>/dev/null | grep -m1 '"tag_name"' | sed -E 's/.*"tag_name"[[:space:]]*:[[:space:]]*"([^"]+)".*/\1/' || true)"
    if [[ -z "${tag}" ]]; then
      warn "No stable release found; falling back to latest pre-release..."
      tag="$(curl -fsSL "https://api.github.com/repos/${P2P_REPO}/releases?per_page=1" | grep -m1 '"tag_name"' | sed -E 's/.*"tag_name"[[:space:]]*:[[:space:]]*"([^"]+)".*/\1/' || true)"
    fi
    [[ -n "${tag}" ]] || die "Failed to resolve latest release tag from ${P2P_REPO}."
  else
    tag="${P2P_VERSION}"
  fi

  asset_name="p2premote-${tag}-linux-${arch}.tar.gz"
  base_url="https://github.com/${P2P_REPO}/releases/download/${tag}"
  tmp_dir="$(mktemp -d)"
  trap 'rm -rf "${tmp_dir}"' RETURN

  log "Downloading ${asset_name}..."
  curl -fL --progress-bar "${base_url}/${asset_name}" -o "${tmp_dir}/${asset_name}"

  log "Verifying SHA-256 checksum..."
  if curl -fsSL "${base_url}/SHA256SUMS.txt" -o "${tmp_dir}/SHA256SUMS.txt"; then
    local expected actual
    expected="$(grep " ${asset_name}$" "${tmp_dir}/SHA256SUMS.txt" | awk '{print $1}' || true)"
    [[ -n "${expected}" ]] || die "Checksum entry for ${asset_name} not found in SHA256SUMS.txt"
    actual="$(sha256sum "${tmp_dir}/${asset_name}" | awk '{print $1}')"
    if [[ "${expected}" != "${actual}" ]]; then
      die "SHA-256 mismatch for ${asset_name}! expected=${expected}, actual=${actual}"
    fi
    log "SHA-256 verified: ${actual}"
  else
    warn "SHA256SUMS.txt unavailable for ${tag}; skipping checksum verification."
  fi

  tar -xzf "${tmp_dir}/${asset_name}" -C "${tmp_dir}"
  local extracted="${tmp_dir}/p2premote-${tag}-linux-${arch}"
  install -m 0755 "${extracted}/p2p-server" "${BIN_DIR}/p2p-server"
  install -m 0755 "${extracted}/p2p-cli" "${BIN_DIR}/p2p-cli"
}

configure_firewall() {
  if [[ "${CONFIGURE_FIREWALL}" -ne 1 ]]; then
    return
  fi
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi "Status: active"; then
    log "Configuring ufw firewall rules..."
    ufw allow "${SIGNAL_PORT}/tcp" comment "P2Premote Signaling TLS 1.3" >/dev/null
    ufw allow "${PROBE_PORT}/udp" comment "P2Premote Address Probe" >/dev/null
    ufw allow "${RELAY_UDP_PORT}/udp" comment "P2Premote UDP Relay" >/dev/null
    ufw allow "${RELAY_TCP_PORT}/tcp" comment "P2Premote TCP/TLS Relay" >/dev/null
  elif command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active --quiet firewalld; then
    log "Configuring firewalld rules..."
    firewall-cmd --permanent --add-port="${SIGNAL_PORT}/tcp" >/dev/null
    firewall-cmd --permanent --add-port="${PROBE_PORT}/udp" >/dev/null
    firewall-cmd --permanent --add-port="${RELAY_UDP_PORT}/udp" >/dev/null
    firewall-cmd --permanent --add-port="${RELAY_TCP_PORT}/tcp" >/dev/null
    firewall-cmd --reload >/dev/null
  else
    warn "No active ufw/firewalld detected. Make sure your cloud security group allows:"
    warn "  TCP ${SIGNAL_PORT}, TCP ${RELAY_TCP_PORT}, UDP ${PROBE_PORT}, UDP ${RELAY_UDP_PORT}"
  fi
}

setup_systemd_and_env() {
  if ! id -u "${SERVICE_USER}" >/dev/null 2>&1; then
    useradd --system --no-create-home --shell /usr/sbin/nologin "${SERVICE_USER}"
  fi

  install -d -m 0750 -o root -g "${SERVICE_USER}" "${CONFIG_DIR}"
  install -d -m 0700 -o "${SERVICE_USER}" -g "${SERVICE_USER}" "${DATA_DIR}" "${CERT_DIR}"

  local relay_secret=""
  if [[ -f "${ENV_FILE}" ]]; then
    relay_secret="$(grep -E '^P2P_RELAY_SECRET=' "${ENV_FILE}" | head -n1 | cut -d= -f2- || true)"
  fi
  if [[ -z "${relay_secret}" ]]; then
    relay_secret="$(generate_secret_hex)"
    log "Generated new 256-bit relay HMAC secret."
  else
    log "Preserved existing P2P_RELAY_SECRET from ${ENV_FILE}."
  fi

  local resolved_ip probe_v6_bind=""
  resolved_ip="$(detect_public_ip)"
  if [[ "${ENABLE_IPV6_PROBE}" -eq 1 ]]; then
    probe_v6_bind="[::]:${PROBE_PORT}"
  fi

  cat > "${ENV_FILE}" <<EOF
RUST_LOG=info
P2P_PUBLIC_IP=${resolved_ip}
P2P_RELAY_SECRET=${relay_secret}
P2P_SIGNAL_BIND=0.0.0.0:${SIGNAL_PORT}
P2P_PROBE_BIND=0.0.0.0:${PROBE_PORT}
P2P_PROBE_V6_BIND=${probe_v6_bind}
P2P_RELAY_UDP_BIND=0.0.0.0:${RELAY_UDP_PORT}
P2P_RELAY_TCP_BIND=0.0.0.0:${RELAY_TCP_PORT}
P2P_CERT_DIR=${CERT_DIR}
EOF
  chown root:"${SERVICE_USER}" "${ENV_FILE}"
  chmod 0640 "${ENV_FILE}"

  cat > "${LAUNCHER}" <<'EOF'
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
exec /usr/local/bin/p2p-server "${ARGS[@]}"
EOF
  chmod 0755 "${LAUNCHER}"

  cat > "${UNIT_FILE}" <<EOF
[Unit]
Description=P2Premote TLS 1.3 Signaling, Address-Probe & Relay Server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${SERVICE_USER}
Group=${SERVICE_USER}
EnvironmentFile=${ENV_FILE}
ExecStart=${LAUNCHER}
Restart=always
RestartSec=3
LimitNOFILE=65535
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=${DATA_DIR}
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
EOF

  systemctl daemon-reload
  systemctl enable "${SERVICE_NAME}"
  systemctl restart "${SERVICE_NAME}"
  sleep 1

  if ! systemctl is-active --quiet "${SERVICE_NAME}"; then
    journalctl -u "${SERVICE_NAME}" -n 30 --no-pager >&2 || true
    die "${SERVICE_NAME} failed to start."
  fi

  local tls_fp display_ip
  tls_fp="$(journalctl -u "${SERVICE_NAME}" -n 30 --no-pager 2>/dev/null | grep -oE 'tls-fp[[:space:]]*:[[:space:]]*[0-9a-fA-F:]+' | tail -n 1 | sed -E 's/^tls-fp[[:space:]]*:[[:space:]]*//' || true)"
  display_ip="${resolved_ip:-<YOUR_SERVER_IP>}"

  echo ""
  log "P2Premote server deployed and running!"
  echo "  Config file : ${ENV_FILE}"
  echo "  TLS 1.3 Cert: ${CERT_DIR}/server.cert.der"
  echo "  Signal TCP  : ${display_ip}:${SIGNAL_PORT}"
  echo "  Probe UDP   : ${display_ip}:${PROBE_PORT}"
  echo "  Relay UDP   : ${display_ip}:${RELAY_UDP_PORT}"
  echo "  Relay TCP   : ${display_ip}:${RELAY_TCP_PORT}"
  if [[ -n "${tls_fp}" ]]; then
    echo "  TLS 1.3 FP  : ${tls_fp}"
  fi
  echo ""
  echo "Quick test commands:"
  echo "  # Host:"
  echo "  p2p-cli host --peer-id host-1 --signal ${display_ip}:${SIGNAL_PORT} --probe-v4 ${display_ip}:${PROBE_PORT}${tls_fp:+ --server-fp ${tls_fp}} --secret my-pass"
  echo "  # Client:"
  echo "  p2p-cli connect --peer-id client-1 --target host-1 --signal ${display_ip}:${SIGNAL_PORT} --probe-v4 ${display_ip}:${PROBE_PORT}${tls_fp:+ --server-fp ${tls_fp}} --secret my-pass"
}

case "${ACTION}" in
  status)
    show_status
    ;;
  uninstall)
    do_uninstall
    ;;
  install)
    require_root
    if [[ "${FROM_SOURCE}" -eq 1 ]]; then
      install_from_source
    else
      install_from_release
    fi
    configure_firewall
    setup_systemd_and_env
    ;;
esac
