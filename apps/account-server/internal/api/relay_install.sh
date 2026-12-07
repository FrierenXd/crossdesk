#!/usr/bin/env bash
set -euo pipefail

# ufreedesk / CrossDesk distributed Coturn relay node one-click installer.
# Supports Ubuntu, Debian, CentOS, Rocky, Alma, Fedora, and Alpine Linux.

EXTERNAL_IP="${EXTERNAL_IP:-}"
COTURN_PORT="${COTURN_PORT:-3478}"
MIN_PORT="${MIN_PORT:-50000}"
MAX_PORT="${MAX_PORT:-60000}"
COTURN_AUTH_SECRET="${COTURN_AUTH_SECRET:-}"
COTURN_REALM="${COTURN_REALM:-crossdesk.relay}"
COTURN_MAX_BPS="${COTURN_MAX_BPS:-0}"
COTURN_TOTAL_QUOTA="${COTURN_TOTAL_QUOTA:-0}"
COTURN_USER_QUOTA="${COTURN_USER_QUOTA:-0}"
INSTALL_DIR="${INSTALL_DIR:-/opt/crossdesk-relay}"
COTURN_IMAGE="${COTURN_IMAGE:-coturn/coturn:4.6.3-alpine}"
SKIP_FIREWALL="${SKIP_FIREWALL:-0}"

usage() {
  cat <<'EOF'
Usage: install-relay-node.sh [options]
  --external-ip IP[/PRIV_IP]  Node public IP (auto-detected if omitted)
  --port PORT                 STUN/TURN port (default: 3478)
  --min-port PORT             Media UDP min port (default: 50000)
  --max-port PORT             Media UDP max port (default: 60000)
  --secret SECRET             Coturn static-auth-secret (auto-generated if omitted)
  --realm REALM               Coturn realm (default: crossdesk.relay)
  --max-bps BPS               Bandwidth cap in bytes/sec (default: 0 = unlimited)
  --dir PATH                  Install directory (default: /opt/crossdesk-relay)
  --image IMAGE               Docker image (default: coturn/coturn:4.6.3-alpine)
  --skip-firewall             Do not modify ufw/firewalld rules
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --external-ip) EXTERNAL_IP="$2"; shift 2 ;;
    --port) COTURN_PORT="$2"; shift 2 ;;
    --min-port) MIN_PORT="$2"; shift 2 ;;
    --max-port) MAX_PORT="$2"; shift 2 ;;
    --secret) COTURN_AUTH_SECRET="$2"; shift 2 ;;
    --realm) COTURN_REALM="$2"; shift 2 ;;
    --max-bps) COTURN_MAX_BPS="$2"; shift 2 ;;
    --dir) INSTALL_DIR="$2"; shift 2 ;;
    --image) COTURN_IMAGE="$2"; shift 2 ;;
    --skip-firewall) SKIP_FIREWALL=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage; exit 1 ;;
  esac
done

if [[ "$(id -u)" -ne 0 ]]; then
  echo "ERROR: Please run as root (or via sudo)." >&2
  exit 1
fi

detect_public_ip() {
  local ip=""
  for url in "https://api.ipify.org" "https://ifconfig.me/ip" "https://ip.sb" "https://icanhazip.com"; do
    ip="$(curl -4fsS --connect-timeout 3 --max-time 5 "${url}" 2>/dev/null | tr -d '[:space:]' || true)"
    if [[ "${ip}" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
      echo "${ip}"
      return 0
    fi
  done
  hostname -I 2>/dev/null | awk '{print $1}'
}

if [[ -z "${EXTERNAL_IP}" ]]; then
  EXTERNAL_IP="$(detect_public_ip || true)"
  if [[ -z "${EXTERNAL_IP}" ]]; then
    echo "ERROR: Could not auto-detect public IP. Pass --external-ip <PUBLIC_IP>." >&2
    exit 1
  fi
  echo "[relay] Auto-detected EXTERNAL_IP=${EXTERNAL_IP}"
fi

GENERATED_SECRET=0
if [[ -z "${COTURN_AUTH_SECRET}" ]]; then
  if command -v openssl >/dev/null 2>&1; then
    COTURN_AUTH_SECRET="$(openssl rand -hex 32)"
  else
    COTURN_AUTH_SECRET="$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n')"
  fi
  GENERATED_SECRET=1
fi

echo "[1/5] Checking Docker & Compose..."
if ! command -v docker >/dev/null 2>&1; then
  echo "[1/5] Docker not found, installing Docker..."
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL https://get.docker.com | sh || curl -fsSL https://get.docker.com | sh -s -- --mirror Aliyun
  elif command -v wget >/dev/null 2>&1; then
    wget -qO- https://get.docker.com | sh || wget -qO- https://get.docker.com | sh -s -- --mirror Aliyun
  else
    echo "ERROR: Neither curl nor wget is available to install Docker." >&2
    exit 1
  fi
fi

if command -v systemctl >/dev/null 2>&1; then
  systemctl enable --now docker >/dev/null 2>&1 || true
elif command -v service >/dev/null 2>&1; then
  service docker start >/dev/null 2>&1 || true
fi

COMPOSE_CMD=()
if docker compose version >/dev/null 2>&1; then
  COMPOSE_CMD=(docker compose)
elif command -v docker-compose >/dev/null 2>&1; then
  COMPOSE_CMD=(docker-compose)
else
  echo "[1/5] Installing docker compose plugin..."
  if command -v apt-get >/dev/null 2>&1; then
    apt-get update -qq && apt-get install -y -qq docker-compose-plugin || true
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y -q docker-compose-plugin || true
  elif command -v yum >/dev/null 2>&1; then
    yum install -y -q docker-compose-plugin || true
  fi
  if docker compose version >/dev/null 2>&1; then
    COMPOSE_CMD=(docker compose)
  else
    echo "ERROR: docker compose plugin not available." >&2
    exit 1
  fi
fi

echo "[2/5] Pulling Coturn image (${COTURN_IMAGE})..."
RESOLVED_IMAGE="${COTURN_IMAGE}"
if ! docker image inspect "${RESOLVED_IMAGE}" >/dev/null 2>&1; then
  if ! docker pull "${RESOLVED_IMAGE}"; then
    if [[ "${RESOLVED_IMAGE}" == "coturn/coturn:4.6.3-alpine" ]]; then
      for mirror in "docker.m.daocloud.io/coturn/coturn:4.6.3-alpine" "docker.1ms.run/coturn/coturn:4.6.3-alpine"; do
        echo "[2/5] Direct pull failed, trying mirror ${mirror}..."
        if docker pull "${mirror}"; then
          RESOLVED_IMAGE="${mirror}"
          break
        fi
      done
    fi
  fi
fi
docker image inspect "${RESOLVED_IMAGE}" >/dev/null 2>&1 || {
  echo "ERROR: Failed to pull Coturn image (${COTURN_IMAGE})." >&2
  exit 1
}

echo "[3/5] Writing deployment files to ${INSTALL_DIR}..."
mkdir -p "${INSTALL_DIR}"
cat >"${INSTALL_DIR}/docker-compose.yml" <<'COMPOSEEOF'
services:
  coturn:
    image: ${COTURN_IMAGE:-coturn/coturn:4.6.3-alpine}
    container_name: crossdesk-relay-coturn
    restart: unless-stopped
    network_mode: host
    command:
      - -n
      - --log-file=stdout
      - --listening-port=${COTURN_PORT:-3478}
      - --min-port=${MIN_PORT:-50000}
      - --max-port=${MAX_PORT:-60000}
      - --external-ip=${EXTERNAL_IP}
      - --realm=${COTURN_REALM:-crossdesk.relay}
      - --use-auth-secret
      - --static-auth-secret=${COTURN_AUTH_SECRET}
      - --fingerprint
      - --no-multicast-peers
      - --no-cli
      - --no-tls
      - --no-dtls
      - --stale-nonce=600
      - --total-quota=${COTURN_TOTAL_QUOTA:-0}
      - --user-quota=${COTURN_USER_QUOTA:-0}
      - --max-bps=${COTURN_MAX_BPS:-0}
COMPOSEEOF

umask 077
cat >"${INSTALL_DIR}/.env" <<ENVEOF
COTURN_IMAGE=${RESOLVED_IMAGE}
EXTERNAL_IP=${EXTERNAL_IP}
COTURN_PORT=${COTURN_PORT}
MIN_PORT=${MIN_PORT}
MAX_PORT=${MAX_PORT}
COTURN_AUTH_SECRET=${COTURN_AUTH_SECRET}
COTURN_REALM=${COTURN_REALM}
COTURN_MAX_BPS=${COTURN_MAX_BPS}
COTURN_TOTAL_QUOTA=${COTURN_TOTAL_QUOTA}
COTURN_USER_QUOTA=${COTURN_USER_QUOTA}
ENVEOF
chmod 600 "${INSTALL_DIR}/.env"

if [[ "${SKIP_FIREWALL}" != "1" ]]; then
  echo "[4/5] Configuring local firewall (if active)..."
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi "Status: active"; then
    ufw allow "${COTURN_PORT}/tcp" >/dev/null 2>&1 || true
    ufw allow "${COTURN_PORT}/udp" >/dev/null 2>&1 || true
    ufw allow "${MIN_PORT}:${MAX_PORT}/udp" >/dev/null 2>&1 || true
    echo "[4/5] Opened ports in ufw: ${COTURN_PORT}/tcp, ${COTURN_PORT}/udp, ${MIN_PORT}:${MAX_PORT}/udp"
  elif command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
    firewall-cmd --permanent --add-port="${COTURN_PORT}/tcp" >/dev/null 2>&1 || true
    firewall-cmd --permanent --add-port="${COTURN_PORT}/udp" >/dev/null 2>&1 || true
    firewall-cmd --permanent --add-port="${MIN_PORT}-${MAX_PORT}/udp" >/dev/null 2>&1 || true
    firewall-cmd --reload >/dev/null 2>&1 || true
    echo "[4/5] Opened ports in firewalld: ${COTURN_PORT}/tcp, ${COTURN_PORT}/udp, ${MIN_PORT}-${MAX_PORT}/udp"
  else
    echo "[4/5] No active ufw/firewalld detected (ensure cloud security group allows ${COTURN_PORT} TCP/UDP & ${MIN_PORT}-${MAX_PORT} UDP)."
  fi
else
  echo "[4/5] Skipped local firewall configuration."
fi

echo "[5/5] Starting Coturn container..."
(
  cd "${INSTALL_DIR}"
  "${COMPOSE_CMD[@]}" up -d --force-recreate
)
sleep 2
STATUS="$(docker inspect -f '{{.State.Status}}' crossdesk-relay-coturn 2>/dev/null || echo 'unknown')"
if [[ "${STATUS}" != "running" ]]; then
  echo "ERROR: crossdesk-relay-coturn is not running (status=${STATUS}). Recent logs:" >&2
  docker logs --tail 30 crossdesk-relay-coturn >&2 || true
  exit 1
fi

echo "============================================================"
echo "Relay node deployed successfully!"
echo "  External IP: ${EXTERNAL_IP}"
echo "  TURN Port:   ${COTURN_PORT} (TCP/UDP)"
echo "  Media UDP:   ${MIN_PORT}-${MAX_PORT}"
echo "  Config Dir:  ${INSTALL_DIR}"
if [[ "${GENERATED_SECRET}" == "1" ]]; then
  echo "  Auth Secret: ${COTURN_AUTH_SECRET}"
fi
echo "  Reminder:    Ensure cloud security group allows ${COTURN_PORT}/tcp, ${COTURN_PORT}/udp, and ${MIN_PORT}-${MAX_PORT}/udp."
echo "============================================================"
