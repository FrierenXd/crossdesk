#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_FILE="${ROOT_DIR}/.deploy.env"

if [[ ! -f "${ENV_FILE}" ]]; then
  echo "Missing ${ENV_FILE}. Create it with DEPLOY_HOST, DEPLOY_USER, DEPLOY_PASSWORD, DEPLOY_DOMAIN." >&2
  exit 1
fi

# shellcheck disable=SC1090
source "${ENV_FILE}"

: "${DEPLOY_HOST:?DEPLOY_HOST is required in .deploy.env}"
: "${DEPLOY_USER:?DEPLOY_USER is required in .deploy.env}"
: "${DEPLOY_PASSWORD:?DEPLOY_PASSWORD is required in .deploy.env}"
: "${DEPLOY_DOMAIN:?DEPLOY_DOMAIN is required in .deploy.env}"

REMOTE="${DEPLOY_USER}@${DEPLOY_HOST}"
SSH_OPTS=(-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
REMOTE_DIR="/opt/crossdesk-account"

run_ssh() {
  sshpass -p "${DEPLOY_PASSWORD}" ssh "${SSH_OPTS[@]}" "${REMOTE}" "$@"
}

run_scp() {
  sshpass -p "${DEPLOY_PASSWORD}" scp "${SSH_OPTS[@]}" "$@"
}

echo "[1/5] Building static Linux amd64 binary for crossdesk-account..."
BUILD_DIR="$(mktemp -d)"
trap 'rm -rf "${BUILD_DIR}"' EXIT
(
  cd "${ROOT_DIR}/apps/account-server"
  CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o "${BUILD_DIR}/crossdesk-account" ./cmd/server
)

echo "[2/5] Preparing ${REMOTE_DIR} and Docker network on ${DEPLOY_HOST}..."
run_ssh "mkdir -p ${REMOTE_DIR}/data && \
  (docker network inspect crossdesk_internal >/dev/null 2>&1 || docker network create crossdesk_internal) && \
  (docker network inspect crossdesk_internal --format '{{range .Containers}}{{.Name}} {{end}}' | grep -qw crossdesk_web || docker network connect crossdesk_internal crossdesk_web) && \
  (docker ps --format '{{.Names}}' | grep -qw npm-app-1 && (docker network inspect crossdesk_internal --format '{{range .Containers}}{{.Name}} {{end}}' | grep -qw npm-app-1 || docker network connect crossdesk_internal npm-app-1) || true)"

echo "[3/5] Uploading binary and deployment manifests..."
run_scp "${BUILD_DIR}/crossdesk-account" \
  "${ROOT_DIR}/apps/account-server/Dockerfile.prebuilt" \
  "${ROOT_DIR}/apps/account-server/docker-compose.yml" \
  "${REMOTE}:${REMOTE_DIR}/"

echo "[4/5] Ensuring .env, starting container, and configuring nginx /account/ proxy..."
run_ssh 'bash -s' <<'EOF'
set -euo pipefail
cd /opt/crossdesk-account

if [[ ! -f .env ]]; then
  SECRET_KEY="$(openssl rand -hex 32)"
  ADMIN_PWD="$(openssl rand -base64 12 | tr -dc 'A-Za-z0-9' | head -c 14)"
  cat >.env <<ENVEOF
LISTEN_ADDR=:8090
DB_PATH=/data/account.db
APP_SECRET_KEY=${SECRET_KEY}
ADMIN_USERNAME=admin
ADMIN_PASSWORD=${ADMIN_PWD}
TRUST_PROXY=true
SIGNAL_CLIENT_KEYS=4296fb5bc5fb116bc7a4adf105c2ae5d
SIGNAL_UPSTREAM_ADDR=host.docker.internal:9099
SIGNAL_UPSTREAM_HOST=uu.chengyifei.top:9099
SIGNAL_UPSTREAM_TLS=true
SIGNAL_AUTH_MODE=client_key
ENVEOF
  chmod 600 .env
  echo "GENERATED_ADMIN_PASSWORD=${ADMIN_PWD}"
else
  grep -q '^SIGNAL_CLIENT_KEYS=' .env || echo 'SIGNAL_CLIENT_KEYS=4296fb5bc5fb116bc7a4adf105c2ae5d' >> .env
  grep -q '^SIGNAL_UPSTREAM_ADDR=' .env || echo 'SIGNAL_UPSTREAM_ADDR=host.docker.internal:9099' >> .env
  grep -q '^SIGNAL_UPSTREAM_HOST=' .env || echo 'SIGNAL_UPSTREAM_HOST=uu.chengyifei.top:9099' >> .env
  grep -q '^SIGNAL_UPSTREAM_TLS=' .env || echo 'SIGNAL_UPSTREAM_TLS=true' >> .env
  grep -q '^SIGNAL_AUTH_MODE=' .env || echo 'SIGNAL_AUTH_MODE=client_key' >> .env
fi

upsert_env() {
  local key="$1"
  local val="$2"
  local tmp
  tmp="$(mktemp)"
  grep -v "^${key}=" .env > "${tmp}" || true
  printf '%s=%s\n' "${key}" "${val}" >> "${tmp}"
  mv "${tmp}" .env
  chmod 600 .env
}

if docker inspect crossdesk_coturn >/dev/null 2>&1; then
  COTURN_ARGS="$(docker inspect --format '{{range .Config.Cmd}}{{println .}}{{end}}' crossdesk_coturn 2>/dev/null || true)"
  COTURN_EXT_RAW="$(printf '%s\n' "${COTURN_ARGS}" | sed -n 's/^--external-ip=//p' | head -n 1)"
  COTURN_HOST="${COTURN_EXT_RAW%%/*}"
  COTURN_PORT="$(printf '%s\n' "${COTURN_ARGS}" | sed -n 's/^--listening-port=//p' | head -n 1)"
  COTURN_SECRET="$(printf '%s\n' "${COTURN_ARGS}" | sed -n 's/^--static-auth-secret=//p' | head -n 1)"
  if [[ -n "${COTURN_HOST}" && -n "${COTURN_SECRET}" ]]; then
    upsert_env "MASTER_RELAY_HOST" "${COTURN_HOST}"
    upsert_env "MASTER_RELAY_PORT" "${COTURN_PORT:-3478}"
    upsert_env "MASTER_RELAY_SECRET" "${COTURN_SECRET}"
    grep -q '^MASTER_RELAY_NAME=' .env || echo 'MASTER_RELAY_NAME=主控内置中继' >> .env
    grep -q '^MASTER_RELAY_REGION=' .env || echo 'MASTER_RELAY_REGION=global' >> .env
    echo "Synced built-in crossdesk_coturn (${COTURN_HOST}:${COTURN_PORT:-3478}) into MASTER_RELAY_* config."
  fi
fi

docker compose up -d --build

SITE_CONF="/opt/crossdesk-web/site.conf"
SITE_CONF_TMP="$(mktemp)"
cat >"${SITE_CONF_TMP}" <<'SITECONFEOF'
server {
    listen 8443 ssl;
    http2 on;
    server_name uu.chengyifei.top;

    ssl_certificate     /certs/api.crossdesk.cn_bundle.crt;
    ssl_certificate_key /certs/api.crossdesk.cn.key;
    ssl_protocols       TLSv1.2 TLSv1.3;
    ssl_session_cache   shared:WebSSL:5m;
    server_tokens off;

    add_header X-Content-Type-Options nosniff always;
    add_header Referrer-Policy same-origin always;
    add_header Strict-Transport-Security "max-age=15552000" always;

    # Web remote client is disabled; keep /account/ proxy for desktop clients.
    location ^~ /account/ {
        proxy_pass http://crossdesk_account:8090/;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
        proxy_set_header Host $http_host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-Prefix /account;
        proxy_buffering off;
        proxy_cache off;
        proxy_read_timeout 3600s;
    }

    location / {
        return 404;
    }
}
SITECONFEOF
if ! cmp -s "${SITE_CONF_TMP}" "${SITE_CONF}"; then
  cp "${SITE_CONF}" "${SITE_CONF}.bak.$(date +%s)"
  cp "${SITE_CONF_TMP}" "${SITE_CONF}"
  docker exec crossdesk_web nginx -t
  docker exec crossdesk_web nginx -s reload
fi
unlink "${SITE_CONF_TMP}"

NPM_CUSTOM_HTTP="/data/npm/data/nginx/custom/http.conf"
if docker ps --format '{{.Names}}' | grep -qw npm-app-1 && [[ -f /data/npm/letsencrypt/live/npm-13/fullchain.pem ]]; then
  mkdir -p "$(dirname "${NPM_CUSTOM_HTTP}")"
  cat >"${NPM_CUSTOM_HTTP}" <<'NGINXEOF'
# CrossDesk Official Portal & Account API on uu.chengyifei.top (80/443)
server {
  listen 80;
  listen [::]:80;
  server_name uu.chengyifei.top;

  include conf.d/include/letsencrypt-acme-challenge.conf;

  location / {
    return 301 https://$host$request_uri;
  }
}

server {
  listen 443 ssl;
  listen [::]:443 ssl;
  http2 on;
  server_name uu.chengyifei.top;

  include conf.d/include/letsencrypt-acme-challenge.conf;
  include conf.d/include/ssl-cache.conf;
  include conf.d/include/ssl-ciphers.conf;
  ssl_certificate /etc/letsencrypt/live/npm-13/fullchain.pem;
  ssl_certificate_key /etc/letsencrypt/live/npm-13/privkey.pem;

  add_header X-Content-Type-Options nosniff always;
  add_header Referrer-Policy same-origin always;
  add_header Strict-Transport-Security "max-age=15552000" always;

  set $crossdesk_account_upstream "http://crossdesk_account:8090";

  location = /signal {
    proxy_pass $crossdesk_account_upstream;
    proxy_http_version 1.1;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection "upgrade";
    proxy_set_header Host $http_host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_buffering off;
    proxy_cache off;
    proxy_read_timeout 86400s;
    proxy_send_timeout 86400s;
  }

  location ^~ /downloads/ {
    proxy_pass $crossdesk_account_upstream;
    proxy_http_version 1.1;
    proxy_set_header Connection "";
    proxy_set_header Host $http_host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_buffering off;
    proxy_request_buffering off;
    proxy_cache off;
    proxy_read_timeout 3600s;
    proxy_send_timeout 3600s;
  }

  location ^~ /account/ {
    rewrite ^/account/(.*)$ /$1 break;
    proxy_pass $crossdesk_account_upstream;
    proxy_http_version 1.1;
    proxy_set_header Connection "";
    proxy_set_header Host $http_host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header X-Forwarded-Prefix /account;
    proxy_buffering off;
    proxy_cache off;
    proxy_read_timeout 3600s;
  }

  location / {
    proxy_pass $crossdesk_account_upstream;
    proxy_http_version 1.1;
    proxy_set_header Connection "";
    proxy_set_header Host $http_host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_buffering off;
    proxy_cache off;
    proxy_read_timeout 3600s;
  }
}
NGINXEOF
  docker exec npm-app-1 nginx -t
  docker exec npm-app-1 nginx -s reload
fi
EOF

echo "[5/5] Verifying live health endpoint..."
sleep 2
curl -fsS "https://${DEPLOY_DOMAIN}:8443/account/api/v1/health"
echo ""
curl -fsS "https://${DEPLOY_DOMAIN}/api/v1/health"
echo ""
echo "Deployment complete!"
echo "  Official Site: https://${DEPLOY_DOMAIN}/"
echo "  API Base:      https://${DEPLOY_DOMAIN}:8443/account/api/v1"
echo "  Admin Console: https://${DEPLOY_DOMAIN}/admin"
