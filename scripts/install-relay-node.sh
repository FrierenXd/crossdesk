#!/usr/bin/env bash
set -euo pipefail

# Wrapper pointing to the embedded canonical script in apps/account-server/internal/api/relay_install.sh
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec bash "${SCRIPT_DIR}/../apps/account-server/internal/api/relay_install.sh" "$@"
