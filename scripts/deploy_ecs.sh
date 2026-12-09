#!/usr/bin/env bash
# Atomic ECS deployment script for SmartRoute Hub (invoked by GitHub Actions or local ops).
# Performs preflight -> same-FS staging -> trap-backed swap -> systemd restart -> strict JSON health check -> automatic rollback.
set -euo pipefail

STAGE_DIR="${1:?Usage: deploy_ecs.sh <staged_app_dir> [health_url]}"
HEALTH_URL="${2:-http://127.0.0.1:18890/health}"
TARGET_APP="/opt/smartroute-hub/app"
NEW_APP="/opt/smartroute-hub/app.new.$$"
BACKUP_APP="/opt/smartroute-hub/app.bak.$(date +%Y%m%d%H%M%S)"
SERVICE_NAME="smartroute-hub"
SWAPPED=0

if [[ ! "$HEALTH_URL" =~ ^https?://[A-Za-z0-9._:/-]+$ ]]; then
  echo "[deploy] Invalid HEALTH_URL format: $HEALTH_URL" >&2
  exit 1
fi

cleanup_stage() {
  sudo -n rm -rf "$NEW_APP" 2>/dev/null || true
}

rollback() {
  local rc=$?
  trap - ERR
  echo "[deploy] ERROR (exit=$rc) — executing rollback ..." >&2
  if [ "$SWAPPED" -eq 1 ] && [ -d "$BACKUP_APP" ]; then
    sudo -n rm -rf "$TARGET_APP" 2>/dev/null || true
    sudo -n mv "$BACKUP_APP" "$TARGET_APP"
    sudo -n systemctl restart "$SERVICE_NAME" || true
    echo "[deploy] Rolled back $TARGET_APP from $BACKUP_APP." >&2
  fi
  cleanup_stage
  exit "${rc:-1}"
}

trap rollback ERR

echo "[deploy] Preflight: validating Python syntax in $STAGE_DIR ..."
python3 -m py_compile "$STAGE_DIR"/*.py
[ -d "$TARGET_APP" ] || { echo "[deploy] Missing existing $TARGET_APP" >&2; exit 1; }

echo "[deploy] Preparing staged release on same filesystem: $NEW_APP ..."
sudo -n rm -rf "$NEW_APP"
sudo -n mkdir -p "$NEW_APP"
sudo -n cp -a "$STAGE_DIR"/. "$NEW_APP/"
sudo -n chown -R root:root "$NEW_APP"

echo "[deploy] Swapping $TARGET_APP -> $BACKUP_APP and $NEW_APP -> $TARGET_APP ..."
sudo -n mv "$TARGET_APP" "$BACKUP_APP"
SWAPPED=1
sudo -n mv "$NEW_APP" "$TARGET_APP"

echo "[deploy] Restarting systemd service $SERVICE_NAME ..."
sudo -n systemctl restart "$SERVICE_NAME"

echo "[deploy] Verifying systemd active state and strict JSON health (up to 5 retries) ..."
HEALTH_OK=0
for attempt in 1 2 3 4 5; do
  sleep 1.5
  if sudo -n systemctl is-active --quiet "$SERVICE_NAME"; then
    if curl -fsSL --max-time 6 "$HEALTH_URL" | python3 -c 'import json, sys; d = json.load(sys.stdin); sys.exit(0 if isinstance(d, dict) and d.get("ok") is True else 1)' 2>/dev/null; then
      HEALTH_OK=1
      break
    fi
  fi
  echo "[deploy] Waiting for service readiness (attempt $attempt/5) ..."
done

if [ "$HEALTH_OK" -ne 1 ]; then
  echo "[deploy] Health verification failed at $HEALTH_URL!" >&2
  sudo -n journalctl -u "$SERVICE_NAME" -n 30 --no-pager >&2 || true
  false
fi

trap - ERR
cleanup_stage
# Keep only the 3 most recent rollback backups
ls -1dt /opt/smartroute-hub/app.bak.* 2>/dev/null | tail -n +4 | xargs -r sudo -n rm -rf || true

echo "[deploy] SmartRoute Hub deployed and verified healthy (ok=true)!"
