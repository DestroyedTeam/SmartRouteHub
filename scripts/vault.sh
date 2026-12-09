#!/usr/bin/env bash
# Public-key encrypted vault helper (age v1.4+ ML-KEM-768 / X25519)
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VAULT_DIR="$REPO_ROOT/vault"
PUB_KEY="${SR_AGE_PUB:-$VAULT_DIR/recipient.pub}"
PRIV_KEY="${SR_AGE_KEY:-$HOME/.config/smartroute-hub/vault/age.key}"
PLAINTEXT_DIR="${SR_PLAINTEXT_DIR:-$HOME/.config/smartroute-hub/plaintext}"
FILES=(hub-config.yaml personal-rules.yaml credentials.json)

usage() {
  cat <<EOF
Usage: $(basename "$0") <command> [args]

Commands:
  keygen                     Generate a new age keypair in \$SR_AGE_KEY and export public key to vault/recipient.pub
  encrypt [plaintext_dir]    Encrypt plaintext configs into vault/*.age using vault/recipient.pub (no private key needed)
  decrypt [out_dir]          Decrypt vault/*.age into out_dir (default: \$SR_PLAINTEXT_DIR) using \$SR_AGE_KEY
  verify  [plaintext_dir]    Verify vault/*.age decrypts byte-for-byte identically to plaintext_dir

Environment overrides:
  SR_AGE_KEY         Private key path (default: ~/.config/smartroute-hub/vault/age.key)
  SR_AGE_PUB         Public key path  (default: ./vault/recipient.pub)
  SR_PLAINTEXT_DIR   Plaintext dir    (default: ~/.config/smartroute-hub/plaintext)
EOF
}

cmd="${1:-}"
shift || true

case "$cmd" in
  keygen)
    mkdir -p "$(dirname "$PRIV_KEY")" "$VAULT_DIR"
    chmod 700 "$(dirname "$PRIV_KEY")"
    if [ -f "$PRIV_KEY" ]; then
      echo "Refusing to overwrite existing private key: $PRIV_KEY" >&2
      exit 1
    fi
    age-keygen -o "$PRIV_KEY"
    chmod 600 "$PRIV_KEY"
    age-keygen -y "$PRIV_KEY" > "$PUB_KEY"
    echo "Generated private key: $PRIV_KEY (0600)"
    echo "Exported public key:   $PUB_KEY"
    ;;
  encrypt)
    src="${1:-$PLAINTEXT_DIR}"
    [ -f "$PUB_KEY" ] || { echo "Missing public key: $PUB_KEY" >&2; exit 1; }
    mkdir -p "$VAULT_DIR"
    for f in "${FILES[@]}"; do
      if [ -f "$src/$f" ]; then
        age -a -R "$PUB_KEY" -o "$VAULT_DIR/${f}.age" "$src/$f"
        echo "Encrypted -> vault/${f}.age"
      fi
    done
    ;;
  decrypt)
    dst="${1:-$PLAINTEXT_DIR}"
    [ -f "$PRIV_KEY" ] || { echo "Missing private key: $PRIV_KEY" >&2; exit 1; }
    mkdir -p "$dst"
    chmod 700 "$dst"
    for f in "${FILES[@]}"; do
      if [ -f "$VAULT_DIR/${f}.age" ]; then
        age -d -i "$PRIV_KEY" -o "$dst/$f" "$VAULT_DIR/${f}.age"
        chmod 600 "$dst/$f"
        echo "Decrypted -> $dst/$f (0600)"
      fi
    done
    ;;
  verify)
    src="${1:-$PLAINTEXT_DIR}"
    [ -f "$PRIV_KEY" ] || { echo "Missing private key: $PRIV_KEY" >&2; exit 1; }
    tmp="$(mktemp -d)"
    trap 'rm -rf "$tmp"' EXIT
    for f in "${FILES[@]}"; do
      if [ -f "$VAULT_DIR/${f}.age" ]; then
        age -d -i "$PRIV_KEY" -o "$tmp/$f" "$VAULT_DIR/${f}.age"
        if [ -f "$src/$f" ]; then
          cmp -s "$src/$f" "$tmp/$f" || { echo "MISMATCH: $f" >&2; exit 1; }
          echo "OK (byte-identical): $f"
        else
          echo "OK (decrypted): $f"
        fi
      fi
    done
    ;;
  *)
    usage
    exit 1
    ;;
esac
