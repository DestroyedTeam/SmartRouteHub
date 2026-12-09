# Encrypted Vault (`age` Public-Key Cryptography)

This directory stores **public-key encrypted** runtime configuration snapshots alongside the public recipient key ([`recipient.pub`](recipient.pub)).

## Security Model

- **Algorithm**: `age` v1.4+ (post-quantum hybrid `ML-KEM-768 + X25519` + ChaCha20-Poly1305 AEAD).
- **Publicly committed (safe)**:
  - `vault/recipient.pub` — public encryption key only (`age1...`). Anyone can encrypt to this key; nobody can decrypt with it.
  - `vault/*.age` — ASCII-armored ciphertexts of instance configuration (`hub-config.yaml`, `personal-rules.yaml`, `credentials.json`).
- **Strictly off-repo (NEVER committed)**:
  - Local workstation private key: `~/.config/smartroute-hub/vault/age.key` (`chmod 600`)
  - Local decrypted working copies: `~/.config/smartroute-hub/plaintext/` (`chmod 600`, symlinked to gitignored `.local-vault/`)
  - Production ECS private key: `/etc/smartroute-hub/age.key` (`chmod 600`)
  - Production decrypted runtime data: `/opt/smartroute-hub/data/` (`chmod 700`)

## Usage

```bash
# Re-encrypt local plaintext configs using the public key (no private key needed!)
./scripts/vault.sh encrypt

# Decrypt vault/*.age into local plaintext directory (requires private key)
./scripts/vault.sh decrypt ~/.config/smartroute-hub/plaintext

# Verify round-trip integrity against local plaintext files
./scripts/vault.sh verify
```
