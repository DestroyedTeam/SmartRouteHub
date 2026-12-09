# Changelog

All notable changes to **SmartRoute Hub** are documented in this file.

## [2.1.0] - 2026-12-09

### Added
- **Multi-Tier Full-Fleet Speed Benchmark (`app/node_auditor.py`)**: 3-sample RTT + jitter, Cloudflare 100KB (small) + 1MB (medium) + 5MB (large) weighted download + 512KB upload with automatic retries across 100% of nodes.
- **Top-12 Global Service Unlock Matrix**: Concurrent per-node verification for Google, Gemini, AI Studio, ChatGPT, Claude, OpenCode, YouTube, Netflix, Disney+, GitHub, X/Twitter, and Perplexity.
- **Detailed Per-Node Metrics Modal (`app/web_ui.py`)**: Click any row in the Web Console to inspect full multi-tier throughput breakdown, RTT/jitter, IP purity/ASN, and 12-service unlock badges.
- **Runtime Private Overlay (`personal-rules.yaml`)**: Decoupled all operator-specific domains/IPs from public source code; `friends` profiles remain strictly zero-leak isolated.
- **Public-Key Encrypted Vault (`vault/` & `scripts/vault.sh`)**: Post-quantum `age` v1.4 (`ML-KEM-768 + X25519`) encryption workflow for transparent config backup.
- **GitHub Actions CI/CD & Atomic ECS Release Deploy**: Automated test + leak-scan + `mihomo -t` CI gate, GitHub Release artifact publishing on `v*.*.*` tags, and rollback-safe ECS deployment.

### Fixed
- **Hiddify (`v5.9.x`) Sing-box Compatibility**: Residential `detour` in `singbox.json` now targets the highest-ranked concrete leaf proxy outbound instead of a selector group (which Hiddify strips on import).
- **Karing Zero-Disconnect 6h Reloads**: `/sub/<token>/karing.yaml` preserves `✅ / 🔴CN / ⚠️` status badges while omitting volatile `· XXMbps` suffixes by default (opt-in via `?speed_tag=1`).

## [2.0.0] - 2026-12-09

### Added
- Automated 8-hour ECS full-fleet Google GeoIP (`Country version`) anti-poisoning auditor with sticky single-country fallback groups and primary hysteresis pinning.
- Android Surfboard `#!MANAGED-CONFIG` compiler (`surfboard.conf`, 6h interval) and Shadowrocket zero-maintenance `^✅` dynamic regex groups.
- 3-mode (System / Light / Dark) zero-CDN Web Console with QR codes and instant node audit trigger.
- Mihomo DNS deadlock prevention (`proxy-server-nameserver`, `direct-nameserver`, `respect-rules: true`, domestic DoH IP direct rules) and scoped UDP/443 QUIC rejection.
