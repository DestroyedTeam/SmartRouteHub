# SmartRoute Hub

[![CI](https://github.com/DestroyedTeam/SmartRouteHub/actions/workflows/ci.yml/badge.svg)](https://github.com/DestroyedTeam/SmartRouteHub/actions/workflows/ci.yml)
[![Release & Deploy](https://github.com/DestroyedTeam/SmartRouteHub/actions/workflows/release-deploy.yml/badge.svg)](https://github.com/DestroyedTeam/SmartRouteHub/actions/workflows/release-deploy.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Self-hosted multi-client proxy subscription compiler, automated Google GeoIP anti-poisoning auditor, multi-tier throughput benchmarker, and zero-CDN operations console.

---

## Core Capabilities

- **Resilient Upstream ↔ Client Bridge Engine (`app/upstream_sync.py`, `app/countries.py`, `app/config_store.py`)**
  - **Node-Only Extraction**: Discards all arbitrary upstream rules, proxy groups, and DNS blocks; extracts strictly proxy nodes + traffic userinfo and compiles them through SmartRoute Hub's unified anti-poisoning rule engine.
  - **Stale-Safe Upstream Fault Isolation**: If an upstream breaks, times out, or returns 0 valid nodes, the last known-good node cache (plus 3-version history) is preserved intact with failure counters in the console.
  - **Diff-Triggered Full Audit & Immutable Multi-Version Snapshots**: Every upstream change (`+added / -removed / ~changed / new_countries`) automatically queues a background full-fleet audit while clients immediately read the committed active snapshot (`v1..v5` retained on disk with one-click rollback and an Outage Promotion Guard that blocks promoting 0-reachable runs).
  - **Dynamic 35+ Country Auto-Grouping**: Automatically creates per-country `url-test` groups across Clash, Shadowrocket, Sing-box, and Surfboard whenever upstreams add new countries (e.g. Germany, Netherlands, Canada, Turkey, Argentina), and drops empty groups cleanly with zero dangling references.
- **Automated 8-Hour Full-Fleet Node Auditor (`app/node_auditor.py`)**
  - Spins up an isolated ephemeral `mihomo` listener pool to audit every node independently.
  - **Authoritative Google GeoIP Check**: Queries `policies.google.com/terms?hl=en` (`Country version`) with retries to separate **Clean (`✅`)**, **China-Poisoned (`🔴送中`, flag-safe with zero `CN` hijack)**, and **Abnormal (`⚠️`)** nodes.
  - **Top-12 Global Service Unlock Matrix**: Parallel per-node checks for **Google, Gemini, AI Studio, ChatGPT, Claude, OpenCode, YouTube, Netflix, Disney+, GitHub, X/Twitter, and Perplexity**.
  - **100% Coverage Multi-Tier Cloudflare Benchmark & 3-Attempt Exponential Backoff**: Runs with balanced default `site.speed_test_concurrency: 4` (configurable `1..8`, ~1.5–2 min full-fleet reference sweep) and 3-attempt exponential backoff across probes, speed tests, and a dedicated low-concurrency `retry_abnormal` recovery pass before declaring any node `⚠️ abnormal`; uses DNSPod DoH (`120.53.53.53`) for proxy hostname resolution to avoid AliDNS empty-NOERROR false positives on ECS.
  - **Sticky Single-Country Fallback + Hysteresis Pinning**: Pins the #1 clean node per country (`🇺🇸 / 🇯🇵 / 🇸🇬`) with a composite-score hysteresis margin so AI/Google sessions stay on a single stable exit IP and only fail over if the primary dies.
- **Full-Ecosystem Multi-Client Compilers (`app/compilers.py`)**
  | Client / Platform | Endpoint | Highlights |
  |---|---|---|
  | **Clash Party / Verge / Mihomo / FlClash** | `/sub/<token>/clash.yaml` | DNS deadlock-free DoH (`proxy-server-nameserver` + `respect-rules`), explicit Google/AI QUIC policy, sticky `fallback` groups, `profile-update-interval: 6` |
  | **Karing (iOS / Android / Desktop)** | `/sub/<token>/karing.yaml` | Default ER-008 clean English ISO naming + `✅ / 🔴送中 / ⚠️` + `Mbps · ms` (`✅ 🇯🇵 JP 01 · 31Mbps · 443ms`, `✅ 🇫🇷 FR · Self · 14Mbps · 1236ms`); optional `?name_style=raw`, `?stable=1` / `?speed_tag=0`, or `?badge_style=ascii` (`[OK]/[RISK]/[WARN]`) |
  | **Shadowrocket (iOS)** | `/sub/<token>/shadowrocket.yaml` + `/shadowrocket.conf` | Plan B (`🚀 节点选择` follows home `PROXY`), dynamic `^✅` zero-maintenance regex groups, remote `RULE-SET` endpoints |
  | **Sing-box 1.12+ (SFI / SFA) & Hiddify** | `/sub/<token>/singbox.json` | Concrete-leaf residential `detour` (Hiddify-safe), native `geoip-cn.srs`, `urltest` sticky groups (`tolerance: 500`, `interrupt_exist_connections: false`) |
  | **Surfboard (Android)** | `/sub/<token>/surfboard.conf` | Managed config (`#!MANAGED-CONFIG interval=21600`), auto-skips unsupported protocols |
  | **V2BOX / Universal Base64 URI** | `/sub/<token>/uri.txt` | Full protocol URI list (`?no_anytls=1` supported) |
- **Strict Multi-Profile Isolation**
  - Operator-only domains/IPs live in an external private runtime overlay (`<SR_DATA_DIR>/personal-rules.yaml`), never hardcoded in public source.
  - Shared profiles (`include_personal_rules: false`, e.g., `friends`) are verified in CI to contain **zero** operator domains or IPs.

## Routing policy and upstream rule stages

- **Google/AI is one policy group**: built-in coverage and validated MetaCubeX Google, Google-CN, FCM, YouTube, Gemini, telemetry, measurement, and advertising domains/IPs are emitted before generic CN rules. Personal direct/proxy/reject rules remain first and can intentionally override the shared defaults; they are omitted from profiles with `include_personal_rules: false`.
- **Google/AI UDP/443 is explicit**: the safe default is `google_quic_policy: reject`, which rejects only the Google/AI matchers so clients retry over TCP. Set it to `proxy` to route those UDP packets to the Google/AI group, or `allow` to omit the targeted UDP rule and leave normal domain/IP routing in charge. The legacy `block_quic_udp443: true|false` profile field remains supported. Domestic QUIC domains are not matched by this policy.
- **CN data is staged, stale-safe, and mobile-OOM-guarded**: MetaCubeX CN domain (`geosite/cn.list`, ~110k+ entries) and CN IP (`geoip/cn.list`, ~5.4k CIDRs) are primary sources validated up to 200k entries with `O(N * prefix_bits)` supernet deduplication. Full lists are staged and served on dedicated `/sub/<token>/rules/cn-domain.list` and `/sub/<token>/rules/cn-ip.list` (and `.yaml`) endpoints; default inline subscriptions intentionally cap inlined CN rules (`MAX_INLINE_CN_RULES = 500` with fast short-circuit) and rely on curated `LAN_AND_CN_DIRECT_RULES` + native `GEOIP,CN` / `geoip-cn.srs` to protect iOS NetworkExtension 50MB memory limits.
- **High-speed static download CDN offloading (`⚡ 高速下载 CDN`)**: Exact-`DOMAIN` rules for pure static binary/package CDNs (`downloads.claude.ai`, `releases.openai.com`, `persistent.oaistatic.com`, `storage.googleapis.com`, `dl.google.com`, `downloads.cursor.com`, GitHub Releases/Homebrew/npm/PyPI/Playwright, plus `/sub/<token>/rules/download-cdn.list` and optional `download_cdn_domains`) route to `⚡ 下载高速 · 自动` (clean, non-HK, ≥15 Mbps high-bandwidth nodes) strictly ahead of `AI_GOOGLE_RULES` so 300MB+ CLI/IDE updates never stall on sticky US AI exits, while keeping every login/OAuth/API domain strictly inside `🤖 Google & AI (干净防送中)`.
- **Anti-fraud direct bypass & unified high-availability relay pool**: China-direct-reachable anti-proxy portals (`dmit.io`, `bwh81/88/89.net`, `kiwivm.64clouds.com`, `racknerd.com`, `greencloudvps.com`, plus optional `direct_bypass_domains`) route `DIRECT` after Google/AI rules (and on `/sub/<token>/rules/direct-bypass.list`) without disturbing GFW-blocked roots. Custom proxies with `group: self_hosted` auto-group into their real country (never polluting `🏠 家宽专线 (UR)`). All `use_relay: true` custom nodes (UR residential + `self_hosted`) share ONE unified relay group (`🔗 家宽前置中转` → default `🔗 链式前置 · 自动` strict `fallback`) backed by the full healthy AnyTLS fleet (`HK → TW → SG → JP → US → other`), followed by non-XTLS-Vision upstream backups and `DIRECT` last-resort fallback so chained nodes never suffer single-node blackout.
- **Platform capability boundaries**: Mihomo uses native `GEOIP,CN`, Sing-box uses native `geoip-cn.srs`, Shadowrocket uses `REJECT-NO-DROP` for Google QUIC reject while Surfboard uses built-in `REJECT` (never `REJECT-NO-DROP`). Shadowrocket/Surfboard rule outputs are limited to traditional domain/CIDR primitives; MRS and Android package/process rules are never pushed to those clients.

## Read-only region diagnostics

Google's **Your devices** `China`/`Japan` label is a coarse estimate of a session's recent network egress and can remain cached. It is not proof of the device GPS location, Apple Account country, or Google Play country. This project does not change account state or device location settings. For authoritative context, see Google's [device activity](https://myaccount.google.com/intro/device-activity) and [Google IP address guidance](https://support.google.com/a/answer/10026322), Android's [Location Accuracy documentation](https://support.google.com/android/answer/3467281), and Apple's [Apple Account device list](https://support.apple.com/en-us/102649).
- **Zero-CDN 3-Mode Web Console (`app/web_ui.py`)**
  - System / Light / Dark themes, live audit progress bar, clickable per-node detail modal (multi-tier speed + Top-12 unlock grid), custom residential node manager, and instant SVG QR codes.

---

## Architecture

```text
Upstream Subscriptions + Custom Residential Nodes
                     │
                     ▼
     ┌───────────────────────────────┐
     │  SmartRoute Hub (ECS Server)  │
     │  • 8h Ephemeral Mihomo Auditor│  ◄── Private Runtime Overlay
     │  • Top-12 Unlock + CF Speed   │      /opt/smartroute-hub/data/
     │  • Upstream Ruleset Pruner    │      (hub-config.yaml + personal-rules.yaml)
     │  • Multi-Client Compilers     │
     └───────────────┬───────────────┘
                     │  HTTPS (6h auto-sync)
     ┌───────────────┼───────────────┬────────────────┐
     ▼               ▼               ▼                ▼
Mac Clash Party  iOS Shadowrocket  iOS/Android     iOS/Android
  (clash.yaml)    (.yaml + .conf)  Karing/Hiddify  Surfboard/V2BOX
```

---

## Quick Start (Self-Hosting)

```bash
git clone https://github.com/DestroyedTeam/SmartRouteHub.git
cd SmartRouteHub
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

# Optional: add private operator rules outside Git
mkdir -p ./data
cp deploy/personal-rules.example.yaml ./data/personal-rules.yaml

# Run locally
SR_DATA_DIR=./data SR_HOST=127.0.0.1 SR_PORT=18890 python3 -m app.server
```

For production systemd setup, see [`deploy/smartroute-hub.service.example`](deploy/smartroute-hub.service.example).

---

## Security & Public-Key Encrypted Vault (`vault/`)

This public repository contains **zero plaintext credentials, real subscription URLs, server IPs, or personal rules**.

- Public key & encrypted snapshots live transparently in [`vault/`](vault/README.md) using **`age` v1.4+** (post-quantum `ML-KEM-768 + X25519` + ChaCha20-Poly1305).
- Private keys (`age.key`) and decrypted configs stay strictly outside Git:
  - Local workstation: `~/.config/smartroute-hub/vault/age.key` (`0600`) & `~/.config/smartroute-hub/plaintext/` (`0600`)
  - Production ECS: `/etc/smartroute-hub/age.key` (`0600`) & `/opt/smartroute-hub/data/` (`0700`)
- Helper CLI: [`scripts/vault.sh`](scripts/vault.sh) (`keygen`, `encrypt`, `decrypt`, `verify`).

---

## CI/CD & Automated Release Deployment

| Workflow | Trigger | Actions |
|---|---|---|
| [`ci.yml`](.github/workflows/ci.yml) | Push / PR to `main` | Python compile check, self-contained compiler & isolation unit suite, `scripts/check_leaks.py` + Gitleaks scan, real `mihomo -t` config validation |
| [`release-deploy.yml`](.github/workflows/release-deploy.yml) | Tag `v*.*.*` or manual dispatch | Runs full CI gate → builds tarball & `SHA256SUMS.txt` → publishes GitHub Release → deploys atomically to ECS via SSH with `/health` check & automatic rollback |

Required GitHub Actions Secrets for automated ECS deployment:
- `ECS_HOST`, `ECS_PORT`, `ECS_USER`, `ECS_SSH_KEY` (dedicated Ed25519 deploy key), `ECS_SSH_KNOWN_HOSTS` (pinned server host key)
- `SR_HEALTH_URL` (optional public/local health check URL; defaults to `http://127.0.0.1:18890/health`)

---

## Development & Verification

```bash
python3 -m py_compile app/*.py tests/*.py
PYTHONPATH=. python3 tests/test_compilers.py
python3 scripts/check_leaks.py
```

## License

[MIT](LICENSE)
