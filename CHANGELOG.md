# Changelog

All notable changes to **SmartRoute Hub** are documented in this file.

## [2.3.5] - 2026-12-13

### Fixed
- **Shadowrocket `ER-009` Complete Zero-Literal Group Regexification (`app/compilers.py`)**: Converted the remaining Shadowrocket `[Proxy Group]` definitions (`🔗 链式前置 · 自动`, `🇺🇸 美国-INFI`, `⚡ 日常高速 · 自动`, and `nobadge` sticky/dedicated fallbacks) from hardcoded literal node lists to pure `policy-regex-filter=` patterns across all badge modes (`emoji`, `ascii`, `nobadge`) and `rulesets=0/1`. Eliminates iOS Shadowrocket uppercase rewriting (`40MBPS · 277MS`) and 8-hour `Mbps`/`ms` churn causing 0-match `DIRECT` fallback and chained self-hosted node timeouts.

### Changed
- **Chained Front-Relay Region Priority (`app/compilers.py`, `app/node_auditor.py`)**: Updated unified `🔗 链式前置 · 自动` (Clash/Mihomo/FlClash/Surfboard/Sing-box) and `AUDIT-RELAY` region priority from `HK → TW → SG → JP → US` to **`HK → US → TW → SG → JP`** based on live peak-hour chained throughput measurements (`HK 8.73 > US 1.97 > TW 1.07 > SG 0.55 > JP 0.11 Mbps`) while preserving the unified high-availability pool.
- **Android Client Guidance (`app/web_ui.py`, `README.md`)**: Highlighted **`FlClash`** and **`CMFA` (Clash Meta for Android)** as the recommended full-featured native Mihomo clients on Android, noting that Karing does not honor subscription-level `dialer-proxy` / `fallback` for chained nodes.

## [2.3.4] - 2026-12-13

### Added
- **Dedicated High-Speed Static Download CDN Group (`⚡ 高速下载 CDN` / `⚡ 下载高速 · 自动`) (`app/rules.py`, `app/compilers.py`, `app/server.py`)**:
  - Added exact-`DOMAIN` `HIGH_SPEED_DOWNLOAD_RULES` for pure static binary/package/auto-updater CDNs (`downloads.claude.ai`, `releases.openai.com`, `persistent.oaistatic.com`, `storage.googleapis.com`, `antigravity-{cli,hub}-auto-updater-*.run.app`, `dl.google.com`, `edgedl.me.gvt1.com`, `redirector.gvt1.com`, `downloads.cursor.com`, `cursor.blob.core.windows.net`, `release-assets/objects/pkg-containers.githubusercontent.com`, `codeload.github.com`, `ghcr.io`, `cdn.playwright.dev`, `registry.npmjs.org`, `files.pythonhosted.org`, plus optional `site/profile.download_cdn_domains`).
  - Routed strictly before `AI_GOOGLE_RULES` and `GLOBAL_PROXY_RULES` across Clash/Karing, Shadowrocket (inline & `/sub/<token>/rules/download-cdn.list`), Surfboard, and Sing-box so large 320MB+ AI/dev updates (`claude update`, Codex, Antigravity, Cursor, GitHub Releases) never time out on low-bandwidth sticky US AI nodes.
  - Strictly isolates static download hosts from login/OAuth/API inference domains (`claude.ai`, `api.anthropic.com`, `chatgpt.com`, `auth.openai.com`, `api.openai.com`, `accounts.google.com`, `antigravity.google`, `generativelanguage.googleapis.com`, `cdn.oaistatic.com`, `cursor.com`, `github.com`, `pypi.org`), all of which remain in `🤖 Google & AI (干净防送中)` / `🚀 节点选择`.
  - `⚡ 下载高速 · 自动` selects only **clean (`✅`), non-HK (avoiding AI geo-blocks), non-residential, high-bandwidth (≥15 Mbps)** nodes (e.g. TW/SG/JP 20–52 Mbps / 63–155 Mbps steady) in single-file clients (Clash/Karing/Surfboard/Sing-box) and uses a rate/case-decoupled `policy-regex-filter` in `shadowrocket.conf` (ER-009, immune to Shadowrocket uppercasing and 8h `Mbps`/`ms` updates), coordinating cleanly with all 3 `google_quic_policy` modes (`reject`, `proxy`, `allow`).

## [2.3.3] - 2026-12-13

### Changed
- **ER-008 Standardized Node Naming as Default (`app/compilers.py`, `app/server.py`, `app/web_ui.py`)**: Switched default `node_name_style` from `raw` to ER-008 `compact` across all 5 client compilers (Clash/Karing, Shadowrocket, Surfboard, Sing-box, URI). Strips protocol tags (`[AnyTLS]`) and ISP/marketing noise (`BGP|CUCM`, `CMCU`, `CTCU`, `流媒体`, `高速`, `专线`, `0.5x`, `ᴬ`/`ᴮ`), normalizes every node to flag + English ISO country abbreviation + quality-ranked sequence (`✅ 🇯🇵 JP 01 · 31Mbps · 443ms`, `✅ 🇫🇷 FR · Self · 14Mbps · 1236ms`, `✅ 🇰🇷 KR · UR-01 · 5.3Mbps · 2594ms`), keeps measured bandwidth (`Mbps`) and latency (`ms`, omitting `0ms`), and fits cleanly on a single line in iOS Shadowrocket. Legacy raw airport names remain available via `?name_style=raw` or the new Web UI toggle (`POST /api/profiles/<id>/toggle-name-style`).

### Fixed
- **Shadowrocket 🇨🇳 Country Flag Hijacking (`app/compilers.py`)**: Replaced `🔴CN` with `🔴送中` (and ASCII `[CN]` with `[RISK]`) so Shadowrocket no longer parses `CN` inside poisoned node names as China and overwrites the left circular flag icon of JP/US/HK/SG/UK nodes with 🇨🇳.
- **Shadowrocket Compact No-Badge Fallback Guard (`app/compilers.py`)**: When `node_name_style=compact` runs with `show_status_badge=False` or before the first ECS audit completes, sticky/dedicated groups emit explicit classified members (with clean ISO regex fallback) instead of legacy raw-only `[AnyTLS]`/`BGP|CUCM` regexes, preventing 0-node groups; dynamic country groups are also exposed in `🤖 AI-GOOGLE`.

## [2.3.2] - 2026-12-13

### Fixed
- **ECS Split-Horizon Upstream DNS Pre-Resolution (`app/node_auditor.py`)**: Added `_pre_resolve_proxy_hosts` to pre-resolve unique upstream proxy hostnames via DNSPod JSON DoH (`120.53.53.53/resolve`, with Cloudflare `1.1.1.1/dns-query` relay fallback) and inject them into the ephemeral auditor's `hosts:` (`dns.use-hosts: true`). Fixes Alibaba Cloud ECS datacenter IPs receiving empty `NOERROR []` on split-horizon ISP-preferred domains (`cfyes.*`) so all 6 affected nodes are audited and benchmarked accurately instead of false `⚠️ 0 Mbps`.
- **Stage 1.5 Recovery Efficiency & DNSPod Secondary DoH (`app/node_auditor.py`, `app/web_ui.py`)**: Added DNSPod secondary DoH (`https://1.12.12.12/dns-query`) alongside `120.53.53.53`, fast-failed unreachable dead nodes during Stage 1.5 backoff rounds to cut audit latency, and added Chinese stage label for `retry_abnormal` in the Web UI progress bar.

## [2.3.1] - 2026-12-13

### Fixed
- **ECS Auditor False `⚠️ abnormal` DNS Race (`app/node_auditor.py`)**: Switched ephemeral auditor `proxy-server-nameserver` exclusively to DNSPod DoH (`https://120.53.53.53/dns-query`) so Alibaba Cloud ECS's 1ms `223.5.5.5` cannot win the Mihomo DNS race with empty `NOERROR` responses on Cloudflare/WS upstream hostnames (resolving 30/30 upstream hosts cleanly).
- **3-Attempt Exponential Backoff Recovery (`app/node_auditor.py`)**: Added exponential backoff retries (total 3 attempts) to `_probe_google_terms`, `_measure_cf_download`, and `_measure_cf_upload`, plus a dedicated low-concurrency (`max_workers=2`) Stage 1.5 `retry_abnormal` pass (`1.5s` → `3.0s` backoff, total 3 full attempts per failed node) so transient Stage 1 bursts no longer stamp reachable nodes as `⚠️ abnormal` with `0 Mbps`.

### Changed
- **Balanced Reference Speed Benchmark Concurrency (`app/node_auditor.py`, `app/config_store.py`, `app/server.py`)**: Changed default `site.speed_test_concurrency` from `1` to `4` (configurable `1..8`) to balance ~1.5–2 min full-fleet audit speed with relative ECS bandwidth ranking.

## [2.3.0] - 2026-12-13

### Added
- **Unified High-Availability Chained Relay Pool (`app/compilers.py`, `app/node_auditor.py`)**: Consolidated all `use_relay: true` custom proxies (UR residential + `self_hosted` VPS nodes) onto ONE unified relay group (`🔗 家宽前置中转`, default `🔗 链式前置 · 自动` strict `fallback`) backed by the full healthy AnyTLS fleet (`HK → TW → SG → JP → US → other`, 20+ nodes), followed by non-XTLS-Vision upstream backups and `DIRECT` as a final anti-blackout safety net.
- **Anti-Fraud Direct Bypass & Configurable Direct Domains (`app/rules.py`, `app/compilers.py`, `app/server.py`)**: Added China-direct-reachable anti-proxy portals (`dmit.io`, `bwh81/88/89.net`, `kiwivm.64clouds.com`, `racknerd.com`, `greencloudvps.com`, plus domestic Steam CDNs; GFW-blocked roots excluded) and optional `site/profile.direct_bypass_domains`, exposed on `/sub/<token>/rules/direct-bypass.list` (and `.yaml`) strictly between Google/AI and Global Proxy rules.
- **Formatted Compact Node Naming (`app/compilers.py`, `app/node_auditor.py`, `app/server.py`)**: Captured `city` from `ip-api.com/batch` and added opt-in `node_name_style: compact` / `?name_style=compact` (`✅ 🇫🇷 FR · Gravelines · 82Mbps · P76`, length-guarded `<= 42` chars, preserving `UR-` markers and explicit Shadowrocket group parity).
- **Self-Hosted Custom Proxy Group (`app/compilers.py`, `app/node_auditor.py`)**: Added `group: self_hosted` support (auto-grouped into its real country without polluting `🏠 家宽专线 (UR)`, isolated from `friends`, honest datacenter purity scoring).
- **Unified Google Routing Policy & Staged CN Ruleset Endpoints (`app/rules.py`, `app/ruleset_sync.py`, `app/compilers.py`, `app/server.py`)**: Unified Google ads/telemetry/FCM domains under the Google/AI group, added explicit `google_quic_policy` (`reject` / `proxy` / `allow`), raised MetaCubeX CN ruleset limit to `200_000` with `O(N * prefix_bits)` CIDR supernet deduplication, added `MAX_INLINE_CN_RULES = 500` mobile OOM guard with fast cold-cache short-circuit (~28ms on 115k entries), and exposed `/sub/<token>/rules/cn-domain.list` & `/cn-ip.list`.

### Changed
- **Serial Steady-State ECS Speed Benchmark (`app/node_auditor.py`, `app/config_store.py`)**: Changed default `site.speed_test_concurrency` from `3` to `1` (strictly serial, configurable `1..4`) so a 100 Mbps ECS pipe is never contended, upgraded the large tier to 10 MB steady-state measurement (excluding initial 0.45s slow-start ramp), and fast-skipped completely dead nodes.

### Fixed
- **Surfboard 2.37+ QUIC Policy Compatibility (`app/compilers.py`)**: Switched Surfboard Google QUIC reject rules from Shadowrocket-only `REJECT-NO-DROP` to Surfboard built-in `REJECT` (verified on real Surfboard `2.37.0`).

## [2.2.1] - 2026-12-10

### Fixed
- **Surfboard 2.37+ Proxy-Group Probe Scheme (`SR-QA-01`, `app/compilers.py`)**: Normalized all `/surfboard.conf` `fallback` and `url-test` probe URLs (including dynamic country groups) to `http://` scheme so Surfboard 2.37.0+ imports cleanly without `url is not http scheme` errors.
- **`/auto` Multi-Client UA Dispatch (`SR-QA-02`, `app/server.py`)**: Prioritized `karing` before `hiddify`/`sing-box` (fixing Karing composite UA `Karing/... sing-box ... HiddifyNext` misrouting), routed Xray URI clients (`v2rayNG`/`v2rayN`/`V2Box`/`FoXray`/`Streisand`) to `uri.txt`, and kept NekoBox/CMFA/FlClash on `clash.yaml`.
- **Sing-box 1.14 / 1.12 Dual-Mode Compatibility (`SR-QA-03`, `SR-PR2-01`, `app/compilers.py`, `app/server.py`)**: Removed deprecated `dns.independent_cache` across all Sing-box outputs; automatically emits top-level `http_clients: [{"tag": "direct_http"}]` + `http_client: "direct_http"` on `geoip-cn` for sing-box 1.14+ clients (SFA `v1.14.8+` / SFI `1.14+` or `?sb_ver=1.14`, achieving zero warnings and direct rule-set download without proxy boot EOF), while preserving `download_detour: "DIRECT"` without `http_clients` for Hiddify `v5.9.15` (sing-box 1.12).

## [2.2.0] - 2026-12-10

### Added
- **Immutable Multi-Version Audit Snapshots & Non-Blocking Reads (`app/config_store.py`, `app/node_auditor.py`)**: Retains the last 5 immutable audit snapshots (`cache/audit_snapshots/`) with atomic active-pointer flips so client subscription requests return immediately from the committed snapshot even while a full-fleet audit is running. Includes `GET /api/audit/versions`, `POST /api/audit/rollback`, and Web UI version switcher.
- **Outage Promotion Guard (`app/node_auditor.py`)**: Refuses to overwrite a healthy active snapshot when a transient ECS network outage yields 0 reachable nodes, preserving `v(N-1)` automatically.
- **Upstream Fault Isolation, Node Diff & Auto-Audit (`app/upstream_sync.py`, `app/server.py`)**: Extracts only proxy nodes + userinfo (discarding upstream rules/groups/DNS), preserves last known-good cache + 3-version history when an upstream breaks (`stale_error` + `consecutive_failures`), computes exact node diffs (`added` / `removed` / `changed` / `new_countries`), and automatically queues a background full-fleet audit whenever nodes change.
- **Dynamic 35+ Country Auto-Discovery & Auto-Grouping (`app/countries.py`, `app/compilers.py`)**: Automatically creates per-country `url-test` groups (Germany, France, Netherlands, Canada, Australia, Turkey, Argentina, India, Brazil, etc.) across Clash Meta, Shadowrocket `.conf`, Sing-box JSON, and Surfboard `.conf` whenever upstreams introduce new regions, and removes empty groups automatically with zero dangling references.
- **Badge & Query Controls (`app/server.py`, `app/compilers.py`)**: Added explicit opt-in `?stable=1` / `?speed_tag=0|1` (deterministic precedence: `speed_tag` overrides `stable`) and `?badge_style=ascii` (`[OK]` / `[CN]` / `[WARN]`) query options.
- **Security & Anti-送中 Hardening**: Redacted `/sub/<token>` and `?token=` in HTTP access logs (`SR-F04`), switched Web UI QR code loading to `X-Admin-Token` header (`SR-F04`), enforced `0700`/`0600` permissions across all config/cache/snapshot/relay files (`SR-F05`/`SR-R2-07`), validated `version_id` & rollback allowlists (`SR-R2-03`), added Google Beijing/Shanghai CN CIDR (`203.208.32.0/19`) + Google `AS15169` IPv4/IPv6 CIDRs strictly before `GEOIP,CN,DIRECT`, expanded targeted QUIC UDP/443 rejection (`gvt1`/`gvt2`/`1e100`/`goog`), and enabled Mihomo/Karing TLS/HTTP/QUIC `sniffer` (`parse-pure-ip: true`).
- **Full `pytest` + Live HTTP Integration Test Suite (`tests/test_compilers.py`)**: Added `pytest`-discoverable `test_*` functions with ephemeral `ThreadingHTTPServer` verification covering `/karing.yaml`, `/auto` UA dispatch, auth `401`/`403`, snapshot rollback, dynamic countries, and upstream diff/stale resilience.

### Fixed
- **Karing Default Badge & Bandwidth Suffix Parity (`ER-001`)**: Restored `/sub/<token>/karing.yaml` to preserve both `✅ / 🔴CN / ⚠️` status badges and `· XXMbps` average bandwidth by default (static names are strictly opt-in via `?stable=1` or `?speed_tag=0`).
- **Shadowrocket Dynamic Regex Gate (`SR-F02`)**: `compile_shadowrocket_conf` now gates `^✅` dynamic regex on `show_status_badge` rather than `show_speed_in_name`, and fixed Web UI toggle copy accordingly.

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

## [2.0.0] - 2026-12-09

### Added
- Automated 8-hour ECS full-fleet Google GeoIP (`Country version`) anti-poisoning auditor with sticky single-country fallback groups and primary hysteresis pinning.
- Android Surfboard `#!MANAGED-CONFIG` compiler (`surfboard.conf`, 6h interval) and Shadowrocket zero-maintenance `^✅` dynamic regex groups.
- 3-mode (System / Light / Dark) zero-CDN Web Console with QR codes and instant node audit trigger.
- Mihomo DNS deadlock prevention (`proxy-server-nameserver`, `direct-nameserver`, `respect-rules: true`, domestic DoH IP direct rules) and scoped UDP/443 QUIC rejection.
