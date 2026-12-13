"""Stale-safe upstream ruleset syncer (MetaCubeX primary + supplemental sources)."""

import ipaddress
import threading
import time
import requests

from .config_store import ConfigStore
from .rules import AI_GOOGLE_RULES, prune_and_merge_rules


# Google/AI sources remain separate from domestic CN sources so a CN list never
# accidentally routes Google-CN domains into the Google/AI proxy group.
# Each entry has a primary raw.githubusercontent.com URL and a jsDelivr CDN fallback.
UPSTREAM_RULESET_SOURCES = [
    {
        "id": "metacubex_google",
        "name": "MetaCubeX · Google",
        "format": "domain_list",
        "urls": [
            "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/google.list",
            "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/google.list",
        ],
    },
    {
        "id": "metacubex_google_cn",
        "name": "MetaCubeX · Google-CN (反送中)",
        "format": "domain_list",
        "urls": [
            "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/google-cn.list",
            "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/google-cn.list",
        ],
    },
    {
        "id": "metacubex_googlefcm",
        "name": "MetaCubeX · GoogleFCM",
        "format": "domain_list",
        "urls": [
            "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/googlefcm.list",
            "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/googlefcm.list",
        ],
    },
    {
        "id": "metacubex_youtube",
        "name": "MetaCubeX · YouTube",
        "format": "domain_list",
        "urls": [
            "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/youtube.list",
            "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/youtube.list",
        ],
    },
    {
        "id": "metacubex_openai",
        "name": "MetaCubeX · OpenAI",
        "format": "domain_list",
        "urls": [
            "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/openai.list",
            "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/openai.list",
        ],
    },
    {
        "id": "metacubex_anthropic",
        "name": "MetaCubeX · Anthropic",
        "format": "domain_list",
        "urls": [
            "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/anthropic.list",
            "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/anthropic.list",
        ],
    },
    {
        "id": "bm7_google",
        "name": "blackmatrix7 · Google",
        "format": "classical",
        "urls": [
            "https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Clash/Google/Google.list",
            "https://cdn.jsdelivr.net/gh/blackmatrix7/ios_rule_script@master/rule/Clash/Google/Google.list",
        ],
    },
    {
        "id": "bm7_googlefcm",
        "name": "blackmatrix7 · GoogleFCM",
        "format": "classical",
        "urls": [
            "https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Clash/GoogleFCM/GoogleFCM.list",
            "https://cdn.jsdelivr.net/gh/blackmatrix7/ios_rule_script@master/rule/Clash/GoogleFCM/GoogleFCM.list",
        ],
    },
    {
        "id": "bm7_gemini",
        "name": "blackmatrix7 · Gemini",
        "format": "classical",
        "urls": [
            "https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Clash/Gemini/Gemini.list",
            "https://cdn.jsdelivr.net/gh/blackmatrix7/ios_rule_script@master/rule/Clash/Gemini/Gemini.list",
        ],
    },
    {
        "id": "bm7_openai",
        "name": "blackmatrix7 · OpenAI",
        "format": "classical",
        "urls": [
            "https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Clash/OpenAI/OpenAI.list",
            "https://cdn.jsdelivr.net/gh/blackmatrix7/ios_rule_script@master/rule/Clash/OpenAI/OpenAI.list",
        ],
    },
    {
        "id": "bm7_claude",
        "name": "blackmatrix7 · Claude",
        "format": "classical",
        "urls": [
            "https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Clash/Claude/Claude.list",
            "https://cdn.jsdelivr.net/gh/blackmatrix7/ios_rule_script@master/rule/Clash/Claude/Claude.list",
        ],
    },
    {
        "id": "metacubex_cn_domain",
        "name": "MetaCubeX · CN domains",
        "category": "cn",
        "provider": "MetaCubeX",
        "format": "domain_list",
        "urls": [
            "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/cn.list",
            "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/cn.list",
        ],
    },
    {
        "id": "metacubex_cn_ip",
        "name": "MetaCubeX · CN IP",
        "category": "cn",
        "provider": "MetaCubeX",
        "format": "cidr_list",
        "urls": [
            "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geoip/cn.list",
            "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geoip/cn.list",
        ],
    },
]

RULESET_REFRESH_INTERVAL_SECONDS = 24 * 3600
# Real MetaCubeX geosite/cn.list has ~110k+ entries, so allow up to 200k validated entries.
MAX_RULESET_ENTRIES = 200_000
# Never inline tens of thousands of CN rules directly into mobile configs (protects iOS 50MB NE memory limit);
# full MetaCubeX CN lists remain available on dedicated /rules/cn-domain.list & /rules/cn-ip.list endpoints.
MAX_INLINE_CN_RULES = 500
SUPPORTED_RULE_TYPES = {"DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "IP-CIDR", "IP-CIDR6"}

_MERGED_CN_CACHE_LOCK = threading.Lock()
_MERGED_CN_CACHE: dict[tuple, list[tuple[str, str]]] = {}


def parse_upstream_ruleset(text: str, fmt: str) -> list[tuple[str, str]]:
    """Parse safe, client-portable rule primitives from an upstream payload."""
    out: list[tuple[str, str]] = []
    fmt = str(fmt or "").strip().lower()
    if fmt not in {"domain_list", "classical", "cidr_list"}:
        return out
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith("//") or line.startswith(";"):
            continue
        if fmt == "cidr_list":
            cidr = line.split(",", 1)[0].strip()
            try:
                network = ipaddress.ip_network(cidr, strict=False)
            except ValueError:
                continue
            out.append(("IP-CIDR6" if network.version == 6 else "IP-CIDR", str(network)))
        elif fmt == "domain_list":
            # MetaCubeX geosite .list: "+.example.com" (suffix) or "sub.example.com" (exact) or "regexp:..."
            if line.startswith("regexp:") or line.startswith("keyword:"):
                continue
            if line.startswith("full:"):
                out.append(("DOMAIN", line[5:].strip()))
            elif line.startswith("+.") or line.startswith("."):
                out.append(("DOMAIN-SUFFIX", line.lstrip("+.").strip()))
            else:
                out.append(("DOMAIN", line))
        else:
            # Classical Clash format: TYPE,VALUE[,no-resolve]
            parts = [p.strip() for p in line.split(",")]
            if len(parts) < 2:
                continue
            rt = parts[0].upper()
            val = parts[1]
            if rt in ("DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "IP-CIDR", "IP-CIDR6"):
                out.append((rt, val))
    return out


def validate_upstream_ruleset(parsed: list[tuple[str, str]], source: dict) -> None:
    """Reject malformed/implausible upstream content before replacing a good cache."""
    if not parsed:
        raise ValueError("parsed 0 rules")
    if len(parsed) > MAX_RULESET_ENTRIES:
        raise ValueError(f"parsed rule count exceeds {MAX_RULESET_ENTRIES}")
    fmt = str(source.get("format") or "").strip().lower()
    expected = {"domain_list": {"DOMAIN", "DOMAIN-SUFFIX"}, "cidr_list": {"IP-CIDR", "IP-CIDR6"}}
    if fmt in expected and not any(rt in expected[fmt] for rt, _ in parsed):
        raise ValueError(f"payload has no {fmt} rules")
    for entry in parsed:
        if not isinstance(entry, (list, tuple)) or len(entry) != 2:
            raise ValueError("malformed rule tuple")
        rt, value = str(entry[0]).upper().strip(), str(entry[1]).strip()
        if rt not in SUPPORTED_RULE_TYPES or not value:
            raise ValueError("unsupported or empty rule tuple")


def get_merged_ai_google_rules(store: ConfigStore | None) -> list[tuple[str, str]]:
    """
    Combine built-in AI_GOOGLE_RULES with all cached authoritative upstream rulesets,
    returning a suffix-pruned & CIDR-deduplicated canonical list.
    """
    combined: list[tuple[str, str]] = list(AI_GOOGLE_RULES)
    if store is not None:
        for src in UPSTREAM_RULESET_SOURCES:
            if str(src.get("category", "ai-google")) != "ai-google":
                continue
            cache = store.read_ruleset_cache(src["id"])
            for entry in cache.get("rules", []):
                if isinstance(entry, (list, tuple)) and len(entry) == 2:
                    combined.append((str(entry[0]), str(entry[1])))
    return prune_and_merge_rules(combined)


def get_merged_cn_rules(
    store: ConfigStore | None,
    max_inline: int | None = None,
    source_ids: tuple[str, ...] | None = None,
) -> list[tuple[str, str]]:
    """Return validated MetaCubeX CN domain/IP rules, keeping stale cache safe and guarding mobile inline size."""
    if store is None:
        return []
    wanted = set(source_ids) if source_ids else None
    cn_sources = [
        src for src in UPSTREAM_RULESET_SOURCES
        if str(src.get("category", "ai-google")) == "cn"
        and (wanted is None or src["id"] in wanted)
    ]
    sig_parts = []
    for src in cn_sources:
        p = store.ruleset_cache_path(src["id"])
        try:
            st = p.stat()
            sig_parts.append((str(p), st.st_mtime_ns, st.st_size))
        except OSError:
            sig_parts.append((str(p), 0, 0))
    cache_key = (tuple(sorted(wanted)) if wanted is not None else None, tuple(sig_parts))

    with _MERGED_CN_CACHE_LOCK:
        cached = _MERGED_CN_CACHE.get(cache_key)
    if cached is not None:
        if max_inline is not None and len(cached) > max_inline:
            return []
        return list(cached)

    # SR-PR3-03: Fast short-circuit on cold cache when caller only wants inline-sized CN rules.
    # Avoids reading/pruning 110k+ MetaCubeX entries (~500ms) only to discard them.
    if max_inline is not None:
        total_bytes = sum(sz for _p, _mt, sz in sig_parts)
        if total_bytes > max_inline * 256:
            # Verify lower bound on distinct irreducible buckets in O(N) without regex/CIDR parsing
            seen_buckets: set[str] = set()
            for src in cn_sources:
                cache = store.read_ruleset_cache(src["id"])
                for entry in cache.get("rules", []):
                    if not isinstance(entry, (list, tuple)) or len(entry) != 2:
                        continue
                    rt = str(entry[0]).strip().upper()
                    val = str(entry[1]).strip().lower()
                    if rt in ("DOMAIN", "DOMAIN-SUFFIX"):
                        parts = val.lstrip("+.").split(".")
                        if len(parts) >= 2:
                            seen_buckets.add("d:" + ".".join(parts[-2:]))
                    elif rt == "IP-CIDR":
                        seen_buckets.add("4:" + val.split(".", 1)[0] + ":" + val)
                    elif rt == "IP-CIDR6":
                        seen_buckets.add("6:" + val)
                    if len(seen_buckets) > max_inline:
                        return []

    combined: list[tuple[str, str]] = []
    for src in cn_sources:
        cache = store.read_ruleset_cache(src["id"])
        for entry in cache.get("rules", []):
            if isinstance(entry, (list, tuple)) and len(entry) == 2:
                combined.append((str(entry[0]), str(entry[1])))
    cached = prune_and_merge_rules(combined)
    with _MERGED_CN_CACHE_LOCK:
        if len(_MERGED_CN_CACHE) > 32:
            _MERGED_CN_CACHE.clear()
        _MERGED_CN_CACHE[cache_key] = cached

    if max_inline is not None and len(cached) > max_inline:
        return []
    return list(cached)


def build_ruleset_summary(store: ConfigStore) -> dict:
    sources_out = []
    latest_ts = 0
    ok_count = 0
    for src in UPSTREAM_RULESET_SOURCES:
        c = store.read_ruleset_cache(src["id"])
        ts = int(c.get("updated_at", 0) or 0)
        if ts > latest_ts:
            latest_ts = ts
        st = c.get("last_status", "never")
        if str(st).startswith("ok"):
            ok_count += 1
        sources_out.append({
            "id": src["id"],
            "name": src["name"],
            "category": src.get("category", "ai-google"),
            "provider": src.get("provider", "supplemental"),
            "rule_count": len(c.get("rules", [])),
            "updated_at": ts,
            "last_attempt_at": int(c.get("last_attempt_at", 0) or 0),
            "last_status": st,
            "last_error": c.get("last_error", ""),
        })
    merged = get_merged_ai_google_rules(store)
    merged_cn = get_merged_cn_rules(store)
    return {
        "total_sources": len(UPSTREAM_RULESET_SOURCES),
        "synced_sources": ok_count,
        "merged_ai_google_count": len(merged),
        "merged_cn_count": len(merged_cn),
        "latest_updated_at": latest_ts,
        "sources": sources_out,
    }


class RulesetSyncer:
    def __init__(self, store: ConfigStore):
        self.store = store
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

    def start_background(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._thread = threading.Thread(target=self._loop, name="ruleset-sync", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()

    def _loop(self) -> None:
        # Let upstream relay boot first
        self._stop_event.wait(12)
        while not self._stop_event.is_set():
            try:
                self.sync_due()
            except Exception as e:
                print(f"[rulesets] background loop error: {e}", flush=True)
            self._stop_event.wait(3600)

    def sync_due(self) -> dict:
        now = int(time.time())
        results = {}
        for src in UPSTREAM_RULESET_SOURCES:
            c = self.store.read_ruleset_cache(src["id"])
            if c.get("rules") and (now - int(c.get("updated_at", 0) or 0)) < RULESET_REFRESH_INTERVAL_SECONDS:
                continue
            results[src["id"]] = self.sync_one(src["id"])
        return results

    def sync_all(self) -> dict:
        results = {}
        for src in UPSTREAM_RULESET_SOURCES:
            results[src["id"]] = self.sync_one(src["id"])
        return {
            "sources": results,
            "summary": build_ruleset_summary(self.store),
        }

    def sync_one(self, src_id: str) -> dict:
        with self._lock:
            src = next((s for s in UPSTREAM_RULESET_SOURCES if s["id"] == src_id), None)
            if not src:
                return {"ok": False, "error": "ruleset source not found"}

            old_cache = self.store.read_ruleset_cache(src_id)
            now = int(time.time())
            cfg = self.store.get_config()
            relay_url = cfg.get("site", {}).get("relay_proxy", "").strip()
            headers = {"User-Agent": "SmartRouteHub/1.1", "Accept": "text/plain,*/*"}

            # Try relay first (GitHub raw is fast & reliable via relay from CN ECS), then direct + jsDelivr
            attempts = []
            for url in src["urls"]:
                if relay_url:
                    attempts.append((f"relay:{url}", url, {"http": relay_url, "https": relay_url}))
                attempts.append((f"direct:{url}", url, None))

            last_err = ""
            for label, url, proxies_arg in attempts:
                try:
                    resp = requests.get(url, headers=headers, proxies=proxies_arg, timeout=18, allow_redirects=True)
                    if resp.status_code != 200:
                        last_err = f"{label} -> HTTP {resp.status_code}"
                        continue
                    parsed = parse_upstream_ruleset(resp.text, src["format"])
                    try:
                        validate_upstream_ruleset(parsed, src)
                    except ValueError as validation_error:
                        last_err = f"{label} -> {validation_error}"
                        continue
                    pruned = prune_and_merge_rules(parsed)
                    if not pruned:
                        last_err = f"{label} -> no valid rules after pruning"
                        continue
                    mode = "relay" if proxies_arg else "direct"
                    payload = {
                        "source_id": src_id,
                        "name": src["name"],
                        "category": src.get("category", "ai-google"),
                        "provider": src.get("provider", "supplemental"),
                        "rules": [[rt, v] for rt, v in pruned],
                        "raw_count": len(parsed),
                        "updated_at": now,
                        "last_attempt_at": now,
                        "last_status": f"ok ({mode})",
                        "last_error": "",
                    }
                    self.store.write_ruleset_cache(src_id, payload)
                    return {"ok": True, "mode": mode, "raw_count": len(parsed), "pruned_count": len(pruned)}
                except Exception as e:
                    last_err = f"{label} -> {e}"

            # Stale-safe preservation
            old_cache["last_attempt_at"] = now
            old_cache["last_status"] = "stale_error" if old_cache.get("rules") else "error"
            old_cache["last_error"] = last_err
            self.store.write_ruleset_cache(src_id, old_cache)
            return {"ok": False, "error": last_err, "stale_count": len(old_cache.get("rules", []))}
