"""Automated 8-hour full-fleet node auditor:
- Authoritative Google 送中 GeoIP (policies.google.com/terms Country version) with retry
- Top-12 global AI & streaming service availability matrix (Google, Gemini, AI Studio, ChatGPT, Claude, OpenCode, YouTube, Netflix, Disney+, GitHub, X, Perplexity)
- Batch IP purity/residential/ASN check (ip-api.com/batch)
- Multi-tier Cloudflare speed benchmark on ALL 100% of nodes (3x RTT + jitter, 100KB small / 1MB medium / 5MB large download, 512KB upload, with retry)
- Deterministic composite scoring & sticky primary hysteresis (anti-drift across devices)
"""

import copy
import ipaddress
import os
import re
import shutil
import statistics
import subprocess
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import requests
import yaml

from .config_store import ConfigStore
from .countries import detect_country_code

INFO_NODE_RE = re.compile(
    r"剩[余餘]流量|套餐到期|到期[时時][间間]|INFI\.pw|若[无無]法|[请請][从從]官[网網]|最新[订訂][阅閱]|官[网網]|重置|续费|續費|地址|群组|频道",
    re.I,
)

POISONED_COUNTRIES = ("china", "hong kong", "macao", "macau")

TOP12_SERVICES = [
    ("google", "Google"),
    ("gemini", "Gemini"),
    ("aistudio", "AI Studio"),
    ("chatgpt", "ChatGPT"),
    ("claude", "Claude"),
    ("opencode", "OpenCode"),
    ("youtube", "YouTube"),
    ("netflix", "Netflix"),
    ("disney", "Disney+"),
    ("github", "GitHub"),
    ("x", "X / Twitter"),
    ("perplexity", "Perplexity"),
]

_UA_CHROME = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)


def find_mihomo_binary() -> str | None:
    candidates = [
        os.environ.get("SR_MIHOMO_BIN", ""),
        "/opt/smartroute-hub/bin/mihomo",
        "/Applications/Clash Party.app/Contents/Resources/sidecar/mihomo",
        shutil.which("mihomo") or "",
    ]
    for c in candidates:
        if c and os.path.isfile(c) and os.access(c, os.X_OK):
            return c
    return None


def _detect_region(name: str, google_country: str = "") -> str:
    return detect_country_code(name, google_country)


def _compute_scores(entry: dict) -> dict:
    """Compute IP purity_score (0-100) and composite_score (0-100): clean/purity/unlocks first, then speed & latency."""
    status = entry.get("status", "abnormal")
    svcs = entry.get("services") or {}
    gemini_ok = (entry.get("gemini_status") == 200) or (svcs.get("gemini", {}).get("ok") is True)
    is_hosting = bool(entry.get("is_hosting", True))
    is_proxy = bool(entry.get("is_proxy", False))
    is_ur = bool(entry.get("is_custom", False)) and str(entry.get("custom_group") or "") != "self_hosted"
    latency_ms = int(entry.get("latency_ms") or 0)
    down_mbps = float(entry.get("download_mbps") or entry.get("speed_mbps") or 0.0)
    up_mbps = float(entry.get("upload_mbps") or 0.0)
    # Average bandwidth across measured directions (download & upload)
    if down_mbps > 0 and up_mbps > 0:
        avg_mbps = round((down_mbps + up_mbps) / 2.0, 1)
    else:
        avg_mbps = round(max(down_mbps, up_mbps), 1)
    entry["speed_mbps"] = avg_mbps
    entry["download_mbps"] = round(down_mbps, 1)
    entry["upload_mbps"] = round(up_mbps, 1)

    unlock_count = sum(1 for k, _ in TOP12_SERVICES if svcs.get(k, {}).get("ok"))
    entry["unlock_count"] = unlock_count

    if status == "abnormal":
        purity = 0
        composite = round(min(5.0, (avg_mbps / 20.0) * 5.0), 1) if avg_mbps > 0 else 0.0
    elif status == "poisoned":
        purity = 12 if not is_proxy else 8
        speed_bonus = min(avg_mbps, 80.0) / 80.0 * 8.0
        lat_bonus = max(0.0, 1.0 - latency_ms / 1500.0) * 5.0 if latency_ms > 0 else 0.0
        composite = round(min(25.0, 10.0 + speed_bonus + lat_bonus), 1)
    else:
        if is_ur or (not is_hosting and not is_proxy):
            purity = 92
        elif not is_proxy:
            purity = 76
        else:
            purity = 64
        if gemini_ok:
            purity = min(100, purity + 6)
        if entry.get("google_captcha"):
            purity = max(35, purity - 25)

        # Composite: Purity 45%, Top-12 Service Unlocks 10%, Avg Bandwidth 28%, Latency 17%
        unlock_part = (unlock_count / float(len(TOP12_SERVICES))) * 10.0
        speed_part = min(avg_mbps, 60.0) / 60.0 * 28.0
        lat_part = max(0.0, 1.0 - latency_ms / 1200.0) * 17.0 if latency_ms > 0 else 5.0
        composite = round(purity * 0.45 + unlock_part + speed_part + lat_part, 1)

    entry["purity_score"] = int(purity)
    entry["composite_score"] = float(composite)
    return entry


def _is_ip_literal(value: str) -> bool:
    try:
        ipaddress.ip_address(str(value or "").strip())
        return True
    except ValueError:
        return False


def _extract_valid_dns_ipv4(payload: object) -> str:
    """Extract first valid routable IPv4 A record from a DoH JSON response with Status==0 (SR-PR6-02)."""
    if not isinstance(payload, dict):
        return ""
    if payload.get("Status") != 0:
        return ""
    ans = payload.get("Answer")
    if not isinstance(ans, list):
        return ""
    for rec in ans:
        if not isinstance(rec, dict) or rec.get("type") != 1:
            continue
        raw_ip = str(rec.get("data") or "").strip()
        try:
            addr = ipaddress.IPv4Address(raw_ip)
        except ValueError:
            continue
        if addr.is_unspecified or addr.is_loopback or addr.is_multicast or addr.is_link_local or addr.is_reserved:
            continue
        return str(addr)
    return ""


def _pre_resolve_proxy_hosts(nodes: list[dict], relay_proxy: str = "") -> dict[str, str]:
    """Pre-resolve unique non-IP proxy server hostnames into Mihomo `hosts` (`use-hosts: true`).

    Cloudflare/ISP split-horizon domains (e.g. `cfyes.*`) can return empty `NOERROR []` to
    wire-format DoH queries originating from datacenter ECS IPs, while DNSPod JSON `/resolve`
    (or Cloudflare DoH via relay) returns valid reachable IPv4 addresses.
    """
    hosts = sorted({
        str(n.get("server") or "").strip().lower()
        for n in nodes
        if str(n.get("server") or "").strip()
        and not _is_ip_literal(str(n.get("server") or "").strip())
        and ":" not in str(n.get("server") or "")
    })
    if not hosts:
        return {}

    proxies_arg = {"http": relay_proxy, "https": relay_proxy} if relay_proxy else None

    def _resolve_one(host: str) -> tuple[str, str]:
        # 1. DNSPod JSON API (returns ISP-reachable A records even from datacenter ECS)
        try:
            r = requests.get(f"https://120.53.53.53/resolve?name={host}&type=A", timeout=4)
            if r.status_code == 200:
                ip = _extract_valid_dns_ipv4(r.json())
                if ip:
                    return host, ip
        except Exception:
            pass
        # 2. Cloudflare JSON DoH via relay fallback
        if proxies_arg:
            try:
                r = requests.get(
                    f"https://1.1.1.1/dns-query?name={host}&type=A",
                    headers={"Accept": "application/dns-json"},
                    proxies=proxies_arg,
                    timeout=5,
                )
                if r.status_code == 200:
                    ip = _extract_valid_dns_ipv4(r.json())
                    if ip:
                        return host, ip
            except Exception:
                pass
        return host, ""

    out: dict[str, str] = {}
    with ThreadPoolExecutor(max_workers=min(8, len(hosts))) as ex:
        for h, ip in ex.map(_resolve_one, hosts):
            if ip:
                out[h] = ip
    return out


def _query_ip_purity_batch(ips: list[str], relay_proxy: str = "") -> dict[str, dict]:
    """Batch query unique IPv4 exit IPs via ip-api.com/batch (1 HTTP call, zero API key)."""
    uniq_ips = sorted({ip for ip in ips if ip and ip != "-" and ":" not in ip})
    if not uniq_ips:
        return {}
    out: dict[str, dict] = {}
    proxies_arg = {"http": relay_proxy, "https": relay_proxy} if relay_proxy else None
    url = "http://ip-api.com/batch?fields=query,status,countryCode,city,isp,org,as,mobile,proxy,hosting"
    for i in range(0, len(uniq_ips), 90):
        chunk = uniq_ips[i : i + 90]
        for p_arg in (None, proxies_arg) if proxies_arg else (None,):
            try:
                r = requests.post(url, json=chunk, timeout=10, proxies=p_arg)
                if r.status_code == 200:
                    data = r.json()
                    if isinstance(data, list):
                        for item in data:
                            if isinstance(item, dict) and item.get("status") == "success" and item.get("query"):
                                out[item["query"]] = {
                                    "ip_country": item.get("countryCode", ""),
                                    "city": item.get("city", ""),
                                    "isp": item.get("isp", ""),
                                    "org": item.get("org", ""),
                                    "asn": item.get("as", ""),
                                    "is_mobile": bool(item.get("mobile", False)),
                                    "is_proxy": bool(item.get("proxy", False)),
                                    "is_hosting": bool(item.get("hosting", True)),
                                }
                    break
            except Exception:
                continue
    return out


def _backoff_sleep(attempt: int, base: float = 0.6) -> None:
    """Exponential backoff sleep between failed probe/benchmark attempts."""
    time.sleep(base * (2 ** max(0, int(attempt))))


def _measure_cf_download(
    px: dict,
    size_bytes: int,
    max_secs: float,
    retries: int = 3,
    steady_state: bool = False,
) -> float:
    """Measure Cloudflare download throughput (Mbps) for a given payload size with retries.

    When steady_state=True (large tier), excludes the initial 0.45s TCP slow-start/TLS ramp
    if sufficient post-ramp bytes arrive so sustained throughput reflects real pipe speed
    (including fast 80-100Mbps nodes completing 10MB in ~0.9-1.1s).
    """
    url = f"https://speed.cloudflare.com/__down?bytes={size_bytes}"
    for attempt in range(retries):
        try:
            t0 = time.monotonic()
            total = 0
            ramp_t: float | None = None
            ramp_bytes = 0
            with requests.get(url, proxies=px, timeout=(4, max_secs + 1.0), stream=True) as resp:
                if resp.status_code == 200:
                    for chunk in resp.iter_content(chunk_size=65536):
                        if chunk:
                            total += len(chunk)
                        now = time.monotonic()
                        if steady_state and ramp_t is None and (now - t0) >= 0.45:
                            ramp_t = now
                            ramp_bytes = total
                        if now - t0 >= max_secs:
                            break
            t_end = time.monotonic()
            elapsed = max(0.03, t_end - t0)
            if total >= min(16384, size_bytes // 2):
                if (
                    steady_state
                    and ramp_t is not None
                    and elapsed >= 0.9
                    and (t_end - ramp_t) >= 0.3
                    and (total - ramp_bytes) >= 262_144
                ):
                    return round(((total - ramp_bytes) * 8.0) / ((t_end - ramp_t) * 1_000_000.0), 2)
                return round((total * 8.0) / (elapsed * 1_000_000.0), 2)
        except Exception:
            pass
        if attempt + 1 < retries:
            _backoff_sleep(attempt, base=0.5)
    return 0.0


def _measure_cf_upload(px: dict, size_bytes: int = 512000, max_secs: float = 5.5, retries: int = 3) -> float:
    """Measure Cloudflare upload throughput (Mbps) via POST https://speed.cloudflare.com/__up."""
    payload = b"0" * size_bytes
    for attempt in range(retries):
        try:
            t0 = time.monotonic()
            resp = requests.post(
                "https://speed.cloudflare.com/__up",
                data=payload,
                proxies=px,
                timeout=(4, max_secs),
                headers={"Content-Type": "application/octet-stream"},
            )
            elapsed = max(0.03, time.monotonic() - t0)
            if resp.status_code in (200, 204):
                return round((size_bytes * 8.0) / (elapsed * 1_000_000.0), 2)
        except Exception:
            pass
        if attempt + 1 < retries:
            _backoff_sleep(attempt, base=0.5)
    return 0.0


def _probe_google_terms(px: dict, retries: int = 3) -> tuple[str, bool, str]:
    """Return (status: clean|poisoned|abnormal, google_captcha, google_country)."""
    for attempt in range(retries):
        try:
            rg = requests.get(
                "https://policies.google.com/terms?hl=en",
                proxies=px,
                headers={"Accept-Language": "en-US,en;q=0.9", "User-Agent": _UA_CHROME},
                timeout=7,
                allow_redirects=True,
            )
            if rg.status_code == 200:
                html = rg.text
                idx = html.find("Country version:")
                if idx != -1:
                    snip = re.sub(r"<[^>]+>", " ", html[idx : idx + 180])
                    snip = re.sub(r"\s+", " ", snip).strip()
                    m = re.match(r"Country version:\s*(.+?)(?:\s+What|\s+Effective|\s+We\b|$)", snip)
                    gc = m.group(1).strip() if m else snip[:32]
                    st = "poisoned" if any(bad in gc.lower() for bad in POISONED_COUNTRIES) else "clean"
                    return st, False, gc
                if "sorry/index" in html or "unusual traffic" in html:
                    return "abnormal", True, ""
        except Exception:
            pass
        if attempt + 1 < retries:
            _backoff_sleep(attempt, base=0.8)
    return "abnormal", False, ""


def _probe_top12_services(px: dict, entry: dict) -> dict:
    """Probe Top-12 overseas AI, Google, dev, and streaming services through node proxy (parallel per node)."""
    svcs: dict[str, dict] = {}
    hdrs = {"User-Agent": _UA_CHROME, "Accept-Language": "en-US,en;q=0.9"}

    # 1. Google (from authoritative terms check)
    svcs["google"] = {
        "ok": entry["status"] == "clean",
        "detail": entry["google_country"] or ("CAPTCHA" if entry.get("google_captcha") else "FAIL"),
    }

    # First check ChatGPT trace (fast & populates exit_ip + cf_loc needed by other checks)
    try:
        r = requests.get("https://chatgpt.com/cdn-cgi/trace", proxies=px, timeout=4.5)
        loc_code = ""
        if r.status_code == 200:
            for line in r.text.splitlines():
                if line.startswith("ip=") and not entry["exit_ip"]:
                    entry["exit_ip"] = line.split("=", 1)[1].strip()
                elif line.startswith("loc="):
                    loc_code = line.split("=", 1)[1].strip()
                    entry["cf_loc"] = loc_code
            ok = loc_code not in ("", "CN", "HK", "MO", "RU")
            svcs["chatgpt"] = {"ok": ok, "detail": loc_code or "200"}
        else:
            svcs["chatgpt"] = {"ok": False, "detail": f"HTTP {r.status_code}"}
    except Exception:
        svcs["chatgpt"] = {"ok": False, "detail": "Timeout"}

    # Fast-path completely dead node (no RTT, no Google Terms/CAPTCHA, no ChatGPT trace)
    if entry["latency_ms"] == 0 and entry["status"] == "abnormal" and not entry.get("google_captcha") and not entry["exit_ip"]:
        for k, _ in TOP12_SERVICES:
            svcs.setdefault(k, {"ok": False, "detail": "Unreachable"})
        return svcs

    def _chk_gemini():
        try:
            r = requests.get("https://gemini.google.com/", proxies=px, headers=hdrs, timeout=4.5, allow_redirects=False)
            loc = r.headers.get("Location") or ""
            ok = r.status_code in (200, 301, 302) and ("sorry/index" not in loc) and (entry["status"] == "clean")
            entry["gemini_status"] = r.status_code
            return "gemini", {"ok": ok, "detail": f"HTTP {r.status_code}"}
        except Exception:
            return "gemini", {"ok": False, "detail": "Timeout"}

    def _chk_aistudio():
        try:
            r = requests.get("https://aistudio.google.com/", proxies=px, headers=hdrs, timeout=4.5, allow_redirects=False)
            ok = r.status_code in (200, 301, 302, 307) and (entry["status"] == "clean")
            return "aistudio", {"ok": ok, "detail": f"HTTP {r.status_code}"}
        except Exception:
            return "aistudio", {"ok": False, "detail": "Timeout"}

    def _chk_claude():
        try:
            r = requests.get("https://claude.ai/cdn-cgi/trace", proxies=px, timeout=4.5)
            loc_code = ""
            if r.status_code == 200:
                for line in r.text.splitlines():
                    if line.startswith("loc="):
                        loc_code = line.split("=", 1)[1].strip()
                ok = loc_code not in ("", "CN", "HK", "MO", "RU")
                return "claude", {"ok": ok, "detail": loc_code or "200"}
            return "claude", {"ok": False, "detail": f"HTTP {r.status_code}"}
        except Exception:
            return "claude", {"ok": False, "detail": "Timeout"}

    def _chk_opencode():
        try:
            r = requests.get("https://opencode.ai/zen/v1/models", proxies=px, timeout=4.5)
            ok = (r.status_code == 200) and (entry.get("cf_loc") not in ("CN", "HK"))
            return "opencode", {"ok": ok, "detail": f"HTTP {r.status_code}"}
        except Exception:
            return "opencode", {"ok": False, "detail": "Timeout"}

    def _chk_youtube():
        try:
            r = requests.get("https://www.youtube.com/generate_204", proxies=px, timeout=4)
            ok = r.status_code in (200, 204) and (entry["status"] == "clean")
            return "youtube", {"ok": ok, "detail": entry["google_country"] or f"HTTP {r.status_code}"}
        except Exception:
            return "youtube", {"ok": False, "detail": "Timeout"}

    def _chk_netflix():
        try:
            r = requests.get("https://www.netflix.com/title/70143836", proxies=px, headers=hdrs, timeout=4.5, allow_redirects=False)
            if r.status_code == 200:
                return "netflix", {"ok": True, "detail": "完整解锁"}
            if r.status_code in (301, 302, 404):
                return "netflix", {"ok": True, "detail": "仅自制剧"}
            return "netflix", {"ok": False, "detail": f"HTTP {r.status_code}"}
        except Exception:
            return "netflix", {"ok": False, "detail": "Timeout"}

    def _chk_disney():
        try:
            r = requests.get("https://www.disneyplus.com/", proxies=px, headers=hdrs, timeout=4.5, allow_redirects=False)
            ok = r.status_code in (200, 301, 302, 307) and (entry.get("cf_loc") not in ("CN", "RU"))
            return "disney", {"ok": ok, "detail": f"HTTP {r.status_code}"}
        except Exception:
            return "disney", {"ok": False, "detail": "Timeout"}

    def _chk_github():
        try:
            r = requests.get("https://api.github.com/zen", proxies=px, timeout=4)
            return "github", {"ok": r.status_code in (200, 403), "detail": f"HTTP {r.status_code}"}
        except Exception:
            return "github", {"ok": False, "detail": "Timeout"}

    def _chk_x():
        try:
            r = requests.head("https://x.com/", proxies=px, headers=hdrs, timeout=4, allow_redirects=False)
            return "x", {"ok": r.status_code in (200, 301, 302, 307, 403), "detail": f"HTTP {r.status_code}"}
        except Exception:
            return "x", {"ok": False, "detail": "Timeout"}

    def _chk_perplexity():
        try:
            r = requests.get("https://www.perplexity.ai/cdn-cgi/trace", proxies=px, timeout=4)
            loc_code = ""
            if r.status_code == 200:
                for line in r.text.splitlines():
                    if line.startswith("loc="):
                        loc_code = line.split("=", 1)[1].strip()
                return "perplexity", {"ok": loc_code not in ("", "CN", "HK", "MO"), "detail": loc_code or "200"}
            return "perplexity", {"ok": False, "detail": f"HTTP {r.status_code}"}
        except Exception:
            return "perplexity", {"ok": False, "detail": "Timeout"}

    checks = [_chk_gemini, _chk_aistudio, _chk_claude, _chk_opencode, _chk_youtube, _chk_netflix, _chk_disney, _chk_github, _chk_x, _chk_perplexity]
    with ThreadPoolExecutor(max_workers=5) as inner_ex:
        for k, v in inner_ex.map(lambda fn: fn(), checks):
            svcs[k] = v

    return svcs


class NodeAuditor:
    """Periodic 8-hour full-fleet node auditor running ephemeral isolated mihomo listeners."""

    def __init__(self, store: ConfigStore, mihomo_bin: str | None = None):
        self.store = store
        self.mihomo_bin = mihomo_bin or find_mihomo_binary()
        self._run_lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._progress_lock = threading.Lock()
        self._worker_active = False
        self._pending_rerun: tuple[str, dict | None] | None = None
        self._progress = {
            "running": False,
            "started_at": 0,
            "stage": "idle",
            "done": 0,
            "total": 0,
            "trigger_reason": "",
            "last_error": "",
        }

    def get_progress(self) -> dict:
        with self._progress_lock:
            return dict(self._progress)

    def _set_progress(self, **kwargs) -> None:
        with self._progress_lock:
            self._progress.update(kwargs)

    def start_background(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._thread = threading.Thread(target=self._loop, name="node-auditor", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()

    def _loop(self) -> None:
        self._stop_event.wait(25)
        while not self._stop_event.is_set():
            try:
                cfg = self.store.get_config()
                interval_h = max(2, min(24, int(cfg.get("site", {}).get("audit_interval_hours", 8) or 8)))
                audit = self.store.read_node_audit()
                last_at = int(audit.get("updated_at", 0) or 0)
                if not audit.get("nodes") or (time.time() - last_at) >= interval_h * 3600:
                    self.trigger_async(trigger_reason="scheduled")
            except Exception as e:
                print(f"[audit] background loop error: {e}", flush=True)
            self._stop_event.wait(600)

    def trigger_async(self, trigger_reason: str = "manual", node_diff: dict | None = None) -> bool:
        with self._progress_lock:
            if self._worker_active or self._progress.get("running"):
                # SR-R2-05: Atomically coalesce concurrent triggers before worker thread even enters run_audit
                self._pending_rerun = (trigger_reason, node_diff)
                return False
            self._worker_active = True
        t = threading.Thread(
            target=self._run_with_followup,
            args=(trigger_reason, node_diff),
            name="node-audit-async",
            daemon=True,
        )
        t.start()
        return True

    def _run_with_followup(self, trigger_reason: str, node_diff: dict | None) -> None:
        reason, diff = trigger_reason, node_diff
        try:
            while True:
                try:
                    self.run_audit(trigger_reason=reason, node_diff=diff)
                except Exception as e:
                    print(f"[audit] async worker run error ({reason}): {e}", flush=True)
                with self._progress_lock:
                    nxt = self._pending_rerun
                    self._pending_rerun = None
                    if not nxt:
                        self._worker_active = False
                        return
                reason, diff = nxt
        finally:
            with self._progress_lock:
                self._worker_active = False

    def _collect_all_unique_proxies(self) -> list[dict]:
        cfg = self.store.get_config()
        nodes: list[dict] = []
        seen: set[str] = set()

        def add(
            p: dict,
            is_custom: bool,
            use_relay: bool,
            source_label: str,
            custom_group: str = "",
            relay_filter: str = "",
        ) -> None:
            cp = copy.deepcopy(p)
            base_name = str(cp.get("name", "")).strip()
            if not base_name or INFO_NODE_RE.search(base_name) or cp.get("type") == "direct":
                return
            name = base_name
            idx = 2
            while name in seen:
                name = f"{base_name} #{idx}"
                idx += 1
            seen.add(name)
            cp["name"] = name
            cp["_audit_meta"] = {
                "is_custom": is_custom,
                "use_relay": use_relay,
                "source": source_label,
                "custom_group": custom_group,
                "relay_filter": str(relay_filter or "").strip().lower(),
                "proxy_type": str(cp.get("type") or "").strip().lower(),
                "flow": str(cp.get("flow") or "").strip().lower(),
            }
            nodes.append(cp)

        for item in cfg.get("custom_proxies", []):
            if not item.get("enabled", True):
                continue
            p = copy.deepcopy(item.get("proxy") or {})
            if not p.get("server"):
                continue
            p["name"] = item.get("name") or p.get("name") or item["id"]
            grp = str(item.get("group") or "custom")
            add(
                p,
                True,
                bool(item.get("use_relay", False)),
                grp,
                custom_group=grp,
                relay_filter=str(item.get("relay_filter") or ""),
            )

        for u in cfg.get("upstreams", []):
            if not u.get("enabled", True):
                continue
            cache = self.store.read_upstream_cache(u["id"])
            prefix = u.get("tag_prefix", "")
            for p in cache.get("proxies", []):
                cp = copy.deepcopy(p)
                if prefix and not str(cp.get("name", "")).startswith(prefix):
                    cp["name"] = f"{prefix}{cp.get('name', '')}"
                add(cp, False, False, u.get("name") or u["id"])

        return nodes

    def run_audit(self, trigger_reason: str = "scheduled", node_diff: dict | None = None) -> dict:
        if not self._run_lock.acquire(blocking=False):
            return {"ok": False, "error": "audit already running"}
        mihomo_bin = self.mihomo_bin or find_mihomo_binary()
        if not mihomo_bin:
            self._run_lock.release()
            err = "mihomo binary not found for node audit"
            self._set_progress(running=False, stage="error", last_error=err)
            return {"ok": False, "error": err}

        started = int(time.time())
        sandbox = Path(tempfile.mkdtemp(prefix="sr_audit_"))
        proc = None
        try:
            all_nodes = self._collect_all_unique_proxies()
            total = len(all_nodes)
            self._set_progress(
                running=True,
                started_at=started,
                stage="starting_mihomo",
                done=0,
                total=total,
                trigger_reason=trigger_reason,
                last_error="",
            )
            if total == 0:
                self._set_progress(running=False, stage="idle", done=0, total=0)
                return {"ok": True, "total": 0}

            airport_nodes_list = [n for n in all_nodes if not n["_audit_meta"]["is_custom"]]
            airport_names = [n["name"] for n in airport_nodes_list]

            def _unified_relay_rank(n: dict) -> tuple[int, int, str]:
                nm = n["name"]
                meta = n["_audit_meta"]
                is_anytls = meta.get("proxy_type") == "anytls" or "anytls" in nm.lower()
                is_vision = "vision" in str(meta.get("flow") or "").lower()
                tier = 0 if is_anytls else (2 if is_vision else 1)
                if "HK" in nm or "香港" in nm:
                    reg = 0
                elif "US" in nm or "美国" in nm or "美國" in nm:
                    reg = 1
                elif "TW" in nm or "台湾" in nm or "台灣" in nm:
                    reg = 2
                elif "SG" in nm or "新加坡" in nm:
                    reg = 3
                elif "JP" in nm or "日本" in nm:
                    reg = 4
                else:
                    reg = 5
                return (tier, reg, nm)

            # Unified high-availability AUDIT-RELAY: all AnyTLS (HK->US->TW->SG->JP->other) -> non-Vision backups -> DIRECT
            non_vision_relays = [
                n["name"]
                for n in sorted(
                    [n for n in airport_nodes_list if "vision" not in str(n["_audit_meta"].get("flow") or "").lower()],
                    key=_unified_relay_rank,
                )
            ]
            relay_pool = non_vision_relays or airport_names

            proxies_clean = []
            listeners = []
            port_map: dict[str, int] = {}
            meta_map: dict[str, dict] = {}
            base_port = 38100

            for idx, n in enumerate(all_nodes):
                meta = n["_audit_meta"]
                cp = {k: v for k, v in n.items() if not k.startswith("_")}
                if meta["use_relay"] and relay_pool:
                    cp["dialer-proxy"] = "AUDIT-RELAY"
                proxies_clean.append(cp)
                pt = base_port + idx
                listeners.append({
                    "name": f"aud-{idx}",
                    "type": "mixed",
                    "port": pt,
                    "listen": "127.0.0.1",
                    "proxy": cp["name"],
                })
                port_map[cp["name"]] = pt
                meta_map[cp["name"]] = meta

            cfg_boot = self.store.get_config()
            relay_url_boot = cfg_boot.get("site", {}).get("relay_proxy", "").strip()
            pre_hosts = _pre_resolve_proxy_hosts(proxies_clean, relay_proxy=relay_url_boot)

            mihomo_cfg = {
                "mode": "rule",
                "log-level": "silent",
                "ipv6": False,
                "unified-delay": True,
                "tcp-concurrent": True,
                **({"hosts": pre_hosts} if pre_hosts else {}),
                "dns": {
                    "enable": True,
                    "ipv6": False,
                    "use-hosts": True,
                    "enhanced-mode": "redir-host",
                    # Use DNSPod primary + secondary DoH for proxy-server-nameserver (plus pre-resolved hosts)
                    # so Alibaba Cloud ECS's 1ms 223.5.5.5 cannot win DNS races with empty NOERROR.
                    "default-nameserver": ["119.29.29.29", "223.5.5.5"],
                    "proxy-server-nameserver": ["https://120.53.53.53/dns-query", "https://1.12.12.12/dns-query"],
                    "nameserver": ["https://120.53.53.53/dns-query", "https://1.12.12.12/dns-query", "https://223.5.5.5/dns-query"],
                },
                "proxies": proxies_clean,
                "proxy-groups": [
                    {
                        "name": "AUDIT-RELAY",
                        "type": "fallback",
                        "proxies": (relay_pool[:40] + ["DIRECT"]) if relay_pool else ["DIRECT"],
                        "url": "https://www.gstatic.com/generate_204",
                        "interval": 300,
                        "timeout": 5000,
                    }
                ],
                "listeners": listeners,
                "rules": ["MATCH,DIRECT"],
            }
            cfg_path = sandbox / "audit-mihomo.yaml"
            cfg_path.write_text(yaml.safe_dump(mihomo_cfg, allow_unicode=True, sort_keys=False, width=1000), encoding="utf-8")

            proc = subprocess.Popen(
                [mihomo_bin, "-d", str(sandbox), "-f", str(cfg_path)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            time.sleep(2.2)
            if proc.poll() is not None:
                raise RuntimeError(f"ephemeral audit mihomo exited early (code={proc.returncode})")

            # Stage 1: 3x RTT/Jitter + Google 送中 + Top-12 Overseas Service Matrix (10 workers)
            self._set_progress(stage="geo_and_services", done=0, total=total)
            done_counter = {"n": 0}
            counter_lock = threading.Lock()

            def probe_geo_and_services(name: str) -> dict:
                pt = port_map[name]
                px = {"http": f"http://127.0.0.1:{pt}", "https": f"http://127.0.0.1:{pt}"}
                meta = meta_map[name]
                entry = {
                    "name": name,
                    "source": meta["source"],
                    "is_custom": meta["is_custom"],
                    "custom_group": meta.get("custom_group", ""),
                    "status": "abnormal",
                    "exit_ip": "",
                    "cf_loc": "",
                    "google_country": "",
                    "google_captcha": False,
                    "gemini_status": 0,
                    "latency_ms": 0,
                    "jitter_ms": 0,
                    "speed_small_mbps": 0.0,
                    "speed_medium_mbps": 0.0,
                    "speed_large_mbps": 0.0,
                    "download_mbps": 0.0,
                    "upload_mbps": 0.0,
                    "speed_mbps": 0.0,
                    "services": {},
                    "unlock_count": 0,
                    "city": "",
                    "isp": "",
                    "org": "",
                    "asn": "",
                    "is_hosting": True,
                    "is_proxy": False,
                    "ip_type": "unknown",
                    "retry_count": 0,
                    "region": _detect_region(name),
                    "checked_at": int(time.time()),
                }

                def _run_probe_once(target_entry: dict, google_retries: int = 3) -> None:
                    # 1a. 3-sample RTT + Jitter check
                    rtts = []
                    for _ in range(3):
                        try:
                            t0 = time.monotonic()
                            r204 = requests.get("https://www.gstatic.com/generate_204", proxies=px, timeout=5)
                            if r204.status_code in (200, 204):
                                rtts.append((time.monotonic() - t0) * 1000.0)
                        except Exception:
                            pass
                    if rtts:
                        target_entry["latency_ms"] = int(round(sum(rtts) / len(rtts)))
                        target_entry["jitter_ms"] = int(round(statistics.pstdev(rtts))) if len(rtts) >= 2 else 0

                    # 1b. Authoritative Google Country version (exponential backoff retries)
                    st, cap, gc = _probe_google_terms(px, retries=google_retries)
                    target_entry["status"] = st
                    target_entry["google_captcha"] = cap
                    target_entry["google_country"] = gc

                    # 1c. Top-12 global AI / dev / streaming service unlock matrix (also grabs exit IP + CF loc)
                    target_entry["services"] = _probe_top12_services(px, target_entry)

                    if not target_entry["exit_ip"]:
                        try:
                            rip = requests.get("https://api.ipify.org", proxies=px, timeout=5)
                            if rip.status_code == 200 and rip.text.strip():
                                target_entry["exit_ip"] = rip.text.strip()[:45]
                        except Exception:
                            pass

                    target_entry["region"] = _detect_region(name, target_entry["google_country"])

                _run_probe_once(entry, google_retries=3)
                with counter_lock:
                    done_counter["n"] += 1
                    self._set_progress(done=done_counter["n"])
                return entry

            with ThreadPoolExecutor(max_workers=10) as ex:
                entries = list(ex.map(probe_geo_and_services, [n["name"] for n in all_nodes]))

            # Stage 1.5: Dedicated low-concurrency exponential-backoff recovery for abnormal nodes
            # Total 3 full probe attempts per failed node (Initial Stage 1 + Recovery Round 1 + Recovery Round 2)
            # before a node is declared ⚠️ abnormal — eliminates transient Stage 1 burst false positives!
            def _reprobe_single(target_entry: dict) -> None:
                pt = port_map[target_entry["name"]]
                px = {"http": f"http://127.0.0.1:{pt}", "https": f"http://127.0.0.1:{pt}"}
                rtts = []
                for _ in range(2):
                    try:
                        t0 = time.monotonic()
                        r204 = requests.get("https://www.gstatic.com/generate_204", proxies=px, timeout=6)
                        if r204.status_code in (200, 204):
                            rtts.append((time.monotonic() - t0) * 1000.0)
                    except Exception:
                        pass
                if rtts:
                    target_entry["latency_ms"] = int(round(sum(rtts) / len(rtts)))
                    target_entry["jitter_ms"] = int(round(statistics.pstdev(rtts))) if len(rtts) >= 2 else 0
                st, cap, gc = _probe_google_terms(px, retries=1)
                target_entry["status"] = st
                target_entry["google_captcha"] = cap
                target_entry["google_country"] = gc
                if st != "abnormal" or cap or rtts:
                    target_entry["services"] = _probe_top12_services(px, target_entry)
                    if not target_entry["exit_ip"]:
                        try:
                            rip = requests.get("https://api.ipify.org", proxies=px, timeout=5)
                            if rip.status_code == 200 and rip.text.strip():
                                target_entry["exit_ip"] = rip.text.strip()[:45]
                        except Exception:
                            pass
                target_entry["region"] = _detect_region(target_entry["name"], target_entry["google_country"])
                target_entry["checked_at"] = int(time.time())

            for retry_round, delay_s in enumerate((1.5, 3.0), start=1):
                pending_abn = [e for e in entries if e["status"] == "abnormal" and not e.get("google_captcha")]
                if not pending_abn:
                    break
                time.sleep(delay_s)
                self._set_progress(stage="retry_abnormal", done=0, total=len(pending_abn))
                r_counter = {"n": 0}

                def _retry_worker(e: dict) -> None:
                    e["retry_count"] = retry_round
                    _reprobe_single(e)
                    with counter_lock:
                        r_counter["n"] += 1
                        self._set_progress(done=r_counter["n"])

                with ThreadPoolExecutor(max_workers=2) as rex:
                    list(rex.map(_retry_worker, pending_abn))

            # Stage 2: Batch IP purity lookup via ip-api.com/batch
            self._set_progress(stage="ip_purity")
            cfg = self.store.get_config()
            relay_url = cfg.get("site", {}).get("relay_proxy", "").strip()
            ip_meta = _query_ip_purity_batch([e["exit_ip"] for e in entries], relay_proxy=relay_url)
            for e in entries:
                info = ip_meta.get(e["exit_ip"])
                is_residential_custom = bool(e["is_custom"]) and e.get("custom_group") != "self_hosted"
                if info:
                    e["city"] = info.get("city", "")
                    e["isp"] = info.get("isp", "")
                    e["org"] = info.get("org", "")
                    e["asn"] = info.get("asn", "")
                    e["is_hosting"] = info.get("is_hosting", True)
                    e["is_proxy"] = info.get("is_proxy", False)
                    if is_residential_custom or (not e["is_hosting"] and not e["is_proxy"]):
                        e["ip_type"] = "residential"
                    elif info.get("is_mobile"):
                        e["ip_type"] = "mobile"
                    else:
                        e["ip_type"] = "datacenter"
                elif is_residential_custom:
                    e["is_hosting"] = False
                    e["ip_type"] = "residential"

            # Stage 3: Multi-tier Cloudflare Speed Benchmark (Small 100KB + Medium 1MB + Steady-State Large 10MB + Upload 512KB)
            # Default concurrency=4 (balanced 3-5 sweet spot, configurable 1..8) finishes full-fleet ECS reference benchmark in ~1.5-2 min.
            speed_workers = max(1, min(8, int(cfg.get("site", {}).get("speed_test_concurrency", 4) or 4)))
            self._set_progress(stage="speed_test", done=0, total=len(entries))
            sp_counter = {"n": 0}

            def probe_speed_full(entry: dict) -> None:
                pt = port_map[entry["name"]]
                px = {"http": f"http://127.0.0.1:{pt}", "https": f"http://127.0.0.1:{pt}"}

                is_dead = entry["latency_ms"] == 0 and entry["status"] == "abnormal" and not entry.get("google_captcha") and not entry["exit_ip"]
                if is_dead:
                    sp_small = _measure_cf_download(px, 100_000, max_secs=2.0, retries=1)
                    if sp_small <= 0:
                        with counter_lock:
                            sp_counter["n"] += 1
                            self._set_progress(done=sp_counter["n"])
                        return
                else:
                    sp_small = _measure_cf_download(px, 100_000, max_secs=3.0, retries=3)

                sp_med = (
                    _measure_cf_download(px, 1_000_000, max_secs=3.5, retries=3)
                    if (sp_small > 0 or entry["latency_ms"] > 0)
                    else _measure_cf_download(px, 1_000_000, max_secs=3.0, retries=2)
                )
                sp_large = (
                    _measure_cf_download(px, 10_000_000, max_secs=4.5, retries=3, steady_state=True)
                    if (sp_med > 0 or sp_small > 0)
                    else 0.0
                )
                sp_up = (
                    _measure_cf_upload(px, 512_000, max_secs=4.0, retries=3)
                    if (sp_small > 0 or sp_med > 0 or entry["latency_ms"] > 0)
                    else _measure_cf_upload(px, 256_000, max_secs=3.5, retries=2)
                )

                entry["speed_small_mbps"] = round(sp_small, 1)
                entry["speed_medium_mbps"] = round(sp_med, 1)
                entry["speed_large_mbps"] = round(sp_large, 1)
                entry["upload_mbps"] = round(sp_up, 1)

                # Weighted download average favoring sustained steady-state large throughput over short bursts
                dl_weights = [(sp_large, 0.60), (sp_med, 0.28), (sp_small, 0.12)]
                valid_dl = [(v, w) for v, w in dl_weights if v > 0]
                if valid_dl:
                    w_sum = sum(w for _, w in valid_dl)
                    entry["download_mbps"] = round(sum(v * w for v, w in valid_dl) / w_sum, 1)

                # If an abnormal node actually transferred data in speed test, re-check Google Terms once so working nodes recover!
                if entry["status"] == "abnormal" and not entry.get("google_captcha") and (entry["download_mbps"] > 0 or entry["upload_mbps"] > 0):
                    st2, cap2, gc2 = _probe_google_terms(px, retries=1)
                    if gc2:
                        entry["status"] = st2
                        entry["google_captcha"] = cap2
                        entry["google_country"] = gc2
                        entry["region"] = _detect_region(entry["name"], gc2)
                        entry["services"]["google"] = {"ok": st2 == "clean", "detail": gc2}

                with counter_lock:
                    sp_counter["n"] += 1
                    self._set_progress(done=sp_counter["n"])

            if speed_workers <= 1:
                for entry in entries:
                    probe_speed_full(entry)
            else:
                with ThreadPoolExecutor(max_workers=speed_workers) as ex:
                    list(ex.map(probe_speed_full, entries))

            # Stage 4: Final Scoring + Sticky Primary Hysteresis
            nodes_dict: dict[str, dict] = {}
            for e in entries:
                _compute_scores(e)
                nodes_dict[e["name"]] = e

            prev_audit = self.store.read_node_audit()
            prev_pinned = dict(prev_audit.get("pinned_primary") or {})
            new_pinned: dict[str, str] = {}

            for rkey, reg_code in (("us_sticky", "US"), ("jp_sticky", "JP"), ("sg_sticky", "SG")):
                cands = [
                    e for e in entries
                    if not e["is_custom"] and e["status"] == "clean" and e["region"] == reg_code
                ]
                cands.sort(key=lambda x: (-x["composite_score"], x["latency_ms"] or 9999, x["name"]))
                if cands:
                    best = cands[0]
                    prev_name = prev_pinned.get(rkey)
                    prev_entry = next((x for x in cands if x["name"] == prev_name), None)
                    if prev_entry and prev_entry["composite_score"] >= best["composite_score"] - 12.0:
                        new_pinned[rkey] = prev_entry["name"]
                    else:
                        new_pinned[rkey] = best["name"]

            clean_cnt = sum(1 for e in entries if e["status"] == "clean")
            poisoned_cnt = sum(1 for e in entries if e["status"] == "poisoned")
            abnormal_cnt = sum(1 for e in entries if e["status"] == "abnormal")
            measured_speed_cnt = sum(1 for e in entries if (e.get("download_mbps") or 0) > 0 or (e.get("upload_mbps") or 0) > 0)
            regions_seen = sorted({e.get("region", "OTHER") for e in entries if e.get("region") and e.get("region") != "OTHER"})
            duration_s = round(time.time() - started, 1)

            # Outage Promotion Guard: if previous active snapshot had >=3 reachable nodes and this run saw 0 reachable
            # (likely transient ECS outage / DNS hiccup), refuse to overwrite live snapshot so clients stay on v(N-1).
            prev_summary = prev_audit.get("summary") or {}
            prev_reachable = int(prev_summary.get("clean", 0) or 0) + int(prev_summary.get("poisoned", 0) or 0)
            curr_reachable = clean_cnt + poisoned_cnt
            if prev_reachable >= 3 and curr_reachable == 0:
                err_msg = f"outage guard rejected promotion: 0/{len(entries)} reachable (kept previous version {prev_audit.get('version_id', 'active')})"
                self._set_progress(running=False, stage="rejected_outage", done=total, total=total, last_error=err_msg)
                print(f"[audit] {err_msg}", flush=True)
                return {"ok": False, "rejected_outage": True, "error": err_msg, "kept_version": prev_audit.get("version_id", "")}

            payload = {
                "updated_at": int(time.time()),
                "duration_s": duration_s,
                "trigger_reason": trigger_reason,
                "node_diff": node_diff or {},
                "service_catalog": TOP12_SERVICES,
                "summary": {
                    "total": len(entries),
                    "clean": clean_cnt,
                    "poisoned": poisoned_cnt,
                    "abnormal": abnormal_cnt,
                    "measured_speed": measured_speed_cnt,
                    "regions": regions_seen,
                    "clean_us": sum(1 for e in entries if e["status"] == "clean" and e["region"] == "US"),
                    "clean_jp": sum(1 for e in entries if e["status"] == "clean" and e["region"] == "JP"),
                    "clean_sg": sum(1 for e in entries if e["status"] == "clean" and e["region"] == "SG"),
                },
                "pinned_primary": new_pinned,
                "nodes": nodes_dict,
            }
            version_id = self.store.write_node_audit(payload, keep_versions=5)
            self._set_progress(running=False, stage="done", done=total, total=total, last_error="")
            print(
                f"[audit] completed {version_id} ({trigger_reason}) in {duration_s}s: total={total} clean={clean_cnt} poisoned={poisoned_cnt} abnormal={abnormal_cnt} speed_measured={measured_speed_cnt} pinned={new_pinned}",
                flush=True,
            )
            return {"ok": True, "version_id": version_id, **payload["summary"], "duration_s": duration_s, "pinned_primary": new_pinned}
        except Exception as e:
            self._set_progress(running=False, stage="error", last_error=str(e))
            print(f"[audit] failed: {e}", flush=True)
            return {"ok": False, "error": str(e)}
        finally:
            if proc is not None:
                try:
                    proc.terminate()
                    proc.wait(timeout=3)
                except Exception:
                    try:
                        proc.kill()
                    except Exception:
                        pass
            shutil.rmtree(sandbox, ignore_errors=True)
            self._run_lock.release()
