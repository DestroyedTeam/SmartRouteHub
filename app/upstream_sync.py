"""Stale-safe upstream subscription fetcher and internal mihomo relay manager."""

import hashlib
import json
import os
import re
import threading
import time
from pathlib import Path
import requests
import yaml

from .config_store import ConfigStore
from .countries import detect_country_code
from .uri_parser import parse_input_proxies


INFO_NODE_RE = re.compile(
    r"剩[余餘]流量|套餐到期|到期[时時][间間]|INFI\.pw|若[无無]法|[请請][从從]官[网網]|最新[订訂][阅閱]|官[网網]|重置|续费|續費|地址|群组|频道",
    re.I,
)


def parse_userinfo_header(header_val: str) -> dict:
    out = {}
    if not header_val:
        return out
    for part in header_val.split(";"):
        part = part.strip()
        if "=" in part:
            k, v = part.split("=", 1)
            k = k.strip().lower()
            v = v.strip()
            if k in ("upload", "download", "total", "expire") and v.isdigit():
                out[k] = int(v)
    return out


def _proxy_fingerprint(p: dict) -> str:
    """Stable hash of full normalized proxy transport fields (excluding name & internal _ keys; SR-R2-06)."""
    core = {k: v for k, v in p.items() if k != "name" and not str(k).startswith("_") and v is not None}
    return hashlib.sha256(json.dumps(core, sort_keys=True, ensure_ascii=False, default=str).encode("utf-8")).hexdigest()[:16]


def _dedup_proxy_map(proxies: list[dict]) -> dict[str, str]:
    """Build deterministic unique-name -> fingerprint map matching compilers.py (#2/#3 suffix for duplicate names)."""
    out: dict[str, str] = {}
    for p in proxies:
        base = str(p.get("name", "")).strip()
        if not base or INFO_NODE_RE.search(base):
            continue
        name = base
        idx = 2
        while name in out:
            name = f"{base} #{idx}"
            idx += 1
        out[name] = _proxy_fingerprint(p)
    return out


def compute_node_diff(old_proxies: list[dict], new_proxies: list[dict]) -> dict:
    """Compute added, removed, changed nodes and newly appearing country codes between upstream refreshes."""
    old_map = _dedup_proxy_map(old_proxies)
    new_map = _dedup_proxy_map(new_proxies)
    added = sorted(n for n in new_map if n not in old_map)
    removed = sorted(n for n in old_map if n not in new_map)
    changed = sorted(n for n in new_map if n in old_map and new_map[n] != old_map[n])
    old_regions = {detect_country_code(n) for n in old_map} - {"OTHER"}
    new_regions_all = {detect_country_code(n) for n in new_map} - {"OTHER"}
    new_countries = sorted(new_regions_all - old_regions)
    removed_countries = sorted(old_regions - new_regions_all)
    return {
        "added_count": len(added),
        "removed_count": len(removed),
        "changed_count": len(changed),
        "added": added[:20],
        "removed": removed[:20],
        "changed": changed[:20],
        "new_countries": new_countries,
        "removed_countries": removed_countries,
        "has_changes": bool(added or removed or changed),
    }


class UpstreamSyncer:
    def __init__(self, store: ConfigStore, on_nodes_changed=None):
        self.store = store
        self.on_nodes_changed = on_nodes_changed
        self._sync_lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

    def start_background(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._thread = threading.Thread(target=self._loop, name="upstream-sync", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()

    def _loop(self) -> None:
        # Small delay on startup so relay sidecar is up
        self._stop_event.wait(3)
        while not self._stop_event.is_set():
            try:
                self.sync_due()
            except Exception as e:
                print(f"[sync] background loop error: {e}", flush=True)
            self._stop_event.wait(300)

    def sync_due(self) -> dict:
        now = int(time.time())
        cfg = self.store.get_config()
        results = {}
        # Sync non-relay upstreams first so relay config can be refreshed before relay-dependent upstreams
        upstreams = sorted(cfg.get("upstreams", []), key=lambda u: bool(u.get("use_relay", False)))
        for u in upstreams:
            if not u.get("enabled", True):
                continue
            cache = self.store.read_upstream_cache(u["id"])
            interval_s = max(600, int(u.get("refresh_interval_minutes", 360)) * 60)
            if cache.get("proxies") and (now - int(cache.get("updated_at", 0))) < interval_s:
                continue
            results[u["id"]] = self.sync_one(u["id"])
        return results

    def sync_all(self) -> dict:
        cfg = self.store.get_config()
        results = {}
        upstreams = sorted(cfg.get("upstreams", []), key=lambda u: bool(u.get("use_relay", False)))
        for u in upstreams:
            if not u.get("enabled", True):
                continue
            results[u["id"]] = self.sync_one(u["id"])
        return results

    def sync_one(self, upstream_id: str) -> dict:
        notify_diff: dict | None = None
        result: dict
        with self._sync_lock:
            cfg = self.store.get_config()
            u = next((x for x in cfg.get("upstreams", []) if x["id"] == upstream_id), None)
            if not u:
                return {"ok": False, "error": "upstream not found"}

            old_cache = self.store.read_upstream_cache(upstream_id)
            now = int(time.time())
            relay_url = cfg.get("site", {}).get("relay_proxy", "").strip()
            ua = u.get("user_agent") or "clash-verge/v2.0.0"
            headers = {"User-Agent": ua, "Accept": "*/*"}

            attempts = []
            if u.get("use_relay") and relay_url:
                attempts.append(("relay", {"http": relay_url, "https": relay_url}))
                attempts.append(("direct", None))
            else:
                attempts.append(("direct", None))
                if relay_url:
                    attempts.append(("relay", {"http": relay_url, "https": relay_url}))

            last_err = ""
            succeeded = False
            for mode, proxies_arg in attempts:
                try:
                    resp = requests.get(
                        u["url"],
                        headers=headers,
                        proxies=proxies_arg,
                        timeout=20,
                        allow_redirects=True,
                    )
                    if resp.status_code != 200:
                        last_err = f"{mode}: HTTP {resp.status_code}"
                        continue
                    parsed = parse_input_proxies(resp.text)
                    usable = [p for p in parsed if p.get("name") and p.get("server") and not INFO_NODE_RE.search(str(p.get("name", "")))]
                    if not usable:
                        last_err = f"{mode}: parsed 0 usable proxies"
                        continue

                    diff = compute_node_diff(old_cache.get("proxies", []), usable)
                    userinfo = parse_userinfo_header(resp.headers.get("subscription-userinfo", ""))
                    if not userinfo and old_cache.get("userinfo"):
                        userinfo = old_cache["userinfo"]

                    payload = {
                        "upstream_id": upstream_id,
                        "proxies": usable,
                        "userinfo": userinfo,
                        "updated_at": now,
                        "last_attempt_at": now,
                        "last_status": f"ok ({mode})",
                        "last_error": "",
                        "consecutive_failures": 0,
                        "last_diff": diff,
                    }
                    self.store.write_upstream_cache(upstream_id, payload, keep_history=3)
                    if not u.get("use_relay"):
                        self.rebuild_relay_config()
                    if diff["has_changes"] or not old_cache.get("proxies"):
                        notify_diff = diff
                    result = {"ok": True, "mode": mode, "count": len(usable), "userinfo": userinfo, "diff": diff}
                    succeeded = True
                    break
                except Exception as e:
                    last_err = f"{mode}: {e}"

            if not succeeded:
                # Stale-safe preservation: keep last known-good proxies intact when upstream breaks/dies
                old_cache["last_attempt_at"] = now
                old_cache["last_status"] = "stale_error" if old_cache.get("proxies") else "error"
                old_cache["last_error"] = last_err
                old_cache["consecutive_failures"] = int(old_cache.get("consecutive_failures", 0) or 0) + 1
                self.store.write_upstream_cache(upstream_id, old_cache, keep_history=3)
                result = {
                    "ok": False,
                    "error": last_err,
                    "stale_count": len(old_cache.get("proxies", [])),
                    "consecutive_failures": old_cache["consecutive_failures"],
                }

        # SR-R2-05: Invoke callback strictly AFTER releasing _sync_lock to prevent re-entrant deadlocks
        if notify_diff is not None and self.on_nodes_changed:
            try:
                self.on_nodes_changed(upstream_id, notify_diff)
            except Exception as cb_err:
                print(f"[sync] on_nodes_changed callback error: {cb_err}", flush=True)
        return result

    def rebuild_relay_config(self) -> bool:
        """Build a minimal localhost-only mihomo config from direct-fetchable upstream proxies (e.g. Liangxin)."""
        cfg = self.store.get_config()
        relay_proxies = []
        seen = set()
        for u in cfg.get("upstreams", []):
            if not u.get("enabled", True) or u.get("use_relay", False):
                continue
            cache = self.store.read_upstream_cache(u["id"])
            for p in cache.get("proxies", []):
                name = str(p.get("name", ""))
                if not name or INFO_NODE_RE.search(name) or name in seen:
                    continue
                if any(k in name for k in ("日本", "新加坡", "香港", "美国", "JP", "SG", "HK", "US")):
                    seen.add(name)
                    relay_proxies.append(p)
        if not relay_proxies:
            return False

        names = [p["name"] for p in relay_proxies]
        mihomo_cfg = {
            "mixed-port": 17890,
            "bind-address": "127.0.0.1",
            "allow-lan": False,
            "mode": "rule",
            "log-level": "warning",
            "external-controller": "127.0.0.1:19090",
            "ipv6": False,
            "unified-delay": True,
            "tcp-concurrent": True,
            "dns": {
                "enable": True,
                "enhanced-mode": "redir-host",
                "nameserver": ["223.5.5.5", "119.29.29.29"],
            },
            "proxies": relay_proxies,
            "proxy-groups": [
                {
                    "name": "RELAY",
                    "type": "url-test",
                    "proxies": names,
                    "url": "https://www.gstatic.com/generate_204",
                    "interval": 300,
                    "tolerance": 100,
                    "timeout": 5000,
                }
            ],
            "rules": [
                "MATCH,RELAY",
            ],
        }
        relay_path = self.store.data_dir / "relay-mihomo.yaml"
        tmp = relay_path.with_suffix(".yaml.tmp")
        with open(tmp, "w", encoding="utf-8") as f:
            yaml.safe_dump(mihomo_cfg, f, allow_unicode=True, sort_keys=False, width=1000)
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, relay_path)

        # Hot-reload mihomo if running
        ctrl = cfg.get("site", {}).get("mihomo_controller", "http://127.0.0.1:19090")
        try:
            requests.put(
                f"{ctrl}/configs?force=true",
                json={"path": str(relay_path)},
                timeout=3,
            )
        except Exception:
            pass
        return True
