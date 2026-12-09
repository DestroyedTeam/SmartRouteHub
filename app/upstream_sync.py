"""Stale-safe upstream subscription fetcher and internal mihomo relay manager."""

import os
import re
import threading
import time
from pathlib import Path
import requests
import yaml

from .config_store import ConfigStore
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


class UpstreamSyncer:
    def __init__(self, store: ConfigStore):
        self.store = store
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
                    usable = [p for p in parsed if p.get("name") and p.get("server")]
                    if not usable:
                        last_err = f"{mode}: parsed 0 proxies"
                        continue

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
                    }
                    self.store.write_upstream_cache(upstream_id, payload)
                    if not u.get("use_relay"):
                        self.rebuild_relay_config()
                    return {"ok": True, "mode": mode, "count": len(usable), "userinfo": userinfo}
                except Exception as e:
                    last_err = f"{mode}: {e}"

            # Stale-safe preservation: keep old proxies intact on error
            old_cache["last_attempt_at"] = now
            old_cache["last_status"] = "stale_error" if old_cache.get("proxies") else "error"
            old_cache["last_error"] = last_err
            self.store.write_upstream_cache(upstream_id, old_cache)
            return {"ok": False, "error": last_err, "stale_count": len(old_cache.get("proxies", []))}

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
