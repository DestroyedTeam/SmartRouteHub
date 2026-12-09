"""Thread-safe atomic YAML config & upstream cache store for SmartRoute Hub."""

import copy
import json
import os
import secrets
import threading
import time
from pathlib import Path
import yaml


class ConfigStore:
    def __init__(self, data_dir: str):
        self.data_dir = Path(data_dir)
        self.cache_dir = self.data_dir / "cache"
        self.ruleset_cache_dir = self.cache_dir / "rulesets"
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.ruleset_cache_dir.mkdir(parents=True, exist_ok=True)
        self.config_path = self.data_dir / "hub-config.yaml"
        self._lock = threading.RLock()
        self._config = self._load_or_init()

    def _load_or_init(self) -> dict:
        if self.config_path.exists():
            with open(self.config_path, "r", encoding="utf-8") as f:
                data = yaml.safe_load(f) or {}
            return data
        cfg = {
            "site": {
                "public_base_url": "",
                "admin_token": secrets.token_urlsafe(24),
                "relay_proxy": "http://127.0.0.1:17890",
                "mihomo_controller": "http://127.0.0.1:19090",
            },
            "upstreams": [],
            "custom_proxies": [],
            "profiles": [],
        }
        self._write_atomic(cfg)
        return cfg

    def _write_atomic(self, data: dict) -> None:
        tmp = self.config_path.with_suffix(".yaml.tmp")
        with open(tmp, "w", encoding="utf-8") as f:
            yaml.safe_dump(data, f, allow_unicode=True, sort_keys=False, width=1000)
        os.replace(tmp, self.config_path)

    def get_config(self) -> dict:
        with self._lock:
            return copy.deepcopy(self._config)

    def save_config(self, new_cfg: dict) -> None:
        with self._lock:
            self._config = copy.deepcopy(new_cfg)
            self._write_atomic(self._config)

    def update(self, fn):
        with self._lock:
            cfg = copy.deepcopy(self._config)
            res = fn(cfg)
            self._config = cfg
            self._write_atomic(self._config)
            return res

    def cache_path(self, upstream_id: str) -> Path:
        safe = "".join(c for c in upstream_id if c.isalnum() or c in ("-", "_"))
        return self.cache_dir / f"{safe}.json"

    def read_upstream_cache(self, upstream_id: str) -> dict:
        p = self.cache_path(upstream_id)
        if not p.exists():
            return {
                "upstream_id": upstream_id,
                "proxies": [],
                "userinfo": {},
                "updated_at": 0,
                "last_attempt_at": 0,
                "last_status": "never",
                "last_error": "",
            }
        with self._lock:
            with open(p, "r", encoding="utf-8") as f:
                return json.load(f)

    def write_upstream_cache(self, upstream_id: str, payload: dict) -> None:
        p = self.cache_path(upstream_id)
        tmp = p.with_suffix(".json.tmp")
        with self._lock:
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(payload, f, ensure_ascii=False, indent=2)
            os.replace(tmp, p)

    def ruleset_cache_path(self, source_id: str) -> Path:
        safe = "".join(c for c in source_id if c.isalnum() or c in ("-", "_"))
        return self.ruleset_cache_dir / f"{safe}.json"

    def read_ruleset_cache(self, source_id: str) -> dict:
        p = self.ruleset_cache_path(source_id)
        if not p.exists():
            return {
                "source_id": source_id,
                "rules": [],
                "updated_at": 0,
                "last_attempt_at": 0,
                "last_status": "never",
                "last_error": "",
            }
        with self._lock:
            with open(p, "r", encoding="utf-8") as f:
                return json.load(f)

    def write_ruleset_cache(self, source_id: str, payload: dict) -> None:
        p = self.ruleset_cache_path(source_id)
        tmp = p.with_suffix(".json.tmp")
        with self._lock:
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(payload, f, ensure_ascii=False, indent=2)
            os.replace(tmp, p)

    def personal_rules_path(self) -> Path:
        return self.data_dir / "personal-rules.yaml"

    def read_personal_rules(self) -> dict:
        """Load private operator rules from <data_dir>/personal-rules.yaml and/or hub-config.yaml -> personal_rules."""
        merged = {
            "direct_domains": [],
            "direct": [],
            "process_direct": [],
            "proxy": [],
            "reject": [],
        }
        with self._lock:
            sources = []
            p = self.personal_rules_path()
            if p.exists():
                try:
                    with open(p, "r", encoding="utf-8") as f:
                        sources.append(yaml.safe_load(f) or {})
                except Exception:
                    pass
            cfg_pr = self._config.get("personal_rules")
            if isinstance(cfg_pr, dict):
                sources.append(cfg_pr)
        for src in sources:
            for d in src.get("direct_domains") or []:
                ds = str(d).strip().lstrip("+.").lstrip(".")
                if ds and ds not in merged["direct_domains"]:
                    merged["direct_domains"].append(ds)
            for key in ("direct", "process_direct", "proxy", "reject"):
                for item in src.get(key) or []:
                    if isinstance(item, (list, tuple)) and len(item) >= 2:
                        pair = (str(item[0]).strip().upper(), str(item[1]).strip())
                        if pair[0] and pair[1] and pair not in merged[key]:
                            merged[key].append(pair)
        return merged

    def node_audit_path(self) -> Path:
        return self.cache_dir / "node_audit.json"

    def read_node_audit(self) -> dict:
        p = self.node_audit_path()
        if not p.exists():
            return {
                "updated_at": 0,
                "duration_s": 0,
                "summary": {"total": 0, "clean": 0, "poisoned": 0, "abnormal": 0, "clean_us": 0, "clean_jp": 0, "clean_sg": 0},
                "pinned_primary": {},
                "nodes": {},
            }
        with self._lock:
            with open(p, "r", encoding="utf-8") as f:
                return json.load(f)

    def write_node_audit(self, payload: dict) -> None:
        p = self.node_audit_path()
        tmp = p.with_suffix(".json.tmp")
        with self._lock:
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(payload, f, ensure_ascii=False, indent=2)
            os.replace(tmp, p)

    def find_profile_by_token(self, token: str) -> dict | None:
        if not token:
            return None
        with self._lock:
            for prof in self._config.get("profiles", []):
                if secrets.compare_digest(str(prof.get("token", "")), str(token)):
                    return copy.deepcopy(prof)
        return None

    def check_admin_token(self, token: str) -> bool:
        if not token:
            return False
        with self._lock:
            expected = str(self._config.get("site", {}).get("admin_token", ""))
            return bool(expected) and secrets.compare_digest(expected, str(token))

    def build_summary(self) -> dict:
        cfg = self.get_config()
        upstreams_out = []
        for u in cfg.get("upstreams", []):
            c = self.read_upstream_cache(u["id"])
            upstreams_out.append({
                **u,
                "proxy_count": len(c.get("proxies", [])),
                "userinfo": c.get("userinfo", {}),
                "updated_at": c.get("updated_at", 0),
                "last_attempt_at": c.get("last_attempt_at", 0),
                "last_status": c.get("last_status", "never"),
                "last_error": c.get("last_error", ""),
            })
        return {
            "site": {
                "public_base_url": cfg.get("site", {}).get("public_base_url", ""),
                "relay_proxy": cfg.get("site", {}).get("relay_proxy", ""),
                "audit_interval_hours": int(cfg.get("site", {}).get("audit_interval_hours", 8) or 8),
            },
            "upstreams": upstreams_out,
            "custom_proxies": cfg.get("custom_proxies", []),
            "profiles": cfg.get("profiles", []),
            "server_time": int(time.time()),
        }
