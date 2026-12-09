"""Thread-safe atomic YAML config & upstream cache store for SmartRoute Hub."""

import copy
import json
import os
import re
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
        self.audit_snapshots_dir = self.cache_dir / "audit_snapshots"
        self.upstream_history_dir = self.cache_dir / "upstream_history"
        for d in (
            self.data_dir,
            self.cache_dir,
            self.ruleset_cache_dir,
            self.audit_snapshots_dir,
            self.upstream_history_dir,
        ):
            d.mkdir(parents=True, exist_ok=True)
            try:
                os.chmod(d, 0o700)
            except OSError:
                pass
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
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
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

    def write_upstream_cache(self, upstream_id: str, payload: dict, keep_history: int = 3) -> None:
        p = self.cache_path(upstream_id)
        tmp = p.with_suffix(".json.tmp")
        safe = "".join(c for c in upstream_id if c.isalnum() or c in ("-", "_"))
        with self._lock:
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(payload, f, ensure_ascii=False, indent=2)
            os.replace(tmp, p)
            # Retain last N known-good upstream snapshots so upstream failures never lose history
            if str(payload.get("last_status", "")).startswith("ok") and payload.get("proxies"):
                hdir = self.upstream_history_dir / safe
                hdir.mkdir(parents=True, exist_ok=True)
                ts = int(payload.get("updated_at") or time.time())
                hfile = hdir / f"u{ts}-{secrets.token_hex(2)}.json"
                htmp = hfile.with_suffix(".json.tmp")
                with open(htmp, "w", encoding="utf-8") as hf:
                    json.dump(payload, hf, ensure_ascii=False, indent=2)
                os.replace(htmp, hfile)
                existing = sorted(hdir.glob("u*.json"), key=lambda x: x.stat().st_mtime, reverse=True)
                for old in existing[max(1, keep_history):]:
                    try:
                        old.unlink()
                    except OSError:
                        pass

    def list_upstream_history(self, upstream_id: str) -> list[dict]:
        safe = "".join(c for c in upstream_id if c.isalnum() or c in ("-", "_"))
        hdir = self.upstream_history_dir / safe
        if not hdir.exists():
            return []
        out = []
        with self._lock:
            for f in sorted(hdir.glob("u*.json"), key=lambda x: x.stat().st_mtime, reverse=True):
                try:
                    data = json.loads(f.read_text(encoding="utf-8"))
                    out.append({
                        "file": f.name,
                        "updated_at": data.get("updated_at", 0),
                        "proxy_count": len(data.get("proxies", [])),
                        "last_status": data.get("last_status", ""),
                    })
                except Exception:
                    continue
        return out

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

    def audit_index_path(self) -> Path:
        return self.audit_snapshots_dir / "index.json"

    def _read_audit_index_unlocked(self) -> dict:
        idx_p = self.audit_index_path()
        if not idx_p.exists():
            return {"active_version": "", "versions": []}
        try:
            data = json.loads(idx_p.read_text(encoding="utf-8"))
            if isinstance(data, dict) and isinstance(data.get("versions"), list):
                return data
        except Exception:
            pass
        return {"active_version": "", "versions": []}

    def _write_audit_index_unlocked(self, idx_data: dict) -> None:
        idx_p = self.audit_index_path()
        tmp = idx_p.with_suffix(".json.tmp")
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(idx_data, f, ensure_ascii=False, indent=2)
        os.replace(tmp, idx_p)

    def read_node_audit(self) -> dict:
        p = self.node_audit_path()
        if not p.exists():
            return {
                "version_id": "",
                "updated_at": 0,
                "duration_s": 0,
                "trigger_reason": "",
                "summary": {"total": 0, "clean": 0, "poisoned": 0, "abnormal": 0, "clean_us": 0, "clean_jp": 0, "clean_sg": 0},
                "pinned_primary": {},
                "nodes": {},
            }
        with self._lock:
            with open(p, "r", encoding="utf-8") as f:
                return json.load(f)

    def write_node_audit(self, payload: dict, keep_versions: int = 5) -> str:
        """Atomically persist an immutable audit snapshot version, retain last N versions, and flip active pointer."""
        p = self.node_audit_path()
        ts = int(payload.get("updated_at") or time.time())
        ver_id = str(payload.get("version_id") or "").strip()
        if not ver_id:
            ver_id = f"v{time.strftime('%Y%m%d-%H%M%S', time.gmtime(ts))}-{secrets.token_hex(2)}"
        snap_payload = copy.deepcopy(payload)
        snap_payload["version_id"] = ver_id

        with self._lock:
            # 1. Write immutable snapshot file atomically
            snap_path = self.audit_snapshots_dir / f"{ver_id}.json"
            snap_tmp = snap_path.with_suffix(".json.tmp")
            with open(snap_tmp, "w", encoding="utf-8") as sf:
                json.dump(snap_payload, sf, ensure_ascii=False, indent=2)
            os.replace(snap_tmp, snap_path)

            # 2. Atomically flip live active snapshot (readers never block or see half-written state)
            tmp = p.with_suffix(".json.tmp")
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(snap_payload, f, ensure_ascii=False, indent=2)
            os.replace(tmp, p)

            # 3. Update version index & prune older snapshots beyond keep_versions
            idx = self._read_audit_index_unlocked()
            versions = [v for v in idx.get("versions", []) if v.get("version_id") != ver_id]
            versions.insert(0, {
                "version_id": ver_id,
                "updated_at": ts,
                "duration_s": snap_payload.get("duration_s", 0),
                "trigger_reason": snap_payload.get("trigger_reason", ""),
                "summary": snap_payload.get("summary", {}),
                "pinned_primary": snap_payload.get("pinned_primary", {}),
                "node_diff": snap_payload.get("node_diff") or {},
            })
            keep_n = max(3, int(keep_versions))
            to_prune = versions[keep_n:]
            versions = versions[:keep_n]
            for old in to_prune:
                old_id = str(old.get("version_id") or "")
                if old_id and re.match(r"^[A-Za-z0-9._-]+$", old_id):
                    old_f = self.audit_snapshots_dir / f"{old_id}.json"
                    try:
                        old_f.unlink()
                    except OSError:
                        pass
            self._write_audit_index_unlocked({"active_version": ver_id, "versions": versions})
        return ver_id

    def list_audit_versions(self) -> dict:
        with self._lock:
            idx = self._read_audit_index_unlocked()
            active = idx.get("active_version", "")
            versions = []
            for v in idx.get("versions", []):
                item = dict(v)
                item["active"] = (item.get("version_id") == active)
                versions.append(item)
            return {"active_version": active, "versions": versions}

    def rollback_node_audit(self, version_id: str) -> dict | None:
        """Atomically promote a retained immutable audit snapshot back to active live state."""
        vid = str(version_id or "").strip()
        if not vid or not re.match(r"^[A-Za-z0-9._-]+$", vid):
            return None
        snap_path = self.audit_snapshots_dir / f"{vid}.json"
        with self._lock:
            if not snap_path.exists():
                return None
            data = json.loads(snap_path.read_text(encoding="utf-8"))
            p = self.node_audit_path()
            tmp = p.with_suffix(".json.tmp")
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=False, indent=2)
            os.replace(tmp, p)
            idx = self._read_audit_index_unlocked()
            idx["active_version"] = vid
            self._write_audit_index_unlocked(idx)
            return data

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
                "consecutive_failures": int(c.get("consecutive_failures", 0) or 0),
                "last_diff": c.get("last_diff") or {},
                "history_count": len(self.list_upstream_history(u["id"])),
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
