"""SmartRoute Hub HTTP server — serves multi-client subscriptions, rulesets, and admin Web UI."""

import json
import os
import re
import secrets
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse, quote

from .compilers import (
    VALID_AI_GOOGLE_DEFAULTS,
    compile_clash_meta,
    compile_clash_ruleset_yaml,
    compile_shadowrocket_conf,
    compile_shadowrocket_ruleset,
    compile_shadowrocket_yaml,
    compile_singbox_json,
    compile_surfboard_conf,
    compile_uri_list,
    format_userinfo_header,
)
from .config_store import ConfigStore
from .node_auditor import NodeAuditor
from .qr_svg import qr_svg
from .ruleset_sync import RulesetSyncer, build_ruleset_summary
from .upstream_sync import UpstreamSyncer
from .uri_parser import parse_input_proxies
from .web_ui import render_web_ui


_LOG_SUB_TOK_RE = re.compile(r"(/sub/)([^/\s?]+)")
_LOG_QS_TOK_RE = re.compile(r"([?&]token=)([^&\s]+)")


def redact_log_text(msg: str) -> str:
    """Redact subscription tokens and admin query tokens before writing HTTP access logs (SR-F04)."""
    msg = _LOG_SUB_TOK_RE.sub(r"\1<redacted>", msg)
    msg = _LOG_QS_TOK_RE.sub(r"\1<redacted>", msg)
    return msg


def apply_sub_query_overrides(prof: dict, qs: dict) -> dict:
    """Apply explicit query overrides with deterministic precedence (SR-F03 / SR-F07):
    - `speed_tag=1|true` / `speed_tag=0|false` explicitly wins over `stable=1|true`.
    - `badge_style=ascii|emoji` selects ASCII `[OK]/[RISK]/[WARN]` vs default flag-safe emoji badges (`✅`/`🔴送中`/`⚠️`).
    - `name_style=compact|raw` switches between default ER-008 formatted compact names (`✅ 🇯🇵 JP 01 · 31Mbps · 443ms`) and raw upstream names.
    """
    eff = dict(prof)
    speed_raw = str((qs.get("speed_tag") or [""])[0]).strip().lower()
    stable_raw = str((qs.get("stable") or [""])[0]).strip().lower()
    badge_raw = str((qs.get("badge_style") or [""])[0]).strip().lower()
    name_raw = str((qs.get("name_style") or [""])[0]).strip().lower()

    if speed_raw in ("1", "true"):
        eff["show_speed_in_name"] = True
    elif speed_raw in ("0", "false"):
        eff["show_speed_in_name"] = False
    elif stable_raw in ("1", "true"):
        eff["show_speed_in_name"] = False

    if badge_raw in ("ascii", "emoji"):
        eff["badge_style"] = badge_raw
    if name_raw in ("compact", "raw"):
        eff["node_name_style"] = name_raw
    return eff


class SmartRouteServer:
    def __init__(self, data_dir: str, public_prefix: str = ""):
        self.store = ConfigStore(data_dir)
        self.auditor = NodeAuditor(self.store)
        self.syncer = UpstreamSyncer(
            self.store,
            on_nodes_changed=lambda uid, diff: self.auditor.trigger_async(
                trigger_reason=f"upstream_sync:{uid}", node_diff=diff
            ),
        )
        self.ruleset_syncer = RulesetSyncer(self.store)
        self.public_prefix = public_prefix.rstrip("/")


def make_handler(app: SmartRouteServer):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            safe_msg = redact_log_text(fmt % args)
            sys.stdout.write(f"[http] {self.client_address[0]} - {safe_msg}\n")
            sys.stdout.flush()

        def _send(self, code: int, body: bytes | str, content_type: str = "text/plain; charset=utf-8", extra_headers: dict | None = None):
            raw = body.encode("utf-8") if isinstance(body, str) else body
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            if extra_headers:
                for k, v in extra_headers.items():
                    if v:
                        self.send_header(k, v)
            self.end_headers()
            self.wfile.write(raw)

        def _send_json(self, code: int, obj: dict):
            self._send(code, json.dumps(obj, ensure_ascii=False), "application/json; charset=utf-8")

        def _read_json(self) -> dict:
            n = int(self.headers.get("Content-Length", "0") or 0)
            if n <= 0:
                return {}
            raw = self.rfile.read(min(n, 2 * 1024 * 1024))
            return json.loads(raw.decode("utf-8"))

        def _check_admin(self, qs: dict) -> bool:
            tok = self.headers.get("X-Admin-Token") or (qs.get("token", [""])[0])
            if not tok:
                auth = self.headers.get("Authorization", "")
                if auth.lower().startswith("bearer "):
                    tok = auth[7:].strip()
            return app.store.check_admin_token(tok)

        def _effective_base_url(self) -> str:
            cfg = app.store.get_config()
            b = cfg.get("site", {}).get("public_base_url", "").strip()
            if b:
                return b.rstrip("/")
            host = self.headers.get("Host", "127.0.0.1:18890")
            proto = self.headers.get("X-Forwarded-Proto", "http")
            return f"{proto}://{host}{app.public_prefix}".rstrip("/")

        def do_HEAD(self):
            parsed = urlparse(self.path)
            if parsed.path in ("/health", "/"):
                self.send_response(200)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_GET(self):
            parsed = urlparse(self.path)
            path = parsed.path
            qs = parse_qs(parsed.query)

            if path == "/health":
                self._send_json(200, {"ok": True})
                return

            if path == "/static/geoip-cn.srs":
                srs_path = app.store.data_dir / "geoip-cn.srs"
                if srs_path.exists():
                    self._send(200, srs_path.read_bytes(), "application/octet-stream")
                else:
                    self._send_json(404, {"error": "geoip-cn.srs not found"})
                return

            if path in ("/", "/ui", "/ui/"):
                self._send(200, render_web_ui(app.public_prefix), "text/html; charset=utf-8")
                return

            if path == "/api/state":
                if not self._check_admin(qs):
                    self._send_json(401, {"error": "unauthorized"})
                    return
                summary = app.store.build_summary()
                summary["rulesets"] = build_ruleset_summary(app.store)
                audit = app.store.read_node_audit()
                audit["progress"] = app.auditor.get_progress()
                audit["versions"] = app.store.list_audit_versions()
                summary["audit"] = audit
                self._send_json(200, summary)
                return

            if path == "/api/audit":
                if not self._check_admin(qs):
                    self._send_json(401, {"error": "unauthorized"})
                    return
                audit = app.store.read_node_audit()
                audit["progress"] = app.auditor.get_progress()
                audit["versions"] = app.store.list_audit_versions()
                self._send_json(200, audit)
                return

            if path == "/api/audit/versions":
                if not self._check_admin(qs):
                    self._send_json(401, {"error": "unauthorized"})
                    return
                self._send_json(200, app.store.list_audit_versions())
                return

            if path == "/api/qr.svg":
                if not self._check_admin(qs):
                    self._send_json(401, {"error": "unauthorized"})
                    return
                txt = qs.get("text", [""])[0]
                if not txt:
                    self._send_json(400, {"error": "missing text"})
                    return
                try:
                    svg = qr_svg(txt)
                    self._send(200, svg, "image/svg+xml; charset=utf-8")
                except Exception as e:
                    self._send_json(400, {"error": str(e)})
                return

            if path.startswith("/sub/"):
                self._handle_sub(path, qs)
                return

            self._send_json(404, {"error": "not found"})

        def _handle_sub(self, path: str, qs: dict):
            parts = [p for p in path.split("/") if p]
            # /sub/<token>  or /sub/<token>/<target> or /sub/<token>/rules/<cat>.list
            if len(parts) < 2:
                self._send_json(404, {"error": "missing token"})
                return
            token = parts[1]
            prof = app.store.find_profile_by_token(token)
            if not prof:
                self._send_json(403, {"error": "invalid token"})
                return

            target = parts[2].lower() if len(parts) >= 3 else "auto"
            ua = (self.headers.get("User-Agent") or "").lower()
            base_url = self._effective_base_url()

            if target == "rules" and len(parts) >= 4:
                raw_name = parts[3].lower()
                is_yaml = raw_name.endswith(".yaml") or raw_name.endswith(".yml")
                cat = raw_name.replace(".list", "").replace(".yaml", "").replace(".yml", "")
                if cat not in ("personal-direct", "direct-bypass", "download-cdn", "direct", "ai-google", "proxy", "reject", "cn-domain", "cn-ip"):
                    self._send_json(404, {"error": "unknown ruleset"})
                    return
                if is_yaml:
                    txt = compile_clash_ruleset_yaml(prof, cat, store=app.store)
                    self._send(200, txt, "text/yaml; charset=utf-8")
                else:
                    txt = compile_shadowrocket_ruleset(prof, cat, store=app.store)
                    self._send(200, txt, "text/plain; charset=utf-8")
                return

            if target == "auto":
                # SR-QA-02: Strict client UA precedence so composite UAs (e.g. Karing containing sing-box/HiddifyNext)
                # and Xray URI clients (v2rayNG/V2Box/FoXray/Streisand) always dispatch to their optimal format.
                if "shadowrocket" in ua:
                    target = "shadowrocket.yaml"
                elif "surfboard" in ua:
                    target = "surfboard.conf"
                elif "karing" in ua:
                    target = "karing.yaml"
                elif any(k in ua for k in ("v2rayng", "v2rayn", "v2box", "foxray", "streisand")) and not any(
                    k in ua for k in ("clash", "mihomo", "karing", "nekobox", "hiddify", "flclash", "sing-box")
                ):
                    target = "uri.txt"
                elif any(k in ua for k in ("hiddify", "sing-box", "sfa", "sfi")) and "nekobox" not in ua:
                    target = "singbox.json"
                else:
                    target = "clash.yaml"

            prof_title = prof.get("name") or f"SmartRoute-{prof['id']}"
            cd = f"attachment; filename*=UTF-8''{quote(prof_title, safe='')}"
            eff_prof = apply_sub_query_overrides(prof, qs)

            if target in ("clash.yaml", "clash", "mihomo.yaml", "karing.yaml", "karing"):
                text, ui = compile_clash_meta(app.store, eff_prof)
                hdrs = {
                    "profile-update-interval": "6",
                    "subscription-userinfo": format_userinfo_header(ui),
                    "Content-Disposition": f"{cd}.yaml",
                    "profile-web-page-url": base_url,
                }
                self._send(200, text, "text/yaml; charset=utf-8", hdrs)
                return

            if target in ("shadowrocket.yaml", "shadowrocket", "sr.yaml"):
                relay_mode = qs.get("relay", [eff_prof.get("shadowrocket_relay_mode", "group")])[0]
                text, ui = compile_shadowrocket_yaml(app.store, eff_prof, relay_mode=relay_mode)
                hdrs = {
                    "profile-update-interval": "6",
                    "subscription-userinfo": format_userinfo_header(ui),
                    "Content-Disposition": f"{cd}-SR.yaml",
                }
                self._send(200, text, "text/yaml; charset=utf-8", hdrs)
                return

            if target in ("shadowrocket.conf", "sr.conf"):
                use_rs = str(qs.get("rulesets", ["0"])[0]).strip().lower() in ("1", "true")
                text = compile_shadowrocket_conf(app.store, eff_prof, base_url=base_url, use_remote_rulesets=use_rs)
                hdrs = {"Content-Disposition": f"{cd}.conf"}
                self._send(200, text, "text/plain; charset=utf-8", hdrs)
                return

            if target in ("surfboard.conf", "surfboard"):
                text, ui = compile_surfboard_conf(app.store, eff_prof, base_url=base_url)
                hdrs = {
                    "profile-update-interval": "6",
                    "subscription-userinfo": format_userinfo_header(ui),
                    "Content-Disposition": f"{cd}-Surfboard.conf",
                }
                self._send(200, text, "text/plain; charset=utf-8", hdrs)
                return

            if target in ("singbox.json", "sing-box.json", "hiddify.json", "hiddify", "singbox"):
                no_anytls = str(qs.get("no_anytls", ["0"])[0]).strip().lower() in ("1", "true")
                sb_ver_param = str(qs.get("sb_ver", [""])[0]).strip().lower()
                if sb_ver_param:
                    sb_v14 = bool(re.match(r"^(?:1\.(?:1[4-9]|[2-9]\d)|[2-9]\.)", sb_ver_param))
                elif target in ("hiddify.json", "hiddify"):
                    sb_v14 = False
                else:
                    sb_v14 = bool(re.search(r"(?:sing-box|sfa|sfi)[/\s]+(?:1\.(?:1[4-9]|[2-9]\d)|[2-9]\.)", ua))
                text, ui = compile_singbox_json(
                    app.store, eff_prof, no_anytls=no_anytls, base_url=base_url, sb_v14=sb_v14
                )
                hdrs = {
                    "profile-update-interval": "6",
                    "subscription-userinfo": format_userinfo_header(ui),
                    "Content-Disposition": f"{cd}.json",
                }
                self._send(200, text, "application/json; charset=utf-8", hdrs)
                return

            if target in ("uri.txt", "uri", "base64"):
                no_anytls = str(qs.get("no_anytls", ["0"])[0]).strip().lower() in ("1", "true")
                text, ui = compile_uri_list(app.store, eff_prof, no_anytls=no_anytls)
                hdrs = {
                    "profile-update-interval": "6",
                    "subscription-userinfo": format_userinfo_header(ui),
                }
                self._send(200, text, "text/plain; charset=utf-8", hdrs)
                return

            self._send_json(404, {"error": f"unknown target: {target}"})

        def do_POST(self):
            parsed = urlparse(self.path)
            path = parsed.path
            qs = parse_qs(parsed.query)
            if not self._check_admin(qs):
                self._send_json(401, {"error": "unauthorized"})
                return
            try:
                body = self._read_json()
            except Exception as e:
                self._send_json(400, {"error": f"invalid json: {e}"})
                return

            if path == "/api/sync":
                res = app.syncer.sync_all()
                self._send_json(200, {"ok": True, "results": res})
                return

            if path == "/api/rulesets/sync":
                res = app.ruleset_syncer.sync_all()
                self._send_json(200, {"ok": True, **res})
                return

            if path == "/api/audit/run":
                started = app.auditor.trigger_async(trigger_reason="manual")
                self._send_json(200, {"ok": True, "started": started, "progress": app.auditor.get_progress()})
                return

            if path == "/api/audit/rollback":
                vid = str(body.get("version_id", "")).strip()
                if not vid:
                    self._send_json(400, {"error": "missing version_id"})
                    return
                rolled = app.store.rollback_node_audit(vid)
                if not rolled:
                    self._send_json(404, {"error": f"audit version not found: {vid}"})
                    return
                self._send_json(200, {"ok": True, "active_version": vid, "summary": rolled.get("summary", {})})
                return

            if path == "/api/audit/settings":
                hours = max(2, min(24, int(body.get("audit_interval_hours", 8) or 8)))
                concurrency_raw = body.get("speed_test_concurrency")
                def _set_ah(cfg):
                    site = cfg.setdefault("site", {})
                    site["audit_interval_hours"] = hours
                    if concurrency_raw is not None:
                        site["speed_test_concurrency"] = max(1, min(8, int(concurrency_raw or 4)))
                    return max(1, min(8, int(site.get("speed_test_concurrency", 4) or 4)))
                conc = app.store.update(_set_ah)
                self._send_json(200, {"ok": True, "audit_interval_hours": hours, "speed_test_concurrency": conc})
                return

            if path.startswith("/api/sync/"):
                uid = path.split("/api/sync/", 1)[1]
                res = app.syncer.sync_one(uid)
                self._send_json(200, res)
                return

            if path == "/api/custom-proxies":
                raw = body.get("raw", "")
                group = body.get("group", "ur_residential")
                use_relay = bool(body.get("use_relay", True))
                relay_filter = str(body.get("relay_filter") or "").strip().lower()
                parsed_list = parse_input_proxies(raw)
                if not parsed_list:
                    self._send_json(400, {"error": "未能解析出任何有效节点，请检查链接或 YAML 格式"})
                    return
                def _add(cfg):
                    cp_list = cfg.setdefault("custom_proxies", [])
                    added = []
                    for p in parsed_list:
                        cid = "cp-" + secrets.token_hex(4)
                        item = {
                            "id": cid,
                            "name": p.get("name") or cid,
                            "enabled": True,
                            "group": group,
                            "use_relay": use_relay,
                            **({"relay_filter": relay_filter} if relay_filter else {}),
                            "proxy": p,
                        }
                        cp_list.append(item)
                        added.append(item)
                    return added
                added = app.store.update(_add)
                app.auditor.trigger_async(trigger_reason="custom_proxy_added", node_diff={"added_count": len(added)})
                self._send_json(200, {"ok": True, "added": len(added), "items": added})
                return

            if path.startswith("/api/custom-proxies/") and path.endswith("/toggle"):
                cid = path[len("/api/custom-proxies/"):-len("/toggle")]
                field = body.get("field", "enabled")
                if field not in ("enabled", "use_relay"):
                    self._send_json(400, {"error": "invalid field"})
                    return
                def _tog(cfg):
                    for item in cfg.get("custom_proxies", []):
                        if item["id"] == cid:
                            item[field] = not bool(item.get(field, False))
                            return item
                    return None
                res = app.store.update(_tog)
                if not res:
                    self._send_json(404, {"error": "not found"})
                    return
                self._send_json(200, {"ok": True, "item": res})
                return

            if path == "/api/upstreams":
                name = str(body.get("name", "")).strip()
                url = str(body.get("url", "")).strip()
                if not name or not url:
                    self._send_json(400, {"error": "missing name or url"})
                    return
                uid = "up-" + secrets.token_hex(4)
                def _add_up(cfg):
                    cfg.setdefault("upstreams", []).append({
                        "id": uid,
                        "name": name,
                        "url": url,
                        "user_agent": str(body.get("user_agent") or "clash-verge/v2.0.0"),
                        "use_relay": bool(body.get("use_relay", False)),
                        "enabled": True,
                        "tag_prefix": "",
                        "refresh_interval_minutes": 360,
                    })
                app.store.update(_add_up)
                sync_res = app.syncer.sync_one(uid)
                self._send_json(200, {"ok": True, "id": uid, "sync": sync_res})
                return

            if path.startswith("/api/upstreams/") and path.endswith("/toggle"):
                uid = path[len("/api/upstreams/"):-len("/toggle")]
                def _tog_up(cfg):
                    for u in cfg.get("upstreams", []):
                        if u["id"] == uid:
                            u["enabled"] = not bool(u.get("enabled", True))
                            return u
                    return None
                res = app.store.update(_tog_up)
                self._send_json(200, {"ok": bool(res)})
                return

            if path.startswith("/api/profiles/") and path.endswith("/toggle-group"):
                pid = path[len("/api/profiles/"):-len("/toggle-group")]
                grp = body.get("group", "ur_residential")
                def _tog_g(cfg):
                    for p in cfg.get("profiles", []):
                        if p["id"] == pid:
                            grps = list(p.get("include_custom_groups") or [])
                            if grp in grps:
                                grps.remove(grp)
                            else:
                                grps.append(grp)
                            p["include_custom_groups"] = grps
                            return p
                    return None
                res = app.store.update(_tog_g)
                self._send_json(200, {"ok": bool(res)})
                return

            if path.startswith("/api/profiles/") and path.endswith("/toggle-pakistan"):
                pid = path[len("/api/profiles/"):-len("/toggle-pakistan")]
                def _tog_pk(cfg):
                    for p in cfg.get("profiles", []):
                        if p["id"] == pid:
                            p["include_pakistan"] = not bool(p.get("include_pakistan", False))
                            return p
                    return None
                res = app.store.update(_tog_pk)
                self._send_json(200, {"ok": bool(res)})
                return

            if path.startswith("/api/profiles/") and path.endswith("/toggle-speed-tag"):
                pid = path[len("/api/profiles/"):-len("/toggle-speed-tag")]
                def _tog_sp(cfg):
                    for p in cfg.get("profiles", []):
                        if p["id"] == pid:
                            p["show_speed_in_name"] = not bool(p.get("show_speed_in_name", True))
                            return p
                    return None
                res = app.store.update(_tog_sp)
                self._send_json(200, {"ok": bool(res), "profile": res})
                return

            if path.startswith("/api/profiles/") and path.endswith("/toggle-name-style"):
                pid = path[len("/api/profiles/"):-len("/toggle-name-style")]
                def _tog_ns(cfg):
                    for p in cfg.get("profiles", []):
                        if p["id"] == pid:
                            cur = str(p.get("node_name_style") or "compact").strip().lower()
                            p["node_name_style"] = "raw" if cur != "raw" else "compact"
                            return p
                    return None
                res = app.store.update(_tog_ns)
                self._send_json(200, {"ok": bool(res), "profile": res})
                return

            if path.startswith("/api/profiles/") and path.endswith("/ai-default"):
                pid = path[len("/api/profiles/"):-len("/ai-default")]
                val = str(body.get("ai_google_default", "")).strip().lower()
                if val not in VALID_AI_GOOGLE_DEFAULTS:
                    self._send_json(400, {"error": f"invalid ai_google_default: {val}"})
                    return
                def _set_ai_def(cfg):
                    for p in cfg.get("profiles", []):
                        if p["id"] == pid:
                            p["ai_google_default"] = val
                            return p
                    return None
                res = app.store.update(_set_ai_def)
                if not res:
                    self._send_json(404, {"error": "profile not found"})
                    return
                self._send_json(200, {"ok": True, "profile": res})
                return

            self._send_json(404, {"error": "not found"})

        def do_DELETE(self):
            parsed = urlparse(self.path)
            path = parsed.path
            qs = parse_qs(parsed.query)
            if not self._check_admin(qs):
                self._send_json(401, {"error": "unauthorized"})
                return
            if path.startswith("/api/custom-proxies/"):
                cid = path.split("/api/custom-proxies/", 1)[1]
                def _del(cfg):
                    before = len(cfg.get("custom_proxies", []))
                    cfg["custom_proxies"] = [x for x in cfg.get("custom_proxies", []) if x["id"] != cid]
                    return before - len(cfg["custom_proxies"])
                removed = app.store.update(_del)
                if removed > 0:
                    app.auditor.trigger_async(trigger_reason="custom_proxy_deleted", node_diff={"removed_count": removed})
                self._send_json(200, {"ok": removed > 0})
                return
            self._send_json(404, {"error": "not found"})

    return Handler


def main():
    host = os.environ.get("SR_HOST", "127.0.0.1")
    port = int(os.environ.get("SR_PORT", "18890"))
    data_dir = os.environ.get("SR_DATA_DIR", "/opt/smartroute-hub/data")
    public_prefix = os.environ.get("SR_PUBLIC_PREFIX", "")

    app = SmartRouteServer(data_dir=data_dir, public_prefix=public_prefix)
    app.syncer.start_background()
    app.ruleset_syncer.start_background()
    app.auditor.start_background()
    httpd = ThreadingHTTPServer((host, port), make_handler(app))
    print(f"[smartroute-hub] listening on http://{host}:{port} (prefix={public_prefix!r}, data={data_dir})", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        app.syncer.stop()
        app.ruleset_syncer.stop()
        app.auditor.stop()


if __name__ == "__main__":
    main()
