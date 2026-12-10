"""End-to-end verification tests for SmartRoute Hub compilers, ruleset pruning, sticky groups, URI parser, and QR generator.

100% self-contained with synthetic RFC-5737 / example.invalid fixtures — safe for public CI.
"""

import ipaddress
import json
import re
import tempfile
import time
from pathlib import Path
import yaml

from app.compilers import (
    G_AI,
    G_JP_STICKY,
    G_MAIN,
    G_SG_STICKY,
    G_UR,
    G_US,
    G_US_STICKY,
    compile_clash_meta,
    compile_clash_ruleset_yaml,
    compile_shadowrocket_conf,
    compile_shadowrocket_ruleset,
    compile_shadowrocket_yaml,
    compile_singbox_json,
    compile_surfboard_conf,
    compile_uri_list,
)
from app.config_store import ConfigStore
from app.node_auditor import _compute_scores
from app.qr_svg import qr_svg
from app.rules import prune_and_merge_rules
from app.ruleset_sync import parse_upstream_ruleset
from app.uri_parser import parse_input_proxies
from app.web_ui import render_web_ui


def _synthetic_upstream_a() -> list[dict]:
    """Synthetic AnyTLS upstream (US/SG clean + JP/HK mixed)."""
    specs = [
        ("[AnyTLS]🇺🇸 US 01ᴬ", "us01a.upstream-a.example", 443),
        ("[AnyTLS]🇺🇸 US 02ᴬ", "us02a.upstream-a.example", 443),
        ("[AnyTLS]🇺🇸 US 01ᴮ", "us01b.upstream-a.example", 443),
        ("[AnyTLS]🇺🇸 US 02ᴮ", "us02b.upstream-a.example", 443),
        ("[AnyTLS]🇸🇬 SG 01ᴬ", "sg01a.upstream-a.example", 443),
        ("[AnyTLS]🇸🇬 SG 01ᴮ", "sg01b.upstream-a.example", 443),
        ("[AnyTLS]🇸🇬 SG 02ᴬ", "sg02a.upstream-a.example", 443),
        ("[AnyTLS]🇯🇵 JP 01ᴬ", "jp01a.upstream-a.example", 443),
        ("[AnyTLS]🇭🇰 HK 01ᴬ", "hk01a.upstream-a.example", 443),
        ("[AnyTLS]🇨🇳 TW 01ᴬ", "tw01a.upstream-a.example", 443),
    ]
    return [
        {
            "name": name,
            "type": "anytls",
            "server": host,
            "port": port,
            "password": "synthetic-password-a",
            "sni": host,
            "udp": True,
        }
        for name, host, port in specs
    ]


def _synthetic_upstream_b() -> list[dict]:
    """Synthetic VLESS Reality / Hysteria2 / Trojan / SS upstream."""
    out = []
    for i in range(1, 6):
        out.append({
            "name": f"🇯🇵日本高速0{i}|BGP|CUCM",
            "type": "vless",
            "server": f"jp{i}.upstream-b.example",
            "port": 443,
            "uuid": f"00000000-0000-4000-8000-00000000000{i}",
            "network": "tcp",
            "tls": True,
            "udp": True,
            "flow": "xtls-rprx-vision",
            "servername": "www.example.com",
            "reality-opts": {"public-key": "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA", "short-id": "1a2b"},
            "client-fingerprint": "chrome",
        })
    for i in range(1, 3):
        out.append({
            "name": f"🇺🇸美国高速0{i}|CTCU|0.1x",
            "type": "vless",
            "server": f"us{i}.upstream-b.example",
            "port": 443,
            "uuid": f"00000000-0000-4000-8000-00000000001{i}",
            "network": "tcp",
            "tls": True,
            "udp": True,
            "servername": "www.example.com",
        })
    out.extend([
        {
            "name": "🇭🇰香港高速01|BGP|CMCU",
            "type": "trojan",
            "server": "hk1.upstream-b.example",
            "port": 443,
            "password": "synthetic-trojan-pass",
            "sni": "hk1.upstream-b.example",
            "udp": True,
        },
        {
            "name": "🇸🇬新加坡专线01|IEPL",
            "type": "ss",
            "server": "sg1.upstream-b.example",
            "port": 8388,
            "cipher": "aes-256-gcm",
            "password": "synthetic-ss-pass",
            "udp": True,
        },
        {
            "name": "🇬🇧英国高速01|BGP",
            "type": "hysteria2",
            "server": "uk1.upstream-b.example",
            "port": 443,
            "ports": "20000-20010",
            "password": "synthetic-hy2-pass",
            "sni": "uk1.upstream-b.example",
        },
        {
            "name": "🇨🇳台湾高速02|BGP|流媒体",
            "type": "vless",
            "server": "tw2.upstream-b.example",
            "port": 443,
            "uuid": "00000000-0000-4000-8000-000000000022",
            "network": "tcp",
            "tls": True,
            "udp": True,
            "servername": "www.example.com",
        },
        {
            "name": "剩余流量：999 GB",  # info pseudo-node must be filtered out
            "type": "ss",
            "server": "127.0.0.1",
            "port": 1,
            "cipher": "aes-128-gcm",
            "password": "x",
        },
    ])
    return out


def match_clash_domain(rules: list[str], domain: str) -> str:
    """Evaluate ordered Clash rules for a domain (before GEOIP/MATCH)."""
    d = domain.lower().strip(".")
    for r in rules:
        parts = r.split(",")
        if len(parts) < 2:
            continue
        rt = parts[0].upper()
        if rt == "DOMAIN" and d == parts[1].lower():
            return parts[2]
        if rt == "DOMAIN-SUFFIX":
            suf = parts[1].lower()
            if d == suf or d.endswith("." + suf):
                return parts[2]
        if rt == "DOMAIN-KEYWORD" and parts[1].lower() in d:
            return parts[2]
        if rt == "MATCH":
            return parts[1]
    return "UNMATCHED"


def match_clash_ip(rules: list[str], ip_str: str) -> str:
    """Evaluate ordered Clash IP-CIDR rules for an IPv4 address."""
    addr = ipaddress.ip_address(ip_str)
    for r in rules:
        parts = r.split(",")
        if len(parts) < 3:
            continue
        rt = parts[0].upper()
        if rt == "IP-CIDR":
            if addr in ipaddress.ip_network(parts[1], strict=False):
                return parts[2]
        if rt == "MATCH":
            return parts[1]
    return "UNMATCHED"


def run_tests():
    # --- 0. Pruner & Upstream Parser Unit Tests ---
    sample_domain_list = """
    # MetaCubeX style
    +.google.com
    accounts.google.com
    +.goog
    pki.goog
    +.gle
    forms.gle
    +.cn
    +.com
    regexp:^foo.*bar$
    full:docs.new
    """
    parsed_mc = parse_upstream_ruleset(sample_domain_list, "domain_list")
    pruned_mc = prune_and_merge_rules(parsed_mc)
    assert ("DOMAIN-SUFFIX", "goog") in pruned_mc
    assert ("DOMAIN-SUFFIX", "gle") in pruned_mc
    assert ("DOMAIN-SUFFIX", "google.com") in pruned_mc
    assert ("DOMAIN", "docs.new") in pruned_mc
    assert ("DOMAIN", "accounts.google.com") not in pruned_mc
    assert ("DOMAIN", "pki.goog") not in pruned_mc
    assert ("DOMAIN", "forms.gle") not in pruned_mc
    assert ("DOMAIN-SUFFIX", "cn") not in pruned_mc
    assert ("DOMAIN-SUFFIX", "com") not in pruned_mc

    sample_classical = """
    DOMAIN,cdn.usefathom.com
    DOMAIN-SUFFIX,gmail.com
    DOMAIN,imap.gmail.com
    IP-CIDR,74.125.0.0/16,no-resolve
    IP-CIDR,74.125.23.188/32,no-resolve
    IP-CIDR6,2001:4860::/32,no-resolve
    PROCESS-NAME,GoogleChrome
    """
    parsed_cl = parse_upstream_ruleset(sample_classical, "classical")
    pruned_cl = prune_and_merge_rules(parsed_cl)
    assert ("DOMAIN-SUFFIX", "gmail.com") in pruned_cl
    assert ("DOMAIN", "imap.gmail.com") not in pruned_cl
    assert ("IP-CIDR", "74.125.0.0/16") in pruned_cl
    assert ("IP-CIDR", "74.125.23.188/32") not in pruned_cl
    assert ("IP-CIDR6", "2001:4860::/32") in pruned_cl

    with tempfile.TemporaryDirectory() as td:
        store = ConfigStore(td)
        # Write synthetic private personal-rules.yaml overlay
        (Path(td) / "personal-rules.yaml").write_text(
            yaml.safe_dump({
                "direct_domains": ["ops.example.internal"],
                "direct": [
                    ["DOMAIN-SUFFIX", "ops.example.internal"],
                    ["DOMAIN-SUFFIX", "work-corp.example"],
                    ["IP-CIDR", "198.51.100.10/32"],
                ],
                "process_direct": [["PROCESS-NAME", "cloudflared"]],
                "proxy": [["DOMAIN", "proxy-only.example"]],
                "reject": [["DOMAIN", "telemetry.example"]],
            }, allow_unicode=True),
            encoding="utf-8",
        )

        inf_proxies = _synthetic_upstream_a()
        lx_proxies = _synthetic_upstream_b()

        cfg = store.get_config()
        cfg["site"]["public_base_url"] = "https://hub.example.internal/sr-test"
        cfg["upstreams"] = [
            {"id": "upstream_a", "name": "UpstreamA", "url": "https://example.invalid/a", "enabled": True, "use_relay": True},
            {"id": "upstream_b", "name": "UpstreamB", "url": "https://example.invalid/b", "enabled": True, "use_relay": False},
        ]
        cfg["custom_proxies"] = [
            {
                "id": "ur-kr",
                "name": "🇰🇷 UR-KR-SKB-Seoul",
                "enabled": True,
                "group": "ur_residential",
                "use_relay": True,
                "proxy": {
                    "name": "🇰🇷 UR-KR-SKB-Seoul",
                    "type": "http",
                    "server": "kr-res.proxy.example",
                    "port": 7161,
                    "tls": True,
                    "sni": "kr-res.proxy.example",
                    "skip-cert-verify": False,
                },
            },
            {
                "id": "ur-uk",
                "name": "🇬🇧 UR-UK-Three-Bristol",
                "enabled": True,
                "group": "ur_residential",
                "use_relay": True,
                "proxy": {
                    "name": "🇬🇧 UR-UK-Three-Bristol",
                    "type": "http",
                    "server": "uk-res.proxy.example",
                    "port": 7143,
                    "tls": True,
                    "sni": "uk-res.proxy.example",
                    "skip-cert-verify": False,
                },
            },
            {
                "id": "ur-us",
                "name": "🇺🇸 UR-US-ATT-Austin",
                "enabled": True,
                "group": "ur_residential",
                "use_relay": True,
                "proxy": {
                    "name": "🇺🇸 UR-US-ATT-Austin",
                    "type": "http",
                    "server": "us-res.proxy.example",
                    "port": 7131,
                    "tls": True,
                    "sni": "us-res.proxy.example",
                    "skip-cert-verify": False,
                },
            },
        ]
        cfg["profiles"] = [
            {
                "id": "personal",
                "name": "Operator Full Profile",
                "token": "tok-personal",
                "include_upstreams": ["upstream_a", "upstream_b"],
                "include_custom_groups": ["ur_residential", "custom_residential"],
                "include_personal_rules": True,
                "include_pakistan": False,
                "block_quic_udp443": True,
                "ai_google_default": "us_sticky",
            },
            {
                "id": "friends",
                "name": "Shared Clean Profile",
                "token": "tok-friends",
                "include_upstreams": ["upstream_a", "upstream_b"],
                "include_custom_groups": ["ur_residential", "custom_residential"],
                "include_personal_rules": False,
                "include_pakistan": False,
                "block_quic_udp443": True,
                "ai_google_default": "us_sticky",
            },
        ]
        store.save_config(cfg)
        store.write_upstream_cache("upstream_a", {"proxies": inf_proxies, "userinfo": {"upload": 1, "download": 2, "total": 100}, "updated_at": int(time.time())})
        store.write_upstream_cache("upstream_b", {"proxies": lx_proxies, "userinfo": {"upload": 3, "download": 4, "total": 200}, "updated_at": int(time.time())})
        store.write_ruleset_cache("metacubex_google", {
            "source_id": "metacubex_google",
            "rules": [["DOMAIN-SUFFIX", "0emm.com"], ["DOMAIN", "google-ohttp-relay-safebrowsing.fastly-edge.com"]],
            "updated_at": int(time.time()),
            "last_status": "ok (relay)",
        })

        p_pers = cfg["profiles"][0]
        p_frnd = cfg["profiles"][1]

        # --- 1. Clash Meta YAML ---
        c_txt, ui = compile_clash_meta(store, p_pers)
        c_doc = yaml.safe_load(c_txt)
        assert ui["total"] == 300
        assert "global-client-fingerprint" not in c_doc
        pnames = [p["name"] for p in c_doc["proxies"]]
        assert len(pnames) == len(set(pnames)), "Duplicate proxy names in Clash YAML"
        assert not any("剩余流量" in n for n in pnames), "Info pseudo-node must be filtered"
        groups_by_name = {g["name"]: g for g in c_doc["proxy-groups"]}
        valid_targets = set(pnames) | set(groups_by_name) | {"DIRECT", "REJECT"}
        for g in c_doc["proxy-groups"]:
            assert g["proxies"], f"Empty group {g['name']}"
            for m in g["proxies"]:
                assert m in valid_targets, f"Dangling member {m} in {g['name']}"
        for p in c_doc["proxies"]:
            if p["name"].startswith(("🇰🇷 UR-", "🇬🇧 UR-", "🇺🇸 UR-")):
                assert p.get("dialer-proxy") == "🔗 家宽前置中转"

        # Sticky fallback group checks
        for sticky_name, region_tok in ((G_US_STICKY, "US|美国"), (G_JP_STICKY, "JP|日本"), (G_SG_STICKY, "SG|新加坡")):
            sg = groups_by_name[sticky_name]
            assert sg["type"] == "fallback", f"{sticky_name} must be fallback"
            for m in sg["proxies"]:
                assert re.search(region_tok, m, re.I), f"Cross-country leak {m} inside {sticky_name}"
                assert "UR-" not in m

        ai_grp = groups_by_name[G_AI]
        assert ai_grp["proxies"][0] == G_US_STICKY
        assert G_MAIN in ai_grp["proxies"]
        assert G_US in ai_grp["proxies"]
        assert G_UR in ai_grp["proxies"]

        # Rule precedence & Google/AI anti-送中 coverage
        rules = c_doc["rules"]
        must_hit_ai_domains = [
            "gmail.com", "imap.gmail.com", "accounts.goog", "pki.goog", "forms.gle",
            "g.co", "goo.gl", "g.dev", "1e100.net", "gstatic-cn.com", "gstaticcnapps.cn",
            "gkecnapps.cn", "g.cn", "recaptcha-cn.net", "app-measurement.com",
            "app-analytics-services-att.com", "firebaseio.com", "ai.studio",
            "google-analytics.com", "googleadservices.com", "googlesyndication.com",
            "googletagmanager.com", "ads.google.com", "fcm.googleapis.com",
            "myaccount.google.com", "antigravity.google", "chatgpt.com", "claude.ai",
            "opencode.ai", "api.opencode.ai", "0emm.com",
        ]
        for dom in must_hit_ai_domains:
            got = match_clash_domain(rules, dom)
            assert got == G_AI, f"Domain {dom} routed to {got!r} instead of {G_AI!r}"

        assert match_clash_domain(rules, "foo.prod.r.colab.dev") == "🚀 Colab 隧道加速"

        for ip in ("8.8.8.8", "74.125.23.188", "142.250.4.188", "172.217.194.188"):
            assert match_clash_ip(rules, ip) == G_AI

        # Private personal-rules overlay MUST win before AI/Global
        for dom in ("a2o.ops.example.internal", "api.work-corp.example", "www.baidu.com", "example.cn"):
            assert match_clash_domain(rules, dom) == "DIRECT", f"Direct domain {dom} failed"
        assert match_clash_ip(rules, "198.51.100.10") == "DIRECT"
        assert match_clash_domain(rules, "proxy-only.example") == G_MAIN
        assert match_clash_domain(rules, "telemetry.example") == "REJECT"

        # DNS deadlock prevention
        dns_cfg = c_doc["dns"]
        assert dns_cfg.get("respect-rules") is True
        assert dns_cfg.get("proxy-server-nameserver") == [
            "https://223.5.5.5/dns-query",
            "https://120.53.53.53/dns-query",
        ]
        ns_pol = dns_cfg.get("nameserver-policy") or {}
        assert "+.ops.example.internal" in ns_pol and "ops.example.internal" in ns_pol and "+.argotunnel.com" in ns_pol
        for dom_dns_ip in ("223.5.5.5", "120.53.53.53", "119.29.29.29"):
            assert match_clash_ip(rules, dom_dns_ip) == "DIRECT"
        assert "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT" not in rules
        assert "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-KEYWORD,google)),REJECT" in rules

        # Friends profile MUST NOT leak ANY private personal-rules.yaml domain/IP
        f_txt, _ = compile_clash_meta(store, p_frnd)
        for secret_tok in ("ops.example.internal", "work-corp.example", "198.51.100.10", "proxy-only.example", "telemetry.example"):
            assert secret_tok not in f_txt, f"Friends Clash profile leaked {secret_tok}"

        # --- 2. Shadowrocket YAML & Conf & Rulesets ---
        sr_yaml_txt, _ = compile_shadowrocket_yaml(store, p_pers, relay_mode="group")
        sr_yaml = yaml.safe_load(sr_yaml_txt)
        assert len(sr_yaml["proxies"]) == len(pnames)
        sr_conf = compile_shadowrocket_conf(store, p_pers, base_url="https://hub.example.internal/sr-test", use_remote_rulesets=True)
        assert "[MITM]" not in sr_conf
        assert "bypass-system = false" in sr_conf
        assert "🚀 节点选择 = select, PROXY," in sr_conf
        assert "🤖 AI-GOOGLE = select, 🇺🇸 美国 · 粘性固定," in sr_conf
        assert "ops.example.internal, *.ops.example.internal" in sr_conf
        assert "RULE-SET,https://hub.example.internal/sr-test/sub/tok-personal/rules/ai-google.list,🤖 AI-GOOGLE" in sr_conf

        # Shadowrocket group names must not have lowercase ASCII
        in_pg = False
        for line in sr_conf.splitlines():
            if line.strip() == "[Proxy Group]":
                in_pg = True
                continue
            if line.startswith("[") and in_pg:
                break
            if in_pg and "=" in line:
                gname = line.split("=", 1)[0].strip()
                assert not re.search(r"[a-z]", gname), f"Lowercase ASCII in SR group name: {gname!r}"

        rs_ai = compile_shadowrocket_ruleset(p_pers, "ai-google", store=store)
        for expect in ("DOMAIN-SUFFIX,gmail.com", "DOMAIN-SUFFIX,goog", "DOMAIN-SUFFIX,gstatic-cn.com", "DOMAIN-SUFFIX,0emm.com"):
            assert expect in rs_ai
        rs_yaml = yaml.safe_load(compile_clash_ruleset_yaml(p_pers, "ai-google", store=store))
        assert "payload" in rs_yaml and "DOMAIN-SUFFIX,gmail.com" in rs_yaml["payload"]

        # --- 3. Sing-box 1.12+ JSON (full + Hiddify concrete-leaf detour + no_anytls) ---
        sb_txt, _ = compile_singbox_json(store, p_pers, no_anytls=False)
        sb_doc = json.loads(sb_txt)
        obs = {o["tag"]: o for o in sb_doc["outbounds"]}
        tags = set(obs)
        leaf_types = {"vless", "vmess", "trojan", "shadowsocks", "hysteria2", "anytls", "http", "socks"}
        for o in sb_doc["outbounds"]:
            if o["type"] == "hysteria2":
                assert not ("server_port" in o and "server_ports" in o)
                for sp in o.get("server_ports", []):
                    assert "-" not in sp and ":" in sp
            if o["type"] in ("selector", "urltest"):
                assert o["outbounds"]
                for m in o["outbounds"]:
                    assert m in tags
            if o.get("detour"):
                assert o["detour"] in tags
                # Concrete-leaf detour guarantees Hiddify compatibility (never points to stripped selector group!)
                assert obs[o["detour"]]["type"] in leaf_types, f"detour {o['detour']} must be concrete leaf outbound"

        assert obs[G_US_STICKY]["type"] == "urltest"
        assert obs[G_US_STICKY]["tolerance"] == 500
        assert obs[G_AI]["default"] == G_US_STICKY

        sb_frnd_txt, _ = compile_singbox_json(store, p_frnd, no_anytls=False)
        for secret_tok in ("ops.example.internal", "work-corp.example", "198.51.100.10"):
            assert secret_tok not in sb_frnd_txt

        sb_no_anytls = json.loads(compile_singbox_json(store, p_pers, no_anytls=True)[0])
        assert not any(o["type"] == "anytls" for o in sb_no_anytls["outbounds"])

        # --- 4. URI parser & exporter ---
        uri_b64, _ = compile_uri_list(store, p_pers)
        parsed_back = parse_input_proxies(uri_b64)
        assert len(parsed_back) == len(pnames), f"Expected {len(pnames)} parsed URIs, got {len(parsed_back)}"
        https_parsed = parse_input_proxies("https://test.proxy.example:7161#🇰🇷 Test-UR")
        assert len(https_parsed) == 1 and https_parsed[0]["tls"] is True and https_parsed[0]["port"] == 7161

        # --- 5. QR SVG, Web UI & v2.1 scoring ---
        svg = qr_svg("https://hub.example.internal/sr-test/sub/tok-personal/clash.yaml")
        assert svg.startswith("<svg") and "</svg>" in svg
        ui_html = render_web_ui("/sr-test")
        assert "SmartRoute Hub" in ui_html and "surfboard.conf" in ui_html and "/api/audit/run" in ui_html
        assert "openNodeDetail" in ui_html and "nodeModal" in ui_html and "Top12" in ui_html

        v21_sample = _compute_scores({
            "name": "sample-v21",
            "status": "clean",
            "region": "US",
            "google_country": "United States",
            "is_hosting": True,
            "is_proxy": False,
            "is_custom": False,
            "gemini_status": 200,
            "latency_ms": 150,
            "jitter_ms": 12,
            "download_mbps": 20.0,
            "upload_mbps": 10.0,
            "services": {
                "google": {"ok": True, "detail": "United States"},
                "gemini": {"ok": True, "detail": "HTTP 200"},
                "chatgpt": {"ok": True, "detail": "US"},
                "claude": {"ok": True, "detail": "US"},
                "netflix": {"ok": True, "detail": "完整解锁"},
            },
        })
        assert v21_sample["speed_mbps"] == 15.0
        assert v21_sample["unlock_count"] == 5

        # --- 6. Surfboard managed config (.conf) ---
        sf_txt, _ = compile_surfboard_conf(store, p_pers, base_url="https://hub.example.internal/sr-test")
        assert sf_txt.startswith("#!MANAGED-CONFIG https://hub.example.internal/sr-test/sub/tok-personal/surfboard.conf interval=21600")
        assert "anytls," not in sf_txt.lower()
        assert "underlying-proxy=🔗 家宽前置中转" in sf_txt
        sf_frnd, _ = compile_surfboard_conf(store, p_frnd, base_url="https://hub.example.internal/sr-test")
        sf_frnd_body = "\n".join(sf_frnd.splitlines()[1:])
        for secret_tok in ("ops.example.internal", "work-corp.example", "198.51.100.10"):
            assert secret_tok not in sf_frnd_body

        # --- 7. Dynamic ECS Audit: scoring, speed tags, Karing stable-tag mode, Shadowrocket ^✅ regex ---
        sample_nodes = {}
        for pname in pnames:
            if pname == "[AnyTLS]🇺🇸 US 02ᴬ":
                e = {"name": pname, "status": "clean", "region": "US", "google_country": "United States", "is_hosting": True, "is_proxy": False, "is_custom": False, "gemini_status": 200, "latency_ms": 180, "speed_mbps": 86.4}
            elif pname == "[AnyTLS]🇺🇸 US 01ᴬ":
                e = {"name": pname, "status": "clean", "region": "US", "google_country": "United States", "is_hosting": True, "is_proxy": False, "is_custom": False, "gemini_status": 200, "latency_ms": 220, "speed_mbps": 52.0}
            elif pname == "🇺🇸 UR-US-ATT-Austin":
                e = {"name": pname, "status": "clean", "region": "US", "google_country": "United States", "is_hosting": False, "is_proxy": False, "is_custom": True, "gemini_status": 200, "latency_ms": 260, "speed_mbps": 44.0}
            elif pname == "🇯🇵日本高速01|BGP|CUCM":
                e = {"name": pname, "status": "clean", "region": "JP", "google_country": "Japan", "is_hosting": True, "is_proxy": False, "is_custom": False, "gemini_status": 200, "latency_ms": 95, "speed_mbps": 72.0}
            elif pname == "[AnyTLS]🇸🇬 SG 01ᴬ":
                e = {"name": pname, "status": "clean", "region": "SG", "google_country": "Singapore", "is_hosting": True, "is_proxy": False, "is_custom": False, "gemini_status": 200, "latency_ms": 120, "speed_mbps": 61.0}
            elif pname == "🇺🇸美国高速01|CTCU|0.1x":
                e = {"name": pname, "status": "abnormal", "region": "US", "google_country": "", "is_hosting": True, "is_proxy": False, "is_custom": False, "gemini_status": 0, "latency_ms": 300, "speed_mbps": 12.4}
            elif pname == "🇺🇸美国高速02|CTCU|0.1x":
                e = {"name": pname, "status": "abnormal", "region": "US", "google_country": "", "is_hosting": True, "is_proxy": False, "is_custom": False, "gemini_status": 0, "latency_ms": 0, "speed_mbps": 0.0}
            else:
                e = {"name": pname, "status": "poisoned", "region": "US" if "US" in pname or "美国" in pname else "OTHER", "google_country": "China", "is_hosting": True, "is_proxy": False, "is_custom": False, "gemini_status": 200, "latency_ms": 250, "speed_mbps": 35.0}
            sample_nodes[pname] = _compute_scores(e)

        store.write_node_audit({
            "updated_at": int(time.time()),
            "duration_s": 28.5,
            "summary": {"total": len(sample_nodes), "clean": 5, "poisoned": len(sample_nodes) - 7, "abnormal": 2, "clean_us": 3, "clean_jp": 1, "clean_sg": 1},
            "pinned_primary": {"us_sticky": "[AnyTLS]🇺🇸 US 02ᴬ", "jp_sticky": "🇯🇵日本高速01|BGP|CUCM", "sg_sticky": "[AnyTLS]🇸🇬 SG 01ᴬ"},
            "nodes": sample_nodes,
        })

        ca_doc = yaml.safe_load(compile_clash_meta(store, p_pers)[0])
        ca_grps = {g["name"]: g for g in ca_doc["proxy-groups"]}
        ca_pnames = {p["name"] for p in ca_doc["proxies"]}
        ca_valid = ca_pnames | set(ca_grps) | {"DIRECT", "REJECT"}
        for g in ca_doc["proxy-groups"]:
            for m in g["proxies"]:
                assert m in ca_valid

        us_s = ca_grps[G_US_STICKY]["proxies"]
        assert us_s == ["✅ [AnyTLS]🇺🇸 US 02ᴬ · 86Mbps", "✅ [AnyTLS]🇺🇸 US 01ᴬ · 52Mbps"]
        assert not any(m.startswith("⚠️") for m in ca_grps[G_US]["proxies"])
        assert "⚠️ 🇺🇸美国高速01|CTCU|0.1x · 12Mbps" in ca_pnames

        # Karing stable-tag mode (show_speed_in_name=False keeps ✅/🔴CN/⚠️ badge, drops volatile · XXMbps)
        p_karing = dict(p_pers, show_speed_in_name=False)
        ka_doc = yaml.safe_load(compile_clash_meta(store, p_karing)[0])
        ka_pnames = {p["name"] for p in ka_doc["proxies"]}
        assert "✅ [AnyTLS]🇺🇸 US 02ᴬ" in ka_pnames
        assert not any("Mbps" in n for n in ka_pnames)

        # Shadowrocket dynamic ^✅ zero-maintenance regex check & SR-F02 cross-flag gating
        sr_dyn_conf = compile_shadowrocket_conf(store, p_pers, base_url="https://hub.example.internal/sr-test", use_remote_rulesets=True)
        assert "policy-regex-filter=^✅(?!.*UR-).*(US|美国)" in sr_dyn_conf
        # SR-F02: show_speed_in_name=False MUST still keep ^✅ regex when show_status_badge=True
        sr_no_speed_conf = compile_shadowrocket_conf(store, dict(p_pers, show_speed_in_name=False, show_status_badge=True), base_url="https://hub.example.internal/sr-test", use_remote_rulesets=True)
        assert "policy-regex-filter=^✅(?!.*UR-).*(US|美国)" in sr_no_speed_conf
        # SR-F02: show_status_badge=False MUST fall back to static regex (no ^✅)
        sr_no_badge_conf = compile_shadowrocket_conf(store, dict(p_pers, show_speed_in_name=True, show_status_badge=False), base_url="https://hub.example.internal/sr-test", use_remote_rulesets=True)
        assert "policy-regex-filter=^✅" not in sr_no_badge_conf
        sr_dyn_yaml = yaml.safe_load(compile_shadowrocket_yaml(store, p_pers, relay_mode="group")[0])
        matched_us = [p["name"] for p in sr_dyn_yaml["proxies"] if re.search(r"^✅(?!.*UR-).*(US|美国)", p["name"])]
        assert matched_us == ["✅ [AnyTLS]🇺🇸 US 02ᴬ · 86Mbps", "✅ [AnyTLS]🇺🇸 US 01ᴬ · 52Mbps"]

        print(
            f"ALL TESTS PASSED! Nodes={len(pnames)}, ClashGroups={len(c_doc['proxy-groups'])}, "
            f"ClashRules={len(rules)}, SingBoxOutbounds={len(sb_doc['outbounds'])}, ParsedURIs={len(parsed_back)}, "
            f"AuditDynamicUS={matched_us}"
        )


def test_compilers_end_to_end():
    run_tests()


def test_dynamic_country_auto_grouping_and_removal():
    """Verify new countries from upstreams auto-create per-country groups across all compilers and vanish cleanly when removed."""
    with tempfile.TemporaryDirectory() as td:
        store = ConfigStore(td)
        cfg = store.get_config()
        cfg["upstreams"] = [{"id": "u1", "name": "U1", "url": "https://example.invalid/u1", "enabled": True}]
        cfg["profiles"] = [{"id": "p1", "name": "P1", "token": "tok-dyn", "include_upstreams": ["u1"], "include_personal_rules": False}]
        store.save_config(cfg)

        base_nodes = _synthetic_upstream_a()[:4]
        extra_countries = [
            {"name": "🇩🇪 德国法兰克福 01", "type": "trojan", "server": "de1.example", "port": 443, "password": "p", "sni": "de1.example", "udp": True},
            {"name": "🇳🇱 Netherlands AMS 01", "type": "trojan", "server": "nl1.example", "port": 443, "password": "p", "sni": "nl1.example", "udp": True},
            {"name": "🇨🇦 加拿大多伦多 01", "type": "trojan", "server": "ca1.example", "port": 443, "password": "p", "sni": "ca1.example", "udp": True},
        ]
        store.write_upstream_cache("u1", {"proxies": base_nodes + extra_countries, "userinfo": {}, "updated_at": int(time.time()), "last_status": "ok (direct)"})

        prof = cfg["profiles"][0]
        # Clash Meta
        c_doc = yaml.safe_load(compile_clash_meta(store, prof)[0])
        c_grps = {g["name"]: g for g in c_doc["proxy-groups"]}
        for gname in ("🇩🇪 德国节点", "🇳🇱 荷兰节点", "🇨🇦 加拿大节点"):
            assert gname in c_grps, f"Missing dynamic Clash group {gname}"
            assert gname in c_grps[G_MAIN]["proxies"], f"{gname} not in main selector"
        # Shadowrocket .conf
        sr_conf = compile_shadowrocket_conf(store, prof, base_url="https://hub.example.internal")
        for gname in ("🇩🇪 德国节点", "🇳🇱 荷兰节点", "🇨🇦 加拿大节点"):
            assert f"{gname} = url-test," in sr_conf
        # Sing-box JSON
        sb_doc = json.loads(compile_singbox_json(store, prof)[0])
        sb_tags = {o["tag"] for o in sb_doc["outbounds"]}
        for gname in ("🇩🇪 德国节点", "🇳🇱 荷兰节点", "🇨🇦 加拿大节点"):
            assert gname in sb_tags
        # Surfboard .conf (SR-QA-01: zero url=https:// including dynamic countries!)
        sf_txt, _ = compile_surfboard_conf(store, prof, base_url="https://hub.example.internal")
        assert "url=https://" not in sf_txt
        for gname in ("🇩🇪 德国节点", "🇳🇱 荷兰节点", "🇨🇦 加拿大节点"):
            assert f"{gname} = url-test," in sf_txt and "url=http://" in sf_txt

        # Now remove Germany from upstream -> 🇩🇪 德国节点 must disappear with ZERO dangling refs
        store.write_upstream_cache("u1", {"proxies": base_nodes + extra_countries[1:], "userinfo": {}, "updated_at": int(time.time()), "last_status": "ok (direct)"})
        c_doc2 = yaml.safe_load(compile_clash_meta(store, prof)[0])
        c_grps2 = {g["name"]: g for g in c_doc2["proxy-groups"]}
        assert "🇩🇪 德国节点" not in c_grps2
        assert "🇩🇪 德国节点" not in c_grps2[G_MAIN]["proxies"]
        assert "🇳🇱 荷兰节点" in c_grps2


def test_audit_versioning_rollback_permissions_and_outage_guard():
    """Verify multi-version immutable snapshots (keep last 5), atomic rollback, 0700/0600 perms (SR-F05), and upstream diff/stale resilience."""
    import os
    import stat
    from app.upstream_sync import UpstreamSyncer, compute_node_diff

    with tempfile.TemporaryDirectory() as td:
        store = ConfigStore(td)
        # SR-F05: strict directory (0700) and hub-config.yaml (0600) permissions
        assert stat.S_IMODE(os.stat(store.data_dir).st_mode) == 0o700
        assert stat.S_IMODE(os.stat(store.config_path).st_mode) == 0o600

        # Write 6 versions -> retains exactly last 5, active is v6
        vids = []
        for i in range(1, 7):
            vid = store.write_node_audit({
                "version_id": f"v-test-{i}",
                "updated_at": 1700000000 + i * 60,
                "duration_s": 10.0 + i,
                "trigger_reason": "test",
                "summary": {"total": 2, "clean": i, "poisoned": 0, "abnormal": 0},
                "pinned_primary": {"us_sticky": f"node-{i}"},
                "nodes": {f"node-{i}": {"name": f"node-{i}", "status": "clean", "speed_mbps": float(i * 10)}},
            }, keep_versions=5)
            vids.append(vid)

        listing = store.list_audit_versions()
        assert listing["active_version"] == "v-test-6"
        assert len(listing["versions"]) == 5
        assert not (store.audit_snapshots_dir / "v-test-1.json").exists(), "Oldest snapshot beyond keep_versions=5 must be pruned"

        # Atomic rollback to v-test-3
        rolled = store.rollback_node_audit("v-test-3")
        assert rolled is not None and rolled["version_id"] == "v-test-3"
        assert store.read_node_audit()["version_id"] == "v-test-3"
        assert store.list_audit_versions()["active_version"] == "v-test-3"

        # Path traversal / unknown rollback must be rejected
        assert store.rollback_node_audit("../hub-config") is None

        # Upstream node diff & stale-safe preservation
        p_old = _synthetic_upstream_a()[:3]
        p_new = _synthetic_upstream_a()[1:4] + [
            {"name": "🇩🇪 DE 01", "type": "trojan", "server": "de.example", "port": 443, "password": "p"}
        ]
        diff = compute_node_diff(p_old, p_new)
        assert diff["added_count"] == 2 and diff["removed_count"] == 1
        assert "DE" in diff["new_countries"] and diff["has_changes"] is True

        # Verify stale-safe failure preservation when upstream returns error
        cfg = store.get_config()
        cfg["upstreams"] = [{"id": "dead-up", "name": "DeadUp", "url": "http://127.0.0.1:1/unreachable", "enabled": True}]
        store.save_config(cfg)
        store.write_upstream_cache("dead-up", {"upstream_id": "dead-up", "proxies": p_old, "userinfo": {}, "updated_at": 1700000000, "last_status": "ok (direct)"})
        syncer = UpstreamSyncer(store)
        res = syncer.sync_one("dead-up")
        assert res["ok"] is False and res["stale_count"] == 3 and res["consecutive_failures"] == 1
        after = store.read_upstream_cache("dead-up")
        assert len(after["proxies"]) == 3 and after["last_status"] == "stale_error"


def test_http_server_karing_ua_auth_versions_and_log_redaction():
    """SR-F01 / SR-F03 / SR-F04 / SR-F07: Real ephemeral ThreadingHTTPServer contract tests."""
    import threading
    from http.server import ThreadingHTTPServer
    import requests
    from app.server import SmartRouteServer, make_handler, redact_log_text

    # SR-F04 log redaction check
    redacted = redact_log_text('GET /sub/secretSubTok123/karing.yaml?token=admSecret999 HTTP/1.1 200')
    assert "secretSubTok123" not in redacted and "admSecret999" not in redacted
    assert "/sub/<redacted>/karing.yaml?token=<redacted>" in redacted

    with tempfile.TemporaryDirectory() as td:
        app = SmartRouteServer(data_dir=td, public_prefix="")
        cfg = app.store.get_config()
        admin_tok = "adm-test-token-123456"
        sub_tok = "sub-test-token-123456"
        cfg["site"]["admin_token"] = admin_tok
        cfg["upstreams"] = [{"id": "a", "name": "A", "url": "https://example.invalid/a", "enabled": True}]
        cfg["profiles"] = [
            {
                "id": "p_default",
                "name": "Default",
                "token": sub_tok,
                "include_upstreams": ["a"],
                "include_personal_rules": False,
                "show_speed_in_name": True,
            },
            {
                "id": "p_nospeed",
                "name": "NoSpeed",
                "token": "sub-nospeed-tok",
                "include_upstreams": ["a"],
                "include_personal_rules": False,
                "show_speed_in_name": False,
            },
        ]
        app.store.save_config(cfg)
        app.store.write_upstream_cache("a", {
            "proxies": _synthetic_upstream_a()[:4] + [
                {"name": "🇯🇵日本高速01|BGP|CUCM", "type": "trojan", "server": "jp1.example", "port": 443, "password": "pw", "sni": "jp1.example", "udp": True},
                {"name": "🇹🇷 土耳其伊斯坦布尔01", "type": "trojan", "server": "tr1.example", "port": 443, "password": "pw", "sni": "tr1.example", "udp": True},
            ],
            "userinfo": {},
            "updated_at": int(time.time()),
            "last_status": "ok (direct)",
        })
        v1 = app.store.write_node_audit({
            "version_id": "v-http-1",
            "updated_at": int(time.time()) - 60,
            "summary": {"total": 4, "clean": 4, "poisoned": 0, "abnormal": 0},
            "pinned_primary": {"us_sticky": "[AnyTLS]🇺🇸 US 02ᴬ"},
            "nodes": {
                "[AnyTLS]🇺🇸 US 02ᴬ": _compute_scores({"name": "[AnyTLS]🇺🇸 US 02ᴬ", "status": "clean", "region": "US", "speed_mbps": 42.0, "latency_ms": 120}),
                "[AnyTLS]🇺🇸 US 01ᴬ": _compute_scores({"name": "[AnyTLS]🇺🇸 US 01ᴬ", "status": "poisoned", "region": "US", "speed_mbps": 18.0, "latency_ms": 200}),
                "[AnyTLS]🇺🇸 US 01ᴮ": _compute_scores({"name": "[AnyTLS]🇺🇸 US 01ᴮ", "status": "abnormal", "region": "US", "speed_mbps": 5.0, "latency_ms": 300}),
            },
        })
        v2 = app.store.write_node_audit({
            "version_id": "v-http-2",
            "updated_at": int(time.time()),
            "summary": {"total": 4, "clean": 4, "poisoned": 0, "abnormal": 0},
            "pinned_primary": {"us_sticky": "[AnyTLS]🇺🇸 US 02ᴬ"},
            "nodes": {
                "[AnyTLS]🇺🇸 US 02ᴬ": _compute_scores({"name": "[AnyTLS]🇺🇸 US 02ᴬ", "status": "clean", "region": "US", "speed_mbps": 55.0, "latency_ms": 110}),
                "[AnyTLS]🇺🇸 US 01ᴬ": _compute_scores({"name": "[AnyTLS]🇺🇸 US 01ᴬ", "status": "poisoned", "region": "US", "speed_mbps": 18.0, "latency_ms": 200}),
                "[AnyTLS]🇺🇸 US 01ᴮ": _compute_scores({"name": "[AnyTLS]🇺🇸 US 01ᴮ", "status": "abnormal", "region": "US", "speed_mbps": 5.0, "latency_ms": 300}),
            },
        })

        httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(app))
        port = httpd.server_address[1]
        th = threading.Thread(target=httpd.serve_forever, daemon=True)
        th.start()
        base = f"http://127.0.0.1:{port}"
        try:
            # 1. Health endpoint
            r_h = requests.get(f"{base}/health", timeout=5)
            assert r_h.status_code == 200 and r_h.json() == {"ok": True}

            # 2. Auth gates (401 admin, 403 invalid sub token)
            assert requests.get(f"{base}/api/state", timeout=5).status_code == 401
            assert requests.get(f"{base}/api/audit/versions", timeout=5).status_code == 401
            assert requests.get(f"{base}/sub/bad-token/karing.yaml", timeout=5).status_code == 403

            # 3. ER-001 lock: /karing.yaml DEFAULT includes BOTH ✅/🔴CN/⚠️ AND · XXMbps!
            r_kd = requests.get(f"{base}/sub/{sub_tok}/karing.yaml", timeout=5)
            assert r_kd.status_code == 200
            kd_names = [p["name"] for p in yaml.safe_load(r_kd.text)["proxies"]]
            assert "✅ [AnyTLS]🇺🇸 US 02ᴬ · 55Mbps" in kd_names
            assert "🔴CN [AnyTLS]🇺🇸 US 01ᴬ · 18Mbps" in kd_names
            assert "⚠️ [AnyTLS]🇺🇸 US 01ᴮ · 5Mbps" in kd_names

            # 4. ?stable=1 omits Mbps but keeps badges
            r_ks = requests.get(f"{base}/sub/{sub_tok}/karing.yaml?stable=1", timeout=5)
            ks_names = [p["name"] for p in yaml.safe_load(r_ks.text)["proxies"]]
            assert "✅ [AnyTLS]🇺🇸 US 02ᴬ" in ks_names and not any("Mbps" in n for n in ks_names)

            # 5. SR-F03 precedence: explicit speed_tag=1 wins over stable=1 (case-insensitive)
            r_kp = requests.get(f"{base}/sub/{sub_tok}/karing.yaml?stable=TRUE&speed_tag=1", timeout=5)
            kp_names = [p["name"] for p in yaml.safe_load(r_kp.text)["proxies"]]
            assert "✅ [AnyTLS]🇺🇸 US 02ᴬ · 55Mbps" in kp_names

            # 6. ?speed_tag=0 disables Mbps; profile with show_speed_in_name=False respects ?speed_tag=1
            r_k0 = requests.get(f"{base}/sub/{sub_tok}/karing.yaml?speed_tag=0", timeout=5)
            assert "✅ [AnyTLS]🇺🇸 US 02ᴬ" in [p["name"] for p in yaml.safe_load(r_k0.text)["proxies"]]
            r_np = requests.get(f"{base}/sub/sub-nospeed-tok/karing.yaml", timeout=5)
            assert "✅ [AnyTLS]🇺🇸 US 02ᴬ" in [p["name"] for p in yaml.safe_load(r_np.text)["proxies"]]
            r_np1 = requests.get(f"{base}/sub/sub-nospeed-tok/karing.yaml?speed_tag=1", timeout=5)
            assert "✅ [AnyTLS]🇺🇸 US 02ᴬ · 55Mbps" in [p["name"] for p in yaml.safe_load(r_np1.text)["proxies"]]

            # 7. SR-F07: ?badge_style=ascii renders [OK]/[CN]/[WARN] cleanly
            r_ka = requests.get(f"{base}/sub/{sub_tok}/karing.yaml?badge_style=ASCII", timeout=5)
            ka_names = [p["name"] for p in yaml.safe_load(r_ka.text)["proxies"]]
            assert "[OK] [AnyTLS]🇺🇸 US 02ᴬ · 55Mbps" in ka_names
            assert "[CN] [AnyTLS]🇺🇸 US 01ᴬ · 18Mbps" in ka_names
            assert "[WARN] [AnyTLS]🇺🇸 US 01ᴮ · 5Mbps" in ka_names

            # 8. /auto UA routing for all 8 Android clients + iOS clients (SR-R2-04 + SR-QA-01/02/03)
            import base64 as _b64

            # Shadowrocket -> shadowrocket.yaml
            r_auto_sr = requests.get(f"{base}/sub/{sub_tok}/auto", headers={"User-Agent": "Shadowrocket/2000"}, timeout=5)
            assert r_auto_sr.status_code == 200
            assert "-sr.yaml" in r_auto_sr.headers.get("Content-Disposition", "").lower()
            sr_doc = yaml.safe_load(r_auto_sr.text)
            assert isinstance(sr_doc.get("proxies"), list) and len(sr_doc["proxies"]) >= 3
            assert "proxy-groups" not in sr_doc

            # Surfboard 2.37.0 -> surfboard.conf with zero url=https:// (SR-QA-01)
            r_auto_sf = requests.get(f"{base}/sub/{sub_tok}/auto", headers={"User-Agent": "Surfboard/2.37.0"}, timeout=5)
            assert r_auto_sf.status_code == 200 and r_auto_sf.text.startswith("#!MANAGED-CONFIG")
            assert "url=https://" not in r_auto_sf.text
            assert "url=http://www.gstatic.com/generate_204" in r_auto_sf.text

            # Karing composite UA (contains sing-box + HiddifyNext!) -> karing.yaml (NOT singbox.json!) (SR-QA-02)
            for ep in (f"/sub/{sub_tok}", f"/sub/{sub_tok}/auto"):
                r_auto_kr = requests.get(
                    f"{base}{ep}",
                    headers={"User-Agent": "Karing/1.2.26.2934 (android) sing-box 1.14.0 HiddifyNext"},
                    timeout=5,
                )
                assert r_auto_kr.status_code == 200
                kr_doc = yaml.safe_load(r_auto_kr.text)
                assert "proxy-groups" in kr_doc and "✅ [AnyTLS]🇺🇸 US 02ᴬ · 55Mbps" in [p["name"] for p in kr_doc["proxies"]]

            # v2rayNG 2.3.15 & V2Box -> uri.txt base64 URI list (SR-QA-02)
            for uri_ua in ("v2rayNG/2.3.15", "V2Box/5.16"):
                r_auto_uri = requests.get(f"{base}/sub/{sub_tok}/auto", headers={"User-Agent": uri_ua}, timeout=5)
                assert r_auto_uri.status_code == 200
                assert "text/plain" in r_auto_uri.headers.get("Content-Type", "")
                decoded = _b64.b64decode(r_auto_uri.text.strip()).decode("utf-8")
                assert "://" in decoded and "proxy-groups" not in decoded

            # HiddifyNext 5.9.15 (sing-box 1.12 -> sb_v14=False) vs SFA 1.14.8 (sing-box 1.14 -> sb_v14=True) (SR-QA-02/03 + SR-PR2-01)
            for hid_ep in (f"/sub/{sub_tok}/auto", f"/sub/{sub_tok}/singbox.json", f"/sub/{sub_tok}/hiddify.json"):
                r_hid = requests.get(f"{base}{hid_ep}", headers={"User-Agent": "HiddifyNext/5.9.15"}, timeout=5)
                assert r_hid.status_code == 200
                hid_j = r_hid.json()
                assert "outbounds" in hid_j
                assert "independent_cache" not in hid_j.get("dns", {})
                assert "http_clients" not in hid_j
                assert len(hid_j["route"]["rule_set"]) == 1
                assert hid_j["route"]["rule_set"][0].get("download_detour") == "DIRECT"
                assert "http_client" not in hid_j["route"]["rule_set"][0]

            for sfa_ep, sfa_ua in (
                (f"/sub/{sub_tok}/auto", "SFA (sing-box 1.14.8; language en_US)"),
                (f"/sub/{sub_tok}/singbox.json", "SFA (sing-box 1.14.8; language en_US)"),
                (f"/sub/{sub_tok}/auto", "SFA/1.14.8 (11408; sing-box 1.14.8; language zh_CN)"),
                (f"/sub/{sub_tok}/singbox.json?sb_ver=1.14", "curl/8.0"),
            ):
                r_sfa = requests.get(f"{base}{sfa_ep}", headers={"User-Agent": sfa_ua}, timeout=5)
                assert r_sfa.status_code == 200
                sfa_j = r_sfa.json()
                assert "outbounds" in sfa_j
                assert "independent_cache" not in sfa_j.get("dns", {})
                assert sfa_j.get("http_clients") == [{"tag": "direct_http"}]
                assert "detour" not in sfa_j["http_clients"][0]
                assert len(sfa_j["route"]["rule_set"]) == 1
                assert sfa_j["route"]["rule_set"][0].get("http_client") == "direct_http"
                assert "download_detour" not in sfa_j["route"]["rule_set"][0]

            # CMFA, FlClash, NekoBox, Clash Verge -> clash.yaml (SR-QA-02)
            for cl_ua in (
                "ClashMetaForAndroid/2.11.37",
                "FlClash/v0.9.5 clash-verge Platform/android",
                "NekoBox/Android/1.4.2 (Prefer ClashMeta Format)",
                "clash-verge/2.0",
            ):
                r_auto_cl = requests.get(f"{base}/sub/{sub_tok}/auto", headers={"User-Agent": cl_ua}, timeout=5)
                assert r_auto_cl.status_code == 200 and "proxy-groups" in yaml.safe_load(r_auto_cl.text)

            # 9. Audit versions & atomic rollback via admin API (header auth)
            hdr = {"X-Admin-Token": admin_tok}
            rv = requests.get(f"{base}/api/audit/versions", headers=hdr, timeout=5).json()
            assert rv["active_version"] == v2 and len(rv["versions"]) == 2
            rrb = requests.post(f"{base}/api/audit/rollback", headers=hdr, json={"version_id": v1}, timeout=5)
            assert rrb.status_code == 200 and rrb.json()["active_version"] == v1
            # Immediately reflected in live subscription!
            r_after_rb = requests.get(f"{base}/sub/{sub_tok}/karing.yaml", timeout=5)
            assert "✅ [AnyTLS]🇺🇸 US 02ᴬ · 42Mbps" in [p["name"] for p in yaml.safe_load(r_after_rb.text)["proxies"]]

            # 10. SR-F04: QR SVG works cleanly with X-Admin-Token header (no token in URL!)
            r_qr = requests.get(f"{base}/api/qr.svg?text=https://example.invalid/test", headers=hdr, timeout=5)
            assert r_qr.status_code == 200 and r_qr.text.startswith("<svg")
        finally:
            httpd.shutdown()
            httpd.server_close()


def test_karing_badge_unicode_length_and_upstream_callback():
    """SR-F07 + v2.2.0: Multi-codepoint flag emojis, long names, ASCII fallback, upstream callback & extra-config stripping."""
    from unittest.mock import patch
    from app.compilers import _decorate_node_name
    from app.upstream_sync import UpstreamSyncer

    # Multi-codepoint flags + long name + emoji vs ASCII badge styles
    long_raw = "🇬🇧 UK-London-Ultra-Long-Enterprise-Node-Name-01|BGP|IEPL|Streaming-4K"
    aud = {"status": "clean", "speed_mbps": 12.4}
    assert _decorate_node_name(long_raw, aud, True, True, "emoji") == f"✅ {long_raw} · 12Mbps"
    assert _decorate_node_name(long_raw, aud, True, True, "ascii") == f"[OK] {long_raw} · 12Mbps"
    assert _decorate_node_name(long_raw, {"status": "poisoned", "speed_mbps": 0.4}, True, True, "ascii") == f"[CN] {long_raw} · 0.4Mbps"
    assert _decorate_node_name(long_raw, {"status": "abnormal", "speed_mbps": 0.0}, True, True, "ascii") == f"[WARN] {long_raw}"

    # Verify upstream extra config (rules/proxy-groups/dns) is stripped & on_nodes_changed fires with diff
    with tempfile.TemporaryDirectory() as td:
        store = ConfigStore(td)
        cfg = store.get_config()
        cfg["upstreams"] = [{"id": "mock-up", "name": "MockUp", "url": "https://example.invalid/sub", "enabled": True}]
        store.save_config(cfg)

        triggered = []
        syncer = UpstreamSyncer(store, on_nodes_changed=lambda uid, diff: triggered.append((uid, diff)))
        upstream_yaml = yaml.safe_dump({
            "dns": {"enable": True, "nameserver": ["9.9.9.9"]},
            "proxy-groups": [{"name": "JUNK-GROUP", "type": "select", "proxies": ["DIRECT"]}],
            "rules": ["DOMAIN,junk.example,REJECT"],
            "proxies": [
                {"name": "🇩🇪 DE 01", "type": "trojan", "server": "de.example", "port": 443, "password": "p"},
                {"name": "剩余流量：100GB", "type": "ss", "server": "127.0.0.1", "port": 1, "cipher": "aes-128-gcm", "password": "x"},
            ],
        }, allow_unicode=True)

        class FakeResp:
            status_code = 200
            text = upstream_yaml
            headers = {"subscription-userinfo": "upload=10; download=20; total=100; expire=0"}

        with patch("app.upstream_sync.requests.get", return_value=FakeResp()):
            r = syncer.sync_one("mock-up")
        assert r["ok"] is True and r["count"] == 1
        assert len(triggered) == 1 and triggered[0][0] == "mock-up" and "DE" in triggered[0][1]["new_countries"]
        cached = store.read_upstream_cache("mock-up")
        assert "rules" not in cached and "proxy-groups" not in cached and len(cached["proxies"]) == 1


def test_round2_fixes_and_antigfw_hardening():
    """SR-R2-01..SR-R2-08 regression lock + Google AS15169/CN IP-CIDR6 & sniffer hardening."""
    import os
    import requests
    import stat
    import threading
    from unittest.mock import MagicMock, patch
    from app.compilers import (
        classify_nodes,
        compile_clash_meta,
        compile_shadowrocket_conf,
        compile_singbox_json,
        compile_surfboard_conf,
    )
    from app.countries import COUNTRY_DEFS
    from app.node_auditor import NodeAuditor, _compute_scores
    from app.upstream_sync import UpstreamSyncer, compute_node_diff
    from app.web_ui import render_web_ui

    # 1. SR-R2-02 (part 1): 37-country regex word-boundary check — zero false cross-matches on IEPL / DEDICATED
    tricky_names = [
        ("🇸🇬新加坡专线01|IEPL", "SG"),
        ("🇺🇸美国高速01|BGP|DEDICATED", "US"),
        ("[AnyTLS]🇸🇬 SG 01ᴬ", "SG"),
        ("🇯🇵日本高速01|BGP|CUCM", "JP"),
    ]
    for node_name, expected_code in tricky_names:
        for cdef in COUNTRY_DEFS:
            if cdef.code == expected_code:
                continue
            assert not re.search(cdef.sr_regex, node_name), f"sr_regex for {cdef.code} false-matched {node_name}"
            assert not cdef.name_re.search(node_name), f"name_re for {cdef.code} false-matched {node_name}"

    # 2. SR-R2-01 + SR-R2-02 (part 2) + Google IP-CIDR6 + sniffer
    with tempfile.TemporaryDirectory() as td:
        store = ConfigStore(td)
        cfg = store.get_config()
        cfg["upstreams"] = [{"id": "u1", "name": "U1", "url": "https://example.invalid/u1", "enabled": True}]
        cfg["profiles"] = [{
            "id": "p-r2",
            "name": "R2 Test",
            "token": "tok-r2-test",
            "upstream_ids": ["u1"],
            "custom_node_ids": [],
            "include_personal_rules": False,
            "show_status_badge": True,
            "show_speed_in_name": True,
            "badge_style": "emoji",
            "ai_google_default": "us_sticky",
        }]
        store.save_config(cfg)
        store.write_upstream_cache("u1", {
            "proxies": [
                {"name": "🇯🇵日本高速01|CTCU|0.5x", "type": "trojan", "server": "jp-dead.example", "port": 443, "password": "p"},
                {"name": "🇸🇬新加坡高速06|BGP|CTCU", "type": "trojan", "server": "sg-dead.example", "port": 443, "password": "p"},
                {"name": "[AnyTLS]🇺🇸 US 02ᴬ", "type": "anytls", "server": "us.example", "port": 443, "password": "p"},
                {"name": "🇸🇬新加坡专线01|IEPL", "type": "trojan", "server": "sg.example", "port": 443, "password": "p"},
            ],
            "userinfo": {},
            "updated_at": int(time.time()),
        })
        store.write_node_audit({
            "version_id": "v-r2-01",
            "updated_at": int(time.time()),
            "summary": {"total": 4, "clean": 2, "poisoned": 0, "abnormal": 2},
            "nodes": {
                "🇯🇵日本高速01|CTCU|0.5x": _compute_scores({"name": "🇯🇵日本高速01|CTCU|0.5x", "status": "abnormal", "region": "JP", "speed_mbps": 0.0, "latency_ms": 0}),
                "🇸🇬新加坡高速06|BGP|CTCU": _compute_scores({"name": "🇸🇬新加坡高速06|BGP|CTCU", "status": "abnormal", "region": "SG", "speed_mbps": 0.0, "latency_ms": 0}),
                "[AnyTLS]🇺🇸 US 02ᴬ": _compute_scores({"name": "[AnyTLS]🇺🇸 US 02ᴬ", "status": "clean", "region": "US", "speed_mbps": 35.0, "latency_ms": 110}),
                "🇸🇬新加坡专线01|IEPL": _compute_scores({"name": "🇸🇬新加坡专线01|IEPL", "status": "clean", "region": "SG", "speed_mbps": 28.0, "latency_ms": 60}),
            },
        })

        prof = dict(store.get_config()["profiles"][0])
        # Abnormal core nodes must NOT spawn 🌍 其他地区 ghost group
        clash_text, _ = compile_clash_meta(store, prof)
        clash_doc = yaml.safe_load(clash_text)
        group_names = [g["name"] for g in clash_doc["proxy-groups"]]
        assert "🌍 其他地区" not in group_names
        assert "🇮🇪 爱尔兰节点" not in group_names
        assert "🇵🇱 波兰节点" not in group_names

        # Sniffer enabled + Google CN 203.208.32.0/19 + AS15169 IPv4/IPv6 strictly precede GEOIP,CN,DIRECT
        assert clash_doc["sniffer"]["enable"] is True
        assert clash_doc["sniffer"]["parse-pure-ip"] is True
        rules = clash_doc["rules"]
        idx_geo = rules.index("GEOIP,CN,DIRECT")
        idx_gcn = next(i for i, r in enumerate(rules) if r.startswith("IP-CIDR,203.208.32.0/19,"))
        idx_g142 = next(i for i, r in enumerate(rules) if r.startswith("IP-CIDR,142.250.0.0/15,"))
        idx_gv6 = next(i for i, r in enumerate(rules) if r.startswith("IP-CIDR6,2404:6800::/32,"))
        assert idx_gcn < idx_geo and idx_g142 < idx_geo and idx_gv6 < idx_geo

        # Shadowrocket ASCII badge_style emits ^\[OK\] and ^(?!\[WARN\]) matching [OK] nodes
        prof_ascii = dict(prof)
        prof_ascii["badge_style"] = "ascii"
        sr_ascii = compile_shadowrocket_conf(store, prof_ascii)
        assert r"policy-regex-filter=^\[OK\](?!.*UR-).*(US|美国)" in sr_ascii
        assert r"policy-regex-filter=^(?!\[WARN\])" in sr_ascii
        assert "IP-CIDR,203.208.32.0/19,🤖 AI-GOOGLE,no-resolve" in sr_ascii
        assert "IP-CIDR6,2404:6800::/32,🤖 AI-GOOGLE,no-resolve" in sr_ascii

        # Sing-box & Surfboard carry Google CN IP-CIDR & IPv6 CIDR + v2.2.1 QA fixes (SR-QA-01/03 & SR-PR2-01/02)
        sb_doc12 = json.loads(compile_singbox_json(store, prof, base_url="https://example.invalid/sr", sb_v14=False)[0])
        sb_cidrs = [c for r in sb_doc12["route"]["rules"] for c in r.get("ip_cidr", [])]
        assert "203.208.32.0/19" in sb_cidrs and "2404:6800::/32" in sb_cidrs
        assert "independent_cache" not in sb_doc12["dns"]
        assert "http_clients" not in sb_doc12
        assert len(sb_doc12["route"]["rule_set"]) == 1 and sb_doc12["route"]["rule_set"][0].get("download_detour") == "DIRECT"
        assert "http_client" not in sb_doc12["route"]["rule_set"][0]

        sb_doc14 = json.loads(compile_singbox_json(store, prof, base_url="https://example.invalid/sr", sb_v14=True)[0])
        assert "independent_cache" not in sb_doc14["dns"]
        assert sb_doc14.get("http_clients") == [{"tag": "direct_http"}]
        assert len(sb_doc14["route"]["rule_set"]) == 1 and sb_doc14["route"]["rule_set"][0].get("http_client") == "direct_http"
        assert "download_detour" not in sb_doc14["route"]["rule_set"][0]

        sf_txt, _ = compile_surfboard_conf(store, prof)
        assert "IP-CIDR,203.208.32.0/19," in sf_txt and "IP-CIDR6,2404:6800::/32," in sf_txt
        assert "url=https://" not in sf_txt and "url=http://www.gstatic.com/generate_204" in sf_txt

        # 3. SR-R2-03 & SR-R2-07: rollback allowlist + version_id validation + 0600 file perms
        assert store.rollback_node_audit("index") is None
        assert store.rollback_node_audit("../hub-config") is None
        for bad_vid in ("index", "../escape", "a/b", "bad.id", ""):
            try:
                store.write_node_audit({"version_id": bad_vid, "nodes": {}})
                if bad_vid != "":
                    raise AssertionError(f"Expected ValueError for version_id={bad_vid!r}")
            except ValueError:
                pass
        # Corrupted snapshot file without valid nodes dict must be rejected
        corrupt_vid = "v-corrupt-test"
        (store.audit_snapshots_dir / f"{corrupt_vid}.json").write_text('{"version_id": "wrong", "nodes": "not-a-dict"}')
        bad_json_vid = "v-malformed-json"
        (store.audit_snapshots_dir / f"{bad_json_vid}.json").write_text("{truncated json")
        idx_path = store.audit_snapshots_dir / "index.json"
        idx_obj = json.loads(idx_path.read_text())
        idx_obj["versions"].append({"version_id": corrupt_vid, "updated_at": 1})
        idx_obj["versions"].append({"version_id": bad_json_vid, "updated_at": 1})
        idx_path.write_text(json.dumps(idx_obj))
        assert store.rollback_node_audit(corrupt_vid) is None
        assert store.rollback_node_audit(bad_json_vid) is None

        # SR-R3-03: write_node_audit rejects non-dict payload or non-dict nodes
        for bad_payload in ("not-a-dict", {}, {"nodes": ["not-a-dict"]}):
            try:
                store.write_node_audit(bad_payload)
                raise AssertionError(f"Expected ValueError for payload={bad_payload!r}")
            except ValueError:
                pass

        # Verify 0600 permissions on config, cache, snapshots, index
        for fpath in (
            store.config_path,
            store.node_audit_path(),
            store.audit_snapshots_dir / "index.json",
            store.audit_snapshots_dir / "v-r2-01.json",
            store.cache_dir / "u1.json",
        ):
            mode = stat.S_IMODE(os.stat(fpath).st_mode)
            assert mode == 0o600, f"Expected 0600 on {fpath}, got {oct(mode)}"

        # 4. SR-R2-04: REAL NodeAuditor.run_audit Outage Promotion Guard test (no fake bypass)
        store.write_node_audit({
            "version_id": "v-healthy-prev",
            "updated_at": int(time.time()) - 10,
            "summary": {"total": 4, "clean": 3, "poisoned": 0, "abnormal": 1},
            "nodes": {
                "N1": _compute_scores({"name": "N1", "status": "clean", "region": "US", "speed_mbps": 20.0, "latency_ms": 100}),
                "N2": _compute_scores({"name": "N2", "status": "clean", "region": "JP", "speed_mbps": 20.0, "latency_ms": 80}),
                "N3": _compute_scores({"name": "N3", "status": "clean", "region": "SG", "speed_mbps": 20.0, "latency_ms": 60}),
            },
        })
        auditor = NodeAuditor(store)
        fake_proc = MagicMock()
        fake_proc.poll.return_value = None
        with patch("app.node_auditor.find_mihomo_binary", return_value="/usr/bin/true"), \
             patch("app.node_auditor.subprocess.Popen", return_value=fake_proc), \
             patch("app.node_auditor.time.sleep", return_value=None), \
             patch("app.node_auditor.requests.get", side_effect=requests.ConnectionError("simulated outage")), \
             patch("app.node_auditor.requests.post", side_effect=requests.ConnectionError("simulated outage")):
            outage_res = auditor.run_audit()
        assert outage_res.get("rejected_outage") is True
        active_after = store.read_node_audit()
        assert active_after["version_id"] == "v-healthy-prev"
        assert set(active_after["nodes"].keys()) == {"N1", "N2", "N3"}

        # 5. SR-R2-05 (part 1): NodeAuditor.trigger_async concurrency coalesce (never drops pending rerun)
        started_first = threading.Event()
        release_first = threading.Event()
        calls = []

        def fake_run_audit(trigger_reason="manual", node_diff=None):
            calls.append(trigger_reason)
            if len(calls) == 1:
                started_first.set()
                release_first.wait(timeout=3)
            return {"ok": True}

        auditor2 = NodeAuditor(store)
        auditor2.run_audit = fake_run_audit
        assert auditor2.trigger_async(trigger_reason="first") is True
        assert started_first.wait(timeout=2)
        assert auditor2.trigger_async(trigger_reason="second") is False
        release_first.set()
        for _ in range(50):
            if len(calls) == 2 and not auditor2._worker_active:
                break
            time.sleep(0.05)
        assert calls == ["first", "second"], f"Expected coalesced 2 sequential runs, got {calls}"

        # SR-R3-02: Exception in first run must NOT deadlock _worker_active or drop pending rerun!
        err_started = threading.Event()
        err_release = threading.Event()
        err_calls = []

        def flaky_run_audit(trigger_reason="manual", node_diff=None):
            err_calls.append(trigger_reason)
            if len(err_calls) == 1:
                err_started.set()
                err_release.wait(timeout=3)
                raise RuntimeError("simulated run_audit crash")
            return {"ok": True}

        auditor3 = NodeAuditor(store)
        auditor3.run_audit = flaky_run_audit
        assert auditor3.trigger_async(trigger_reason="crash-1") is True
        assert err_started.wait(timeout=2)
        assert auditor3.trigger_async(trigger_reason="recover-2") is False
        err_release.set()
        for _ in range(50):
            if len(err_calls) == 2 and not auditor3._worker_active:
                break
            time.sleep(0.05)
        assert err_calls == ["crash-1", "recover-2"]
        assert auditor3._worker_active is False
        assert auditor3.trigger_async(trigger_reason="post-recover-3") is True
        for _ in range(50):
            if len(err_calls) == 3 and not auditor3._worker_active:
                break
            time.sleep(0.05)
        assert err_calls == ["crash-1", "recover-2", "post-recover-3"] and auditor3._worker_active is False

        # 6. SR-R2-05 (part 2) & SR-R2-06: callback runs OUTSIDE _sync_lock + nested reality-opts diff + dup names
        lock_states = []
        syncer = UpstreamSyncer(store, on_nodes_changed=lambda uid, diff: lock_states.append((uid, syncer._sync_lock.locked(), diff)))
        up_yaml = yaml.safe_dump({
            "proxies": [
                {"name": "🇯🇵 JP 01", "type": "vless", "server": "jp.example", "port": 443, "uuid": "u", "reality-opts": {"public-key": "k1", "short-id": "aa"}},
                {"name": "🇯🇵 JP 01", "type": "vless", "server": "jp.example", "port": 444, "uuid": "u", "reality-opts": {"public-key": "k1", "short-id": "bb"}},
            ],
        }, allow_unicode=True)

        class _Resp:
            status_code = 200
            text = up_yaml
            headers = {}

        with patch("app.upstream_sync.requests.get", return_value=_Resp()):
            syncer.sync_one("u1")
        assert len(lock_states) == 1 and lock_states[0][1] is False, "on_nodes_changed must run after releasing _sync_lock"

        old_p = [
            {"name": "🇯🇵 JP 01", "type": "vless", "server": "jp.example", "port": 443, "uuid": "u", "reality-opts": {"public-key": "k1", "short-id": "aa"}},
            {"name": "🇯🇵 JP 01", "type": "vless", "server": "jp.example", "port": 444, "uuid": "u", "reality-opts": {"public-key": "k1", "short-id": "bb"}},
        ]
        new_p = [
            {"name": "🇯🇵 JP 01", "type": "vless", "server": "jp.example", "port": 443, "uuid": "u", "reality-opts": {"public-key": "k1", "short-id": "cc"}},
            {"name": "🇯🇵 JP 01", "type": "vless", "server": "jp.example", "port": 444, "uuid": "u", "reality-opts": {"public-key": "k1", "short-id": "dd"}},
        ]
        diff = compute_node_diff(old_p, new_p)
        assert diff["has_changes"] is True and diff["changed_count"] == 2
        assert "🇯🇵 JP 01" in diff["changed"] and "🇯🇵 JP 01 #2" in diff["changed"]

        # 7. SR-R2-08: auditVersionSel is populated only once (not duplicated inside setPlatform)
        html = render_web_ui("")
        assert html.count("getElementById('auditVersionSel')") <= 2  # renderAuditVersions + rollbackAuditVersion only


def test_google_policy_ruleset_matrix_and_isolation():
    """Lock Google grouping, explicit QUIC policy, CN cache validation, and platform filtering."""
    from unittest.mock import patch

    from app.ruleset_sync import RulesetSyncer

    with tempfile.TemporaryDirectory() as td:
        store = ConfigStore(td)
        (Path(td) / "personal-rules.yaml").write_text(
            yaml.safe_dump({
                "direct": [["DOMAIN-SUFFIX", "private.example"]],
                "proxy": [["DOMAIN", "private-proxy.example"]],
                "reject": [["DOMAIN", "private-reject.example"]],
            }),
            encoding="utf-8",
        )
        cfg = store.get_config()
        cfg["site"]["google_quic_policy"] = "reject"
        cfg["upstreams"] = [{"id": "u", "name": "U", "url": "https://example.invalid/u", "enabled": True}]
        cfg["profiles"] = [
            {
                "id": "personal",
                "name": "Personal",
                "token": "tok-personal",
                "include_upstreams": ["u"],
                "include_personal_rules": True,
            },
            {
                "id": "friends",
                "name": "Friends",
                "token": "tok-friends",
                "include_upstreams": ["u"],
                "include_personal_rules": False,
            },
        ]
        store.save_config(cfg)
        store.write_upstream_cache("u", {
            "proxies": _synthetic_upstream_a()[:4],
            "userinfo": {},
            "updated_at": int(time.time()),
            "last_status": "ok (direct)",
        })
        store.write_ruleset_cache("metacubex_cn_domain", {
            "source_id": "metacubex_cn_domain",
            "category": "cn",
            "rules": [["DOMAIN-SUFFIX", "example.cn"], ["PROCESS-NAME", "ignored.process"]],
            "updated_at": int(time.time()),
            "last_status": "ok (test)",
        })
        store.write_ruleset_cache("metacubex_cn_ip", {
            "source_id": "metacubex_cn_ip",
            "category": "cn",
            "rules": [["IP-CIDR", "1.0.0.0/8"], ["IP-CIDR6", "2001:db8::/32"]],
            "updated_at": int(time.time()),
            "last_status": "ok (test)",
        })

        personal = cfg["profiles"][0]
        friends = cfg["profiles"][1]

        # The new CN source format is normalized and unsupported process/package rules are omitted.
        cidrs = parse_upstream_ruleset("1.0.1.0/24\n2001:db8::/32\nnot-an-ip\n", "cidr_list")
        assert cidrs == [("IP-CIDR", "1.0.1.0/24"), ("IP-CIDR6", "2001:db8::/32")]
        classical = parse_upstream_ruleset("PROCESS-NAME,GoogleChrome\nPACKAGE-NAME,com.google.android.gms\nDOMAIN-SUFFIX,example.cn\n", "classical")
        assert classical == [("DOMAIN-SUFFIX", "example.cn")]

        clash = yaml.safe_load(compile_clash_meta(store, personal)[0])
        clash_rules = clash["rules"]
        for domain in (
            "google-analytics.com",
            "adservice.google.com",
            "googlesyndication.com",
            "googletagmanager.com",
            "fcm.googleapis.com",
            "doubleclick.net",
            "2mdn.net",
            "admob.com",
            "adsense.com",
        ):
            assert match_clash_domain(clash_rules, domain) == G_AI, domain
        assert "DOMAIN-SUFFIX,example.cn,DIRECT" in clash_rules
        assert "IP-CIDR,1.0.0.0/8,DIRECT,no-resolve" in clash_rules
        assert match_clash_domain(clash_rules, "api.private.example") == "DIRECT"
        assert match_clash_domain(clash_rules, "private-proxy.example") == G_MAIN
        assert match_clash_domain(clash_rules, "private-reject.example") == "REJECT"
        q_reject = [r for r in clash_rules if r.startswith("AND,((NETWORK,UDP),(DST-PORT,443)")]
        assert q_reject and all(r.endswith(",REJECT") for r in q_reject)
        assert not any(r.startswith("AND,((NETWORK,UDP),(DST-PORT,443)),REJECT") for r in clash_rules)

        sr_conf = compile_shadowrocket_conf(store, personal)
        sf_conf, _ = compile_surfboard_conf(store, personal)
        sb_doc = json.loads(compile_singbox_json(store, personal)[0])
        assert "DOMAIN-SUFFIX,google-analytics.com,🤖 AI-GOOGLE" in sr_conf
        assert "DOMAIN-SUFFIX,google-analytics.com,🤖 Google & AI (干净防送中)" in sf_conf
        assert "DOMAIN-SUFFIX,example.cn,DIRECT" in sr_conf
        assert "DOMAIN-SUFFIX,example.cn,DIRECT" in sf_conf
        assert any(
            r.get("network") == "udp" and r.get("action") == "reject"
            for r in sb_doc["route"]["rules"]
        )
        sb_ai = [r for r in sb_doc["route"]["rules"] if r.get("outbound") == G_AI]
        assert any("google-analytics.com" in r.get("domain_suffix", []) for r in sb_ai)
        assert "DOMAIN-SUFFIX,google-analytics.com" in compile_shadowrocket_ruleset(personal, "ai-google", store=store)
        assert "DOMAIN-SUFFIX,example.cn" in compile_shadowrocket_ruleset(personal, "direct", store=store)

        # Shadowrocket YAML and URI output are node/data-only formats: no hidden route policy is emitted.
        assert "rules" not in yaml.safe_load(compile_shadowrocket_yaml(store, personal)[0])
        assert "google-analytics.com" not in compile_uri_list(store, personal)[0]

        # Explicit proxy mode routes Google UDP/443 to the same AI group in every route-bearing compiler.
        proxy_profile = {**personal, "google_quic_policy": "proxy"}
        clash_proxy = yaml.safe_load(compile_clash_meta(store, proxy_profile)[0])["rules"]
        assert any(r.endswith(f",{G_AI}") for r in clash_proxy if r.startswith("AND,((NETWORK,UDP),(DST-PORT,443)"))
        sr_proxy = compile_shadowrocket_conf(store, proxy_profile)
        sf_proxy, _ = compile_surfboard_conf(store, proxy_profile)
        sb_proxy = json.loads(compile_singbox_json(store, proxy_profile)[0])
        assert f"AND,((PROTOCOL,UDP),(DEST-PORT,443),(DOMAIN-KEYWORD,google)),🤖 AI-GOOGLE" in sr_proxy
        assert f"AND,((PROTOCOL,UDP),(DEST-PORT,443),(DOMAIN-KEYWORD,google)),{G_AI}" in sf_proxy
        sb_quic_proxy = next(r for r in sb_proxy["route"]["rules"] if r.get("network") == "udp")
        assert sb_quic_proxy["action"] == "route" and sb_quic_proxy["outbound"] == G_AI

        # The site-level switch applies to profiles without an override, while the legacy false flag still disables it.
        store.update(lambda current: current["site"].update({"google_quic_policy": "proxy"}))
        site_proxy = yaml.safe_load(compile_clash_meta(store, friends)[0])["rules"]
        assert any(r.endswith(f",{G_AI}") for r in site_proxy if r.startswith("AND,((NETWORK,UDP),(DST-PORT,443)"))
        legacy_allow = {**personal, "block_quic_udp443": False}
        assert not any(r.startswith("AND,((NETWORK,UDP),(DST-PORT,443)") for r in yaml.safe_load(compile_clash_meta(store, legacy_allow)[0])["rules"])
        store.update(lambda current: current["site"].update({"google_quic_policy": "reject"}))

        allow_profile = {**personal, "google_quic_policy": "allow"}
        assert not any(r.startswith("AND,((NETWORK,UDP),(DST-PORT,443)") for r in yaml.safe_load(compile_clash_meta(store, allow_profile)[0])["rules"])
        assert not any(r.get("network") == "udp" for r in json.loads(compile_singbox_json(store, allow_profile)[0])["route"]["rules"])

        # Friends never receive personal overlay data, across every full compiler.
        friend_outputs = [
            compile_clash_meta(store, friends)[0],
            compile_shadowrocket_conf(store, friends),
            compile_surfboard_conf(store, friends)[0],
            compile_singbox_json(store, friends)[0],
        ]
        for private_value in ("private.example", "private-proxy.example", "private-reject.example"):
            assert all(private_value not in text for text in friend_outputs), private_value

        # A bad upstream response must preserve the last-known-good CN cache.
        old = store.read_ruleset_cache("metacubex_cn_ip")

        class _BadResponse:
            status_code = 200
            text = "<html>404 Not Found</html>"

        with patch("app.ruleset_sync.requests.get", return_value=_BadResponse()):
            result = RulesetSyncer(store).sync_one("metacubex_cn_ip")
        assert result["ok"] is False and result["stale_count"] == len(old["rules"])
        after = store.read_ruleset_cache("metacubex_cn_ip")
        assert after["rules"] == old["rules"] and after["last_status"] == "stale_error"


if __name__ == "__main__":
    run_tests()
    test_dynamic_country_auto_grouping_and_removal()
    test_audit_versioning_rollback_permissions_and_outage_guard()
    test_http_server_karing_ua_auth_versions_and_log_redaction()
    test_karing_badge_unicode_length_and_upstream_callback()
    test_round2_fixes_and_antigfw_hardening()
    test_google_policy_ruleset_matrix_and_isolation()
    print("ALL V2.2.0 EXTENDED TESTS PASSED!")
