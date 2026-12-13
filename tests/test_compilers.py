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
        ur_seen = [p for p in c_doc["proxies"] if "UR-" in p["name"]]
        assert len(ur_seen) == 3
        for p in ur_seen:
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
        from app.compilers import collect_profile_nodes
        raw_nodes_list, _ = collect_profile_nodes(store, dict(p_pers, node_name_style="raw"))
        raw_pnames = [p["_meta"]["raw_name"] for p in raw_nodes_list]
        sample_nodes = {}
        for pname in raw_pnames:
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
        assert us_s == ["✅ 🇺🇸 US 01 · 86Mbps · 180ms", "✅ 🇺🇸 US 02 · 52Mbps · 220ms"]
        assert not any(m.startswith("⚠️") for m in ca_grps[G_US]["proxies"])
        assert any(n.startswith("⚠️ 🇺🇸 US ") and "12Mbps · 300ms" in n for n in ca_pnames)

        # Legacy raw naming still works explicitly via node_name_style="raw"
        ca_raw_doc = yaml.safe_load(compile_clash_meta(store, dict(p_pers, node_name_style="raw"))[0])
        ca_raw_grps = {g["name"]: g for g in ca_raw_doc["proxy-groups"]}
        assert ca_raw_grps[G_US_STICKY]["proxies"] == ["✅ [AnyTLS]🇺🇸 US 02ᴬ · 86Mbps", "✅ [AnyTLS]🇺🇸 US 01ᴬ · 52Mbps"]

        # Karing stable-tag mode (show_speed_in_name=False keeps ✅/🔴送中/⚠️ badge, drops volatile Mbps & ms)
        p_karing = dict(p_pers, show_speed_in_name=False)
        ka_doc = yaml.safe_load(compile_clash_meta(store, p_karing)[0])
        ka_pnames = {p["name"] for p in ka_doc["proxies"]}
        assert "✅ 🇺🇸 US 01" in ka_pnames
        assert not any("Mbps" in n or "ms" in n for n in ka_pnames)

        # Shadowrocket dynamic ^✅ zero-maintenance regex check & SR-F02 cross-flag gating
        sr_dyn_conf = compile_shadowrocket_conf(store, p_pers, base_url="https://hub.example.internal/sr-test", use_remote_rulesets=True)
        assert "policy-regex-filter=^✅(?!.*UR-).*(US|美国)" in sr_dyn_conf
        # SR-F02: show_speed_in_name=False MUST still keep ^✅ regex when show_status_badge=True
        sr_no_speed_conf = compile_shadowrocket_conf(store, dict(p_pers, show_speed_in_name=False, show_status_badge=True), base_url="https://hub.example.internal/sr-test", use_remote_rulesets=True)
        assert "policy-regex-filter=^✅(?!.*UR-).*(US|美国)" in sr_no_speed_conf
        # SR-F02: show_status_badge=False MUST fall back to explicit/static members (no ^✅)
        sr_no_badge_conf = compile_shadowrocket_conf(store, dict(p_pers, show_speed_in_name=True, show_status_badge=False), base_url="https://hub.example.internal/sr-test", use_remote_rulesets=True)
        assert "policy-regex-filter=^✅" not in sr_no_badge_conf
        sr_dyn_yaml = yaml.safe_load(compile_shadowrocket_yaml(store, p_pers, relay_mode="group")[0])
        matched_us = [p["name"] for p in sr_dyn_yaml["proxies"] if re.search(r"^✅(?!.*UR-).*(US|美国)", p["name"])]
        assert matched_us == ["✅ 🇺🇸 US 01 · 86Mbps · 180ms", "✅ 🇺🇸 US 02 · 52Mbps · 220ms"]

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

            # 3. ER-001 + ER-008 lock: /karing.yaml DEFAULT includes ER-008 compact English ISO + ✅/🔴送中/⚠️ + Mbps · ms!
            r_kd = requests.get(f"{base}/sub/{sub_tok}/karing.yaml", timeout=5)
            assert r_kd.status_code == 200
            kd_names = [p["name"] for p in yaml.safe_load(r_kd.text)["proxies"]]
            assert "✅ 🇺🇸 US 01 · 55Mbps · 110ms" in kd_names
            assert "🔴送中 🇺🇸 US 03 · 18Mbps · 200ms" in kd_names
            assert "⚠️ 🇺🇸 US 04 · 5Mbps · 300ms" in kd_names
            assert not any("🔴CN" in n or "[AnyTLS]" in n for n in kd_names)

            # 3b. ?name_style=raw preserves legacy upstream names with flag-safe 🔴送中 badge
            r_kr = requests.get(f"{base}/sub/{sub_tok}/karing.yaml?name_style=raw", timeout=5)
            kr_names = [p["name"] for p in yaml.safe_load(r_kr.text)["proxies"]]
            assert "✅ [AnyTLS]🇺🇸 US 02ᴬ · 55Mbps" in kr_names
            assert "🔴送中 [AnyTLS]🇺🇸 US 01ᴬ · 18Mbps" in kr_names
            assert "⚠️ [AnyTLS]🇺🇸 US 01ᴮ · 5Mbps" in kr_names

            # 4. ?stable=1 omits Mbps & ms but keeps badges + clean country seq
            r_ks = requests.get(f"{base}/sub/{sub_tok}/karing.yaml?stable=1", timeout=5)
            ks_names = [p["name"] for p in yaml.safe_load(r_ks.text)["proxies"]]
            assert "✅ 🇺🇸 US 01" in ks_names and not any("Mbps" in n or "ms" in n for n in ks_names)

            # 5. SR-F03 precedence: explicit speed_tag=1 wins over stable=1 (case-insensitive)
            r_kp = requests.get(f"{base}/sub/{sub_tok}/karing.yaml?stable=TRUE&speed_tag=1", timeout=5)
            kp_names = [p["name"] for p in yaml.safe_load(r_kp.text)["proxies"]]
            assert "✅ 🇺🇸 US 01 · 55Mbps · 110ms" in kp_names

            # 6. ?speed_tag=0 disables Mbps/ms; profile with show_speed_in_name=False respects ?speed_tag=1
            r_k0 = requests.get(f"{base}/sub/{sub_tok}/karing.yaml?speed_tag=0", timeout=5)
            assert "✅ 🇺🇸 US 01" in [p["name"] for p in yaml.safe_load(r_k0.text)["proxies"]]
            r_np = requests.get(f"{base}/sub/sub-nospeed-tok/karing.yaml", timeout=5)
            assert "✅ 🇺🇸 US 01" in [p["name"] for p in yaml.safe_load(r_np.text)["proxies"]]
            r_np1 = requests.get(f"{base}/sub/sub-nospeed-tok/karing.yaml?speed_tag=1", timeout=5)
            assert "✅ 🇺🇸 US 01 · 55Mbps · 110ms" in [p["name"] for p in yaml.safe_load(r_np1.text)["proxies"]]

            # 7. SR-F07 + ER-008: ?badge_style=ascii renders flag-safe [OK]/[RISK]/[WARN] cleanly
            r_ka = requests.get(f"{base}/sub/{sub_tok}/karing.yaml?badge_style=ASCII", timeout=5)
            ka_names = [p["name"] for p in yaml.safe_load(r_ka.text)["proxies"]]
            assert "[OK] 🇺🇸 US 01 · 55Mbps · 110ms" in ka_names
            assert "[RISK] 🇺🇸 US 03 · 18Mbps · 200ms" in ka_names
            assert "[WARN] 🇺🇸 US 04 · 5Mbps · 300ms" in ka_names
            assert not any("[CN]" in n for n in ka_names)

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
                assert "proxy-groups" in kr_doc and "✅ 🇺🇸 US 01 · 55Mbps · 110ms" in [p["name"] for p in kr_doc["proxies"]]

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
            assert "✅ 🇺🇸 US 01 · 42Mbps · 120ms" in [p["name"] for p in yaml.safe_load(r_after_rb.text)["proxies"]]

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

    # Multi-codepoint flags + long name + emoji vs ASCII badge styles (ER-008 compact default + raw opt-in)
    long_raw = "🇬🇧 UK-London-Ultra-Long-Enterprise-Node-Name-01|BGP|IEPL|Streaming-4K"
    aud = {"status": "clean", "speed_mbps": 12.4, "latency_ms": 88}
    assert _decorate_node_name(long_raw, aud, True, True, "emoji") == "✅ 🇬🇧 UK 01 · 12Mbps · 88ms"
    assert _decorate_node_name(long_raw, aud, True, True, "ascii") == "[OK] 🇬🇧 UK 01 · 12Mbps · 88ms"
    assert _decorate_node_name(long_raw, {"status": "poisoned", "speed_mbps": 0.4}, True, True, "ascii") == "[RISK] 🇬🇧 UK 01 · 0.4Mbps"
    assert _decorate_node_name(long_raw, {"status": "abnormal", "speed_mbps": 0.0}, True, True, "ascii") == "[WARN] 🇬🇧 UK 01"
    # Raw mode preserves original name with flag-safe badges
    assert _decorate_node_name(long_raw, aud, True, True, "emoji", name_style="raw") == f"✅ {long_raw} · 12Mbps"
    assert _decorate_node_name(long_raw, {"status": "poisoned", "speed_mbps": 0.4}, True, True, "emoji", name_style="raw") == f"🔴送中 {long_raw} · 0.4Mbps"
    assert _decorate_node_name(long_raw, {"status": "poisoned", "speed_mbps": 0.4}, True, True, "ascii", name_style="raw") == f"[RISK] {long_raw} · 0.4Mbps"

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


def test_pr3_bypass_oom_guard_compact_naming_anytls_relay_and_serial_audit():
    """Verify PR #3 enhancements: CN 200k limit + mobile OOM guard, Surfboard REJECT (zero REJECT-NO-DROP),
    anti-fraud DIRECT bypass, compact node naming, self_hosted + AnyTLS relay chaining, and serial ECS benchmark."""
    import threading
    from http.server import ThreadingHTTPServer
    from unittest.mock import MagicMock, patch
    import requests

    from app.compilers import (
        G_RELAY,
        G_RELAY_AUTO,
        _decorate_node_name,
        classify_nodes,
        collect_profile_nodes,
    )
    from app.node_auditor import NodeAuditor, _compute_scores, _measure_cf_download, _query_ip_purity_batch
    from app.ruleset_sync import (
        MAX_INLINE_CN_RULES,
        MAX_RULESET_ENTRIES,
        get_merged_cn_rules,
        validate_upstream_ruleset,
    )
    from app.server import SmartRouteServer, make_handler

    # 1. Ruleset 200k capacity (handles real 110k+ MetaCubeX geosite/cn.list) & upper cap
    assert MAX_RULESET_ENTRIES >= 200_000
    validate_upstream_ruleset([("DOMAIN-SUFFIX", f"d{i}.cn") for i in range(115_000)], {"format": "domain_list"})
    try:
        validate_upstream_ruleset([("DOMAIN-SUFFIX", "a.cn")] * (MAX_RULESET_ENTRIES + 1), {"format": "domain_list"})
        raise AssertionError("Expected ValueError above MAX_RULESET_ENTRIES")
    except ValueError:
        pass

    # 2. ER-008 Compact naming format & length guard & UR-/Self preservation for Shadowrocket regexes
    fr_aud = {"status": "clean", "region": "FR", "city": "Gravelines", "speed_mbps": 82.0, "latency_ms": 320, "purity_score": 76}
    assert _decorate_node_name("🇫🇷 SelfHosted-FR", fr_aud, True, True, "emoji", name_style="compact", node_kind="self_hosted") == "✅ 🇫🇷 FR · Self · 82Mbps · 320ms"
    us_aud = {"status": "clean", "region": "US", "city": "San Jose", "speed_mbps": 45.2, "latency_ms": 160, "purity_score": 82}
    us_compact = _decorate_node_name("[AnyTLS]🇺🇸 US 01ᴬ", us_aud, True, True, "emoji", name_style="compact", seq=1)
    assert us_compact == "✅ 🇺🇸 US 01 · 45Mbps · 160ms"
    assert re.search(r"^✅(?!.*UR-).*(US|美国)", us_compact)
    ur_aud = {"status": "clean", "region": "US", "city": "Austin", "speed_mbps": 44.0, "latency_ms": 260, "purity_score": 98}
    ur_compact = _decorate_node_name("🇺🇸 UR-US-ATT-Austin", ur_aud, True, True, "emoji", name_style="compact", node_kind="ur", seq=1)
    assert ur_compact == "✅ 🇺🇸 US · UR-01 · 44Mbps · 260ms"
    assert not re.search(r"^✅(?!.*UR-).*(US|美国)", ur_compact)
    assert re.search(r"(UR-|家宽)", ur_compact)
    # Single-line Shadowrocket length discipline even with ASCII badge + 4-digit latency
    long_aud = {"status": "poisoned", "region": "FR", "speed_mbps": 125.0, "latency_ms": 1250, "purity_score": 82}
    long_compact = _decorate_node_name("🇫🇷 FR-Node", long_aud, True, True, "ascii", name_style="compact", node_kind="self_hosted")
    assert long_compact == "[RISK] 🇫🇷 FR · Self · 125Mbps · 1250ms" and len(long_compact) <= 42

    # 3. Self-hosted datacenter purity honesty vs residential UR
    sh_score = _compute_scores({
        "name": "🇫🇷 SelfHosted-FR",
        "status": "clean",
        "is_custom": True,
        "custom_group": "self_hosted",
        "is_hosting": True,
        "is_proxy": False,
        "gemini_status": 200,
        "latency_ms": 220,
        "download_mbps": 80.0,
        "upload_mbps": 12.0,
    })
    assert sh_score["purity_score"] == 82, f"Expected datacenter purity 82, got {sh_score['purity_score']}"

    # 4. ip-api.com/batch city capture & steady-state download measurement
    class _FakeIpApiResp:
        status_code = 200
        def json(self):
            return [{
                "status": "success",
                "query": "198.51.100.77",
                "countryCode": "FR",
                "city": "Gravelines",
                "isp": "OVH SAS",
                "org": "OVH",
                "as": "AS16276 OVH SAS",
                "mobile": False,
                "proxy": False,
                "hosting": True,
            }]

    with patch("app.node_auditor.requests.post", return_value=_FakeIpApiResp()):
        ip_res = _query_ip_purity_batch(["198.51.100.77"])
    assert ip_res["198.51.100.77"]["city"] == "Gravelines"

    class _FakeStreamResp:
        status_code = 200
        def __enter__(self):
            return self
        def __exit__(self, *args):
            return False
        def iter_content(self, chunk_size=65536):
            # 1 slow-start chunk, then 8 steady-state chunks of 256KB each (2MB in 0.8s -> 20 Mbps)
            yield b"a" * 65536
            for _ in range(8):
                yield b"b" * 262144

    # SR-PR3-05: Fast node finishing in 0.95s (ramp at 0.50s, post-ramp 0.45s) still triggers steady-state calculation
    mono_vals = iter([0.0, 0.50, 0.56, 0.62, 0.68, 0.74, 0.80, 0.86, 0.90, 0.95, 0.95])
    with patch("app.node_auditor.requests.get", return_value=_FakeStreamResp()), \
         patch("app.node_auditor.time.monotonic", side_effect=lambda: next(mono_vals)):
        sp_steady = _measure_cf_download({"http": "http://127.0.0.1:1"}, 10_000_000, max_secs=4.5, retries=1, steady_state=True)
    assert sp_steady == round((8 * 262144 * 8.0) / (0.45 * 1_000_000.0), 2), f"Unexpected steady speed: {sp_steady}"

    # 5. Full end-to-end: OOM guard, anti-fraud DIRECT bypass, Surfboard REJECT, self_hosted + AnyTLS relay, HTTP endpoints
    with tempfile.TemporaryDirectory() as td:
        app = SmartRouteServer(data_dir=td, public_prefix="")
        store = app.store
        cfg = store.get_config()
        cfg["site"]["admin_token"] = "adm-pr3-test"
        cfg["site"]["public_base_url"] = "https://hub.example.internal/sr"
        assert cfg["site"]["speed_test_concurrency"] == 4
        cfg["upstreams"] = [
            {"id": "up_a", "name": "UpA", "url": "https://example.invalid/a", "enabled": True},
            {"id": "up_b", "name": "UpB", "url": "https://example.invalid/b", "enabled": True},
        ]
        cfg["custom_proxies"] = [
            {
                "id": "sh-fr",
                "name": "🇫🇷 SelfHosted-FR-Reality",
                "enabled": True,
                "group": "self_hosted",
                "use_relay": True,
                "relay_filter": "anytls",
                "proxy": {
                    "name": "🇫🇷 SelfHosted-FR-Reality",
                    "type": "vless",
                    "server": "198.51.100.77",
                    "port": 26407,
                    "uuid": "00000000-0000-4000-8000-000000000099",
                    "network": "tcp",
                    "tls": True,
                    "udp": True,
                    "flow": "xtls-rprx-vision",
                    "servername": "www.apple.com",
                    "client-fingerprint": "chrome",
                    "reality-opts": {
                        "public-key": "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA",
                        "short-id": "fe300874",
                        "support-x25519mlkem768": True,
                    },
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
                },
            },
        ]
        cfg["profiles"] = [
            {
                "id": "personal",
                "name": "Personal",
                "token": "tok-pr3-personal",
                "include_upstreams": ["up_a", "up_b"],
                "include_custom_groups": ["ur_residential", "self_hosted"],
                "include_personal_rules": True,
                "direct_bypass_domains": ["my-vps-billing.example"],
            },
            {
                "id": "friends",
                "name": "Friends",
                "token": "tok-pr3-friends",
                "include_upstreams": ["up_a", "up_b"],
                "include_custom_groups": ["ur_residential"],
                "include_personal_rules": False,
            },
        ]
        store.save_config(cfg)
        store.write_upstream_cache("up_a", {"proxies": _synthetic_upstream_a(), "userinfo": {}, "updated_at": int(time.time())})
        store.write_upstream_cache("up_b", {"proxies": _synthetic_upstream_b(), "userinfo": {}, "updated_at": int(time.time())})

        # Write a large CN ruleset exceeding MAX_INLINE_CN_RULES (1,200 domains + 600 CIDRs)
        big_cn_domains = [["DOMAIN-SUFFIX", f"cn-site-{i}.example.cn"] for i in range(1200)]
        big_cn_ips = [["IP-CIDR", f"203.0.{i // 256}.{i % 256}/32"] for i in range(600)]
        store.write_ruleset_cache("metacubex_cn_domain", {"source_id": "metacubex_cn_domain", "category": "cn", "rules": big_cn_domains, "updated_at": int(time.time()), "last_status": "ok"})
        store.write_ruleset_cache("metacubex_cn_ip", {"source_id": "metacubex_cn_ip", "category": "cn", "rules": big_cn_ips, "updated_at": int(time.time()), "last_status": "ok"})
        assert len(get_merged_cn_rules(store)) == 1800
        assert get_merged_cn_rules(store, max_inline=MAX_INLINE_CN_RULES) == []

        # Write audit with city + speeds for AnyTLS HK vs SG vs self-hosted FR
        store.write_node_audit({
            "version_id": "v-pr3-1",
            "updated_at": int(time.time()),
            "summary": {"total": 4, "clean": 3, "poisoned": 1, "abnormal": 0},
            "nodes": {
                "🇫🇷 SelfHosted-FR-Reality": _compute_scores({"name": "🇫🇷 SelfHosted-FR-Reality", "status": "clean", "region": "FR", "city": "Gravelines", "google_country": "France", "is_custom": True, "custom_group": "self_hosted", "is_hosting": True, "gemini_status": 200, "latency_ms": 320, "download_mbps": 82.0, "upload_mbps": 0.0}),
                "[AnyTLS]🇭🇰 HK 01ᴬ": _compute_scores({"name": "[AnyTLS]🇭🇰 HK 01ᴬ", "status": "poisoned", "region": "HK", "city": "Hong Kong", "google_country": "Hong Kong", "latency_ms": 45, "download_mbps": 75.0, "upload_mbps": 0.0}),
                "[AnyTLS]🇸🇬 SG 01ᴬ": _compute_scores({"name": "[AnyTLS]🇸🇬 SG 01ᴬ", "status": "clean", "region": "SG", "city": "Singapore", "google_country": "Singapore", "latency_ms": 85, "download_mbps": 60.0, "upload_mbps": 0.0}),
                "[AnyTLS]🇺🇸 US 01ᴬ": _compute_scores({"name": "[AnyTLS]🇺🇸 US 01ᴬ", "status": "clean", "region": "US", "city": "San Jose", "google_country": "United States", "latency_ms": 160, "download_mbps": 50.0, "upload_mbps": 0.0}),
            },
        })

        pers = cfg["profiles"][0]
        frnd = cfg["profiles"][1]

        # Clash Meta checks (v2.3.3 default ER-008 compact naming)
        c_txt, _ = compile_clash_meta(store, pers)
        c_doc = yaml.safe_load(c_txt)
        c_grps = {g["name"]: g for g in c_doc["proxy-groups"]}
        c_proxies = {p["name"]: p for p in c_doc["proxies"]}
        fr_disp = "✅ 🇫🇷 FR · Self · 82Mbps · 320ms"
        ur_disp = "🇺🇸 US · UR-01"
        assert fr_disp in c_proxies and ur_disp in c_proxies
        # v2.3.0 Unified Relay: BOTH self_hosted FR and UR-US share ONE unified G_RELAY -> G_RELAY_AUTO fallback pool!
        assert c_proxies[fr_disp].get("dialer-proxy") == G_RELAY
        assert c_proxies[ur_disp].get("dialer-proxy") == G_RELAY
        assert c_proxies[fr_disp]["reality-opts"].get("support-x25519mlkem768") is True
        assert G_RELAY in c_grps and c_grps[G_RELAY]["proxies"][0] == G_RELAY_AUTO
        assert G_RELAY_AUTO in c_grps and c_grps[G_RELAY_AUTO]["type"] == "fallback"
        ra_members = c_grps[G_RELAY_AUTO]["proxies"]
        # Prioritizes AnyTLS HK -> TW -> SG -> JP -> US, includes non-Vision backups, excludes XTLS-Vision, ends with DIRECT!
        assert ra_members[0].startswith("🔴送中 🇭🇰 HK")
        assert ra_members[-1] == "DIRECT"
        assert len(ra_members) >= 12, f"Expected rich multi-node backup pool, got {len(ra_members)}"
        # Verify zero XTLS-Vision proxies enter the unified relay pool
        for m in ra_members:
            if m != "DIRECT":
                assert "vision" not in str(c_proxies[m].get("flow") or "").lower(), f"XTLS-Vision {m} leaked into relay pool"
        assert fr_disp not in ra_members and ur_disp not in ra_members
        # Self-hosted FR is grouped in 🇫🇷 法国节点, NOT in 🏠 家宽专线 (UR)
        assert "🇫🇷 法国节点" in c_grps and fr_disp in c_grps["🇫🇷 法国节点"]["proxies"]
        assert fr_disp not in c_grps[G_UR]["proxies"]

        # Anti-fraud DIRECT bypass rules & OOM guard
        rules = c_doc["rules"]
        for direct_dom in ("dmit.io", "www.dmit.io", "bwh81.net", "bwh88.net", "bwh89.net", "kiwivm.64clouds.com", "racknerd.com", "greencloudvps.com", "my-vps-billing.example"):
            assert match_clash_domain(rules, direct_dom) == "DIRECT", f"{direct_dom} must route DIRECT"
        for blocked_dom in ("bandwagonhost.com", "cloudcone.com"):
            assert match_clash_domain(rules, blocked_dom) == G_MAIN, f"GFW-blocked {blocked_dom} must NOT route DIRECT"
        assert match_clash_domain(rules, "google.com") == G_AI
        assert "DOMAIN-SUFFIX,cn-site-0.example.cn,DIRECT" not in rules, "Large CN cache must NOT bloat inline rules"

        # Friends isolation: zero self_hosted node, zero personal profile direct_bypass_domains
        f_txt, _ = compile_clash_meta(store, frnd)
        assert "SelfHosted-FR-Reality" not in f_txt and "🇫🇷 FR · Self" not in f_txt
        assert "my-vps-billing.example" not in f_txt

        # Surfboard: zero REJECT-NO-DROP, valid REJECT, anti-fraud DIRECT, zero OOM CN bloat
        sf_txt, _ = compile_surfboard_conf(store, pers, base_url="https://hub.example.internal/sr")
        assert "REJECT-NO-DROP" not in sf_txt
        assert "AND,((PROTOCOL,UDP),(DEST-PORT,443),(DOMAIN-KEYWORD,google)),REJECT" in sf_txt
        assert "DOMAIN-SUFFIX,dmit.io,DIRECT" in sf_txt
        assert "cn-site-0.example.cn" not in sf_txt

        # Shadowrocket YAML & Conf (ER-009): unified G_RELAY -> pure regex 🔗 链式前置 · 自动, zero literal Mbps/ms & zero self-loop!
        sr_yaml = yaml.safe_load(compile_shadowrocket_yaml(store, pers, relay_mode="group")[0])
        sr_fr = next(p for p in sr_yaml["proxies"] if "🇫🇷 FR · Self" in p["name"])
        sr_ur = next(p for p in sr_yaml["proxies"] if "🇺🇸 US · UR-01" in p["name"])
        assert sr_fr.get("dialer-proxy") == G_RELAY and sr_ur.get("dialer-proxy") == G_RELAY
        sr_conf = compile_shadowrocket_conf(store, pers, base_url="https://hub.example.internal/sr")
        sr_relay_sel = next(ln for ln in sr_conf.splitlines() if ln.startswith(f"{G_RELAY} = select,"))
        assert f"{G_RELAY} = select, {G_RELAY_AUTO}," in sr_relay_sel and ", DIRECT" in sr_relay_sel
        sr_relay_auto = next(ln for ln in sr_conf.splitlines() if ln.startswith(f"{G_RELAY_AUTO} = fallback,"))
        assert "policy-regex-filter=" in sr_relay_auto and "Mbps" not in sr_relay_auto and "ms" not in sr_relay_auto
        sr_yaml_names = [p["name"] for p in sr_yaml["proxies"]]
        relay_rx = sr_relay_auto.split("policy-regex-filter=", 1)[1].strip()
        relay_hits = [n for n in sr_yaml_names if re.search(relay_rx, n)]
        assert relay_hits and not any(tok in n for n in relay_hits for tok in ("FR · Self", "UR-", "JP", "TR", "AR"))
        assert "DOMAIN-SUFFIX,dmit.io,DIRECT" in sr_conf
        assert "cn-site-0.example.cn" not in sr_conf

        # SR-PR3-01 + ER-009: SR_US_INFI & SR_REG use policy-regex-filter with zero self-loop and non-empty matches!
        sr_us_infi_comp = next(ln for ln in sr_conf.splitlines() if ln.startswith("🇺🇸 美国-INFI = url-test,"))
        sr_reg_comp = next(ln for ln in sr_conf.splitlines() if ln.startswith("⚡ 日常高速 · 自动 = url-test,"))
        assert "policy-regex-filter=" in sr_us_infi_comp and "Mbps" not in sr_us_infi_comp
        assert "policy-regex-filter=" in sr_reg_comp and "Mbps" not in sr_reg_comp
        assert [n for n in sr_yaml_names if re.search(sr_us_infi_comp.split("policy-regex-filter=", 1)[1].strip(), n)]
        assert [n for n in sr_yaml_names if re.search(sr_reg_comp.split("policy-regex-filter=", 1)[1].strip(), n)]
        # Raw mode opt-in also uses ER-009 regex with zero literal node names
        sr_conf_raw = compile_shadowrocket_conf(store, {**pers, "node_name_style": "raw"}, base_url="https://hub.example.internal/sr")
        sr_relay_raw = next(ln for ln in sr_conf_raw.splitlines() if ln.startswith(f"{G_RELAY_AUTO} = fallback,"))
        assert "policy-regex-filter=" in sr_relay_raw and "SelfHosted-FR-Reality" not in sr_relay_raw and "Mbps" not in sr_relay_raw

        # SR-PR3-02: Shadowrocket remote rulesets mode orders ai-google -> direct-bypass -> proxy -> direct (no duplicate personal-direct)
        sr_conf_remote = compile_shadowrocket_conf(store, pers, base_url="https://hub.example.internal/sr", use_remote_rulesets=True)
        sr_rem_lines = sr_conf_remote.splitlines()
        idx_ai_rs = next(i for i, l in enumerate(sr_rem_lines) if "/rules/ai-google.list," in l)
        idx_db_rs = next(i for i, l in enumerate(sr_rem_lines) if "/rules/direct-bypass.list,DIRECT" in l)
        idx_px_rs = next(i for i, l in enumerate(sr_rem_lines) if "/rules/proxy.list," in l)
        idx_dr_rs = next(i for i, l in enumerate(sr_rem_lines) if "/rules/direct.list,DIRECT" in l)
        assert idx_ai_rs < idx_db_rs < idx_px_rs < idx_dr_rs

        # SR-PR3-04: Surfboard exposes self_hosted (Trojan/SS) & dynamic country groups in main/AI selectors
        cfg_sf = store.get_config()
        cfg_sf["custom_proxies"].append({
            "id": "sh-fr-trojan",
            "name": "🇫🇷 SelfHosted-FR-Trojan",
            "enabled": True,
            "group": "self_hosted",
            "use_relay": False,
            "proxy": {"name": "🇫🇷 SelfHosted-FR-Trojan", "type": "trojan", "server": "198.51.100.78", "port": 443, "password": "pw", "sni": "fr.example"},
        })
        store.save_config(cfg_sf)
        sf_txt2, _ = compile_surfboard_conf(store, pers, base_url="https://hub.example.internal/sr")
        sf_main_ln = next(l for l in sf_txt2.splitlines() if l.startswith(f"{G_MAIN} = select,"))
        sf_ai_ln = next(l for l in sf_txt2.splitlines() if l.startswith(f"{G_AI} = select,"))
        assert "🇫🇷 FR · Self 02" in sf_main_ln and "🇫🇷 法国节点" in sf_main_ln
        assert "🇫🇷 FR · Self 02" in sf_ai_ln and "🇫🇷 法国节点" in sf_ai_ln
        # Restore config without extra trojan node
        store.save_config(cfg)

        # Sing-box JSON: unified concrete AnyTLS HK leaf detour for BOTH self_hosted FR & UR-US + dns_direct bypass + zero OOM bloat
        sb_doc = json.loads(compile_singbox_json(store, pers, base_url="https://hub.example.internal/sr", sb_v14=True)[0])
        sb_obs = {o["tag"]: o for o in sb_doc["outbounds"]}
        assert sb_obs[fr_disp]["detour"].startswith("🔴送中 🇭🇰 HK")
        assert sb_obs[ur_disp]["detour"] == sb_obs[fr_disp]["detour"]
        assert sb_obs[sb_obs[fr_disp]["detour"]]["type"] == "anytls"
        assert G_RELAY_AUTO in sb_obs and sb_obs[G_RELAY]["default"] == G_RELAY_AUTO
        assert "support-x25519mlkem768" not in json.dumps(sb_obs[fr_disp])
        assert any("dmit.io" in r.get("domain_suffix", []) for r in sb_doc["dns"]["rules"] if r.get("server") == "dns_direct")
        assert "cn-site-0.example.cn" not in json.dumps(sb_doc)

        # Compact classification parity
        comp_nodes, _ = collect_profile_nodes(store, {**pers, "node_name_style": "compact"})
        comp_cls = classify_nodes(comp_nodes, store.read_node_audit())
        assert comp_cls["anytls_relay"] and comp_cls["anytls_relay"][0].startswith("🔴送中 🇭🇰 HK")
        assert any(gname == "🇫🇷 法国节点" for _, gname, _, _ in comp_cls["dynamic_countries"])

        # Live HTTP checks: default compact + ?name_style=raw + dedicated /rules/cn-domain.list & /rules/cn-ip.list
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(app))
        port = httpd.server_address[1]
        th = threading.Thread(target=httpd.serve_forever, daemon=True)
        th.start()
        base = f"http://127.0.0.1:{port}"
        try:
            r_comp = requests.get(f"{base}/sub/tok-pr3-personal/karing.yaml", timeout=5)
            assert r_comp.status_code == 200
            comp_names = [p["name"] for p in yaml.safe_load(r_comp.text)["proxies"]]
            assert "✅ 🇫🇷 FR · Self · 82Mbps · 320ms" in comp_names
            assert "✅ 🇺🇸 US 01 · 50Mbps · 160ms" in comp_names
            r_raw = requests.get(f"{base}/sub/tok-pr3-personal/karing.yaml?name_style=raw", timeout=5)
            assert r_raw.status_code == 200
            raw_names_http = [p["name"] for p in yaml.safe_load(r_raw.text)["proxies"]]
            assert "✅ 🇫🇷 SelfHosted-FR-Reality · 82Mbps" in raw_names_http

            r_cnd = requests.get(f"{base}/sub/tok-pr3-personal/rules/cn-domain.list", timeout=5)
            assert r_cnd.status_code == 200 and "DOMAIN-SUFFIX,cn-site-0.example.cn" in r_cnd.text
            assert len([ln for ln in r_cnd.text.splitlines() if ln.startswith("DOMAIN-SUFFIX,")]) == 1200

            r_cni = requests.get(f"{base}/sub/tok-pr3-personal/rules/cn-ip.list", timeout=5)
            assert r_cni.status_code == 200 and "IP-CIDR,203.0.0.0/32,no-resolve" in r_cni.text
            assert len([ln for ln in r_cni.text.splitlines() if ln.startswith("IP-CIDR,")]) == 600

            r_db = requests.get(f"{base}/sub/tok-pr3-personal/rules/direct-bypass.list", timeout=5)
            assert r_db.status_code == 200 and "DOMAIN-SUFFIX,dmit.io" in r_db.text and "DOMAIN-SUFFIX,my-vps-billing.example" in r_db.text

            r_dir = requests.get(f"{base}/sub/tok-pr3-personal/rules/direct.list", timeout=5)
            assert r_dir.status_code == 200 and "DOMAIN-SUFFIX,baidu.com" in r_dir.text and "cn-site-0.example.cn" not in r_dir.text
            assert "DOMAIN-SUFFIX,aliyun.com" not in r_dir.text  # personal-direct is not duplicated in direct.list

            r_set = requests.post(
                f"{base}/api/audit/settings",
                headers={"X-Admin-Token": "adm-pr3-test"},
                json={"audit_interval_hours": 8, "speed_test_concurrency": 5},
                timeout=5,
            )
            assert r_set.status_code == 200 and r_set.json()["speed_test_concurrency"] == 5
            r_clamp = requests.post(
                f"{base}/api/audit/settings",
                headers={"X-Admin-Token": "adm-pr3-test"},
                json={"audit_interval_hours": 8, "speed_test_concurrency": 99},
                timeout=5,
            )
            assert r_clamp.status_code == 200 and r_clamp.json()["speed_test_concurrency"] == 8
            # Explicitly set concurrency=1 to verify serial override still works
            r_ser = requests.post(
                f"{base}/api/audit/settings",
                headers={"X-Admin-Token": "adm-pr3-test"},
                json={"audit_interval_hours": 8, "speed_test_concurrency": 1},
                timeout=5,
            )
            assert r_ser.status_code == 200 and r_ser.json()["speed_test_concurrency"] == 1
        finally:
            httpd.shutdown()
            httpd.server_close()

        # 6. NodeAuditor serial speed_test_concurrency=1 & AUDIT-RELAY-ANYTLS config check
        active_sp = {"cur": 0, "max": 0}
        sp_lock = threading.Lock()
        captured_mihomo_cfg = {}

        def _fake_cf_dl(px, size_bytes, max_secs, retries=2, steady_state=False):
            with sp_lock:
                active_sp["cur"] += 1
                active_sp["max"] = max(active_sp["max"], active_sp["cur"])
            time.sleep(0.01)
            with sp_lock:
                active_sp["cur"] -= 1
            return 40.0

        def _fake_popen(cmd, **kwargs):
            cfg_file = Path(cmd[cmd.index("-f") + 1])
            captured_mihomo_cfg["doc"] = yaml.safe_load(cfg_file.read_text(encoding="utf-8"))
            p = MagicMock()
            p.poll.return_value = None
            return p

        auditor = NodeAuditor(store)
        with patch("app.node_auditor.find_mihomo_binary", return_value="/usr/bin/true"), \
             patch("app.node_auditor.subprocess.Popen", side_effect=_fake_popen), \
             patch("app.node_auditor.time.sleep", return_value=None), \
             patch("app.node_auditor._probe_google_terms", return_value=("clean", False, "United States")), \
             patch("app.node_auditor._probe_top12_services", return_value={"google": {"ok": True, "detail": "United States"}}), \
             patch("app.node_auditor._query_ip_purity_batch", return_value={}), \
             patch("app.node_auditor._measure_cf_download", side_effect=_fake_cf_dl), \
             patch("app.node_auditor._measure_cf_upload", return_value=15.0), \
             patch("app.node_auditor.requests.get", side_effect=requests.ConnectionError("skip rtt")):
            res_aud = auditor.run_audit(trigger_reason="test-serial")
        assert res_aud["ok"] is True
        assert active_sp["max"] == 1, f"Expected strictly serial speed test (max=1), observed max={active_sp['max']}"
        aud_doc = captured_mihomo_cfg["doc"]
        aud_groups = {g["name"]: g for g in aud_doc["proxy-groups"]}
        assert "AUDIT-RELAY" in aud_groups and aud_groups["AUDIT-RELAY"]["type"] == "fallback"
        ar_proxies = aud_groups["AUDIT-RELAY"]["proxies"]
        assert ar_proxies[0].startswith("[AnyTLS]🇭🇰 HK") and ar_proxies[-1] == "DIRECT"
        assert not any("BGP|CUCM" in m for m in ar_proxies)
        assert aud_doc["dns"]["proxy-server-nameserver"] == ["https://120.53.53.53/dns-query", "https://1.12.12.12/dns-query"]
        assert aud_doc["dns"]["use-hosts"] is True
        aud_fr = next(p for p in aud_doc["proxies"] if p["name"] == "🇫🇷 SelfHosted-FR-Reality")
        aud_ur = next(p for p in aud_doc["proxies"] if p["name"] == "🇺🇸 UR-US-ATT-Austin")
        assert aud_fr.get("dialer-proxy") == "AUDIT-RELAY" and aud_ur.get("dialer-proxy") == "AUDIT-RELAY"

        # 7. v2.3.1: Stage 1.5 exponential backoff recovery (total 3 full attempts recovers flaky node!)
        flaky_attempts = {"n": 0}

        def _flaky_google(px, retries=3):
            # Port 38100 is first proxy (🇫🇷 SelfHosted-FR-Reality); fail attempts 1 & 2, succeed on attempt 3!
            if ":38100" in px["http"]:
                flaky_attempts["n"] += 1
                if flaky_attempts["n"] < 3:
                    return ("abnormal", False, "")
                return ("clean", False, "France")
            return ("clean", False, "United States")

        auditor_rec = NodeAuditor(store)
        with patch("app.node_auditor.find_mihomo_binary", return_value="/usr/bin/true"), \
             patch("app.node_auditor.subprocess.Popen", side_effect=_fake_popen), \
             patch("app.node_auditor.time.sleep", return_value=None), \
             patch("app.node_auditor._probe_google_terms", side_effect=_flaky_google), \
             patch("app.node_auditor._probe_top12_services", return_value={"google": {"ok": True, "detail": "France"}}), \
             patch("app.node_auditor._query_ip_purity_batch", return_value={}), \
             patch("app.node_auditor._measure_cf_download", return_value=45.0), \
             patch("app.node_auditor._measure_cf_upload", return_value=12.0), \
             patch("app.node_auditor.requests.get", side_effect=requests.ConnectionError("skip rtt")):
            res_rec = auditor_rec.run_audit(trigger_reason="test-backoff-recovery")
        assert res_rec["ok"] is True
        rec_nodes = store.read_node_audit()["nodes"]
        assert flaky_attempts["n"] == 3, f"Expected 3 total attempts, got {flaky_attempts['n']}"
        assert rec_nodes["🇫🇷 SelfHosted-FR-Reality"]["status"] == "clean"
        assert rec_nodes["🇫🇷 SelfHosted-FR-Reality"]["retry_count"] == 2
        assert rec_nodes["🇫🇷 SelfHosted-FR-Reality"]["download_mbps"] > 0

        # 8. SR-PR6-01: Stage 1 timeout + Stage 1.5 CAPTCHA (no RTT) MUST still run independent services & report CAPTCHA consistently!
        cap_calls = {"google": 0}

        def _captcha_on_retry(px, retries=3):
            if ":38100" in px["http"]:
                cap_calls["google"] += 1
                if cap_calls["google"] == 1:
                    return ("abnormal", False, "")
                return ("abnormal", True, "")
            return ("clean", False, "United States")

        def _fake_get_captcha(url, **kwargs):
            class _RespOk:
                def __init__(self, code, text=""):
                    self.status_code = code
                    self.text = text
                    self.headers = {}
            if "api.github.com/zen" in url:
                return _RespOk(200, "ok")
            if "api.ipify.org" in url:
                return _RespOk(200, "198.51.100.77")
            raise requests.ConnectionError("timeout")

        auditor_cap = NodeAuditor(store)
        with patch("app.node_auditor.find_mihomo_binary", return_value="/usr/bin/true"), \
             patch("app.node_auditor.subprocess.Popen", side_effect=_fake_popen), \
             patch("app.node_auditor.time.sleep", return_value=None), \
             patch("app.node_auditor._pre_resolve_proxy_hosts", return_value={}), \
             patch("app.node_auditor._probe_google_terms", side_effect=_captcha_on_retry), \
             patch("app.node_auditor._query_ip_purity_batch", return_value={}), \
             patch("app.node_auditor._measure_cf_download", return_value=20.0), \
             patch("app.node_auditor._measure_cf_upload", return_value=5.0), \
             patch("app.node_auditor.requests.get", side_effect=_fake_get_captcha), \
             patch("app.node_auditor.requests.head", side_effect=requests.ConnectionError("timeout")):
            res_cap = auditor_cap.run_audit(trigger_reason="test-captcha-recovery")
        assert res_cap["ok"] is True
        cap_node = store.read_node_audit()["nodes"]["🇫🇷 SelfHosted-FR-Reality"]
        assert cap_calls["google"] == 2, f"CAPTCHA node must stop after 1 recovery retry, got {cap_calls['google']}"
        assert cap_node["google_captcha"] is True
        assert cap_node["services"]["google"]["detail"] == "CAPTCHA"
        assert cap_node["services"]["github"]["ok"] is True
        assert cap_node["unlock_count"] >= 1 and cap_node["exit_ip"] == "198.51.100.77"

        # 9. SR-PR6-02 / SR-PR6-03: Capture actual audit-mihomo.yaml for primary, fallback (invalid/non-zero Status), dedup, and dual-empty!
        from app.node_auditor import _pre_resolve_proxy_hosts

        class _DnsMockResp:
            def __init__(self, payload, status_code=200):
                self._payload = payload
                self.status_code = status_code
            def json(self):
                return self._payload

        # 9a. Primary DNSPod + fallback on Status!=0 / invalid IP (999.1.1.1, 0.0.0.0, 127.0.0.1) + deduplication
        def _dns_router(url, **kwargs):
            if "120.53.53.53/resolve" in url:
                if "us01a.upstream-a.example" in url:
                    return _DnsMockResp({"Status": 0, "Answer": [{"type": 1, "data": "999.1.1.1"}, {"type": 1, "data": "0.0.0.0"}, {"type": 1, "data": "198.51.100.11"}]})
                if "us02a.upstream-a.example" in url:
                    return _DnsMockResp({"Status": 3, "Answer": [{"type": 1, "data": "198.51.100.99"}]})  # NXDOMAIN must NOT be trusted!
                if "us01b.upstream-a.example" in url:
                    return _DnsMockResp({"Status": 0, "Answer": [{"type": 1, "data": "127.0.0.1"}]})  # loopback must fall back!
                return _DnsMockResp({"Status": 0, "Answer": []})
            if "1.1.1.1/dns-query" in url:
                if "us02a.upstream-a.example" in url:
                    return _DnsMockResp({"Status": 0, "Answer": [{"type": 1, "data": "198.51.100.22"}]})
                if "us01b.upstream-a.example" in url:
                    return _DnsMockResp({"Status": 0, "Answer": [{"type": 1, "data": "198.51.100.33"}]})
                return _DnsMockResp({"Status": 2, "Answer": []})
            raise requests.ConnectionError("non-dns")

        cfg_r = store.get_config()
        cfg_r["site"]["relay_proxy"] = "http://127.0.0.1:17890"
        store.save_config(cfg_r)
        captured_hosts_cfg = {}

        def _capture_popen(cmd, **kwargs):
            captured_hosts_cfg["doc"] = yaml.safe_load(Path(cmd[cmd.index("-f") + 1]).read_text(encoding="utf-8"))
            p = MagicMock()
            p.poll.return_value = None
            return p

        auditor_dns = NodeAuditor(store)
        with patch("app.node_auditor.find_mihomo_binary", return_value="/usr/bin/true"), \
             patch("app.node_auditor.subprocess.Popen", side_effect=_capture_popen), \
             patch("app.node_auditor.time.sleep", return_value=None), \
             patch("app.node_auditor._probe_google_terms", return_value=("clean", False, "United States")), \
             patch("app.node_auditor._probe_top12_services", return_value={"google": {"ok": True, "detail": "United States"}}), \
             patch("app.node_auditor._query_ip_purity_batch", return_value={}), \
             patch("app.node_auditor._measure_cf_download", return_value=30.0), \
             patch("app.node_auditor._measure_cf_upload", return_value=10.0), \
             patch("app.node_auditor.requests.get", side_effect=_dns_router):
            auditor_dns.run_audit(trigger_reason="test-hosts-yaml")
        h_injected = captured_hosts_cfg["doc"].get("hosts") or {}
        assert h_injected.get("us01a.upstream-a.example") == "198.51.100.11"
        assert h_injected.get("us02a.upstream-a.example") == "198.51.100.22"
        assert h_injected.get("us01b.upstream-a.example") == "198.51.100.33"
        assert "198.51.100.77" not in h_injected  # raw IPv4 literal never placed in hosts

        # 9b. Dual-empty / all-invalid DNS -> `hosts` key MUST be omitted cleanly from audit-mihomo.yaml
        captured_empty_cfg = {}

        def _capture_empty_popen(cmd, **kwargs):
            captured_empty_cfg["doc"] = yaml.safe_load(Path(cmd[cmd.index("-f") + 1]).read_text(encoding="utf-8"))
            p = MagicMock()
            p.poll.return_value = None
            return p

        with patch("app.node_auditor.find_mihomo_binary", return_value="/usr/bin/true"), \
             patch("app.node_auditor.subprocess.Popen", side_effect=_capture_empty_popen), \
             patch("app.node_auditor.time.sleep", return_value=None), \
             patch("app.node_auditor._probe_google_terms", return_value=("clean", False, "United States")), \
             patch("app.node_auditor._probe_top12_services", return_value={"google": {"ok": True, "detail": "United States"}}), \
             patch("app.node_auditor._query_ip_purity_batch", return_value={}), \
             patch("app.node_auditor._measure_cf_download", return_value=30.0), \
             patch("app.node_auditor._measure_cf_upload", return_value=10.0), \
             patch("app.node_auditor.requests.get", return_value=_DnsMockResp({"Status": 0, "Answer": []})):
            auditor_dns.run_audit(trigger_reason="test-hosts-empty")
        assert "hosts" not in captured_empty_cfg["doc"]

        # 9c. Direct dedup check & SR-PR6-04 Web UI wording check
        with patch("app.node_auditor.requests.get", return_value=_DnsMockResp({"Status": 0, "Answer": [{"type": 1, "data": "198.51.100.88"}]})) as m_get:
            hmap = _pre_resolve_proxy_hosts([{"server": "cfyes.example.invalid"}, {"server": "CFYES.example.invalid"}, {"server": "198.51.100.1"}])
        assert hmap == {"cfyes.example.invalid": "198.51.100.88"} and m_get.call_count == 1
        assert "最多复测 2 次，含首轮共 3 轮" in render_web_ui("")




def test_er008_node_naming_format_and_flag_hijack_guard():
    """ER-008 (v2.3.3): English ISO country abbreviations, noise stripping, Mbps+ms retention,
    zero CN flag hijacking, 5-client group/regex parity, no-badge compact fallback, and toggle API."""
    from http.server import ThreadingHTTPServer
    import threading
    import requests
    from app.compilers import G_RELAY_AUTO
    from app.server import SmartRouteServer, make_handler
    from app.web_ui import render_web_ui

    with tempfile.TemporaryDirectory() as td:
        app = SmartRouteServer(data_dir=td, public_prefix="")
        store = app.store
        cfg = store.get_config()
        cfg["site"]["admin_token"] = "adm-er008"
        cfg["upstreams"] = [{"id": "up_mix", "name": "Mix", "url": "https://example.invalid/mix", "enabled": True}]
        cfg["custom_proxies"] = [
            {
                "id": "sh-fr",
                "name": "🇫🇷 MyCloud-Emerald-FR",
                "enabled": True,
                "group": "self_hosted",
                "use_relay": True,
                "proxy": {
                    "name": "🇫🇷 MyCloud-Emerald-FR",
                    "type": "vless",
                    "server": "198.51.100.90",
                    "port": 443,
                    "uuid": "00000000-0000-4000-8000-000000000088",
                    "network": "tcp",
                    "tls": True,
                    "flow": "xtls-rprx-vision",
                    "servername": "www.apple.com",
                    "reality-opts": {"public-key": "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA", "short-id": "aa11"},
                },
            },
            {
                "id": "ur-kr",
                "name": "🇰🇷 UR-KR-SKB-Seoul",
                "enabled": True,
                "group": "ur_residential",
                "use_relay": True,
                "proxy": {"name": "🇰🇷 UR-KR-SKB-Seoul", "type": "http", "server": "kr.res.example", "port": 7161, "tls": True, "sni": "kr.res.example"},
            },
            {
                "id": "ur-us",
                "name": "🇺🇸 UR-US-ATT-Austin",
                "enabled": True,
                "group": "ur_residential",
                "use_relay": True,
                "proxy": {"name": "🇺🇸 UR-US-ATT-Austin", "type": "http", "server": "us.res.example", "port": 7131, "tls": True, "sni": "us.res.example"},
            },
        ]
        cfg["profiles"] = [
            {
                "id": "personal",
                "name": "Personal",
                "token": "tok-er008",
                "include_upstreams": ["up_mix"],
                "include_custom_groups": ["ur_residential", "self_hosted"],
                "include_personal_rules": True,
            },
        ]
        store.save_config(cfg)

        noisy_proxies = [
            {"name": "[AnyTLS]🇯🇵 JP 01ᴬ", "type": "anytls", "server": "jp1.example", "port": 443, "password": "p", "sni": "jp1.example"},
            {"name": "🇯🇵日本高速04|BGP|CUCM", "type": "vless", "server": "jp2.example", "port": 443, "uuid": "00000000-0000-4000-8000-000000000001", "tls": True, "flow": "xtls-rprx-vision", "servername": "jp2.example"},
            {"name": "🇯🇵日本专线01|BGP|流媒体", "type": "trojan", "server": "jp3.example", "port": 443, "password": "p", "sni": "jp3.example"},
            {"name": "[AnyTLS]🇭🇰 HK 01ᴮ", "type": "anytls", "server": "hk1.example", "port": 443, "password": "p", "sni": "hk1.example"},
            {"name": "🇭🇰香港高速05|BGP|CMCU", "type": "trojan", "server": "hk2.example", "port": 443, "password": "p", "sni": "hk2.example"},
            {"name": "[AnyTLS]🇨🇳 TW 01ᴬ", "type": "anytls", "server": "tw1.example", "port": 443, "password": "p", "sni": "tw1.example"},
            {"name": "🇨🇳台湾高速02|BGP|流媒体", "type": "trojan", "server": "tw2.example", "port": 443, "password": "p", "sni": "tw2.example"},
            {"name": "[AnyTLS]🇸🇬 SG 01ᴮ", "type": "anytls", "server": "sg1.example", "port": 443, "password": "p", "sni": "sg1.example"},
            {"name": "🇸🇬新加坡高速06|BGP|CTCU", "type": "trojan", "server": "sg2.example", "port": 443, "password": "p", "sni": "sg2.example"},
            {"name": "[AnyTLS]🇺🇸 US 02ᴬ", "type": "anytls", "server": "us1.example", "port": 443, "password": "p", "sni": "us1.example"},
            {"name": "🇺🇸美国高速01|CTCU|0.1x", "type": "trojan", "server": "us2.example", "port": 443, "password": "p", "sni": "us2.example"},
            {"name": "🇬🇧英国伦敦01|CTCU|0.1x", "type": "trojan", "server": "uk1.example", "port": 443, "password": "p", "sni": "uk1.example"},
            {"name": "[AnyTLS]🇹🇷 TR 01ᴮ", "type": "anytls", "server": "tr1.example", "port": 443, "password": "p", "sni": "tr1.example"},
        ]
        store.write_upstream_cache("up_mix", {"proxies": noisy_proxies, "userinfo": {}, "updated_at": int(time.time())})

        store.write_node_audit({
            "version_id": "v-er008-1",
            "updated_at": int(time.time()),
            "pinned_primary": {"us_sticky": "[AnyTLS]🇺🇸 US 02ᴬ", "jp_sticky": "🇯🇵日本高速04|BGP|CUCM", "sg_sticky": "[AnyTLS]🇸🇬 SG 01ᴮ"},
            "nodes": {
                "🇫🇷 MyCloud-Emerald-FR": _compute_scores({"name": "🇫🇷 MyCloud-Emerald-FR", "status": "clean", "region": "FR", "is_custom": True, "custom_group": "self_hosted", "is_hosting": True, "latency_ms": 1236, "speed_mbps": 14.4}),
                "🇰🇷 UR-KR-SKB-Seoul": _compute_scores({"name": "🇰🇷 UR-KR-SKB-Seoul", "status": "clean", "region": "KR", "is_custom": True, "custom_group": "ur_residential", "is_hosting": False, "latency_ms": 2594, "speed_mbps": 5.3}),
                "🇺🇸 UR-US-ATT-Austin": _compute_scores({"name": "🇺🇸 UR-US-ATT-Austin", "status": "abnormal", "region": "US", "is_custom": True, "custom_group": "ur_residential", "latency_ms": 0, "speed_mbps": 0.0}),
                "[AnyTLS]🇯🇵 JP 01ᴬ": _compute_scores({"name": "[AnyTLS]🇯🇵 JP 01ᴬ", "status": "poisoned", "region": "JP", "latency_ms": 293, "speed_mbps": 24.9}),
                "🇯🇵日本高速04|BGP|CUCM": _compute_scores({"name": "🇯🇵日本高速04|BGP|CUCM", "status": "clean", "region": "JP", "latency_ms": 443, "speed_mbps": 31.2}),
                "🇯🇵日本专线01|BGP|流媒体": _compute_scores({"name": "🇯🇵日本专线01|BGP|流媒体", "status": "clean", "region": "JP", "latency_ms": 565, "speed_mbps": 20.2}),
                "[AnyTLS]🇭🇰 HK 01ᴮ": _compute_scores({"name": "[AnyTLS]🇭🇰 HK 01ᴮ", "status": "poisoned", "region": "HK", "latency_ms": 277, "speed_mbps": 40.1}),
                "🇭🇰香港高速05|BGP|CMCU": _compute_scores({"name": "🇭🇰香港高速05|BGP|CMCU", "status": "poisoned", "region": "HK", "latency_ms": 368, "speed_mbps": 41.8}),
                "[AnyTLS]🇨🇳 TW 01ᴬ": _compute_scores({"name": "[AnyTLS]🇨🇳 TW 01ᴬ", "status": "clean", "region": "TW", "latency_ms": 265, "speed_mbps": 51.8}),
                "🇨🇳台湾高速02|BGP|流媒体": _compute_scores({"name": "🇨🇳台湾高速02|BGP|流媒体", "status": "abnormal", "region": "TW", "latency_ms": 0, "speed_mbps": 0.0}),
                "[AnyTLS]🇸🇬 SG 01ᴮ": _compute_scores({"name": "[AnyTLS]🇸🇬 SG 01ᴮ", "status": "clean", "region": "SG", "latency_ms": 331, "speed_mbps": 42.1}),
                "🇸🇬新加坡高速06|BGP|CTCU": _compute_scores({"name": "🇸🇬新加坡高速06|BGP|CTCU", "status": "poisoned", "region": "SG", "latency_ms": 1687, "speed_mbps": 1.9}),
                "[AnyTLS]🇺🇸 US 02ᴬ": _compute_scores({"name": "[AnyTLS]🇺🇸 US 02ᴬ", "status": "clean", "region": "US", "latency_ms": 631, "speed_mbps": 13.8}),
                "🇺🇸美国高速01|CTCU|0.1x": _compute_scores({"name": "🇺🇸美国高速01|CTCU|0.1x", "status": "poisoned", "region": "US", "latency_ms": 918, "speed_mbps": 2.8}),
                "🇬🇧英国伦敦01|CTCU|0.1x": _compute_scores({"name": "🇬🇧英国伦敦01|CTCU|0.1x", "status": "poisoned", "region": "UK", "latency_ms": 942, "speed_mbps": 15.0}),
                "[AnyTLS]🇹🇷 TR 01ᴮ": _compute_scores({"name": "[AnyTLS]🇹🇷 TR 01ᴮ", "status": "clean", "region": "TR", "latency_ms": 875, "speed_mbps": 14.0}),
            },
        })

        prof = cfg["profiles"][0]
        clash_doc = yaml.safe_load(compile_clash_meta(store, prof)[0])
        names = [p["name"] for p in clash_doc["proxies"]]
        assert len(names) == len(set(names)) == 16

        # 1. Zero protocol/ISP/marketing noise, zero Chinese country names, zero CN flag hijack, zero 0ms/0Mbps
        forbidden = re.compile(r"\[AnyTLS\]|BGP|CUCM|CMCU|CTCU|流媒体|高速|专线|0\.1x|[ᴬᴮ]|🔴CN|\bCN\b|· 0ms|· 0Mbps|日本|美国|香港|新加坡|台湾|土耳其|法国|MyCloud")
        for nm in names:
            assert not forbidden.search(nm), f"ER-008 violation in node name: {nm!r}"
            assert len(nm) <= 38, f"Too long for iOS Shadowrocket single line: {nm!r}"

        # 2. Exact expected ER-008 shapes (English ISO + ranked 01 + Mbps + ms + dead omission)
        assert "✅ 🇯🇵 JP 01 · 31Mbps · 443ms" in names
        assert "✅ 🇯🇵 JP 02 · 20Mbps · 565ms" in names
        assert "🔴送中 🇯🇵 JP 03 · 25Mbps · 293ms" in names
        assert "✅ 🇫🇷 FR · Self · 14Mbps · 1236ms" in names
        assert "✅ 🇰🇷 KR · UR-01 · 5.3Mbps · 2594ms" in names
        assert "⚠️ 🇺🇸 US · UR-01" in names
        assert "✅ 🇹🇼 TW 01 · 52Mbps · 265ms" in names
        assert "⚠️ 🇹🇼 TW 02" in names
        assert "✅ 🇸🇬 SG 01 · 42Mbps · 331ms" in names
        assert "🔴送中 🇸🇬 SG 02 · 1.9Mbps · 1687ms" in names
        assert "✅ 🇺🇸 US 01 · 14Mbps · 631ms" in names
        assert "✅ 🇹🇷 TR 01 · 14Mbps · 875ms" in names

        # 3. 5-client non-empty groups + Shadowrocket regex match rate + zero self-loops + zero Vision in relay
        clash_grps = {g["name"]: g["proxies"] for g in clash_doc["proxy-groups"]}
        for gname, members in clash_grps.items():
            assert members, f"Empty Clash group {gname}"
        proxy_by_name = {p["name"]: p for p in clash_doc["proxies"]}
        for m in clash_grps[G_RELAY_AUTO]:
            if m != "DIRECT":
                assert "vision" not in str(proxy_by_name[m].get("flow") or "").lower()
                assert "FR · Self" not in m and "UR-" not in m

        sr_yaml = yaml.safe_load(compile_shadowrocket_yaml(store, prof, relay_mode="group")[0])
        sr_names = [p["name"] for p in sr_yaml["proxies"]]
        sr_conf = compile_shadowrocket_conf(store, prof, base_url="https://hub.example.internal/sr")
        # Every Shadowrocket policy-regex-filter group MUST match >=1 node in sr_names!
        for ln in sr_conf.splitlines():
            if "policy-regex-filter=" in ln:
                rx = ln.split("policy-regex-filter=", 1)[1].strip()
                matched = [n for n in sr_names if re.search(rx, n)]
                assert matched, f"Shadowrocket regex matched 0 nodes: {ln}"
        assert "🇫🇷 法国节点" in next(l for l in sr_conf.splitlines() if l.startswith("🤖 AI-GOOGLE = select,"))

        # 4. Compact mode with show_status_badge=False obeys ER-009 (pure policy-regex-filter, zero legacy [AnyTLS] and zero Mbps/ms literals!)
        sr_nb_conf = compile_shadowrocket_conf(store, {**prof, "show_status_badge": False}, base_url="https://hub.example.internal/sr")
        assert r"\[AnyTLS\]" not in sr_nb_conf and "BGP" not in sr_nb_conf
        assert "🇺🇸 美国 · 粘性固定 = fallback," in sr_nb_conf and "policy-regex-filter=" in next(l for l in sr_nb_conf.splitlines() if l.startswith("🇺🇸 美国 · 粘性固定 ="))
        assert "🇯🇵 日本 · 粘性固定 = fallback," in sr_nb_conf and "policy-regex-filter=" in next(l for l in sr_nb_conf.splitlines() if l.startswith("🇯🇵 日本 · 粘性固定 ="))

        # 5. Surfboard, Sing-box, URI all compile cleanly with ER-008 names
        sf_txt, _ = compile_surfboard_conf(store, prof)
        assert "✅ 🇯🇵 JP 02 · 20Mbps · 565ms =" in sf_txt
        sb_doc = json.loads(compile_singbox_json(store, prof, sb_v14=False)[0])
        sb_tags = {o["tag"] for o in sb_doc["outbounds"]}
        assert "✅ 🇫🇷 FR · Self · 14Mbps · 1236ms" in sb_tags
        uri_b64, _ = compile_uri_list(store, prof)
        assert len(uri_b64) > 40

        # 6. Live HTTP toggle-name-style API + Web UI v2.3.3 badge
        ver_str = (Path(__file__).resolve().parent.parent / "VERSION").read_text(encoding="utf-8").strip()
        assert f"v{ver_str}" in render_web_ui("") and "toggleNameStyle" in render_web_ui("")
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(app))
        port = httpd.server_address[1]
        th = threading.Thread(target=httpd.serve_forever, daemon=True)
        th.start()
        base = f"http://127.0.0.1:{port}"
        try:
            r_tog = requests.post(f"{base}/api/profiles/personal/toggle-name-style", headers={"X-Admin-Token": "adm-er008"}, timeout=5)
            assert r_tog.status_code == 200 and r_tog.json()["profile"]["node_name_style"] == "raw"
            r_after = requests.get(f"{base}/sub/tok-er008/karing.yaml", timeout=5)
            assert "✅ 🇫🇷 MyCloud-Emerald-FR · 14Mbps" in [p["name"] for p in yaml.safe_load(r_after.text)["proxies"]]
            r_back = requests.post(f"{base}/api/profiles/personal/toggle-name-style", headers={"X-Admin-Token": "adm-er008"}, timeout=5)
            assert r_back.status_code == 200 and r_back.json()["profile"]["node_name_style"] == "compact"
        finally:
            httpd.shutdown()
            httpd.server_close()




def test_v234_high_speed_download_cdn_isolation_and_5client_parity():
    """v2.3.4: Dedicated high-speed static download CDN offloading (⚡ 高速下载 CDN / ⚡ 下载高速 · 自动),
    strict static-download vs login/OAuth/API isolation, clean non-HK >=15Mbps pool selection,
    QUIC policy ordering (reject/proxy/allow), 5-client parity, and profile isolation."""
    from http.server import ThreadingHTTPServer
    import threading
    import requests
    from app.compilers import G_DOWNLOAD, G_DOWNLOAD_AUTO
    from app.rules import HIGH_SPEED_DOWNLOAD_RULES
    from app.server import SmartRouteServer, make_handler

    # Every built-in download rule MUST be an exact DOMAIN match (never DOMAIN-SUFFIX or DOMAIN-KEYWORD)
    for rtype, val in HIGH_SPEED_DOWNLOAD_RULES:
        assert rtype == "DOMAIN", f"Expected exact DOMAIN rule for safety, got {(rtype, val)}"
        assert "." in val

    with tempfile.TemporaryDirectory() as td:
        app = SmartRouteServer(data_dir=td, public_prefix="")
        store = app.store
        cfg = store.get_config()
        cfg["site"]["admin_token"] = "adm-v234"
        cfg["site"]["public_base_url"] = "https://hub.example.internal/sr"
        cfg["upstreams"] = [{"id": "up_dl", "name": "UpDL", "url": "https://example.invalid/dl", "enabled": True}]
        cfg["custom_proxies"] = [
            {
                "id": "sh-fr",
                "name": "🇫🇷 MyCloud-Emerald-FR",
                "enabled": True,
                "group": "self_hosted",
                "use_relay": True,
                "proxy": {"name": "🇫🇷 MyCloud-Emerald-FR", "type": "trojan", "server": "198.51.100.90", "port": 443, "password": "pw", "sni": "fr.example"},
            },
            {
                "id": "ur-kr",
                "name": "🇰🇷 UR-KR-SKB-Seoul",
                "enabled": True,
                "group": "ur_residential",
                "use_relay": True,
                "proxy": {"name": "🇰🇷 UR-KR-SKB-Seoul", "type": "http", "server": "kr.res.example", "port": 7161, "tls": True, "sni": "kr.res.example"},
            },
        ]
        cfg["profiles"] = [
            {
                "id": "personal",
                "name": "Personal",
                "token": "tok-dl-p",
                "include_upstreams": ["up_dl"],
                "include_custom_groups": ["ur_residential", "self_hosted"],
                "include_personal_rules": True,
                "download_cdn_domains": ["my-private-mirror.example"],
            },
            {
                "id": "friends",
                "name": "Friends",
                "token": "tok-dl-f",
                "include_upstreams": ["up_dl"],
                "include_custom_groups": ["ur_residential"],
                "include_personal_rules": False,
            },
        ]
        store.save_config(cfg)

        proxies = [
            # High-bandwidth clean non-HK nodes (MUST be selected by ⚡ 下载高速 · 自动)
            {"name": "[AnyTLS]🇨🇳 TW 01ᴬ", "type": "anytls", "server": "tw1.example", "port": 443, "password": "p", "sni": "tw1.example"},
            {"name": "[AnyTLS]🇸🇬 SG 01ᴮ", "type": "anytls", "server": "sg1.example", "port": 443, "password": "p", "sni": "sg1.example"},
            {"name": "🇯🇵日本高速04|BGP|CUCM", "type": "trojan", "server": "jp1.example", "port": 443, "password": "p", "sni": "jp1.example"},
            # Low-bandwidth clean nodes (<15Mbps: MUST be excluded from fast pool when >=2 fast clean nodes exist)
            {"name": "[AnyTLS]🇺🇸 US 01ᴬ", "type": "anytls", "server": "us1.example", "port": 443, "password": "p", "sni": "us1.example"},
            {"name": "🇯🇵日本高速05|BGP|CUCM", "type": "trojan", "server": "jp2.example", "port": 443, "password": "p", "sni": "jp2.example"},
            # Fast HK node (MUST be excluded to prevent Anthropic/OpenAI/Google HK geo-block)
            {"name": "[AnyTLS]🇭🇰 HK 01ᴮ", "type": "anytls", "server": "hk1.example", "port": 443, "password": "p", "sni": "hk1.example"},
            # Fast poisoned JP node (MUST be excluded when clean fast nodes exist)
            {"name": "[AnyTLS]🇯🇵 JP 01ᴬ", "type": "anytls", "server": "jp3.example", "port": 443, "password": "p", "sni": "jp3.example"},
            # Dead abnormal node (MUST be excluded)
            {"name": "🇨🇳台湾高速02|BGP|流媒体", "type": "trojan", "server": "tw2.example", "port": 443, "password": "p", "sni": "tw2.example"},
        ]
        store.write_upstream_cache("up_dl", {"proxies": proxies, "userinfo": {}, "updated_at": int(time.time())})

        store.write_node_audit({
            "version_id": "v-234-1",
            "updated_at": int(time.time()),
            "pinned_primary": {"us_sticky": "[AnyTLS]🇺🇸 US 01ᴬ", "jp_sticky": "🇯🇵日本高速04|BGP|CUCM", "sg_sticky": "[AnyTLS]🇸🇬 SG 01ᴮ"},
            "nodes": {
                "🇫🇷 MyCloud-Emerald-FR": _compute_scores({"name": "🇫🇷 MyCloud-Emerald-FR", "status": "clean", "region": "FR", "is_custom": True, "custom_group": "self_hosted", "latency_ms": 1200, "speed_mbps": 45.0}),
                "🇰🇷 UR-KR-SKB-Seoul": _compute_scores({"name": "🇰🇷 UR-KR-SKB-Seoul", "status": "clean", "region": "KR", "is_custom": True, "custom_group": "ur_residential", "latency_ms": 2500, "speed_mbps": 25.0}),
                "[AnyTLS]🇨🇳 TW 01ᴬ": _compute_scores({"name": "[AnyTLS]🇨🇳 TW 01ᴬ", "status": "clean", "region": "TW", "latency_ms": 265, "speed_mbps": 52.0, "speed_large_mbps": 155.0}),
                "[AnyTLS]🇸🇬 SG 01ᴮ": _compute_scores({"name": "[AnyTLS]🇸🇬 SG 01ᴮ", "status": "clean", "region": "SG", "latency_ms": 331, "speed_mbps": 42.0, "speed_large_mbps": 128.0}),
                "🇯🇵日本高速04|BGP|CUCM": _compute_scores({"name": "🇯🇵日本高速04|BGP|CUCM", "status": "clean", "region": "JP", "latency_ms": 443, "speed_mbps": 31.0, "speed_large_mbps": 94.0}),
                "[AnyTLS]🇺🇸 US 01ᴬ": _compute_scores({"name": "[AnyTLS]🇺🇸 US 01ᴬ", "status": "clean", "region": "US", "latency_ms": 631, "speed_mbps": 14.0}),
                "🇯🇵日本高速05|BGP|CUCM": _compute_scores({"name": "🇯🇵日本高速05|BGP|CUCM", "status": "clean", "region": "JP", "latency_ms": 448, "speed_mbps": 4.5}),
                "[AnyTLS]🇭🇰 HK 01ᴮ": _compute_scores({"name": "[AnyTLS]🇭🇰 HK 01ᴮ", "status": "clean", "region": "HK", "latency_ms": 120, "speed_mbps": 60.0}),
                "[AnyTLS]🇯🇵 JP 01ᴬ": _compute_scores({"name": "[AnyTLS]🇯🇵 JP 01ᴬ", "status": "poisoned", "region": "JP", "latency_ms": 200, "speed_mbps": 48.0}),
                "🇨🇳台湾高速02|BGP|流媒体": _compute_scores({"name": "🇨🇳台湾高速02|BGP|流媒体", "status": "abnormal", "region": "TW", "latency_ms": 0, "speed_mbps": 0.0}),
            },
        })

        pers = cfg["profiles"][0]
        frnd = cfg["profiles"][1]

        # 1. Clash/Karing: group membership & throughput ranking & strict domain isolation
        c_txt, _ = compile_clash_meta(store, pers)
        c_doc = yaml.safe_load(c_txt)
        c_grps = {g["name"]: g for g in c_doc["proxy-groups"]}
        c_valid = {p["name"] for p in c_doc["proxies"]} | set(c_grps) | {"DIRECT", "REJECT"}
        for g in c_doc["proxy-groups"]:
            assert g["proxies"], f"Empty Clash group {g['name']}"
            for m in g["proxies"]:
                assert m in c_valid, f"Dangling member {m} in {g['name']}"

        assert G_DOWNLOAD in c_grps and c_grps[G_DOWNLOAD]["proxies"][0] == G_DOWNLOAD_AUTO
        dl_members = c_grps[G_DOWNLOAD_AUTO]["proxies"]
        assert dl_members == [
            "✅ 🇹🇼 TW 01 · 52Mbps · 265ms",
            "✅ 🇸🇬 SG 01 · 42Mbps · 331ms",
            "✅ 🇯🇵 JP 01 · 31Mbps · 443ms",
        ], f"Unexpected download_fast pool: {dl_members}"

        rules = c_doc["rules"]
        # Pure static download CDNs MUST hit ⚡ 高速下载 CDN
        must_hit_download = [
            "downloads.claude.ai",
            "releases.openai.com",
            "persistent.oaistatic.com",
            "storage.googleapis.com",
            "antigravity-cli-auto-updater-974169037036.us-central1.run.app",
            "antigravity-hub-auto-updater-974169037036.us-central1.run.app",
            "dl.google.com",
            "edgedl.me.gvt1.com",
            "redirector.gvt1.com",
            "downloads.cursor.com",
            "cursor.blob.core.windows.net",
            "release-assets.githubusercontent.com",
            "objects.githubusercontent.com",
            "pkg-containers.githubusercontent.com",
            "codeload.github.com",
            "ghcr.io",
            "cdn.playwright.dev",
            "registry.npmjs.org",
            "files.pythonhosted.org",
            "my-private-mirror.example",
        ]
        for dom in must_hit_download:
            got = match_clash_domain(rules, dom)
            assert got == G_DOWNLOAD, f"{dom} routed to {got!r} instead of {G_DOWNLOAD!r}"

        # Login / OAuth / Account / API inference domains MUST stay in 🤖 Google & AI (干净防送中)
        must_stay_ai = [
            "claude.ai",
            "sub.downloads.claude.ai",
            "api.anthropic.com",
            "console.anthropic.com",
            "chatgpt.com",
            "auth.openai.com",
            "api.openai.com",
            "cdn.oaistatic.com",
            "accounts.google.com",
            "myaccount.google.com",
            "www.google.com",
            "antigravity.google",
            "generativelanguage.googleapis.com",
            "play.googleapis.com",
            "fcm.googleapis.com",
            "cursor.com",
            "api2.cursor.sh",
            "gvt1.com",
        ]
        for dom in must_stay_ai:
            got = match_clash_domain(rules, dom)
            assert got == G_AI, f"SECURITY VIOLATION: {dom} leaked out of G_AI to {got!r}"

        # Dev portals (non-CDN) stay in G_MAIN
        for dom in ("github.com", "pypi.org"):
            assert match_clash_domain(rules, dom) == G_MAIN

        # 2. QUIC policy ordering check: reject vs proxy vs allow
        idx_quic_rej = next(i for i, r in enumerate(rules) if r.startswith("AND,((NETWORK,UDP),(DST-PORT,443),") and r.endswith(",REJECT"))
        idx_dl_claude = rules.index(f"DOMAIN,downloads.claude.ai,{G_DOWNLOAD}")
        idx_ai_claude = rules.index(f"DOMAIN-SUFFIX,claude.ai,{G_AI}")
        assert idx_quic_rej < idx_dl_claude < idx_ai_claude

        c_proxy_rules = yaml.safe_load(compile_clash_meta(store, {**pers, "google_quic_policy": "proxy"})[0])["rules"]
        idx_dl_p = c_proxy_rules.index(f"DOMAIN,downloads.claude.ai,{G_DOWNLOAD}")
        idx_quic_p = next(i for i, r in enumerate(c_proxy_rules) if r.startswith("AND,((NETWORK,UDP),(DST-PORT,443),") and r.endswith(f",{G_AI}"))
        assert idx_dl_p < idx_quic_p

        c_allow_rules = yaml.safe_load(compile_clash_meta(store, {**pers, "google_quic_policy": "allow"})[0])["rules"]
        assert not any("(NETWORK,UDP),(DST-PORT,443)" in r for r in c_allow_rules)
        assert c_allow_rules.index(f"DOMAIN,downloads.claude.ai,{G_DOWNLOAD}") < c_allow_rules.index(f"DOMAIN-SUFFIX,claude.ai,{G_AI}")

        # 3. Shadowrocket inline & remote rulesets (SR-PR8-01 / ER-009 regex-decoupled!) + Surfboard + Sing-box parity
        sr_inline = compile_shadowrocket_conf(store, pers, base_url="https://hub.example.internal/sr", use_remote_rulesets=False)
        assert f"{G_DOWNLOAD} = select, {G_DOWNLOAD_AUTO}," in sr_inline
        sr_dl_auto = next(l for l in sr_inline.splitlines() if l.startswith(f"{G_DOWNLOAD_AUTO} = url-test,"))
        assert "policy-regex-filter=" in sr_dl_auto and "Mbps" not in sr_dl_auto and "ms" not in sr_dl_auto
        sr_dl_rx = sr_dl_auto.split("policy-regex-filter=", 1)[1].strip()
        sr_yaml_names = [p["name"] for p in yaml.safe_load(compile_shadowrocket_yaml(store, pers, relay_mode="group")[0])["proxies"]]
        sr_dl_hits = [n for n in sr_yaml_names if re.search(sr_dl_rx, n)]
        assert any("TW 01" in n for n in sr_dl_hits) and any("SG 01" in n for n in sr_dl_hits) and any("JP 01" in n for n in sr_dl_hits)
        assert not any(tok in n for n in sr_dl_hits for tok in ("HK", "UR-", "· Self", "· Res", "🔴送中", "⚠️"))
        # ASCII & no-badge modes also obey ER-009 (policy-regex-filter, zero Mbps/ms literals, excludes HK/UR/Self/⚠️)
        for extra_prof in ({**pers, "badge_style": "ascii"}, {**pers, "show_status_badge": False}):
            sr_alt = compile_shadowrocket_conf(store, extra_prof, base_url="https://hub.example.internal/sr")
            sr_alt_ln = next(l for l in sr_alt.splitlines() if l.startswith(f"{G_DOWNLOAD_AUTO} = url-test,"))
            assert "policy-regex-filter=" in sr_alt_ln and "Mbps" not in sr_alt_ln and "ms" not in sr_alt_ln
            alt_rx = sr_alt_ln.split("policy-regex-filter=", 1)[1].strip()
            alt_names = [p["name"] for p in yaml.safe_load(compile_shadowrocket_yaml(store, extra_prof, relay_mode="group")[0])["proxies"]]
            alt_hits = [n for n in alt_names if re.search(alt_rx, n)]
            assert alt_hits and not any(tok in n for n in alt_hits for tok in ("HK", "UR-", "· Self", "· Res", "⚠️"))
        assert sr_inline.index(f"DOMAIN,downloads.claude.ai,{G_DOWNLOAD}") < sr_inline.index("DOMAIN-SUFFIX,claude.ai,🤖 AI-GOOGLE")

        sr_remote = compile_shadowrocket_conf(store, pers, base_url="https://hub.example.internal/sr", use_remote_rulesets=True)
        sr_rem_lines = sr_remote.splitlines()
        idx_sr_dl_rs = next(i for i, l in enumerate(sr_rem_lines) if f"/rules/download-cdn.list,{G_DOWNLOAD}" in l)
        idx_sr_ai_rs = next(i for i, l in enumerate(sr_rem_lines) if "/rules/ai-google.list,🤖 AI-GOOGLE" in l)
        assert idx_sr_dl_rs < idx_sr_ai_rs

        # Surfboard skips AnyTLS (TW 01 / SG 01), so download_fast still cleanly keeps Trojan JP 01 (non-empty, http:// probe!)
        sf_txt, _ = compile_surfboard_conf(store, pers, base_url="https://hub.example.internal/sr")
        assert f"{G_DOWNLOAD} = select, {G_DOWNLOAD_AUTO}," in sf_txt
        sf_dl_auto = next(l for l in sf_txt.splitlines() if l.startswith(f"{G_DOWNLOAD_AUTO} = url-test,"))
        assert "🇯🇵 JP 01" in sf_dl_auto and "url=http://www.gstatic.com/generate_204" in sf_dl_auto and "url=https://" not in sf_txt
        assert sf_txt.index(f"DOMAIN,downloads.claude.ai,{G_DOWNLOAD}") < sf_txt.index(f"DOMAIN-SUFFIX,claude.ai,{G_AI}")

        # Sing-box v12 & v14
        for v14 in (False, True):
            sb_doc = json.loads(compile_singbox_json(store, pers, base_url="https://hub.example.internal/sr", sb_v14=v14)[0])
            sb_obs = {o["tag"]: o for o in sb_doc["outbounds"]}
            assert G_DOWNLOAD in sb_obs and sb_obs[G_DOWNLOAD]["default"] == G_DOWNLOAD_AUTO
            assert sb_obs[G_DOWNLOAD_AUTO]["outbounds"] == dl_members
            r_rules = sb_doc["route"]["rules"]
            idx_sb_dl = next(i for i, r in enumerate(r_rules) if r.get("outbound") == G_DOWNLOAD and "downloads.claude.ai" in r.get("domain", []))
            idx_sb_ai = next(i for i, r in enumerate(r_rules) if r.get("outbound") == G_AI and "claude.ai" in r.get("domain_suffix", []))
            assert idx_sb_dl < idx_sb_ai

        # 4. Friends isolation + live HTTP /rules/download-cdn.{list,yaml} endpoints
        f_txt, _ = compile_clash_meta(store, frnd)
        assert f"DOMAIN,downloads.claude.ai,{G_DOWNLOAD}" in f_txt
        assert "my-private-mirror.example" not in f_txt

        httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(app))
        port = httpd.server_address[1]
        th = threading.Thread(target=httpd.serve_forever, daemon=True)
        th.start()
        base = f"http://127.0.0.1:{port}"
        try:
            r_p_list = requests.get(f"{base}/sub/tok-dl-p/rules/download-cdn.list", timeout=5)
            assert r_p_list.status_code == 200 and "DOMAIN,downloads.claude.ai" in r_p_list.text and "DOMAIN,my-private-mirror.example" in r_p_list.text
            r_p_yaml = requests.get(f"{base}/sub/tok-dl-p/rules/download-cdn.yaml", timeout=5)
            assert r_p_yaml.status_code == 200 and "DOMAIN,storage.googleapis.com" in yaml.safe_load(r_p_yaml.text)["payload"]
            r_f_list = requests.get(f"{base}/sub/tok-dl-f/rules/download-cdn.list", timeout=5)
            assert r_f_list.status_code == 200 and "DOMAIN,downloads.claude.ai" in r_f_list.text and "my-private-mirror.example" not in r_f_list.text
        finally:
            httpd.shutdown()
            httpd.server_close()




def test_v235_er009_shadowrocket_zero_literals_and_relay_region_order():
    """v2.3.5 (ER-009): Permanent gate ensuring Shadowrocket [Proxy Group] has ZERO literal Mbps/ms
    across ALL badge/ruleset/naming combinations, all 4 dynamic auto groups match non-empty clean nodes,
    and unified Clash/Sing-box/Auditor front-relay orders HK -> US -> TW -> SG -> JP."""
    from app.compilers import G_DOWNLOAD_AUTO, G_RELAY_AUTO
    from app.web_ui import render_web_ui

    with tempfile.TemporaryDirectory() as td:
        store = ConfigStore(td)
        cfg = store.get_config()
        cfg["site"]["public_base_url"] = "https://hub.example.internal/sr"
        cfg["upstreams"] = [{"id": "u1", "name": "U1", "url": "https://example.invalid/u1", "enabled": True}]
        cfg["custom_proxies"] = [
            {
                "id": "sh-fr",
                "name": "🇫🇷 MyCloud-Emerald-FR",
                "enabled": True,
                "group": "self_hosted",
                "use_relay": True,
                "proxy": {"name": "🇫🇷 MyCloud-Emerald-FR", "type": "trojan", "server": "198.51.100.90", "port": 443, "password": "pw", "sni": "fr.example"},
            },
            {
                "id": "ur-kr",
                "name": "🇰🇷 UR-KR-SKB-Seoul",
                "enabled": True,
                "group": "ur_residential",
                "use_relay": True,
                "proxy": {"name": "🇰🇷 UR-KR-SKB-Seoul", "type": "http", "server": "kr.res.example", "port": 7161, "tls": True, "sni": "kr.res.example"},
            },
        ]
        cfg["profiles"] = [
            {
                "id": "personal",
                "name": "Personal",
                "token": "tok-er009-p",
                "include_upstreams": ["u1"],
                "include_custom_groups": ["ur_residential", "self_hosted"],
                "include_personal_rules": True,
            }
        ]
        store.save_config(cfg)

        fleet = [
            {"name": "[AnyTLS]🇭🇰 HK 01ᴮ", "type": "anytls", "server": "hk1.example", "port": 443, "password": "p", "sni": "hk1.example"},
            {"name": "[AnyTLS]🇺🇸 US 01ᴬ", "type": "anytls", "server": "us1.example", "port": 443, "password": "p", "sni": "us1.example"},
            {"name": "[AnyTLS]🇨🇳 TW 01ᴬ", "type": "anytls", "server": "tw1.example", "port": 443, "password": "p", "sni": "tw1.example"},
            {"name": "[AnyTLS]🇸🇬 SG 01ᴮ", "type": "anytls", "server": "sg1.example", "port": 443, "password": "p", "sni": "sg1.example"},
            {"name": "[AnyTLS]🇯🇵 JP 01ᴬ", "type": "anytls", "server": "jp1.example", "port": 443, "password": "p", "sni": "jp1.example"},
            {"name": "🇯🇵日本高速04|BGP|CUCM", "type": "trojan", "server": "jp2.example", "port": 443, "password": "p", "sni": "jp2.example"},
            {"name": "[AnyTLS]🇹🇷 TR 01ᴮ", "type": "anytls", "server": "tr1.example", "port": 443, "password": "p", "sni": "tr1.example"},
            {"name": "[AnyTLS]🇦🇷 AR 01ᴬ", "type": "anytls", "server": "ar1.example", "port": 443, "password": "p", "sni": "ar1.example"},
            {"name": "🇨🇳台湾高速02|BGP|流媒体", "type": "trojan", "server": "tw2.example", "port": 443, "password": "p", "sni": "tw2.example"},
        ]
        store.write_upstream_cache("u1", {"proxies": fleet, "userinfo": {}, "updated_at": int(time.time())})
        store.write_node_audit({
            "version_id": "v-235-1",
            "updated_at": int(time.time()),
            "nodes": {
                "🇫🇷 MyCloud-Emerald-FR": _compute_scores({"name": "🇫🇷 MyCloud-Emerald-FR", "status": "clean", "region": "FR", "is_custom": True, "custom_group": "self_hosted", "latency_ms": 1200, "speed_mbps": 14.0}),
                "🇰🇷 UR-KR-SKB-Seoul": _compute_scores({"name": "🇰🇷 UR-KR-SKB-Seoul", "status": "clean", "region": "KR", "is_custom": True, "custom_group": "ur_residential", "latency_ms": 2500, "speed_mbps": 5.3}),
                "[AnyTLS]🇭🇰 HK 01ᴮ": _compute_scores({"name": "[AnyTLS]🇭🇰 HK 01ᴮ", "status": "poisoned", "region": "HK", "latency_ms": 277, "speed_mbps": 40.1}),
                "[AnyTLS]🇺🇸 US 01ᴬ": _compute_scores({"name": "[AnyTLS]🇺🇸 US 01ᴬ", "status": "clean", "region": "US", "latency_ms": 631, "speed_mbps": 14.2}),
                "[AnyTLS]🇨🇳 TW 01ᴬ": _compute_scores({"name": "[AnyTLS]🇨🇳 TW 01ᴬ", "status": "clean", "region": "TW", "latency_ms": 265, "speed_mbps": 51.8}),
                "[AnyTLS]🇸🇬 SG 01ᴮ": _compute_scores({"name": "[AnyTLS]🇸🇬 SG 01ᴮ", "status": "clean", "region": "SG", "latency_ms": 331, "speed_mbps": 42.1}),
                "[AnyTLS]🇯🇵 JP 01ᴬ": _compute_scores({"name": "[AnyTLS]🇯🇵 JP 01ᴬ", "status": "poisoned", "region": "JP", "latency_ms": 290, "speed_mbps": 21.0}),
                "🇯🇵日本高速04|BGP|CUCM": _compute_scores({"name": "🇯🇵日本高速04|BGP|CUCM", "status": "clean", "region": "JP", "latency_ms": 443, "speed_mbps": 31.2}),
                "[AnyTLS]🇹🇷 TR 01ᴮ": _compute_scores({"name": "[AnyTLS]🇹🇷 TR 01ᴮ", "status": "clean", "region": "TR", "latency_ms": 875, "speed_mbps": 14.0}),
                "[AnyTLS]🇦🇷 AR 01ᴬ": _compute_scores({"name": "[AnyTLS]🇦🇷 AR 01ᴬ", "status": "clean", "region": "AR", "latency_ms": 947, "speed_mbps": 14.1}),
                "🇨🇳台湾高速02|BGP|流媒体": _compute_scores({"name": "🇨🇳台湾高速02|BGP|流媒体", "status": "abnormal", "region": "TW", "latency_ms": 0, "speed_mbps": 0.0}),
            },
        })

        base_prof = cfg["profiles"][0]
        literal_metric_re = re.compile(r"\d+(?:\.\d+)?Mbps|\d+ms")
        must_regex_groups = (G_RELAY_AUTO, "🇺🇸 美国-INFI", "⚡ 日常高速 · 自动", G_DOWNLOAD_AUTO)

        # 1. Exhaustive ER-009 matrix: (emoji / ascii / nobadge) x (rulesets=0 / rulesets=1)
        variants = [
            ("emoji", {**base_prof, "badge_style": "emoji", "show_status_badge": True}),
            ("ascii", {**base_prof, "badge_style": "ascii", "show_status_badge": True}),
            ("nobadge", {**base_prof, "show_status_badge": False}),
        ]
        for label, prof in variants:
            sr_names = [p["name"] for p in yaml.safe_load(compile_shadowrocket_yaml(store, prof, relay_mode="group")[0])["proxies"]]
            for use_rs in (False, True):
                conf = compile_shadowrocket_conf(store, prof, base_url="https://hub.example.internal/sr", use_remote_rulesets=use_rs)
                # Extract exact [Proxy Group] section
                pg_block = conf.split("[Proxy Group]", 1)[1].split("[Rule]", 1)[0]
                assert not literal_metric_re.search(pg_block), f"ER-009 VIOLATION ({label}, rs={use_rs}): literal Mbps/ms found in [Proxy Group]:\n{pg_block}"

                for gname in must_regex_groups:
                    ln = next(l for l in pg_block.splitlines() if l.startswith(f"{gname} ="))
                    assert "policy-regex-filter=" in ln, f"{gname} missing policy-regex-filter in {label}"
                    rx = ln.split("policy-regex-filter=", 1)[1].strip()
                    hits = [n for n in sr_names if re.search(rx, n)]
                    assert hits, f"{gname} regex matched 0 nodes in {label}: {rx}"
                    # Zero self-loop / zero abnormal leakage in all 4 dynamic pools
                    assert not any(tok in n for n in hits for tok in ("UR-", "· Self", "· Res", "⚠️")), f"{gname} leaked excluded node in {label}: {hits}"
                    if gname == G_RELAY_AUTO:
                        assert not any(tok in n for n in hits for tok in ("JP", "日本", "TR", "AR")), f"Relay leaked JP/TR/AR in {label}: {hits}"
                        assert any("US" in n for n in hits) and any("TW" in n for n in hits) and any("SG" in n for n in hits)

        # 2. Unified front-relay region priority: HK -> US -> TW -> SG -> JP (US strictly before JP!)
        clash_doc = yaml.safe_load(compile_clash_meta(store, base_prof)[0])
        c_relay = next(g["proxies"] for g in clash_doc["proxy-groups"] if g["name"] == G_RELAY_AUTO)
        idx_hk = next(i for i, m in enumerate(c_relay) if "HK" in m)
        idx_us = next(i for i, m in enumerate(c_relay) if "US" in m)
        idx_tw = next(i for i, m in enumerate(c_relay) if "TW" in m)
        idx_sg = next(i for i, m in enumerate(c_relay) if "SG" in m)
        idx_jp = next(i for i, m in enumerate(c_relay) if "JP" in m)
        assert idx_hk < idx_us < idx_tw < idx_sg < idx_jp, f"Expected HK < US < TW < SG < JP in Clash relay, got {c_relay}"

        sb_doc = json.loads(compile_singbox_json(store, base_prof, base_url="https://hub.example.internal/sr", sb_v14=True)[0])
        sb_relay = next(o["outbounds"] for o in sb_doc["outbounds"] if o["tag"] == G_RELAY_AUTO)
        assert next(i for i, m in enumerate(sb_relay) if "HK" in m) == 0
        assert next(i for i, m in enumerate(sb_relay) if "US" in m) < next(i for i, m in enumerate(sb_relay) if "JP" in m)

        # 3. Web UI notes FlClash / CMFA as Android primary & Karing dialer-proxy caveat
        ui_html = render_web_ui("")
        assert "FlClash" in ui_html and "CMFA" in ui_html and "dialer-proxy" in ui_html


if __name__ == "__main__":
    run_tests()
    test_dynamic_country_auto_grouping_and_removal()
    test_audit_versioning_rollback_permissions_and_outage_guard()
    test_http_server_karing_ua_auth_versions_and_log_redaction()
    test_karing_badge_unicode_length_and_upstream_callback()
    test_round2_fixes_and_antigfw_hardening()
    test_google_policy_ruleset_matrix_and_isolation()
    test_pr3_bypass_oom_guard_compact_naming_anytls_relay_and_serial_audit()
    test_er008_node_naming_format_and_flag_hijack_guard()
    test_v234_high_speed_download_cdn_isolation_and_5client_parity()
    test_v235_er009_shadowrocket_zero_literals_and_relay_region_order()
    print("ALL V2.3.5 EXTENDED TESTS PASSED!")
