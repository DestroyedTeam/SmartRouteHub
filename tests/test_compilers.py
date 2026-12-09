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

        # Shadowrocket dynamic ^✅ zero-maintenance regex check
        sr_dyn_conf = compile_shadowrocket_conf(store, p_pers, base_url="https://hub.example.internal/sr-test", use_remote_rulesets=True)
        assert "policy-regex-filter=^✅(?!.*UR-).*(US|美国)" in sr_dyn_conf
        sr_dyn_yaml = yaml.safe_load(compile_shadowrocket_yaml(store, p_pers, relay_mode="group")[0])
        matched_us = [p["name"] for p in sr_dyn_yaml["proxies"] if re.search(r"^✅(?!.*UR-).*(US|美国)", p["name"])]
        assert matched_us == ["✅ [AnyTLS]🇺🇸 US 02ᴬ · 86Mbps", "✅ [AnyTLS]🇺🇸 US 01ᴬ · 52Mbps"]

        print(
            f"ALL TESTS PASSED! Nodes={len(pnames)}, ClashGroups={len(c_doc['proxy-groups'])}, "
            f"ClashRules={len(rules)}, SingBoxOutbounds={len(sb_doc['outbounds'])}, ParsedURIs={len(parsed_back)}, "
            f"AuditDynamicUS={matched_us}"
        )


if __name__ == "__main__":
    run_tests()
