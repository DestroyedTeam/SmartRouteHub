"""Parse proxy URIs or Clash YAML snippets into canonical Mihomo proxy dicts, and export URIs."""

import base64
import json
import re
from urllib.parse import parse_qs, unquote, urlparse, quote
import yaml


def _b64decode_padded(s: str) -> str:
    s = s.strip().replace("-", "+").replace("_", "/")
    pad = (-len(s)) % 4
    return base64.b64decode(s + ("=" * pad)).decode("utf-8", errors="replace")


def _b64encode_std(s: str) -> str:
    return base64.b64encode(s.encode("utf-8")).decode("ascii")


def parse_input_proxies(text: str) -> list[dict]:
    """Accept Clash YAML (full config, proxies list, or single proxy dict), URI lines, or base64 URI list."""
    raw = (text or "").strip()
    if not raw:
        return []

    # 1. Try YAML first if it looks like YAML (has keys or starts with '-' / 'proxies:')
    if any(k in raw for k in ("server:", "proxies:", "type:")):
        try:
            doc = yaml.safe_load(raw)
            if isinstance(doc, dict):
                if isinstance(doc.get("proxies"), list):
                    return [p for p in doc["proxies"] if isinstance(p, dict) and p.get("server")]
                if doc.get("server") and doc.get("type"):
                    return [doc]
            elif isinstance(doc, list):
                valid = [p for p in doc if isinstance(p, dict) and p.get("server") and p.get("type")]
                if valid:
                    return valid
        except Exception:
            pass

    # 2. Try raw URI lines; if none recognized, try base64 decoding the whole blob
    lines = [ln.strip() for ln in raw.splitlines() if ln.strip() and not ln.strip().startswith("#")]
    schemes = ("http://", "https://", "socks5://", "socks://", "vless://", "vmess://", "trojan://", "ss://", "hysteria2://", "hy2://", "anytls://", "tuic://")
    if not any(ln.lower().startswith(schemes) for ln in lines):
        try:
            decoded = _b64decode_padded("".join(lines))
            cand = [ln.strip() for ln in decoded.splitlines() if ln.strip()]
            if any(ln.lower().startswith(schemes) for ln in cand):
                lines = cand
        except Exception:
            pass

    out = []
    for ln in lines:
        p = parse_single_uri(ln)
        if p:
            out.append(p)
    return out


def parse_single_uri(uri: str) -> dict | None:
    uri = uri.strip()
    if not uri or "://" not in uri:
        return None
    scheme = uri.split("://", 1)[0].lower()

    if scheme in ("http", "https"):
        return _parse_http_uri(uri, is_tls=(scheme == "https"))
    if scheme in ("socks5", "socks"):
        return _parse_socks_uri(uri)
    if scheme == "vless":
        return _parse_vless_uri(uri)
    if scheme == "vmess":
        return _parse_vmess_uri(uri)
    if scheme == "trojan":
        return _parse_trojan_uri(uri)
    if scheme == "ss":
        return _parse_ss_uri(uri)
    if scheme in ("hysteria2", "hy2"):
        return _parse_hy2_uri(uri)
    if scheme == "anytls":
        return _parse_anytls_uri(uri)
    return None


def _parse_http_uri(uri: str, is_tls: bool) -> dict | None:
    # Support both standard https://user:pass@host:port#name and Shadowrocket https://base64(user:pass@host:port)#name
    parsed = urlparse(uri)
    name = unquote(parsed.fragment).strip() if parsed.fragment else ""
    qs = parse_qs(parsed.query)
    host = parsed.hostname
    port = parsed.port
    username = unquote(parsed.username) if parsed.username else None
    password = unquote(parsed.password) if parsed.password else None

    if not port and parsed.netloc and ":" not in parsed.netloc and "@" not in parsed.netloc:
        # Possibly base64 encoded Shadowrocket format
        try:
            dec = _b64decode_padded(parsed.netloc)
            p2 = urlparse(f"{'https' if is_tls else 'http'}://{dec}")
            host, port = p2.hostname, p2.port
            username = unquote(p2.username) if p2.username else None
            password = unquote(p2.password) if p2.password else None
        except Exception:
            pass

    if not host:
        return None
    port = port or (443 if is_tls else 80)
    proxy: dict = {
        "name": name or f"HTTP-{host}:{port}",
        "type": "http",
        "server": host,
        "port": int(port),
    }
    if username:
        proxy["username"] = username
    if password:
        proxy["password"] = password
    if is_tls or qs.get("tls", ["0"])[0] in ("1", "true"):
        proxy["tls"] = True
        proxy["sni"] = qs.get("sni", qs.get("peer", [host]))[0]
        proxy["skip-cert-verify"] = qs.get("allowInsecure", qs.get("insecure", ["0"]))[0] in ("1", "true")
    return proxy


def _parse_socks_uri(uri: str) -> dict | None:
    parsed = urlparse(uri)
    name = unquote(parsed.fragment).strip() if parsed.fragment else ""
    host = parsed.hostname
    port = parsed.port
    username = unquote(parsed.username) if parsed.username else None
    password = unquote(parsed.password) if parsed.password else None
    if not port and parsed.netloc and ":" not in parsed.netloc:
        try:
            dec = _b64decode_padded(parsed.netloc)
            p2 = urlparse(f"socks5://{dec}")
            host, port = p2.hostname, p2.port
            username = unquote(p2.username) if p2.username else None
            password = unquote(p2.password) if p2.password else None
        except Exception:
            pass
    if not host or not port:
        return None
    proxy: dict = {
        "name": name or f"SOCKS5-{host}:{port}",
        "type": "socks5",
        "server": host,
        "port": int(port),
        "udp": False,
    }
    if username:
        proxy["username"] = username
    if password:
        proxy["password"] = password
    return proxy


def _parse_vless_uri(uri: str) -> dict | None:
    p = urlparse(uri)
    if not p.hostname or not p.port or not p.username:
        return None
    qs = parse_qs(p.query)
    q = lambda k, d="": qs.get(k, [d])[0]
    name = unquote(p.fragment).strip() or f"VLESS-{p.hostname}"
    sec = q("security", "none").lower()
    net = q("type", "tcp").lower()
    proxy: dict = {
        "name": name,
        "type": "vless",
        "server": p.hostname,
        "port": int(p.port),
        "uuid": unquote(p.username),
        "udp": True,
        "tls": sec in ("tls", "reality"),
    }
    if q("flow"):
        proxy["flow"] = q("flow")
    if q("sni"):
        proxy["servername"] = q("sni")
    if q("fp"):
        proxy["client-fingerprint"] = q("fp")
    if q("allowInsecure") in ("1", "true") or q("insecure") in ("1", "true"):
        proxy["skip-cert-verify"] = True
    if sec == "reality":
        ro = {}
        if q("pbk"):
            ro["public-key"] = q("pbk")
        if q("sid"):
            ro["short-id"] = q("sid")
        if ro:
            proxy["reality-opts"] = ro
    if net == "ws":
        proxy["network"] = "ws"
        wo: dict = {"path": q("path", "/")}
        if q("host"):
            wo["headers"] = {"Host": q("host")}
        proxy["ws-opts"] = wo
    elif net == "grpc":
        proxy["network"] = "grpc"
        proxy["grpc-opts"] = {"grpc-service-name": q("serviceName", "")}
    return proxy


def _parse_vmess_uri(uri: str) -> dict | None:
    body = uri[len("vmess://"):].strip()
    try:
        j = json.loads(_b64decode_padded(body))
    except Exception:
        return None
    if not j.get("add") or not j.get("port") or not j.get("id"):
        return None
    proxy: dict = {
        "name": j.get("ps") or f"VMess-{j['add']}",
        "type": "vmess",
        "server": j["add"],
        "port": int(j["port"]),
        "uuid": j["id"],
        "alterId": int(j.get("aid", 0)),
        "cipher": j.get("scy", "auto"),
        "udp": True,
        "tls": str(j.get("tls", "")).lower() == "tls",
    }
    if j.get("sni"):
        proxy["servername"] = j["sni"]
    if j.get("net") == "ws":
        proxy["network"] = "ws"
        wo: dict = {"path": j.get("path") or "/"}
        if j.get("host"):
            wo["headers"] = {"Host": j["host"]}
        proxy["ws-opts"] = wo
    return proxy


def _parse_trojan_uri(uri: str) -> dict | None:
    p = urlparse(uri)
    if not p.hostname or not p.port or not p.username:
        return None
    qs = parse_qs(p.query)
    q = lambda k, d="": qs.get(k, [d])[0]
    proxy: dict = {
        "name": unquote(p.fragment).strip() or f"Trojan-{p.hostname}",
        "type": "trojan",
        "server": p.hostname,
        "port": int(p.port),
        "password": unquote(p.username),
        "udp": True,
    }
    if q("sni") or q("peer"):
        proxy["sni"] = q("sni") or q("peer")
    if q("allowInsecure") in ("1", "true") or q("insecure") in ("1", "true"):
        proxy["skip-cert-verify"] = True
    return proxy


def _parse_ss_uri(uri: str) -> dict | None:
    body = uri[len("ss://"):]
    name = ""
    if "#" in body:
        body, frag = body.split("#", 1)
        name = unquote(frag).strip()
    if "?" in body:
        body, _ = body.split("?", 1)
    if "@" in body:
        userinfo, hostport = body.rsplit("@", 1)
        if ":" not in userinfo:
            userinfo = _b64decode_padded(userinfo)
        cipher, password = userinfo.split(":", 1)
        host, port = hostport.rsplit(":", 1)
    else:
        dec = _b64decode_padded(body)
        userinfo, hostport = dec.rsplit("@", 1)
        cipher, password = userinfo.split(":", 1)
        host, port = hostport.rsplit(":", 1)
    host = host.strip("[]")
    return {
        "name": name or f"SS-{host}:{port}",
        "type": "ss",
        "server": host,
        "port": int(port),
        "cipher": unquote(cipher),
        "password": unquote(password),
        "udp": True,
    }


def _parse_hy2_uri(uri: str) -> dict | None:
    norm = "hysteria2://" + uri.split("://", 1)[1]
    p = urlparse(norm)
    if not p.hostname or not p.port or not p.username:
        return None
    qs = parse_qs(p.query)
    q = lambda k, d="": qs.get(k, [d])[0]
    proxy: dict = {
        "name": unquote(p.fragment).strip() or f"HY2-{p.hostname}",
        "type": "hysteria2",
        "server": p.hostname,
        "port": int(p.port),
        "password": unquote(p.username),
        "udp": True,
    }
    if q("sni"):
        proxy["sni"] = q("sni")
    if q("insecure") in ("1", "true") or q("allowInsecure") in ("1", "true"):
        proxy["skip-cert-verify"] = True
    if q("mport"):
        proxy["ports"] = q("mport")
    if q("pinSHA256"):
        proxy["fingerprint"] = q("pinSHA256")
    return proxy


def _parse_anytls_uri(uri: str) -> dict | None:
    p = urlparse(uri)
    if not p.hostname or not p.port or not p.username:
        return None
    qs = parse_qs(p.query)
    q = lambda k, d="": qs.get(k, [d])[0]
    proxy: dict = {
        "name": unquote(p.fragment).strip() or f"AnyTLS-{p.hostname}",
        "type": "anytls",
        "server": p.hostname,
        "port": int(p.port),
        "password": unquote(p.username),
        "udp": True,
    }
    if q("sni"):
        proxy["sni"] = q("sni")
    if q("insecure") in ("1", "true") or q("allowInsecure") in ("1", "true"):
        proxy["skip-cert-verify"] = True
    if q("fp"):
        proxy["client-fingerprint"] = q("fp")
    if q("alpn"):
        proxy["alpn"] = [x.strip() for x in q("alpn").split(",") if x.strip()]
    return proxy


def proxy_to_uri(p: dict) -> str | None:
    """Export a Mihomo proxy dict to a standard share URI (for legacy URI subscriptions)."""
    t = (p.get("type") or "").lower()
    name = quote(str(p.get("name", "node")), safe="")
    server = str(p.get("server", ""))
    port = int(p.get("port", 443))
    if not server:
        return None
    host = f"[{server}]" if ":" in server and not server.startswith("[") else server

    if t == "anytls":
        pw = quote(str(p.get("password", "")), safe="")
        params = []
        if p.get("sni"):
            params.append(f"sni={quote(str(p['sni']), safe='')}")
        if p.get("skip-cert-verify"):
            params.append("insecure=1")
        if p.get("client-fingerprint"):
            params.append(f"fp={quote(str(p['client-fingerprint']), safe='')}")
        if p.get("alpn"):
            alpn = ",".join(p["alpn"]) if isinstance(p["alpn"], list) else str(p["alpn"])
            params.append(f"alpn={quote(alpn, safe='')}")
        qs = ("?" + "&".join(params)) if params else ""
        return f"anytls://{pw}@{host}:{port}/{qs}#{name}"

    if t == "vless":
        uid = quote(str(p.get("uuid", "")), safe="")
        params = ["encryption=none"]
        net = p.get("network") or "tcp"
        params.append(f"type={net}")
        ro = p.get("reality-opts")
        if ro:
            params.append("security=reality")
            if ro.get("public-key"):
                params.append(f"pbk={quote(str(ro['public-key']), safe='')}")
            if ro.get("short-id"):
                params.append(f"sid={quote(str(ro['short-id']), safe='')}")
        elif p.get("tls"):
            params.append("security=tls")
        if p.get("servername") or p.get("sni"):
            params.append(f"sni={quote(str(p.get('servername') or p.get('sni')), safe='')}")
        if p.get("flow"):
            params.append(f"flow={quote(str(p['flow']), safe='')}")
        if p.get("client-fingerprint"):
            params.append(f"fp={quote(str(p['client-fingerprint']), safe='')}")
        if p.get("skip-cert-verify"):
            params.append("allowInsecure=1")
        if net == "ws":
            wo = p.get("ws-opts") or {}
            if wo.get("path"):
                params.append(f"path={quote(str(wo['path']), safe='')}")
            ws_host = (wo.get("headers") or {}).get("Host")
            if ws_host:
                params.append(f"host={quote(str(ws_host), safe='')}")
        return f"vless://{uid}@{host}:{port}?{'&'.join(params)}#{name}"

    if t == "hysteria2":
        pw = quote(str(p.get("password", "")), safe="")
        params = []
        if p.get("sni"):
            params.append(f"sni={quote(str(p['sni']), safe='')}")
        if p.get("skip-cert-verify"):
            params.append("insecure=1")
        if p.get("ports") or p.get("mport"):
            params.append(f"mport={quote(str(p.get('ports') or p.get('mport')), safe='')}")
        if p.get("fingerprint"):
            params.append(f"pinSHA256={quote(str(p['fingerprint']), safe='')}")
        qs = ("?" + "&".join(params)) if params else ""
        return f"hysteria2://{pw}@{host}:{port}/{qs}#{name}"

    if t == "http":
        scheme = "https" if p.get("tls") else "http"
        auth = ""
        if p.get("username") or p.get("password"):
            auth = f"{quote(str(p.get('username', '')), safe='')}:{quote(str(p.get('password', '')), safe='')}@"
        params = []
        if p.get("tls") and p.get("sni"):
            params.append(f"sni={quote(str(p['sni']), safe='')}")
        if p.get("skip-cert-verify"):
            params.append("insecure=1")
        qs = ("?" + "&".join(params)) if params else ""
        return f"{scheme}://{auth}{host}:{port}{qs}#{name}"

    if t == "socks5":
        auth = ""
        if p.get("username") or p.get("password"):
            auth = f"{quote(str(p.get('username', '')), safe='')}:{quote(str(p.get('password', '')), safe='')}@"
        return f"socks5://{auth}{host}:{port}#{name}"

    if t == "trojan":
        pw = quote(str(p.get("password", "")), safe="")
        params = []
        if p.get("sni"):
            params.append(f"sni={quote(str(p['sni']), safe='')}")
        if p.get("skip-cert-verify"):
            params.append("allowInsecure=1")
        qs = ("?" + "&".join(params)) if params else ""
        return f"trojan://{pw}@{host}:{port}{qs}#{name}"

    if t == "ss":
        userinfo = _b64encode_std(f"{p.get('cipher', 'aes-128-gcm')}:{p.get('password', '')}")
        return f"ss://{userinfo}@{host}:{port}#{name}"

    return None
