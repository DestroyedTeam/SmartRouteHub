"""Multi-client profile compilers (Clash Meta / Karing / Shadowrocket / Sing-box / Hiddify / URI)."""

import base64
import copy
import json
import re
import yaml

from .config_store import ConfigStore
from .countries import CORE_COUNTRY_CODES, COUNTRY_BY_CODE, DYNAMIC_COUNTRY_CODES, detect_country_code
from .rules import (
    ANTI_FRAUD_DIRECT_RULES,
    DEFAULT_PERSONAL_DIRECT_RULES,
    DEFAULT_PERSONAL_PROCESS_DIRECT_RULES,
    DEFAULT_PERSONAL_PROXY_RULES,
    DEFAULT_PERSONAL_REJECT_RULES,
    DEFAULT_GOOGLE_QUIC_POLICY,
    DNS_PROTECT_DOMAINS,
    DOMESTIC_DNS_DIRECT_IPS,
    FAKE_IP_FILTER,
    GOOGLE_QUIC_CLASH_MATCHERS,
    GOOGLE_QUIC_DOMAIN_KEYWORDS,
    GOOGLE_QUIC_DOMAIN_SUFFIXES,
    GLOBAL_PROXY_RULES,
    HIGH_SPEED_DOWNLOAD_RULES,
    LAN_AND_CN_DIRECT_RULES,
    sanitize_domain,
)
from .ruleset_sync import MAX_INLINE_CN_RULES, get_merged_ai_google_rules, get_merged_cn_rules
from .uri_parser import proxy_to_uri

INFO_NODE_RE = re.compile(
    r"剩[余餘]流量|套餐到期|到期[时時][间間]|INFI\.pw|若[无無]法|[请請][从從]官[网網]|最新[订訂][阅閱]|官[网網]|重置|续费|續費|地址|群组|频道",
    re.I,
)
DEDICATED_RE = re.compile(
    r"专线|專線|IEPL|IPLC|流媒体|流媒體|家宽|家寬|住宅|Residential|原生|解锁|解鎖",
    re.I,
)
REGULAR_SPEED_RE = re.compile(r"高速|普通|CTCU|CUCM|CMCU|0\.1x|0\.01x", re.I)

REGION_RES = {
    "HK": re.compile(r"🇭🇰|香港|Hong\s*Kong|(?:^|[^A-Za-z])HK(?:[^A-Za-z]|$)", re.I),
    "SG": re.compile(r"🇸🇬|新加坡|Singapore|(?:^|[^A-Za-z])SG(?:[^A-Za-z]|$)", re.I),
    "JP": re.compile(r"🇯🇵|日本|Japan|(?:^|[^A-Za-z])JP(?:[^A-Za-z]|$)", re.I),
    "US": re.compile(r"🇺🇸|美国|美國|United\s*States|洛杉矶|洛杉磯|(?:^|[^A-Za-z])US(?:[^A-Za-z]|$)", re.I),
    "TW": re.compile(r"🇹🇼|🇨🇳台湾|台[湾灣]|Taiwan|(?:^|[^A-Za-z])TW(?:[^A-Za-z]|$)", re.I),
    "UK": re.compile(r"🇬🇧|英国|英國|伦敦|倫敦|United\s*Kingdom|Britain|(?:^|[^A-Za-z])UK(?:[^A-Za-z]|$)", re.I),
    "KR": re.compile(r"🇰🇷|韩国|韓國|首尔|首爾|Korea|(?:^|[^A-Za-z])KR(?:[^A-Za-z]|$)", re.I),
    "TR": re.compile(r"🇹🇷|土耳其|Turkey|Türkiye|(?:^|[^A-Za-z])TR(?:[^A-Za-z]|$)", re.I),
    "AR": re.compile(r"🇦🇷|阿根廷|Argentina|(?:^|[^A-Za-z])AR(?:[^A-Za-z]|$)", re.I),
    "PK": re.compile(r"🇵🇰|巴基斯坦|Pakistan", re.I),
}

G_MAIN = "🚀 节点选择"
G_AI = "🤖 Google & AI (干净防送中)"
G_DOWNLOAD = "⚡ 高速下载 CDN"
G_DOWNLOAD_AUTO = "⚡ 下载高速 · 自动"
G_UR = "🏠 家宽专线 (UR)"
G_RELAY = "🔗 家宽前置中转"
G_RELAY_AUTO = "🔗 链式前置 · 自动"
G_RELAY_ANYTLS = G_RELAY_AUTO  # backward-compatible alias
# Single-country sticky pinning groups (strict fallback in Clash/Shadowrocket, high-tolerance non-interrupting urltest in Sing-box)
G_US_STICKY = "🇺🇸 美国 · 粘性固定"
G_JP_STICKY = "🇯🇵 日本 · 粘性固定"
G_SG_STICKY = "🇸🇬 新加坡 · 粘性固定"
# Regional dedicated / daily speed pools
G_SG_DED = "🛡️ 专线 · 新加坡"
G_JP_DED = "🛡️ 专线 · 日本"
G_US_INFI = "🇺🇸 InfiniPort 美国"
G_REG_AUTO = "⚡ 日常高速 · 自动"
G_HK = "🇭🇰 香港节点"
G_JP = "🇯🇵 日本节点"
G_SG = "🇸🇬 新加坡节点"
G_US = "🇺🇸 美国节点"
G_TW = "🇹🇼 台湾节点"
G_UK = "🇬🇧 英国节点"
G_KR = "🇰🇷 韩国节点"
G_OTHER = "🌍 其他地区"
G_PK = "🇵🇰 巴基斯坦住宅"
G_COLAB_TUN = "🚀 Colab 隧道加速"
G_COLAB_DUAL = "🚀 Colab 隧道 · 美多活"
G_ALL = "🌐 全部节点"

VALID_AI_GOOGLE_DEFAULTS = (
    "us_sticky",
    "jp_sticky",
    "sg_sticky",
    "ur_us",
    "ur_kr",
    "ur_uk",
    "ur_group",
    "follow_main",
)


def _uniq(seq: list[str]) -> list[str]:
    seen = set()
    out = []
    for x in seq:
        if x and x not in seen:
            seen.add(x)
            out.append(x)
    return out


def _sanitize_city_label(city: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9\u4e00-\u9fff-]+", "", str(city or "").strip())
    return cleaned[:16]


def _format_speed_token(sp: float) -> str:
    """Format measured bandwidth concisely while retaining precision on lower-speed links."""
    if sp >= 10.0:
        return f"{int(round(sp))}Mbps"
    if sp > 0.05:
        r1 = round(sp, 1)
        if abs(r1 - round(r1)) < 1e-6:
            return f"{int(round(r1))}Mbps"
        return f"{r1:.1f}Mbps"
    return ""


def _format_latency_token(audit_entry: dict | None) -> str:
    """Format measured latency in ms, omitting 0ms/unavailable values."""
    if not audit_entry:
        return ""
    lat = int(round(float(audit_entry.get("latency_ms") or 0)))
    return f"{lat}ms" if lat > 0 else ""


def _resolve_node_kind(raw_name: str, meta: dict | None = None) -> str:
    cgrp = str((meta or {}).get("custom_group") or "").strip().lower()
    if cgrp == "ur_residential" or "UR-" in (raw_name or ""):
        return "ur"
    if cgrp == "self_hosted":
        return "self_hosted"
    if cgrp == "pakistan":
        return "pakistan"
    if cgrp == "custom_residential":
        return "custom_res"
    return "airport"


def _resolve_node_country_code(raw_name: str, audit_entry: dict | None) -> str:
    aud_region = str((audit_entry or {}).get("region") or "").strip().upper()
    if aud_region in COUNTRY_BY_CODE:
        return aud_region
    return detect_country_code(raw_name, str((audit_entry or {}).get("google_country") or ""))


def _decorate_node_name(
    raw_name: str,
    audit_entry: dict | None,
    show_speed: bool,
    show_badge: bool = True,
    badge_style: str = "emoji",
    name_style: str = "compact",
    *,
    node_kind: str | None = None,
    seq: int | None = None,
    group_total: int = 1,
) -> str:
    """Format node display name per ER-008:
    - Leading purity badge (`✅` / `🔴送中` / `⚠️`, ASCII `[OK]` / `[RISK]` / `[WARN]`) with zero `CN` letters
      so iOS Shadowrocket never hijacks the left circular country flag to 🇨🇳.
    - Default `compact` style strips protocol (`[AnyTLS]`) and ISP/marketing noise (`BGP|CUCM`, `高速`, `专线`, `ᴬᴮ`),
      normalizes country to flag + English ISO abbreviation (`🇯🇵 JP 01`, `🇫🇷 FR · Self`, `🇺🇸 US · UR-01`),
      and keeps real measured bandwidth (`Mbps`) + latency (`ms`, omitting `0ms`).
    - `name_style="raw"` preserves raw upstream names with the same flag-safe badges and optional `· XXMbps`.
    """
    use_ascii = str(badge_style or "emoji").strip().lower() == "ascii"
    use_compact = str(name_style or "compact").strip().lower() != "raw"
    st = (audit_entry or {}).get("status", "")

    badge = ""
    if show_badge and st:
        if st == "clean":
            badge = "[OK]" if use_ascii else "✅"
        elif st == "poisoned":
            badge = "[RISK]" if use_ascii else "🔴送中"
        elif st == "abnormal":
            badge = "[WARN]" if use_ascii else "⚠️"

    sp_tok = ""
    lat_tok = ""
    if show_speed and audit_entry:
        sp = float(audit_entry.get("speed_mbps") or audit_entry.get("download_mbps") or 0.0)
        sp_tok = _format_speed_token(sp)
        lat_tok = _format_latency_token(audit_entry)

    if use_compact:
        code = _resolve_node_country_code(raw_name, audit_entry)
        cdef = COUNTRY_BY_CODE.get(code)
        country_lbl = f"{cdef.flag} {cdef.code}" if cdef else "🌐 OTHER"
        kind = node_kind or _resolve_node_kind(raw_name)

        if kind == "ur":
            base_lbl = f"{country_lbl} · UR-{seq:02d}" if seq else f"{country_lbl} · UR-Res"
        elif kind == "self_hosted":
            base_lbl = f"{country_lbl} · Self {seq:02d}" if (seq and group_total > 1) else f"{country_lbl} · Self"
        elif kind in ("pakistan", "custom_res"):
            base_lbl = f"{country_lbl} · Res {seq:02d}" if (seq and group_total > 1) else f"{country_lbl} · Res"
        else:
            if seq:
                base_lbl = f"{country_lbl} {seq:02d}"
            else:
                m_num = re.search(r"(?<!\d)(\d{1,2})(?!\d)", raw_name or "")
                base_lbl = f"{country_lbl} {int(m_num.group(1)):02d}" if m_num else country_lbl

        parts = [base_lbl]
        if sp_tok:
            parts.append(sp_tok)
        if lat_tok:
            parts.append(lat_tok)
        body = " · ".join(parts)
        return f"{badge} {body}" if badge else body

    if not audit_entry or (not show_badge and not show_speed):
        return raw_name
    sp_str = f" · {sp_tok}" if sp_tok else ""
    if not show_badge:
        return f"{raw_name}{sp_str}"
    if badge:
        return f"{badge} {raw_name}{sp_str}"
    return raw_name


def collect_profile_nodes(store: ConfigStore, profile: dict) -> tuple[list[dict], dict]:
    """Collect deduplicated usable proxies + aggregated userinfo, enriched & sorted by live ECS node audit."""
    cfg = store.get_config()
    audit_data = store.read_node_audit()
    audit_nodes = audit_data.get("nodes") or {}
    show_speed = bool(profile.get("show_speed_in_name", True))
    show_badge = bool(profile.get("show_status_badge", True))
    badge_style = str(profile.get("badge_style", "emoji") or "emoji").strip().lower()
    name_style = str(profile.get("node_name_style") or "compact").strip().lower()

    include_upstreams = set(profile.get("include_upstreams") or [])
    include_custom_groups = set(profile.get("include_custom_groups") or ["ur_residential", "custom_residential"])
    if profile.get("include_pakistan"):
        include_custom_groups.add("pakistan")

    candidates: list[dict] = []
    seen_raw: set[str] = set()
    total_upload = 0
    total_download = 0
    total_quota = 0
    min_expire = 0

    def add_node(p: dict, meta: dict) -> None:
        cp = copy.deepcopy(p)
        base_name = str(cp.get("name", "node")).strip()
        if not base_name or INFO_NODE_RE.search(base_name) or cp.get("type") == "direct":
            return
        raw_name = base_name
        idx = 2
        while raw_name in seen_raw:
            raw_name = f"{base_name} #{idx}"
            idx += 1
        seen_raw.add(raw_name)

        a_entry = audit_nodes.get(raw_name)
        full_meta = dict(meta)
        full_meta["raw_name"] = raw_name
        full_meta["proxy_type"] = str(cp.get("type") or "").strip().lower()
        full_meta["flow"] = str(cp.get("flow") or "").strip().lower()
        if a_entry:
            full_meta["audit"] = a_entry
        candidates.append({
            "cp": cp,
            "raw_name": raw_name,
            "meta": full_meta,
            "audit": a_entry,
            "country": _resolve_node_country_code(raw_name, a_entry),
            "kind": _resolve_node_kind(raw_name, full_meta),
        })

    # 1. Custom residential / 家宽 proxies first so they appear prominently
    for item in cfg.get("custom_proxies", []):
        if not item.get("enabled", True):
            continue
        grp = item.get("group", "ur_residential")
        if grp not in include_custom_groups:
            continue
        proxy_dict = copy.deepcopy(item.get("proxy") or {})
        if not proxy_dict.get("server"):
            continue
        proxy_dict["name"] = item.get("name") or proxy_dict.get("name") or item["id"]
        add_node(
            proxy_dict,
            {
                "source": "custom",
                "custom_group": grp,
                "use_relay": bool(item.get("use_relay", False)),
                "relay_filter": str(item.get("relay_filter") or "").strip().lower(),
            },
        )

    # 2. Upstream airport subscriptions
    for u in cfg.get("upstreams", []):
        if not u.get("enabled", True):
            continue
        if include_upstreams and u["id"] not in include_upstreams:
            continue
        cache = store.read_upstream_cache(u["id"])
        ui = cache.get("userinfo") or {}
        total_upload += int(ui.get("upload", 0) or 0)
        total_download += int(ui.get("download", 0) or 0)
        total_quota += int(ui.get("total", 0) or 0)
        exp = int(ui.get("expire", 0) or 0)
        if exp > 0:
            min_expire = exp if min_expire == 0 else min(min_expire, exp)

        prefix = u.get("tag_prefix", "")
        for p in cache.get("proxies", []):
            cp = copy.deepcopy(p)
            if prefix and not str(cp.get("name", "")).startswith(prefix):
                cp["name"] = f"{prefix}{cp.get('name', '')}"
            add_node(
                cp,
                {
                    "source": "upstream",
                    "upstream_id": u["id"],
                    "use_relay": False,
                },
            )

    # Pass 2: Assign deterministic quality-ranked per-(country, kind) sequence numbers (01 = best node per country)
    st_rank = {"clean": 0, "unknown": 1, "poisoned": 2, "abnormal": 3}
    pinned_primary = set((audit_data.get("pinned_primary") or {}).values())
    buckets: dict[tuple[str, str], list[int]] = {}
    for i, cand in enumerate(candidates):
        buckets.setdefault((cand["country"], cand["kind"]), []).append(i)

    seq_by_idx: dict[int, tuple[int, int]] = {}
    for _bkey, idxs in buckets.items():
        def _bucket_sort_key(i: int):
            c = candidates[i]
            a = c["audit"] or {}
            st = a.get("status", "unknown")
            is_pin = 0 if (c["raw_name"] in pinned_primary and st == "clean") else 1
            comp = float(a.get("composite_score") or 0.0)
            lat = int(a.get("latency_ms") or 9999)
            return (is_pin, st_rank.get(st, 1), -comp, lat, c["raw_name"])

        ordered = sorted(idxs, key=_bucket_sort_key)
        total_in_bucket = len(ordered)
        for pos, idx_val in enumerate(ordered, start=1):
            seq_by_idx[idx_val] = (pos, total_in_bucket)

    nodes: list[dict] = []
    seen_display: set[str] = set()
    for i, cand in enumerate(candidates):
        seq, group_total = seq_by_idx[i]
        disp = _decorate_node_name(
            cand["raw_name"],
            cand["audit"],
            show_speed,
            show_badge,
            badge_style,
            name_style=name_style,
            node_kind=cand["kind"],
            seq=seq,
            group_total=group_total,
        )
        final_name = disp
        d_idx = 2
        while final_name in seen_display:
            final_name = f"{disp} #{d_idx}"
            d_idx += 1
        seen_display.add(final_name)

        cp = cand["cp"]
        cp["name"] = final_name
        cp["_meta"] = cand["meta"]
        nodes.append(cp)

    userinfo = {}
    if total_quota > 0:
        userinfo = {
            "upload": total_upload,
            "download": total_download,
            "total": total_quota,
            "expire": min_expire,
        }
    return nodes, userinfo


def format_userinfo_header(ui: dict) -> str:
    if not ui or not ui.get("total"):
        return ""
    exp = int(ui.get("expire", 0) or 0)
    parts = [
        f"upload={int(ui.get('upload', 0))}",
        f"download={int(ui.get('download', 0))}",
        f"total={int(ui.get('total', 0))}",
        f"expire={exp}" if exp > 0 else "expire=",
    ]
    return "; ".join(parts)


def classify_nodes(nodes: list[dict], audit_data: dict | None = None) -> dict[str, list[str]]:
    """Classify & rank nodes by ECS audit (clean/purity/speed first, poisoned excluded from AI sticky, abnormal excluded from auto pools)."""
    ur_nodes = []
    self_hosted_nodes = []
    pk_nodes = []
    airport_nodes = []
    by_name: dict[str, dict] = {}
    has_audit = False

    for n in nodes:
        meta = n.get("_meta", {})
        name = n["name"]
        by_name[name] = meta
        if meta.get("audit"):
            has_audit = True
        if meta.get("source") == "custom":
            cgrp = meta.get("custom_group")
            if cgrp == "pakistan":
                pk_nodes.append(name)
            elif cgrp == "self_hosted":
                self_hosted_nodes.append(name)
            else:
                ur_nodes.append(name)
        else:
            airport_nodes.append(name)

    pinned_primary = (audit_data or {}).get("pinned_primary") or {}

    def raw_of(name: str) -> str:
        return str(by_name.get(name, {}).get("raw_name") or name)

    def matches_region(name: str, rkey: str) -> bool:
        pat = REGION_RES[rkey]
        return bool(pat.search(raw_of(name)) or pat.search(name))

    def node_status(name: str) -> str:
        a = by_name.get(name, {}).get("audit")
        return a.get("status", "unknown") if a else "unknown"

    def rank_nodes(names: list[str], pinned_key: str = "") -> list[str]:
        pinned_raw = pinned_primary.get(pinned_key, "") if pinned_key else ""
        st_order = {"clean": 0, "unknown": 1, "poisoned": 2, "abnormal": 3}

        def key_fn(nm: str):
            meta = by_name.get(nm, {})
            raw = meta.get("raw_name", nm)
            a = meta.get("audit") or {}
            st = a.get("status", "unknown")
            is_pin = 0 if (pinned_raw and raw == pinned_raw and st == "clean") else 1
            comp = float(a.get("composite_score") or 0.0)
            lat = int(a.get("latency_ms") or 9999)
            return (is_pin, st_order.get(st, 1), -comp, lat, nm)

        return sorted(_uniq(names), key=key_fn)

    def drop_abnormal(names: list[str]) -> list[str]:
        if not has_audit:
            return names
        alive = [n for n in names if node_status(n) != "abnormal"]
        return alive if alive else names

    def is_infini(name: str) -> bool:
        meta = by_name.get(name, {})
        if meta.get("proxy_type") == "anytls":
            return True
        raw = raw_of(name)
        return "[AnyTLS]" in raw or "AnyTLS" in raw or "[AnyTLS]" in name or "AnyTLS" in name

    # Static verified Google-clean fallback (used before first ECS audit finishes)
    static_us_clean = [n for n in airport_nodes if matches_region(n, "US") and is_infini(n)]
    static_jp_clean = [
        n for n in airport_nodes
        if matches_region(n, "JP") and ("BGP|CUCM" in raw_of(n)) and ("03" not in raw_of(n))
    ]
    static_sg_clean = [
        n for n in airport_nodes
        if matches_region(n, "SG") and is_infini(n) and ("02" not in raw_of(n))
    ]

    if has_audit:
        # Dynamic audit-driven clean pools (strictly status == 'clean'!)
        us_clean = rank_nodes(
            [n for n in airport_nodes if matches_region(n, "US") and node_status(n) == "clean"],
            pinned_key="us_sticky",
        ) or rank_nodes(static_us_clean, pinned_key="us_sticky")
        jp_clean = rank_nodes(
            [n for n in airport_nodes if matches_region(n, "JP") and node_status(n) == "clean"],
            pinned_key="jp_sticky",
        ) or rank_nodes(static_jp_clean, pinned_key="jp_sticky")
        sg_clean = rank_nodes(
            [n for n in airport_nodes if matches_region(n, "SG") and node_status(n) == "clean"],
            pinned_key="sg_sticky",
        ) or rank_nodes(static_sg_clean, pinned_key="sg_sticky")
    else:
        us_clean = static_us_clean
        jp_clean = static_jp_clean
        sg_clean = static_sg_clean

    sg_ded = sg_clean if sg_clean else [n for n in airport_nodes if matches_region(n, "SG") and is_infini(n)]
    jp_ded = jp_clean if jp_clean else [n for n in airport_nodes if matches_region(n, "JP") and ("CUCM" in raw_of(n))]
    us_infi = rank_nodes([n for n in airport_nodes if matches_region(n, "US") and is_infini(n)], pinned_key="us_sticky")

    # Unified high-availability front-relay pool (shared by UR residential + self_hosted chained nodes):
    # Tier 0: ALL non-abnormal upstream AnyTLS nodes (HK -> TW -> SG -> JP -> US -> other, by speed/latency)
    # Tier 1: ALL non-abnormal upstream non-XTLS-Vision backups (HK -> TW -> SG -> JP -> US -> other)
    # Note: Front-hop Google GeoIP status does NOT affect destination IP (the destination only sees the chained exit IP).
    def _relay_region_ord(nm: str) -> int:
        if matches_region(nm, "HK"):
            return 0
        if matches_region(nm, "TW"):
            return 1
        if matches_region(nm, "SG"):
            return 2
        if matches_region(nm, "JP"):
            return 3
        if matches_region(nm, "US"):
            return 4
        return 5

    def _relay_sort_key(nm: str):
        meta = by_name.get(nm, {})
        a = meta.get("audit") or {}
        st = a.get("status", "unknown")
        is_abn = 1 if st == "abnormal" else 0
        tier = 0 if is_infini(nm) else 1
        sp = float(a.get("download_mbps") or a.get("speed_mbps") or 0.0)
        lat = int(a.get("latency_ms") or 9999)
        return (is_abn, tier, _relay_region_ord(nm), -sp, lat, nm)

    anytls_relay = sorted(
        _uniq(drop_abnormal([n for n in airport_nodes if is_infini(n)])),
        key=_relay_sort_key,
    )
    non_vision_backups = sorted(
        _uniq(drop_abnormal([
            n for n in airport_nodes
            if not is_infini(n) and "vision" not in str(by_name.get(n, {}).get("flow") or "").lower()
        ])),
        key=_relay_sort_key,
    )
    relay_pool = _uniq(anytls_relay + non_vision_backups) or _uniq(drop_abnormal(airport_nodes))

    self_hosted_ranked = rank_nodes(self_hosted_nodes)
    ur_ranked = rank_nodes(ur_nodes)

    hk = rank_nodes(drop_abnormal([n for n in airport_nodes + self_hosted_ranked if matches_region(n, "HK")]))
    jp_air = rank_nodes(drop_abnormal([n for n in airport_nodes + self_hosted_ranked if matches_region(n, "JP")]), pinned_key="jp_sticky")
    sg_air = rank_nodes(drop_abnormal([n for n in airport_nodes + self_hosted_ranked if matches_region(n, "SG")]), pinned_key="sg_sticky")
    us_air = rank_nodes(drop_abnormal([n for n in airport_nodes if matches_region(n, "US")]), pinned_key="us_sticky")

    us_sticky = _uniq(us_clean) if us_clean else _uniq(us_air)
    jp_sticky = _uniq(jp_clean) if jp_clean else _uniq(jp_air)
    sg_sticky = _uniq(sg_clean) if sg_clean else _uniq(sg_air)

    reg_auto = rank_nodes(drop_abnormal([
        n for n in airport_nodes
        if (matches_region(n, "HK") or matches_region(n, "JP") or matches_region(n, "SG"))
        and (REGULAR_SPEED_RE.search(raw_of(n)) or is_infini(n))
    ]))
    if not reg_auto:
        reg_auto = rank_nodes(drop_abnormal(airport_nodes[:]))

    # High-bandwidth, geo-safe download pool (clean, non-HK, non-UR/self_hosted, non-abnormal):
    # Filters out slow nodes (<15Mbps when fast clean nodes exist) so large AI/dev installers never stall.
    def _dl_speed(nm: str) -> float:
        a = by_name.get(nm, {}).get("audit") or {}
        return float(a.get("speed_mbps") or a.get("download_mbps") or 0.0)

    def _dl_large(nm: str) -> float:
        a = by_name.get(nm, {}).get("audit") or {}
        return float(a.get("speed_large_mbps") or _dl_speed(nm))

    def _dl_sort_key(nm: str):
        a = by_name.get(nm, {}).get("audit") or {}
        st = a.get("status", "unknown")
        st_ord = {"clean": 0, "unknown": 1, "poisoned": 2, "abnormal": 3}.get(st, 1)
        lat = int(a.get("latency_ms") or 9999)
        return (st_ord, -_dl_speed(nm), -_dl_large(nm), lat, nm)

    non_hk_alive = drop_abnormal([n for n in airport_nodes if not matches_region(n, "HK")])
    if has_audit:
        clean_non_hk = [n for n in non_hk_alive if node_status(n) == "clean"]
        if clean_non_hk:
            fast_15 = [n for n in clean_non_hk if _dl_speed(n) >= 15.0]
            fast_10 = [n for n in clean_non_hk if _dl_speed(n) >= 10.0]
            if len(fast_15) >= 2:
                dl_cand = fast_15
            elif len(fast_10) >= 2:
                dl_cand = fast_10
            else:
                dl_cand = sorted(clean_non_hk, key=_dl_sort_key)[:8]
            download_fast = _uniq(sorted(dl_cand, key=_dl_sort_key))
        else:
            download_fast = _uniq(sorted(non_hk_alive, key=_dl_sort_key)[:8]) or _uniq(reg_auto)
    else:
        non_hk_asia = [n for n in non_hk_alive if matches_region(n, "TW") or matches_region(n, "SG") or matches_region(n, "JP")]
        download_fast = _uniq(non_hk_asia or non_hk_alive or reg_auto)

    us = rank_nodes(
        drop_abnormal(us_air + [n for n in ur_ranked + self_hosted_ranked if matches_region(n, "US")]),
        pinned_key="us_sticky",
    )
    tw = rank_nodes(drop_abnormal([n for n in airport_nodes + self_hosted_ranked if matches_region(n, "TW")]))
    uk = rank_nodes(drop_abnormal([n for n in airport_nodes + ur_ranked + self_hosted_ranked if matches_region(n, "UK")]))
    kr = rank_nodes(drop_abnormal([n for n in airport_nodes + ur_ranked + self_hosted_ranked if matches_region(n, "KR")]))

    # Dynamic auto-discovery for any non-core country present in synced upstreams or self_hosted (DE, FR, NL, CA, AU, TR, AR, IN, BR, MY, ...)
    # SR-R2-01: Explicitly skip CORE_COUNTRY_CODES & PK even when their abnormal nodes were filtered by drop_abnormal,
    # and never build an all-dead 🌍 其他地区 ghost group!
    core_assigned = set(hk) | set(jp_air) | set(sg_air) | set(us) | set(tw) | set(uk) | set(kr) | set(pk_nodes)
    dyn_buckets: dict[str, list[str]] = {}
    unassigned_other: list[str] = []
    for n in airport_nodes + ur_ranked + self_hosted_ranked:
        if n in core_assigned:
            continue
        meta = by_name.get(n, {})
        raw = meta.get("raw_name", n)
        gc = (meta.get("audit") or {}).get("google_country", "")
        code = detect_country_code(raw, gc)
        if code in CORE_COUNTRY_CODES or code == "PK":
            continue
        if code in COUNTRY_BY_CODE and code in DYNAMIC_COUNTRY_CODES:
            dyn_buckets.setdefault(code, []).append(n)
        elif not (has_audit and node_status(n) == "abnormal"):
            unassigned_other.append(n)

    dynamic_countries: list[tuple[str, str, str, list[str]]] = []
    for code in DYNAMIC_COUNTRY_CODES:
        cand = dyn_buckets.get(code, [])
        if has_audit:
            cand = [n for n in cand if node_status(n) != "abnormal"]
        members = rank_nodes(cand)
        if members:
            cdef = COUNTRY_BY_CODE[code]
            dynamic_countries.append((code, cdef.group_name, cdef.probe_url, _uniq(members)))

    other = rank_nodes(unassigned_other)
    all_names = rank_nodes(ur_ranked + self_hosted_ranked + airport_nodes + pk_nodes)

    return {
        "ur": ur_ranked,
        "self_hosted": self_hosted_ranked,
        "pk": pk_nodes,
        "airport": rank_nodes(airport_nodes),
        "anytls_relay": _uniq(anytls_relay),
        "relay_pool": _uniq(relay_pool),
        "sg_ded": _uniq(sg_ded),
        "jp_ded": _uniq(jp_ded),
        "us_infi": _uniq(us_infi),
        "us_sticky": us_sticky,
        "jp_sticky": jp_sticky,
        "sg_sticky": sg_sticky,
        "reg_auto": reg_auto,
        "download_fast": download_fast,
        "hk": _uniq(hk),
        "jp": _uniq(jp_air),
        "sg": _uniq(sg_air),
        "us": us,
        "tw": _uniq(tw),
        "uk": uk,
        "kr": kr,
        "dynamic_countries": dynamic_countries,
        "other": _uniq(other),
        "all": all_names,
    }


def _pick_ur_by_region(ur_nodes: list[str], region_key: str) -> str | None:
    pat = REGION_RES.get(region_key)
    if not pat:
        return None
    for name in ur_nodes:
        if pat.search(name):
            return name
    return None


def _resolve_ai_first_choice(profile: dict, cls: dict[str, list[str]], valid_targets: set[str], main_target: str) -> list[str]:
    ai_def = str(profile.get("ai_google_default") or "us_sticky").strip().lower()
    ur_us = _pick_ur_by_region(cls["ur"], "US")
    ur_kr = _pick_ur_by_region(cls["ur"], "KR")
    ur_uk = _pick_ur_by_region(cls["ur"], "UK")
    mapping = {
        "us_sticky": G_US_STICKY,
        "jp_sticky": G_JP_STICKY,
        "sg_sticky": G_SG_STICKY,
        "ur_us": ur_us or G_UR,
        "ur_kr": ur_kr or G_UR,
        "ur_uk": ur_uk or G_UR,
        "ur_group": G_UR,
        "follow_main": main_target,
    }
    first = mapping.get(ai_def, G_US_STICKY)
    return [first] if first and first in valid_targets else []


def _dedup_pairs(items: list[tuple[str, str]]) -> list[tuple[str, str]]:
    seen = set()
    out = []
    for pair in items:
        if pair not in seen:
            seen.add(pair)
            out.append(pair)
    return out


def get_personal_rules(store: ConfigStore | None) -> dict:
    """Return merged generic defaults + runtime private personal rules loaded from ConfigStore."""
    priv = store.read_personal_rules() if store is not None else {}
    return {
        "direct_domains": list(priv.get("direct_domains") or []),
        "direct": _dedup_pairs(list(priv.get("direct") or []) + list(DEFAULT_PERSONAL_DIRECT_RULES)),
        "process_direct": _dedup_pairs(list(priv.get("process_direct") or []) + list(DEFAULT_PERSONAL_PROCESS_DIRECT_RULES)),
        "proxy": _dedup_pairs(list(priv.get("proxy") or []) + list(DEFAULT_PERSONAL_PROXY_RULES)),
        "reject": _dedup_pairs(list(priv.get("reject") or []) + list(DEFAULT_PERSONAL_REJECT_RULES)),
    }


def _effective_google_quic_policy(store: ConfigStore | None, profile: dict) -> str:
    """Resolve the explicit Google/AI UDP/443 policy with legacy compatibility."""
    # A profile-level explicit policy wins.  Existing profiles using the old
    # boolean keep their previous meaning even when the new site default exists.
    raw = profile.get("google_quic_policy")
    if raw is None and "block_quic_udp443" in profile:
        return "reject" if profile.get("block_quic_udp443") is not False else "allow"
    if raw is None and store is not None:
        raw = (store.get_config().get("site") or {}).get("google_quic_policy")
    if raw is None:
        raw = DEFAULT_GOOGLE_QUIC_POLICY
    aliases = {
        "reject": "reject",
        "block": "reject",
        "proxy": "proxy",
        "route": "proxy",
        "ai": "proxy",
        "allow": "allow",
        "off": "allow",
        "disabled": "allow",
    }
    return aliases.get(str(raw).strip().lower(), DEFAULT_GOOGLE_QUIC_POLICY)


def _build_clash_google_quic_rules(store: ConfigStore | None, profile: dict, ai_group: str) -> list[str]:
    policy = _effective_google_quic_policy(store, profile)
    if policy == "allow":
        return []
    target = "REJECT" if policy == "reject" else ai_group
    return [
        f"AND,((NETWORK,UDP),(DST-PORT,443),{matcher}),{target}"
        for matcher in GOOGLE_QUIC_CLASH_MATCHERS
    ]


def _get_direct_bypass_rules(store: ConfigStore | None, profile: dict | None = None) -> list[tuple[str, str]]:
    """Return anti-fraud / anti-proxy must-direct rules merged with optional site/profile direct_bypass_domains."""
    rules = list(ANTI_FRAUD_DIRECT_RULES)
    extra_domains: list[str] = []
    if store is not None:
        extra_domains.extend((store.get_config().get("site") or {}).get("direct_bypass_domains") or [])
    if profile:
        extra_domains.extend(profile.get("direct_bypass_domains") or [])
    for raw_dom in extra_domains:
        dom = sanitize_domain(raw_dom)
        if dom and "." in dom:
            rules.append(("DOMAIN-SUFFIX", dom))
    return _dedup_pairs(rules)


def _get_download_cdn_rules(store: ConfigStore | None, profile: dict | None = None) -> list[tuple[str, str]]:
    """Return exact-DOMAIN high-speed static download CDN rules merged with optional site/profile download_cdn_domains."""
    rules = list(HIGH_SPEED_DOWNLOAD_RULES)
    extra_domains: list[str] = []
    if store is not None:
        extra_domains.extend((store.get_config().get("site") or {}).get("download_cdn_domains") or [])
    if profile:
        extra_domains.extend(profile.get("download_cdn_domains") or [])
    for raw_dom in extra_domains:
        dom = sanitize_domain(raw_dom)
        if dom and "." in dom:
            rules.append(("DOMAIN", dom))
    return _dedup_pairs(rules)


def _build_shadowrocket_google_quic_rules(store: ConfigStore | None, profile: dict, ai_group: str) -> list[str]:
    policy = _effective_google_quic_policy(store, profile)
    if policy == "allow":
        return []
    target = "REJECT-NO-DROP" if policy == "reject" else ai_group
    return [
        f"AND,((PROTOCOL,UDP),(DEST-PORT,443),{matcher}),{target}"
        for matcher in GOOGLE_QUIC_CLASH_MATCHERS
    ]


def _build_surfboard_google_quic_rules(store: ConfigStore | None, profile: dict, ai_group: str) -> list[str]:
    """Surfboard 2.37+ supports built-in REJECT (never Shadowrocket-only REJECT-NO-DROP)."""
    policy = _effective_google_quic_policy(store, profile)
    if policy == "allow":
        return []
    target = "REJECT" if policy == "reject" else ai_group
    return [
        f"AND,((PROTOCOL,UDP),(DEST-PORT,443),{matcher}),{target}"
        for matcher in GOOGLE_QUIC_CLASH_MATCHERS
    ]


def _build_singbox_google_quic_rule(store: ConfigStore | None, profile: dict, ai_group: str) -> dict | None:
    policy = _effective_google_quic_policy(store, profile)
    if policy == "allow":
        return None
    rule = {
        "network": "udp",
        "port": [443],
        "domain_keyword": list(GOOGLE_QUIC_DOMAIN_KEYWORDS),
        "domain_suffix": list(GOOGLE_QUIC_DOMAIN_SUFFIXES),
        "action": "reject" if policy == "reject" else "route",
    }
    if policy == "proxy":
        rule["outbound"] = ai_group
    return rule


def _build_clash_rules(
    store: ConfigStore,
    profile: dict,
    main_group: str,
    ai_group: str,
    has_colab_tun: bool = False,
    download_group: str = G_DOWNLOAD,
) -> list[str]:
    rules: list[str] = []

    # 1. Domestic encrypted DNS server IPs FIRST (no-resolve) so respect-rules: true never deadlocks proxy/direct DoH
    for rtype, val in DOMESTIC_DNS_DIRECT_IPS:
        rules.append(f"{rtype},{val},DIRECT,no-resolve")

    # 2. Personal direct/tunnel/reject rules BEFORE targeted QUIC blocking (protects cloudflared & local services)
    if profile.get("include_personal_rules", False):
        pr = get_personal_rules(store)
        if has_colab_tun:
            rules.append(f"DOMAIN-SUFFIX,prod.r.colab.dev,{G_COLAB_TUN}")
        for rtype, val in pr["process_direct"]:
            rules.append(f"{rtype},{val},DIRECT")
        for rtype, val in pr["direct"]:
            if rtype in ("IP-CIDR", "IP-CIDR6"):
                rules.append(f"{rtype},{val},DIRECT,no-resolve")
            else:
                rules.append(f"{rtype},{val},DIRECT")
        for rtype, val in pr["proxy"]:
            rules.append(f"{rtype},{val},{main_group}")
        for rtype, val in pr["reject"]:
            rules.append(f"{rtype},{val},REJECT")

    # 3. Explicit Google/AI UDP/443 policy + High-speed static download CDN rules (strictly before AI/Google!).
    # Under `reject` (default), QUIC reject stays first so Google/AI download CDNs cleanly fall back to fast TCP HTTP/2.
    # Under `proxy`, download rules precede QUIC proxy so UDP/443 downloads stay in download_group instead of splitting.
    quic_policy = _effective_google_quic_policy(store, profile)
    dl_rules = [
        f"{rtype},{val},{download_group},no-resolve" if rtype in ("IP-CIDR", "IP-CIDR6") else f"{rtype},{val},{download_group}"
        for rtype, val in _get_download_cdn_rules(store, profile)
    ]
    if quic_policy == "proxy":
        rules.extend(dl_rules)
        rules.extend(_build_clash_google_quic_rules(store, profile, ai_group))
    else:
        rules.extend(_build_clash_google_quic_rules(store, profile, ai_group))
        rules.extend(dl_rules)

    # Authoritative merged Google/Google-CN/GoogleFCM/YouTube/AI rules MUST precede LAN_AND_CN_DIRECT_RULES & GEOIP,CN
    for rtype, val in get_merged_ai_google_rules(store):
        if rtype in ("IP-CIDR", "IP-CIDR6"):
            rules.append(f"{rtype},{val},{ai_group},no-resolve")
        else:
            rules.append(f"{rtype},{val},{ai_group}")

    # Anti-fraud / anti-proxy direct-reachable portals (after AI/Google, before global proxy)
    for rtype, val in _get_direct_bypass_rules(store, profile):
        if rtype in ("IP-CIDR", "IP-CIDR6"):
            rules.append(f"{rtype},{val},DIRECT,no-resolve")
        else:
            rules.append(f"{rtype},{val},DIRECT")

    for rtype, val in GLOBAL_PROXY_RULES:
        if rtype in ("IP-CIDR", "IP-CIDR6"):
            rules.append(f"{rtype},{val},{main_group},no-resolve")
        else:
            rules.append(f"{rtype},{val},{main_group}")

    for rtype, val in get_merged_cn_rules(store, max_inline=MAX_INLINE_CN_RULES):
        if rtype in ("IP-CIDR", "IP-CIDR6"):
            rules.append(f"{rtype},{val},DIRECT,no-resolve")
        else:
            rules.append(f"{rtype},{val},DIRECT")

    for rtype, val in LAN_AND_CN_DIRECT_RULES:
        if rtype in ("IP-CIDR", "IP-CIDR6"):
            rules.append(f"{rtype},{val},DIRECT,no-resolve")
        else:
            rules.append(f"{rtype},{val},DIRECT")

    rules.append("GEOIP,CN,DIRECT")
    rules.append(f"MATCH,{main_group}")
    return rules


def compile_clash_meta(store: ConfigStore, profile: dict) -> tuple[str, dict]:
    """Compile complete Clash Party / Mihomo / Clash Verge / Karing YAML with sticky single-country AI/Google exits."""
    nodes, userinfo = collect_profile_nodes(store, profile)
    audit_data = store.read_node_audit()
    cls = classify_nodes(nodes, audit_data)

    proxies_out = []
    has_relay_needed = False
    for n in nodes:
        meta = n.get("_meta", {})
        cp = {k: v for k, v in n.items() if not k.startswith("_")}
        if meta.get("use_relay") and (cls["relay_pool"] or cls["airport"]):
            cp["dialer-proxy"] = G_RELAY
            has_relay_needed = True
        proxies_out.append(cp)

    def fallback_grp(name, p_list, url="https://www.gstatic.com/generate_204", expected=204):
        """Strict sticky failover: stays pinned to 1st live node, never switches on latency jitter."""
        return {
            "name": name,
            "type": "fallback",
            "proxies": p_list,
            "url": url,
            "interval": 600,
            "lazy": True,
            "timeout": 8000,
            "max-failed-times": 3,
            "expected-status": expected,
        }

    def url_test(name, p_list, url="https://www.gstatic.com/generate_204", expected=204):
        return {
            "name": name,
            "type": "url-test",
            "proxies": p_list,
            "url": url,
            "interval": 300,
            "tolerance": 80,
            "lazy": True,
            "timeout": 8000,
            "max-failed-times": 2,
            "expected-status": expected,
        }

    def select_grp(name, p_list):
        return {"name": name, "type": "select", "proxies": p_list}

    sub_groups = []
    # 1. Residential & Single-Country Sticky Failover Groups (fallback: stays on 1st healthy node, auto-fails over together ONLY if primary dies)
    if cls["ur"]:
        sub_groups.append(select_grp(G_UR, cls["ur"]))
    if cls["us_sticky"]:
        sub_groups.append(fallback_grp(G_US_STICKY, cls["us_sticky"]))
    if cls["jp_sticky"]:
        sub_groups.append(fallback_grp(G_JP_STICKY, cls["jp_sticky"]))
    if cls["sg_sticky"]:
        sub_groups.append(fallback_grp(G_SG_STICKY, cls["sg_sticky"]))

    # 2. Dedicated, High-Speed Download & Regional Pools
    if cls["download_fast"]:
        sub_groups.append({
            "name": G_DOWNLOAD_AUTO,
            "type": "url-test",
            "proxies": cls["download_fast"],
            "url": "https://www.gstatic.com/generate_204",
            "interval": 300,
            "tolerance": 50,
            "lazy": True,
            "timeout": 8000,
            "max-failed-times": 2,
            "expected-status": 204,
        })
    if cls["sg_ded"]:
        sub_groups.append(url_test(G_SG_DED, cls["sg_ded"]))
    if cls["jp_ded"]:
        sub_groups.append(url_test(G_JP_DED, cls["jp_ded"]))
    if cls["us_infi"]:
        sub_groups.append(url_test(G_US_INFI, cls["us_infi"], url="https://chatgpt.com/cdn-cgi/trace", expected=200))
    if cls["reg_auto"]:
        sub_groups.append(url_test(G_REG_AUTO, cls["reg_auto"]))
    if cls["hk"]:
        sub_groups.append(url_test(G_HK, cls["hk"]))
    if cls["jp"]:
        sub_groups.append(url_test(G_JP, cls["jp"]))
    if cls["sg"]:
        sub_groups.append(url_test(G_SG, cls["sg"]))
    if cls["us"]:
        sub_groups.append(url_test(G_US, cls["us"], url="https://chatgpt.com/cdn-cgi/trace", expected=200))
    if cls["tw"]:
        sub_groups.append(url_test(G_TW, cls["tw"]))
    if cls["uk"]:
        sub_groups.append(url_test(G_UK, cls["uk"]))
    if cls["kr"]:
        sub_groups.append(url_test(G_KR, cls["kr"]))
    dyn_group_names = []
    for _code, gname, probe_url, members in cls.get("dynamic_countries", []):
        sub_groups.append(url_test(gname, members, url=probe_url))
        dyn_group_names.append(gname)
    if cls["other"]:
        sub_groups.append(url_test(G_OTHER, cls["other"]))
    if cls["pk"]:
        sub_groups.append(url_test(G_PK, cls["pk"], url="https://www.cloudflare.com/cdn-cgi/trace", expected=200))

    # Personal Colab GPU tunnel acceleration (prefers cheap 0.1x US Liangxin nodes, falls back to US/JP sticky)
    has_colab_tun = False
    if profile.get("include_personal_rules", False):
        raw_to_disp = {n.get("_meta", {}).get("raw_name", n["name"]): n["name"] for n in nodes if n.get("_meta", {}).get("source") != "custom"}
        lx_us_primary = [raw_to_disp[rn] for rn in ("🇺🇸美国01|流媒体|0.1x", "🇺🇸美国高速01|CTCU|0.1x") if rn in raw_to_disp]
        lx_us_extra = [raw_to_disp[rn] for rn in ("🇺🇸美国高速02|CTCU|0.1x", "🇺🇸美国04|流媒体|0.1x") if rn in raw_to_disp]
        colab_dual_members = lx_us_primary if lx_us_primary else cls["us_sticky"]
        colab_chain = []
        if colab_dual_members:
            colab_chain.append(G_COLAB_DUAL)
        colab_chain.extend(lx_us_extra)
        if cls["us_sticky"]:
            colab_chain.append(G_US_STICKY)
        if cls["jp_sticky"]:
            colab_chain.append(G_JP_STICKY)
        colab_chain.extend([G_AI, G_MAIN])
        colab_chain = _uniq(colab_chain)
        if colab_chain:
            has_colab_tun = True
            sub_groups.append({
                "name": G_COLAB_TUN,
                "type": "fallback",
                "proxies": colab_chain,
                "url": "https://colab.research.google.com/robots.txt",
                "interval": 120,
                "lazy": True,
                "timeout": 5000,
                "max-failed-times": 2,
                "expected-status": 200,
            })
            if colab_dual_members:
                sub_groups.append({
                    "name": G_COLAB_DUAL,
                    "type": "url-test",
                    "proxies": colab_dual_members,
                    "url": "https://colab.research.google.com/robots.txt",
                    "interval": 120,
                    "tolerance": 50,
                    "lazy": True,
                    "timeout": 5000,
                    "max-failed-times": 2,
                    "expected-status": 200,
                })

    sub_groups.append(select_grp(G_ALL, cls["all"] or ["DIRECT"]))

    existing_sub = {g["name"] for g in sub_groups}
    pick = lambda names: [x for x in names if x in existing_sub]

    main_choices = _uniq(
        pick([G_US_STICKY, G_JP_STICKY, G_SG_STICKY, G_REG_AUTO, G_UR, G_SG_DED, G_JP_DED, G_US_INFI])
        + cls["ur"]
        + cls["self_hosted"]
        + pick([G_HK, G_JP, G_SG, G_US, G_TW, G_UK, G_KR] + dyn_group_names + [G_OTHER, G_PK, G_ALL])
        + ["DIRECT"]
    )

    valid_ai_targets = existing_sub | set(cls["ur"]) | set(cls["self_hosted"]) | {G_MAIN}
    ai_first = _resolve_ai_first_choice(profile, cls, valid_ai_targets, G_MAIN)
    ai_choices = _uniq(
        ai_first
        + pick([G_US_STICKY, G_JP_STICKY, G_SG_STICKY, G_UR])
        + cls["ur"]
        + cls["self_hosted"]
        + [G_MAIN]
        + pick([G_US_INFI, G_US, G_JP_DED, G_SG_DED, G_JP, G_SG, G_UK, G_KR] + dyn_group_names + [G_ALL])
    )
    relay_auto_members = _uniq(cls["relay_pool"] + ["DIRECT"])
    relay_choices = _uniq(
        ([G_RELAY_AUTO] if cls["relay_pool"] else [])
        + pick([G_HK, G_TW, G_SG, G_JP, G_US, G_REG_AUTO, G_SG_STICKY, G_JP_STICKY, G_US_STICKY])
        + ["DIRECT"]
    )

    download_choices = _uniq(
        pick([G_DOWNLOAD_AUTO, G_TW, G_SG, G_JP, G_SG_STICKY, G_JP_STICKY, G_US_STICKY, G_REG_AUTO])
        + [G_MAIN, "DIRECT"]
    )

    proxy_groups = [
        select_grp(G_MAIN, main_choices),
        select_grp(G_AI, ai_choices),
        select_grp(G_DOWNLOAD, download_choices),
    ]
    if has_relay_needed:
        proxy_groups.append(select_grp(G_RELAY, relay_choices))
        if cls["relay_pool"]:
            proxy_groups.append(fallback_grp(G_RELAY_AUTO, relay_auto_members))
    proxy_groups.extend(sub_groups)

    pr_domains = get_personal_rules(store)["direct_domains"] if profile.get("include_personal_rules", False) else []
    fake_ip_filter = list(FAKE_IP_FILTER)
    domestic_doh = ["https://223.5.5.5/dns-query", "https://120.53.53.53/dns-query"]
    ns_policy = {
        "+.argotunnel.com": domestic_doh,
        "+.cftunnel.com": domestic_doh,
        "+.trycloudflare.com": domestic_doh,
    }
    for d in pr_domains:
        for pat in (f"+.{d}", d):
            if pat not in fake_ip_filter:
                fake_ip_filter.append(pat)
            ns_policy[pat] = domestic_doh

    doc = {
        "mixed-port": 7890,
        "allow-lan": False,
        "mode": "rule",
        "log-level": "info",
        "ipv6": False,
        "unified-delay": True,
        "tcp-concurrent": True,
        "find-process-mode": "strict",
        "sniffer": {
            "enable": True,
            "parse-pure-ip": True,
            "override-destination": True,
            "sniff": {
                "HTTP": {"ports": [80, "8080-8880"], "override-destination": True},
                "TLS": {"ports": [443, 8443]},
                "QUIC": {"ports": [443, 8443]},
            },
            "skip-domain": ["Mijia Cloud", "+.push.apple.com"],
        },
        "dns": {
            "enable": True,
            "ipv6": False,
            "enhanced-mode": "fake-ip",
            "fake-ip-range": "198.18.0.1/16",
            "fake-ip-filter": fake_ip_filter,
            "respect-rules": True,
            "default-nameserver": ["223.5.5.5", "119.29.29.29"],
            "proxy-server-nameserver": domestic_doh,
            "direct-nameserver": domestic_doh,
            "nameserver": domestic_doh,
            "nameserver-policy": ns_policy,
            "fallback": ["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"],
            "fallback-filter": {
                "geoip": True,
                "geoip-code": "CN",
                "ipcidr": ["240.0.0.0/4", "0.0.0.0/32"],
                "domain": DNS_PROTECT_DOMAINS,
            },
        },
        "proxies": proxies_out,
        "proxy-groups": proxy_groups,
        "rules": _build_clash_rules(store, profile, G_MAIN, G_AI, has_colab_tun=has_colab_tun),
    }
    text = yaml.safe_dump(doc, allow_unicode=True, sort_keys=False, width=1000)
    return text, userinfo


def _pick_live_healthy_relay(store: ConfigStore, nodes: list[dict], cls: dict[str, list[str]]) -> str | None:
    """Pick a healthy non-XTLS-Vision relay node (chaining HTTPS inside VLESS xtls-rprx-vision hangs in Shadowrocket)."""
    import requests as _req
    ctrl = store.get_config().get("site", {}).get("mihomo_controller", "http://127.0.0.1:19090")
    safe_names = {
        n["name"]
        for n in nodes
        if n.get("_meta", {}).get("source") == "upstream"
        and "vision" not in str(n.get("flow") or "").lower()
    }
    try:
        r = _req.get(f"{ctrl}/proxies/RELAY", timeout=1.5)
        if r.status_code == 200:
            now_node = r.json().get("now")
            if now_node and now_node in safe_names:
                return now_node
    except Exception:
        pass
    for pool in (cls.get("relay_pool") or [], cls["sg_ded"], cls["jp_ded"], cls["sg_sticky"], cls["jp_sticky"], cls["sg"], cls["jp"], cls["airport"]):
        for name in pool:
            if name in safe_names:
                return name
    for pool in (cls["sg_ded"], cls["jp_ded"], cls["sg_sticky"], cls["jp_sticky"], cls["airport"]):
        if pool:
            return pool[0]
    return None


def compile_shadowrocket_yaml(store: ConfigStore, profile: dict, relay_mode: str = "group") -> tuple[str, dict]:
    """
    Compile Shadowrocket-native Clash YAML subscription (proxies list).
    Shadowrocket natively imports Clash YAML via Subscribe, including AnyTLS, VLESS, Hysteria2, HTTP(S), and dialer-proxy.
    relay_mode:
      - 'group': sets dialer-proxy to '🔗 家宽前置中转' (auto-failover dedicated Hysteria2/AnyTLS group, avoids XTLS-Vision nested TLS hang)
      - 'node': binds dialer-proxy to a live-verified non-Vision relay node
      - 'off': omits dialer-proxy (direct to UR edge)
      - any other string: uses that literal proxy/group name as dialer-proxy
    """
    nodes, userinfo = collect_profile_nodes(store, profile)
    audit_data = store.read_node_audit()
    cls = classify_nodes(nodes, audit_data)
    order_idx = {name: i for i, name in enumerate(cls["all"])}
    nodes = sorted(nodes, key=lambda x: order_idx.get(x["name"], 9999))
    first_clean_node = _pick_live_healthy_relay(store, nodes, cls)

    proxies_out = []
    for n in nodes:
        meta = n.get("_meta", {})
        cp = {k: v for k, v in n.items() if not k.startswith("_")}
        t = (cp.get("type") or "").lower()
        # Sub-Store shadowrocket.js normalizations
        if t in ("trojan", "tuic", "hysteria", "hysteria2", "anytls"):
            cp.pop("tls", None)
        if meta.get("use_relay") and relay_mode != "off":
            if relay_mode == "group":
                cp["dialer-proxy"] = G_RELAY
            elif relay_mode == "node":
                top_relay = (cls.get("relay_pool") or [None])[0] or first_clean_node
                if top_relay:
                    cp["dialer-proxy"] = top_relay
            else:
                cp["dialer-proxy"] = relay_mode
        proxies_out.append(cp)

    doc = {"proxies": proxies_out}
    text = yaml.safe_dump(doc, allow_unicode=True, sort_keys=False, width=1000)
    return text, userinfo


def compile_shadowrocket_ruleset(profile: dict, category: str, store: ConfigStore | None = None) -> str:
    """Plaintext Shadowrocket RULE-SET file (no policy column; Shadowrocket appends the policy from RULE-SET line)."""
    lines = [f"# SmartRoute Hub · Shadowrocket Rule Set ({category})"]
    pr = get_personal_rules(store) if profile.get("include_personal_rules", False) else None
    if category == "personal-direct":
        if pr:
            for rtype, val in pr["direct"]:
                lines.append(f"{rtype},{val},no-resolve" if rtype in ("IP-CIDR", "IP-CIDR6") else f"{rtype},{val}")
    elif category == "direct-bypass":
        for rtype, val in _get_direct_bypass_rules(store, profile):
            lines.append(f"{rtype},{val},no-resolve" if rtype in ("IP-CIDR", "IP-CIDR6") else f"{rtype},{val}")
    elif category == "download-cdn":
        for rtype, val in _get_download_cdn_rules(store, profile):
            lines.append(f"{rtype},{val},no-resolve" if rtype in ("IP-CIDR", "IP-CIDR6") else f"{rtype},{val}")
    elif category == "direct":
        for rtype, val in get_merged_cn_rules(store, max_inline=MAX_INLINE_CN_RULES):
            lines.append(f"{rtype},{val},no-resolve" if rtype in ("IP-CIDR", "IP-CIDR6") else f"{rtype},{val}")
        for rtype, val in LAN_AND_CN_DIRECT_RULES:
            lines.append(f"{rtype},{val},no-resolve" if rtype in ("IP-CIDR", "IP-CIDR6") else f"{rtype},{val}")
    elif category == "cn-domain":
        for rtype, val in get_merged_cn_rules(store, source_ids=("metacubex_cn_domain",)):
            lines.append(f"{rtype},{val},no-resolve" if rtype in ("IP-CIDR", "IP-CIDR6") else f"{rtype},{val}")
    elif category == "cn-ip":
        for rtype, val in get_merged_cn_rules(store, source_ids=("metacubex_cn_ip",)):
            lines.append(f"{rtype},{val},no-resolve" if rtype in ("IP-CIDR", "IP-CIDR6") else f"{rtype},{val}")
    elif category == "ai-google":
        for rtype, val in get_merged_ai_google_rules(store):
            lines.append(f"{rtype},{val},no-resolve" if rtype in ("IP-CIDR", "IP-CIDR6") else f"{rtype},{val}")
    elif category == "proxy":
        if pr:
            for rtype, val in pr["proxy"]:
                lines.append(f"{rtype},{val}")
        for rtype, val in GLOBAL_PROXY_RULES:
            lines.append(f"{rtype},{val},no-resolve" if rtype in ("IP-CIDR", "IP-CIDR6") else f"{rtype},{val}")
    elif category == "reject":
        if pr:
            for rtype, val in pr["reject"]:
                lines.append(f"{rtype},{val}")
    return "\n".join(lines) + "\n"


def compile_clash_ruleset_yaml(profile: dict, category: str, store: ConfigStore | None = None) -> str:
    """Clash Meta rule-provider YAML (behavior: classical) for external rule-provider usage."""
    txt = compile_shadowrocket_ruleset(profile, category, store=store)
    payload = [line for line in txt.splitlines() if line and not line.startswith("#")]
    return yaml.safe_dump({"payload": payload}, allow_unicode=True, sort_keys=False, width=1000)


def compile_shadowrocket_conf(
    store: ConfigStore,
    profile: dict,
    base_url: str = "",
    use_remote_rulesets: bool = False,
) -> str:
    """
    Compile Shadowrocket .conf with uppercase-safe Proxy Group names (matching Shadowrocket's rule case-folding),
    strict single-country sticky `fallback` groups (zero cross-country drift), and bypass-system = false.
    Never includes private [MITM] ca-p12 secrets.
    """
    SR_MAIN = "🚀 节点选择"
    SR_AI = "🤖 AI-GOOGLE"
    SR_DOWNLOAD = "⚡ 高速下载 CDN"
    SR_DOWNLOAD_AUTO = "⚡ 下载高速 · 自动"
    SR_UR = "🏠 家宽专线 (UR)"
    SR_RELAY = "🔗 家宽前置中转"
    SR_RELAY_AUTO = "🔗 链式前置 · 自动"
    SR_US_STICKY = "🇺🇸 美国 · 粘性固定"
    SR_JP_STICKY = "🇯🇵 日本 · 粘性固定"
    SR_SG_STICKY = "🇸🇬 新加坡 · 粘性固定"
    SR_SG_DED = "🛡️ 专线 · 新加坡"
    SR_JP_DED = "🛡️ 专线 · 日本"
    SR_US_INFI = "🇺🇸 美国-INFI"
    SR_REG = "⚡ 日常高速 · 自动"
    SR_HK = "🇭🇰 香港节点"
    SR_JP = "🇯🇵 日本节点"
    SR_SG = "🇸🇬 新加坡节点"
    SR_US = "🇺🇸 美国节点"
    SR_TW = "🇹🇼 台湾节点"
    SR_UK = "🇬🇧 英国节点"
    SR_KR = "🇰🇷 韩国节点"
    SR_ALL = "🌐 全部可用节点"

    ai_def = str(profile.get("ai_google_default") or "us_sticky").strip().lower()
    sr_ai_first_map = {
        "us_sticky": SR_US_STICKY,
        "jp_sticky": SR_JP_STICKY,
        "sg_sticky": SR_SG_STICKY,
        "ur_us": SR_UR,
        "ur_kr": SR_UR,
        "ur_uk": SR_UR,
        "ur_group": SR_UR,
        "follow_main": "PROXY",
    }
    sr_ai_first = sr_ai_first_map.get(ai_def, SR_US_STICKY)
    # Discover any non-core countries present in this profile's synced nodes so Shadowrocket auto-exposes them
    sr_nodes, _ = collect_profile_nodes(store, profile)
    sr_audit = store.read_node_audit()
    sr_cls = classify_nodes(sr_nodes, sr_audit)
    sr_dyn_defs = [
        (COUNTRY_BY_CODE[code].group_name, COUNTRY_BY_CODE[code].sr_regex, COUNTRY_BY_CODE[code].probe_url)
        for code, _gname, _url, _members in sr_cls.get("dynamic_countries", [])
        if code in COUNTRY_BY_CODE
    ]
    sr_dyn_names = [gname for gname, _rx, _url in sr_dyn_defs]
    sr_relay_explicit = [m for m in sr_cls.get("relay_pool", []) if "," not in m and "=" not in m]

    sr_ai_members = _uniq([
        sr_ai_first,
        SR_US_STICKY,
        SR_JP_STICKY,
        SR_SG_STICKY,
        SR_UR,
        "PROXY",
        SR_MAIN,
        SR_US_INFI,
        SR_US,
        SR_JP_DED,
        SR_SG_DED,
        SR_JP,
        SR_SG,
        SR_UK,
        SR_KR,
        *sr_dyn_names,
        SR_ALL,
    ])

    # Plan B: Home-selected node (PROXY) is the default for general overseas traffic so tapping any node on Home works immediately,
    # while 🤖 AI-GOOGLE stays independently pinned to a single clean node (🇺🇸 美国 · 粘性固定 -> [AnyTLS]🇺🇸 US 01ᴬ).
    sr_main_members = _uniq([
        "PROXY",
        SR_US_STICKY,
        SR_JP_STICKY,
        SR_SG_STICKY,
        SR_REG,
        SR_UR,
        SR_SG_DED,
        SR_JP_DED,
        SR_US_INFI,
        SR_HK,
        SR_JP,
        SR_SG,
        SR_US,
        SR_TW,
        SR_UK,
        SR_KR,
        *sr_dyn_names,
        SR_ALL,
    ])
    sr_relay_members = _uniq([
        *([SR_RELAY_AUTO] if sr_relay_explicit else []),
        SR_HK,
        SR_TW,
        SR_SG,
        SR_JP,
        SR_US,
        SR_REG,
        SR_SG_STICKY,
        SR_JP_STICKY,
        "DIRECT",
    ])

    pr = get_personal_rules(store) if profile.get("include_personal_rules", False) else None
    skip_proxy = "192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12, localhost, *.local, captive.apple.com"
    if pr:
        for d in pr["direct_domains"]:
            skip_proxy += f", {d}, *.{d}"

    audit_data = store.read_node_audit()
    # SR-F02 / SR-R2-02: Gate dynamic regex on show_status_badge & match emoji vs ASCII badge_style!
    use_dynamic_tags = bool(audit_data.get("nodes")) and bool(profile.get("show_status_badge", True))
    use_ascii_badge = str(profile.get("badge_style", "emoji") or "emoji").strip().lower() == "ascii"
    if use_dynamic_tags and use_ascii_badge:
        re_us_clean = r"^\[OK\](?!.*UR-).*(US|美国)"
        re_jp_clean = r"^\[OK\](?!.*UR-).*(JP|日本)"
        re_sg_clean = r"^\[OK\](?!.*UR-).*(SG|新加坡)"
        re_us_infi = r"^\[OK\].*\[AnyTLS\].*US"
        re_download_fast = r"^\[OK\](?!.*(HK|香港|UR-|· Self|· Res)).*"
        re_alive_guard = r"^(?!\[WARN\])(?!.*(剩余|到期|INFI|無法|官網))"
    elif use_dynamic_tags:
        # Zero-maintenance dynamic regex: matches ECS 8h-verified clean nodes tagged with leading ✅ automatically!
        re_us_clean = r"^✅(?!.*UR-).*(US|美国)"
        re_jp_clean = r"^✅(?!.*UR-).*(JP|日本)"
        re_sg_clean = r"^✅(?!.*UR-).*(SG|新加坡)"
        re_us_infi = r"^✅.*\[AnyTLS\].*US"
        re_download_fast = r"^✅(?!.*(HK|香港|UR-|· Self|· Res)).*"
        re_alive_guard = r"^(?!⚠️)(?!.*(剩余|到期|INFI|無法|官網))"
    else:
        re_us_clean = r"\[AnyTLS\].*US"
        re_jp_clean = r"日本高速0[1245]\|BGP\|CUCM"
        re_sg_clean = r"\[AnyTLS\].*SG 01"
        re_us_infi = r"\[AnyTLS\].*US"
        re_download_fast = r"^(?!⚠️)(?!.*(HK|香港|UR-|· Self|· Res|剩余|到期|INFI|無法|官網)).*(TW|SG|JP|US|台湾|新加坡|日本|美国)"
        re_alive_guard = r"^(?!.*(剩余|到期|INFI|無法|官網))"

    sr_is_compact = str(profile.get("node_name_style") or "compact").strip().lower() != "raw"
    # SR-PR3-01 / v2.3.0 / ER-008: Explicit upstream members for unified SR_RELAY_AUTO (and compact SR_US_INFI/SR_REG,
    # plus compact no-badge sticky/dedicated fallback pools) guarantees zero UR-/self_hosted self-loops and zero empty groups!
    sr_clean_list = lambda key: [m for m in sr_cls.get(key, []) if "," not in m and "=" not in m]
    sr_us_infi_explicit = sr_clean_list("us_infi")
    sr_reg_explicit = sr_clean_list("reg_auto")
    # SR-PR8-01 / ER-009: Shadowrocket uppercases explicit [Proxy Group] member names on parse/edit and refreshes
    # .conf independently of .yaml (8h Mbps/ms churn), so SR_DOWNLOAD_AUTO MUST use policy-regex-filter (never literal names!).
    sr_download_members = _uniq([
        SR_DOWNLOAD_AUTO,
        SR_TW,
        SR_SG,
        SR_JP,
        SR_SG_STICKY,
        SR_JP_STICKY,
        SR_US_STICKY,
        SR_REG,
        SR_MAIN,
        "DIRECT",
    ])

    if sr_is_compact and sr_us_infi_explicit:
        sr_us_infi_line = f"{SR_US_INFI} = url-test, {', '.join(sr_us_infi_explicit)}, url=https://chatgpt.com/cdn-cgi/trace, interval=300, timeout=8, tolerance=80"
    else:
        sr_us_infi_line = f"{SR_US_INFI} = url-test, url=https://chatgpt.com/cdn-cgi/trace, interval=300, timeout=8, tolerance=80, policy-regex-filter={re_us_infi}"

    if sr_is_compact and sr_reg_explicit:
        sr_reg_line = f"{SR_REG} = url-test, {', '.join(sr_reg_explicit)}, url=https://www.gstatic.com/generate_204, interval=300, timeout=8, tolerance=80"
    else:
        sr_reg_line = f"{SR_REG} = url-test, url=https://www.gstatic.com/generate_204, interval=300, timeout=8, tolerance=80, policy-regex-filter={re_alive_guard}.*((香港|日本|新加坡)高速|\\[AnyTLS\\].*(HK|JP|SG))"

    def _sr_sticky_or_ded_line(gname: str, gtype: str, cls_key: str, regex_pat: str) -> str:
        extra = "url=https://www.gstatic.com/generate_204, interval=600, timeout=8" if gtype == "fallback" else "url=https://www.gstatic.com/generate_204, interval=300, timeout=8, tolerance=80"
        if sr_is_compact and not use_dynamic_tags:
            members = sr_clean_list(cls_key)
            if members:
                return f"{gname} = {gtype}, {', '.join(members)}, {extra}"
            fallback_rx = {
                "us_sticky": r"^(?!.*UR-).*(US|美国)",
                "jp_sticky": r"^(?!.*UR-).*(JP|日本)",
                "sg_sticky": r"^(?!.*UR-).*(SG|新加坡)",
                "sg_ded": r"^(?!.*UR-).*(SG|新加坡)",
                "jp_ded": r"^(?!.*UR-).*(JP|日本)",
            }.get(cls_key, regex_pat)
            return f"{gname} = {gtype}, {extra}, policy-regex-filter={fallback_rx}"
        return f"{gname} = {gtype}, {extra}, policy-regex-filter={regex_pat}"

    lines = [
        f"# SmartRoute Hub · Shadowrocket 智能分流配置 ({profile.get('name', profile.get('id'))})",
        "# 全量 Google/AI 防送中 + ECS 8h 自动送中体检动态干净池(✅) + 单国粘性 fallback + 方案B(首页PROXY) + DoH",
        "",
        "[General]",
        "bypass-system = false",
        f"skip-proxy = {skip_proxy}",
        "tun-excluded-routes = 10.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24, 192.0.2.0/24, 192.88.99.0/24, 192.168.0.0/16, 198.51.100.0/24, 203.0.113.0/24, 224.0.0.0/4, 255.255.255.255/32, 239.255.255.250/32, ff02::fb/128",
        "dns-server = https://223.5.5.5/dns-query, https://120.53.53.53/dns-query",
        "direct-dns-server = https://223.5.5.5/dns-query, https://120.53.53.53/dns-query",
        "fallback-dns-server = https://1.1.1.1/dns-query, https://8.8.8.8/dns-query",
        "ipv6 = false",
        "prefer-ipv6 = false",
        "dns-direct-system = false",
        "icmp-auto-reply = true",
        "always-reject-url-rewrite = false",
        "private-ip-answer = true",
        "dns-direct-fallback-proxy = true",
        "udp-policy-not-supported-behaviour = REJECT",
        "use-local-host-item-for-proxy = false",
        "",
        "[Proxy Group]",
        f"{SR_MAIN} = select, {', '.join(sr_main_members)}",
        f"{SR_AI} = select, {', '.join(sr_ai_members)}",
        f"{SR_DOWNLOAD} = select, {', '.join(sr_download_members)}",
        f"{SR_DOWNLOAD_AUTO} = url-test, url=https://www.gstatic.com/generate_204, interval=300, timeout=8, tolerance=50, policy-regex-filter={re_download_fast}",
        f"{SR_UR} = select, policy-regex-filter=(UR-|家宽|家寬|住宅|Residential)",
        f"{SR_RELAY} = select, {', '.join(sr_relay_members)}",
        *(
            [f"{SR_RELAY_AUTO} = fallback, {', '.join(sr_relay_explicit)}, DIRECT, url=https://www.gstatic.com/generate_204, interval=600, timeout=8"]
            if sr_relay_explicit
            else []
        ),
        _sr_sticky_or_ded_line(SR_US_STICKY, "fallback", "us_sticky", re_us_clean),
        _sr_sticky_or_ded_line(SR_JP_STICKY, "fallback", "jp_sticky", re_jp_clean),
        _sr_sticky_or_ded_line(SR_SG_STICKY, "fallback", "sg_sticky", re_sg_clean),
        _sr_sticky_or_ded_line(SR_SG_DED, "url-test", "sg_ded", re_sg_clean),
        _sr_sticky_or_ded_line(SR_JP_DED, "url-test", "jp_ded", re_jp_clean),
        sr_us_infi_line,
        sr_reg_line,
        f"{SR_HK} = url-test, url=https://www.gstatic.com/generate_204, interval=300, timeout=8, tolerance=80, policy-regex-filter={re_alive_guard}.*(香港|HK)",
        f"{SR_JP} = url-test, url=https://www.gstatic.com/generate_204, interval=300, timeout=8, tolerance=80, policy-regex-filter={re_alive_guard}.*(日本|JP)",
        f"{SR_SG} = url-test, url=https://www.gstatic.com/generate_204, interval=300, timeout=8, tolerance=80, policy-regex-filter={re_alive_guard}.*(新加坡|SG)",
        f"{SR_US} = url-test, url=https://chatgpt.com/cdn-cgi/trace, interval=300, timeout=8, tolerance=80, policy-regex-filter={re_alive_guard}.*(美国|US)",
        f"{SR_TW} = url-test, url=https://www.gstatic.com/generate_204, interval=300, timeout=8, tolerance=80, policy-regex-filter={re_alive_guard}.*(台湾|TW)",
        f"{SR_UK} = url-test, url=https://www.gstatic.com/generate_204, interval=300, timeout=8, tolerance=80, policy-regex-filter={re_alive_guard}.*(英国|伦敦|UK)",
        f"{SR_KR} = url-test, url=https://www.gstatic.com/generate_204, interval=300, timeout=8, tolerance=80, policy-regex-filter={re_alive_guard}.*(韩国|首尔|KR)",
        *[
            f"{gname} = url-test, url={probe_url}, interval=300, timeout=8, tolerance=80, policy-regex-filter={re_alive_guard}.*{sr_rx}"
            for gname, sr_rx, probe_url in sr_dyn_defs
        ],
        f"{SR_ALL} = select, policy-regex-filter=^(?!.*(剩余|到期|INFI\\.pw|無法|官網)).*$",
        "",
        "[Rule]",
    ]

    tok = profile.get("token", "")
    sr_quic_policy = _effective_google_quic_policy(store, profile)
    if use_remote_rulesets and base_url and tok:
        b = base_url.rstrip("/")
        if pr:
            for d in pr["direct_domains"]:
                lines.append(f"DOMAIN-SUFFIX,{d},DIRECT")
            lines.append(f"RULE-SET,{b}/sub/{tok}/rules/personal-direct.list,DIRECT")
            lines.append(f"RULE-SET,{b}/sub/{tok}/rules/reject.list,REJECT")
        if sr_quic_policy == "proxy":
            lines.append(f"RULE-SET,{b}/sub/{tok}/rules/download-cdn.list,{SR_DOWNLOAD}")
            lines.extend(_build_shadowrocket_google_quic_rules(store, profile, SR_AI))
        else:
            lines.extend(_build_shadowrocket_google_quic_rules(store, profile, SR_AI))
            lines.append(f"RULE-SET,{b}/sub/{tok}/rules/download-cdn.list,{SR_DOWNLOAD}")
        lines.append(f"RULE-SET,{b}/sub/{tok}/rules/ai-google.list,{SR_AI}")
        lines.append(f"RULE-SET,{b}/sub/{tok}/rules/direct-bypass.list,DIRECT")
        lines.append(f"RULE-SET,{b}/sub/{tok}/rules/proxy.list,{SR_MAIN}")
        lines.append(f"RULE-SET,{b}/sub/{tok}/rules/direct.list,DIRECT")
    else:
        if pr:
            for rtype, val in pr["direct"]:
                lines.append(f"{rtype},{val},DIRECT,no-resolve" if rtype in ("IP-CIDR", "IP-CIDR6") else f"{rtype},{val},DIRECT")
            for rtype, val in pr["proxy"]:
                lines.append(f"{rtype},{val},{SR_MAIN}")
            for rtype, val in pr["reject"]:
                lines.append(f"{rtype},{val},REJECT")
        sr_dl_lines = [
            f"{rtype},{val},{SR_DOWNLOAD},no-resolve" if rtype in ("IP-CIDR", "IP-CIDR6") else f"{rtype},{val},{SR_DOWNLOAD}"
            for rtype, val in _get_download_cdn_rules(store, profile)
        ]
        if sr_quic_policy == "proxy":
            lines.extend(sr_dl_lines)
            lines.extend(_build_shadowrocket_google_quic_rules(store, profile, SR_AI))
        else:
            lines.extend(_build_shadowrocket_google_quic_rules(store, profile, SR_AI))
            lines.extend(sr_dl_lines)
        for rtype, val in get_merged_ai_google_rules(store):
            lines.append(f"{rtype},{val},{SR_AI},no-resolve" if rtype in ("IP-CIDR", "IP-CIDR6") else f"{rtype},{val},{SR_AI}")
        for rtype, val in _get_direct_bypass_rules(store, profile):
            lines.append(f"{rtype},{val},DIRECT,no-resolve" if rtype in ("IP-CIDR", "IP-CIDR6") else f"{rtype},{val},DIRECT")
        for rtype, val in GLOBAL_PROXY_RULES:
            lines.append(f"{rtype},{val},{SR_MAIN},no-resolve" if rtype in ("IP-CIDR", "IP-CIDR6") else f"{rtype},{val},{SR_MAIN}")
        for rtype, val in get_merged_cn_rules(store, max_inline=MAX_INLINE_CN_RULES):
            lines.append(f"{rtype},{val},DIRECT,no-resolve" if rtype in ("IP-CIDR", "IP-CIDR6") else f"{rtype},{val},DIRECT")
        for rtype, val in LAN_AND_CN_DIRECT_RULES:
            lines.append(f"{rtype},{val},DIRECT,no-resolve" if rtype in ("IP-CIDR", "IP-CIDR6") else f"{rtype},{val},DIRECT")

    lines.extend([
        "GEOIP,CN,DIRECT",
        f"FINAL,{SR_MAIN}",
        "",
        "[Host]",
        "localhost = 127.0.0.1",
        "",
        "[URL Rewrite]",
        "'^https?://(www.)?g.cn($|/.*)' 'https://www.google.com$2' 302",
        "'^https?://(www.)?google.cn($|/.*)' 'https://www.google.com$2' 302",
        "",
    ])
    return "\n".join(lines)


def _proxy_to_singbox_outbound(p: dict, detour_tag: str | None = None, no_anytls: bool = False) -> dict | None:
    t = (p.get("type") or "").lower()
    tag = p["name"]
    server = p.get("server")
    port = int(p.get("port", 443))
    if not server:
        return None

    ob: dict | None = None

    if t == "anytls":
        if no_anytls:
            return None
        tls: dict = {"enabled": True, "insecure": bool(p.get("skip-cert-verify", False))}
        if p.get("sni"):
            tls["server_name"] = str(p["sni"])
        if p.get("alpn"):
            tls["alpn"] = p["alpn"] if isinstance(p["alpn"], list) else [str(p["alpn"])]
        if p.get("client-fingerprint"):
            tls["utls"] = {"enabled": True, "fingerprint": str(p["client-fingerprint"])}
        ob = {
            "type": "anytls",
            "tag": tag,
            "server": server,
            "server_port": port,
            "password": str(p.get("password", "")),
            "idle_session_check_interval": "30s",
            "idle_session_timeout": "30s",
            "min_idle_session": 0,
            "tls": tls,
        }

    elif t == "vless":
        ob = {
            "type": "vless",
            "tag": tag,
            "server": server,
            "server_port": port,
            "uuid": str(p.get("uuid", "")),
        }
        if p.get("flow"):
            ob["flow"] = str(p["flow"])
        ro = p.get("reality-opts")
        if p.get("tls") or ro:
            tls = {"enabled": True, "insecure": bool(p.get("skip-cert-verify", False))}
            sni = p.get("servername") or p.get("sni")
            if sni:
                tls["server_name"] = str(sni)
            if p.get("client-fingerprint"):
                tls["utls"] = {"enabled": True, "fingerprint": str(p["client-fingerprint"])}
            if ro:
                tls["reality"] = {
                    "enabled": True,
                    "public_key": str(ro.get("public-key", "")),
                    "short_id": str(ro.get("short-id", "")),
                }
            ob["tls"] = tls
        net = p.get("network")
        if net == "ws":
            wo = p.get("ws-opts") or {}
            tr: dict = {"type": "ws", "path": str(wo.get("path") or "/")}
            if wo.get("headers"):
                tr["headers"] = dict(wo["headers"])
            ob["transport"] = tr
        elif net == "grpc":
            go = p.get("grpc-opts") or {}
            ob["transport"] = {"type": "grpc", "service_name": str(go.get("grpc-service-name", ""))}

    elif t == "hysteria2":
        tls = {"enabled": True, "insecure": bool(p.get("skip-cert-verify", True))}
        if p.get("sni"):
            tls["server_name"] = str(p["sni"])
        ob = {
            "type": "hysteria2",
            "tag": tag,
            "server": server,
            "password": str(p.get("password", "")),
            "tls": tls,
        }
        raw_ports = p.get("ports") or p.get("mport")
        if raw_ports:
            # sing-box 1.12 requires 'start:end' and forbids setting both server_port and server_ports
            sp_list = []
            for seg in str(raw_ports).split(","):
                seg = seg.strip().replace("-", ":")
                if seg:
                    sp_list.append(seg)
            if sp_list:
                ob["server_ports"] = sp_list
                ob["hop_interval"] = "30s"
            else:
                ob["server_port"] = port
        else:
            ob["server_port"] = port

    elif t == "http":
        ob = {
            "type": "http",
            "tag": tag,
            "server": server,
            "server_port": port,
        }
        if p.get("username"):
            ob["username"] = str(p["username"])
        if p.get("password"):
            ob["password"] = str(p["password"])
        if p.get("tls"):
            tls = {"enabled": True, "insecure": bool(p.get("skip-cert-verify", False))}
            if p.get("sni") or server:
                tls["server_name"] = str(p.get("sni") or server)
            ob["tls"] = tls

    elif t == "socks5":
        ob = {
            "type": "socks",
            "tag": tag,
            "server": server,
            "server_port": port,
            "version": "5",
        }
        if p.get("username"):
            ob["username"] = str(p["username"])
        if p.get("password"):
            ob["password"] = str(p["password"])

    elif t == "trojan":
        tls = {"enabled": True, "insecure": bool(p.get("skip-cert-verify", False))}
        if p.get("sni"):
            tls["server_name"] = str(p["sni"])
        ob = {
            "type": "trojan",
            "tag": tag,
            "server": server,
            "server_port": port,
            "password": str(p.get("password", "")),
            "tls": tls,
        }

    elif t == "ss":
        ob = {
            "type": "shadowsocks",
            "tag": tag,
            "server": server,
            "server_port": port,
            "method": str(p.get("cipher", "aes-128-gcm")),
            "password": str(p.get("password", "")),
        }

    elif t == "vmess":
        ob = {
            "type": "vmess",
            "tag": tag,
            "server": server,
            "server_port": port,
            "uuid": str(p.get("uuid", "")),
            "security": str(p.get("cipher", "auto")),
            "alter_id": int(p.get("alterId", 0)),
        }
        if p.get("tls"):
            tls = {"enabled": True, "insecure": bool(p.get("skip-cert-verify", False))}
            if p.get("servername") or p.get("sni"):
                tls["server_name"] = str(p.get("servername") or p.get("sni"))
            ob["tls"] = tls
        if p.get("network") == "ws":
            wo = p.get("ws-opts") or {}
            ob["transport"] = {"type": "ws", "path": str(wo.get("path") or "/"), "headers": dict(wo.get("headers") or {})}

    if ob and detour_tag:
        ob["detour"] = detour_tag
    return ob


def _rules_to_singbox_route(rule_tuples: list[tuple[str, str]], outbound: str) -> list[dict]:
    domains, suffixes, keywords, cidrs = [], [], [], []
    for rtype, val in rule_tuples:
        if rtype == "DOMAIN":
            domains.append(val)
        elif rtype == "DOMAIN-SUFFIX":
            suffixes.append(val)
        elif rtype == "DOMAIN-KEYWORD":
            keywords.append(val)
        elif rtype in ("IP-CIDR", "IP-CIDR6"):
            cidrs.append(val)
    out = []
    if domains or suffixes or keywords:
        entry: dict = {"action": "route", "outbound": outbound}
        if domains:
            entry["domain"] = domains
        if suffixes:
            entry["domain_suffix"] = suffixes
        if keywords:
            entry["domain_keyword"] = keywords
        out.append(entry)
    if cidrs:
        out.append({"ip_cidr": cidrs, "action": "route", "outbound": outbound})
    return out


def compile_singbox_json(
    store: ConfigStore,
    profile: dict,
    no_anytls: bool = False,
    base_url: str = "",
    sb_v14: bool = False,
) -> tuple[str, dict]:
    """Compile Sing-box 1.12+/1.14+ native JSON (Hiddify/SFA/SFI) with sticky single-country AI/Google exits."""
    raw_nodes, userinfo = collect_profile_nodes(store, profile)
    if no_anytls:
        nodes = [n for n in raw_nodes if (n.get("type") or "").lower() != "anytls"]
    else:
        nodes = raw_nodes
    audit_data = store.read_node_audit()
    cls = classify_nodes(nodes, audit_data)

    # First convert non-relay concrete airport outbounds so UR nodes can detour to a concrete leaf node
    # (Hiddify strips custom selector/urltest groups when importing sing-box JSON, so detouring to a selector group breaks Hiddify!)
    base_airport_obs = []
    for n in nodes:
        if not n.get("_meta", {}).get("use_relay"):
            ob = _proxy_to_singbox_outbound(n, detour_tag=None, no_anytls=no_anytls)
            if ob:
                base_airport_obs.append(ob)
    airport_valid_tags = {o["tag"] for o in base_airport_obs}
    unified_relay_candidates = (
        cls["relay_pool"] + cls["sg_sticky"] + cls["jp_sticky"] + cls["us_sticky"] + cls["airport"]
    )
    unified_concrete_relay_tag = next((t for t in unified_relay_candidates if t in airport_valid_tags), None)

    node_outbounds = list(base_airport_obs)
    has_relay = False
    for n in nodes:
        meta = n.get("_meta", {})
        if not meta.get("use_relay"):
            continue
        detour = unified_concrete_relay_tag
        if detour:
            has_relay = True
        ob = _proxy_to_singbox_outbound(n, detour_tag=detour, no_anytls=no_anytls)
        if ob:
            node_outbounds.append(ob)

    valid_tags = {o["tag"] for o in node_outbounds}
    flt = lambda lst: [x for x in lst if x in valid_tags]

    def sb_sticky_urltest(tag, members, url="https://www.gstatic.com/generate_204"):
        """High-tolerance, non-interrupting single-country sticky urltest (Sing-box equivalent of fallback)."""
        return {
            "type": "urltest",
            "tag": tag,
            "outbounds": members,
            "url": url,
            "interval": "15m",
            "tolerance": 500,
            "interrupt_exist_connections": False,
        }

    def sb_urltest(tag, members, url="https://www.gstatic.com/generate_204"):
        return {
            "type": "urltest",
            "tag": tag,
            "outbounds": members,
            "url": url,
            "interval": "5m",
            "tolerance": 80,
        }

    def sb_select(tag, members):
        return {
            "type": "selector",
            "tag": tag,
            "outbounds": members,
            "default": members[0],
        }

    sub_groups = []
    # Single-country sticky groups & UR selector
    if flt(cls["ur"]):
        sub_groups.append(sb_select(G_UR, flt(cls["ur"])))
    if flt(cls["us_sticky"]):
        sub_groups.append(sb_sticky_urltest(G_US_STICKY, flt(cls["us_sticky"])))
    if flt(cls["jp_sticky"]):
        sub_groups.append(sb_sticky_urltest(G_JP_STICKY, flt(cls["jp_sticky"])))
    if flt(cls["sg_sticky"]):
        sub_groups.append(sb_sticky_urltest(G_SG_STICKY, flt(cls["sg_sticky"])))

    for tag, members, url in [
        (G_DOWNLOAD_AUTO, flt(cls["download_fast"]), "https://www.gstatic.com/generate_204"),
        (G_SG_DED, flt(cls["sg_ded"]), "https://www.gstatic.com/generate_204"),
        (G_JP_DED, flt(cls["jp_ded"]), "https://www.gstatic.com/generate_204"),
        (G_US_INFI, flt(cls["us_infi"]), "https://chatgpt.com/cdn-cgi/trace"),
        (G_REG_AUTO, flt(cls["reg_auto"]), "https://www.gstatic.com/generate_204"),
        (G_HK, flt(cls["hk"]), "https://www.gstatic.com/generate_204"),
        (G_JP, flt(cls["jp"]), "https://www.gstatic.com/generate_204"),
        (G_SG, flt(cls["sg"]), "https://www.gstatic.com/generate_204"),
        (G_US, flt(cls["us"]), "https://chatgpt.com/cdn-cgi/trace"),
        (G_TW, flt(cls["tw"]), "https://www.gstatic.com/generate_204"),
        (G_UK, flt(cls["uk"]), "https://www.gstatic.com/generate_204"),
        (G_KR, flt(cls["kr"]), "https://www.gstatic.com/generate_204"),
        *[
            (gname, flt(members), probe_url)
            for _code, gname, probe_url, members in cls.get("dynamic_countries", [])
        ],
        (G_OTHER, flt(cls["other"]), "https://www.gstatic.com/generate_204"),
        (G_PK, flt(cls["pk"]), "https://www.cloudflare.com/cdn-cgi/trace"),
    ]:
        if members:
            sub_groups.append(sb_urltest(tag, members, url))

    all_valid = flt(cls["all"])
    sub_groups.append(sb_select(G_ALL, all_valid or ["DIRECT"]))
    sub_names = {g["tag"] for g in sub_groups}
    pick = lambda lst: [x for x in lst if x in sub_names]
    sb_dyn_names = [gname for _code, gname, _url, _m in cls.get("dynamic_countries", [])]

    main_choices = _uniq(
        pick([G_US_STICKY, G_JP_STICKY, G_SG_STICKY, G_REG_AUTO, G_UR, G_SG_DED, G_JP_DED, G_US_INFI])
        + flt(cls["ur"])
        + flt(cls["self_hosted"])
        + pick([G_HK, G_JP, G_SG, G_US, G_TW, G_UK, G_KR] + sb_dyn_names + [G_OTHER, G_PK, G_ALL])
        + ["DIRECT"]
    )
    valid_ai_targets = sub_names | set(flt(cls["ur"])) | set(flt(cls["self_hosted"])) | {G_MAIN}
    ai_first = _resolve_ai_first_choice(profile, cls, valid_ai_targets, G_MAIN)
    ai_choices = _uniq(
        ai_first
        + pick([G_US_STICKY, G_JP_STICKY, G_SG_STICKY, G_UR])
        + flt(cls["ur"])
        + flt(cls["self_hosted"])
        + [G_MAIN]
        + pick([G_US_INFI, G_US, G_JP_DED, G_SG_DED, G_JP, G_SG, G_UK, G_KR] + sb_dyn_names + [G_ALL])
    )
    sb_relay_pool = flt(cls["relay_pool"])
    relay_choices = _uniq(
        ([G_RELAY_AUTO] if sb_relay_pool else [])
        + pick([G_HK, G_TW, G_SG, G_JP, G_US, G_REG_AUTO, G_SG_STICKY, G_JP_STICKY, G_US_STICKY])
        + ["DIRECT"]
    )

    sb_download_choices = _uniq(
        pick([G_DOWNLOAD_AUTO, G_TW, G_SG, G_JP, G_SG_STICKY, G_JP_STICKY, G_US_STICKY, G_REG_AUTO])
        + [G_MAIN, "DIRECT"]
    )
    outbounds = [
        sb_select(G_MAIN, main_choices),
        sb_select(G_AI, ai_choices),
        sb_select(G_DOWNLOAD, sb_download_choices),
    ]
    if has_relay:
        outbounds.append(sb_select(G_RELAY, relay_choices))
        if sb_relay_pool:
            outbounds.append(sb_sticky_urltest(G_RELAY_AUTO, sb_relay_pool))
    outbounds.extend(sub_groups)
    outbounds.extend(node_outbounds)
    outbounds.append({"type": "direct", "tag": "DIRECT"})

    route_rules: list[dict] = [
        {"action": "sniff"},
        {"protocol": "dns", "action": "hijack-dns"},
        {"ip_is_private": True, "action": "route", "outbound": "DIRECT"},
    ]
    pr = get_personal_rules(store) if profile.get("include_personal_rules", False) else None
    if pr:
        route_rules.extend(_rules_to_singbox_route(pr["direct"], "DIRECT"))
        route_rules.extend(_rules_to_singbox_route(pr["proxy"], G_MAIN))
        if pr["reject"]:
            route_rules.append({"domain": [v for _, v in pr["reject"]], "action": "reject"})
    sb_quic_policy = _effective_google_quic_policy(store, profile)
    quic_rule = _build_singbox_google_quic_rule(store, profile, G_AI)
    sb_dl_rules = _rules_to_singbox_route(_get_download_cdn_rules(store, profile), G_DOWNLOAD)
    if sb_quic_policy == "proxy":
        route_rules.extend(sb_dl_rules)
        if quic_rule:
            route_rules.append(quic_rule)
    else:
        if quic_rule:
            route_rules.append(quic_rule)
        route_rules.extend(sb_dl_rules)
    route_rules.extend(_rules_to_singbox_route(get_merged_ai_google_rules(store), G_AI))
    route_rules.extend(_rules_to_singbox_route(_get_direct_bypass_rules(store, profile), "DIRECT"))
    route_rules.extend(_rules_to_singbox_route(GLOBAL_PROXY_RULES, G_MAIN))
    route_rules.extend(_rules_to_singbox_route(get_merged_cn_rules(store, max_inline=MAX_INLINE_CN_RULES), "DIRECT"))
    route_rules.extend(_rules_to_singbox_route(LAN_AND_CN_DIRECT_RULES, "DIRECT"))

    rule_sets = []
    http_clients = []
    if base_url:
        if sb_v14:
            # SR-PR2-01: sing-box 1.14+ requires explicit empty direct http_client (no detour field!) to avoid circular proxy boot EOF & deprecation warnings
            http_clients.append({"tag": "direct_http"})
            rule_sets.append({
                "tag": "geoip-cn",
                "type": "remote",
                "format": "binary",
                "url": f"{base_url.rstrip('/')}/static/geoip-cn.srs",
                "http_client": "direct_http",
            })
        else:
            # Hiddify v5.9.x / sing-box 1.12: retain download_detour="DIRECT" without 1.14-only http_clients
            rule_sets.append({
                "tag": "geoip-cn",
                "type": "remote",
                "format": "binary",
                "url": f"{base_url.rstrip('/')}/static/geoip-cn.srs",
                "download_detour": "DIRECT",
            })
        route_rules.append({"rule_set": ["geoip-cn"], "action": "route", "outbound": "DIRECT"})

    doc = {
        "log": {"level": "info", "timestamp": True},
        **({"http_clients": http_clients} if http_clients else {}),
        "dns": {
            "servers": [
                {"tag": "dns_proxy", "type": "https", "server": "1.1.1.1", "detour": G_MAIN},
                {"tag": "dns_direct", "type": "https", "server": "223.5.5.5"},
            ],
            "rules": [
                {"domain_suffix": [d.lstrip("+.") for d in DNS_PROTECT_DOMAINS], "server": "dns_proxy"},
                {
                    "domain_suffix": _uniq(
                        [
                            "cn",
                            *(pr["direct_domains"] if pr else []),
                            *(v for rt, v in _get_direct_bypass_rules(store, profile) if rt == "DOMAIN-SUFFIX"),
                            "aliyun.com",
                            "qq.com",
                            "bilibili.com",
                            "taobao.com",
                        ]
                    ),
                    "server": "dns_direct",
                },
            ],
            "final": "dns_proxy",
            "strategy": "ipv4_only",
        },
        "inbounds": [
            {
                "type": "tun",
                "tag": "tun-in",
                "address": ["172.19.0.1/30"],
                "auto_route": True,
                "strict_route": True,
            }
        ],
        "outbounds": outbounds,
        "route": {
            **({"rule_set": rule_sets} if rule_sets else {}),
            "rules": route_rules,
            "final": G_MAIN,
            "auto_detect_interface": True,
            "default_domain_resolver": "dns_direct",
        },
    }
    return json.dumps(doc, ensure_ascii=False, indent=2), userinfo


def compile_uri_list(store: ConfigStore, profile: dict, no_anytls: bool = False) -> tuple[str, dict]:
    nodes, userinfo = collect_profile_nodes(store, profile)
    uris = []
    for n in nodes:
        if no_anytls and (n.get("type") or "").lower() == "anytls":
            continue
        u = proxy_to_uri(n)
        if u:
            uris.append(u)
    raw = "\n".join(uris) + "\n"
    return base64.b64encode(raw.encode("utf-8")).decode("ascii"), userinfo


def _proxy_to_surfboard_line(p: dict, underlying: str | None = None) -> str | None:
    """Convert Clash Meta proxy dict into Surfboard [Proxy] line (skips unsupported protocols like anytls/vless)."""
    name = str(p.get("name", "")).replace("=", "-").replace(",", " ")
    t = (p.get("type") or "").lower()
    server = str(p.get("server", "")).strip()
    port = int(p.get("port", 0) or 0)
    if not name or not server or not port:
        return None

    extras: list[str] = []
    if underlying:
        extras.append(f"underlying-proxy={underlying}")

    if t == "ss":
        cipher = str(p.get("cipher", "aes-128-gcm"))
        pwd = str(p.get("password", ""))
        parts = [f"ss, {server}, {port}, encrypt-method={cipher}, password={pwd}"]
        if p.get("udp", True):
            parts.append("udp-relay=true")
        parts.extend(extras)
        return f"{name} = " + ", ".join(parts)

    if t == "vmess":
        uuid = str(p.get("uuid", ""))
        parts = [f"vmess, {server}, {port}, username={uuid}"]
        if p.get("tls"):
            parts.append("tls=true")
            sni = p.get("servername") or p.get("sni")
            if sni:
                parts.append(f"sni={sni}")
            if p.get("skip-cert-verify"):
                parts.append("skip-cert-verify=true")
        if p.get("network") == "ws":
            wo = p.get("ws-opts") or {}
            parts.append("ws=true")
            if wo.get("path"):
                parts.append(f"ws-path={wo['path']}")
            hdrs = wo.get("headers") or {}
            if hdrs.get("Host"):
                parts.append(f"ws-headers=Host:{hdrs['Host']}")
        if p.get("udp", True):
            parts.append("udp-relay=true")
        parts.extend(extras)
        return f"{name} = " + ", ".join(parts)

    if t == "trojan":
        pwd = str(p.get("password", ""))
        parts = [f"trojan, {server}, {port}, password={pwd}"]
        sni = p.get("sni") or p.get("servername")
        if sni:
            parts.append(f"sni={sni}")
        if p.get("skip-cert-verify"):
            parts.append("skip-cert-verify=true")
        if p.get("network") == "ws":
            wo = p.get("ws-opts") or {}
            parts.append("ws=true")
            if wo.get("path"):
                parts.append(f"ws-path={wo['path']}")
        parts.extend(extras)
        return f"{name} = " + ", ".join(parts)

    if t in ("http", "https"):
        proto = "https" if (t == "https" or p.get("tls")) else "http"
        user = str(p.get("username", ""))
        pwd = str(p.get("password", ""))
        parts = [f"{proto}, {server}, {port}, {user}, {pwd}"]
        if proto == "https":
            sni = p.get("sni") or server
            parts.append(f"sni={sni}")
            if p.get("skip-cert-verify"):
                parts.append("skip-cert-verify=true")
        parts.extend(extras)
        return f"{name} = " + ", ".join(parts)

    if t == "socks5":
        proto = "socks5-tls" if p.get("tls") else "socks5"
        user = str(p.get("username", ""))
        pwd = str(p.get("password", ""))
        parts = [f"{proto}, {server}, {port}, {user}, {pwd}"]
        if p.get("skip-cert-verify"):
            parts.append("skip-cert-verify=true")
        parts.extend(extras)
        return f"{name} = " + ", ".join(parts)

    if t == "hysteria2":
        pwd = str(p.get("password", ""))
        parts = [f"hysteria2, {server}, {port}, password={pwd}"]
        sni = p.get("sni") or p.get("servername")
        if sni:
            parts.append(f"sni={sni}")
        if p.get("skip-cert-verify", True):
            parts.append("skip-cert-verify=true")
        parts.extend(extras)
        return f"{name} = " + ", ".join(parts)

    return None


def compile_surfboard_conf(store: ConfigStore, profile: dict, base_url: str = "") -> tuple[str, dict]:
    """Compile Android Surfboard managed configuration (.conf) with 6h auto-update, sticky fallback groups, and anti-送中 rules."""
    nodes, userinfo = collect_profile_nodes(store, profile)
    audit_data = store.read_node_audit()
    cls = classify_nodes(nodes, audit_data)

    # Convert only Surfboard-supported proxies (ss, vmess, trojan, http(s), socks5, hysteria2)
    proxy_lines: list[str] = []
    valid_names: set[str] = set()
    has_relay = False
    for n in nodes:
        meta = n.get("_meta", {})
        underlying = G_RELAY if (meta.get("use_relay") and cls["airport"]) else None
        line = _proxy_to_surfboard_line(n, underlying=underlying)
        if line:
            clean_name = line.split("=", 1)[0].strip()
            valid_names.add(clean_name)
            proxy_lines.append(line)
            if underlying:
                has_relay = True

    def flt(lst: list[str]) -> list[str]:
        return _uniq([x.replace("=", "-").replace(",", " ") for x in lst if x.replace("=", "-").replace(",", " ") in valid_names])

    ur_list = flt(cls["ur"])
    self_hosted_list = flt(cls["self_hosted"])
    # Surfboard skips AnyTLS, so if US airport clean pool is empty, fall back to clean UR US residential node!
    us_sticky = flt(cls["us_sticky"]) or flt([n for n in cls["ur"] if REGION_RES["US"].search(n)]) or flt(cls["us"])
    jp_sticky = flt(cls["jp_sticky"]) or flt(cls["jp"])
    sg_sticky = flt(cls["sg_sticky"]) or flt(cls["sg"])
    reg_auto = flt(cls["reg_auto"])
    download_fast = flt(cls["download_fast"]) or flt(cls["jp_sticky"]) or flt(cls["sg_sticky"]) or reg_auto or flt(cls["all"])
    hk_list = flt(cls["hk"])
    jp_list = flt(cls["jp"])
    sg_list = flt(cls["sg"])
    us_list = flt(cls["us"])
    tw_list = flt(cls["tw"])
    uk_list = flt(cls["uk"])
    kr_list = flt(cls["kr"])
    all_list = flt(cls["all"]) or ["DIRECT"]

    group_lines: list[str] = []
    sub_names: set[str] = set()

    def add_sub(gname: str, gline: str) -> None:
        sub_names.add(gname)
        group_lines.append(gline)

    # SR-QA-01 / SR-PR2-02: Surfboard 2.37+ strictly requires http:// scheme for fallback/url-test probe URLs
    def _sf_http_url(u: str) -> str:
        s = str(u or "").strip() or "http://www.gstatic.com/generate_204"
        if s.lower().startswith("https://"):
            return "http://" + s[8:]
        return s

    sf_probe = "http://www.gstatic.com/generate_204"
    if ur_list:
        add_sub(G_UR, f"{G_UR} = select, {', '.join(ur_list)}")
    if us_sticky:
        add_sub(G_US_STICKY, f"{G_US_STICKY} = fallback, {', '.join(us_sticky)}, url={sf_probe}, interval=600, timeout=8")
    if jp_sticky:
        add_sub(G_JP_STICKY, f"{G_JP_STICKY} = fallback, {', '.join(jp_sticky)}, url={sf_probe}, interval=600, timeout=8")
    if sg_sticky:
        add_sub(G_SG_STICKY, f"{G_SG_STICKY} = fallback, {', '.join(sg_sticky)}, url={sf_probe}, interval=600, timeout=8")
    if download_fast:
        add_sub(G_DOWNLOAD_AUTO, f"{G_DOWNLOAD_AUTO} = url-test, {', '.join(download_fast)}, url={sf_probe}, interval=300, tolerance=50")
    if reg_auto:
        add_sub(G_REG_AUTO, f"{G_REG_AUTO} = url-test, {', '.join(reg_auto)}, url={sf_probe}, interval=300, tolerance=80")
    for gname, members in ((G_HK, hk_list), (G_JP, jp_list), (G_SG, sg_list), (G_US, us_list), (G_TW, tw_list), (G_UK, uk_list), (G_KR, kr_list)):
        if members:
            add_sub(gname, f"{gname} = url-test, {', '.join(members)}, url={sf_probe}, interval=300, tolerance=80")
    sf_dyn_names = []
    for _code, gname, probe_url, raw_members in cls.get("dynamic_countries", []):
        m_flt = flt(raw_members)
        if m_flt:
            add_sub(gname, f"{gname} = url-test, {', '.join(m_flt)}, url={_sf_http_url(probe_url)}, interval=300, tolerance=80")
            sf_dyn_names.append(gname)
    add_sub(G_ALL, f"{G_ALL} = select, {', '.join(all_list)}")

    pick = lambda names: [x for x in names if x in sub_names]
    main_choices = _uniq(pick([G_US_STICKY, G_JP_STICKY, G_SG_STICKY, G_REG_AUTO, G_UR]) + ur_list + self_hosted_list + pick([G_HK, G_JP, G_SG, G_US, G_TW, G_UK, G_KR] + sf_dyn_names + [G_ALL]) + ["DIRECT"])
    valid_ai = sub_names | set(ur_list) | set(self_hosted_list) | {G_MAIN}
    ai_first = _resolve_ai_first_choice(profile, cls, valid_ai, G_MAIN)
    ai_choices = _uniq(ai_first + pick([G_US_STICKY, G_JP_STICKY, G_SG_STICKY, G_UR]) + ur_list + self_hosted_list + [G_MAIN] + pick([G_US, G_JP, G_SG, G_UK, G_KR] + sf_dyn_names + [G_ALL]))
    sf_relay_pool = flt(cls["relay_pool"])
    relay_choices = _uniq(
        ([G_RELAY_AUTO] if sf_relay_pool else [])
        + pick([G_HK, G_TW, G_SG, G_JP, G_US, G_REG_AUTO, G_SG_STICKY, G_JP_STICKY])
        + ["DIRECT"]
    )

    sf_download_choices = _uniq(
        pick([G_DOWNLOAD_AUTO, G_TW, G_SG, G_JP, G_SG_STICKY, G_JP_STICKY, G_US_STICKY, G_REG_AUTO])
        + [G_MAIN, "DIRECT"]
    )
    top_groups = [
        f"{G_MAIN} = select, {', '.join(main_choices)}",
        f"{G_AI} = select, {', '.join(ai_choices)}",
        f"{G_DOWNLOAD} = select, {', '.join(sf_download_choices)}",
    ]
    if has_relay:
        top_groups.append(f"{G_RELAY} = select, {', '.join(relay_choices)}")
        if sf_relay_pool:
            top_groups.append(f"{G_RELAY_AUTO} = fallback, {', '.join(sf_relay_pool)}, DIRECT, url={sf_probe}, interval=600, timeout=8")

    tok = profile.get("token", "")
    lines: list[str] = []
    if base_url and tok:
        lines.append(f"#!MANAGED-CONFIG {base_url.rstrip('/')}/sub/{tok}/surfboard.conf interval=21600 strict=false")
    pr = get_personal_rules(store) if profile.get("include_personal_rules", False) else None
    sf_real_ip = "*.lan, *.local, time.*.com, ntp.*.com, +.argotunnel.com, +.cftunnel.com, +.trycloudflare.com"
    if pr:
        for d in pr["direct_domains"]:
            sf_real_ip += f", +.{d}, {d}"
    lines.extend([
        f"# SmartRoute Hub · Android Surfboard 托管配置 ({profile.get('name', profile.get('id'))})",
        "# 6h 自动同步 · ECS 8h 自动送中体检 + 单国粘性 fallback + Google/AI 全量防送中",
        "",
        "[General]",
        "loglevel = notify",
        "dns-server = 223.5.5.5, 119.29.29.29",
        "doh-server = https://223.5.5.5/dns-query, https://120.53.53.53/dns-query",
        "ipv6 = false",
        "skip-proxy = 127.0.0.1, 192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12, localhost, *.local",
        f"always-real-ip = {sf_real_ip}",
        "udp-policy-not-supported-behaviour = REJECT",
        "",
        "[Proxy]",
        "DIRECT = direct",
        "REJECT = reject",
        *proxy_lines,
        "",
        "[Proxy Group]",
        *top_groups,
        *group_lines,
        "",
        "[Rule]",
    ])

    if pr:
        for rtype, val in pr["direct"]:
            lines.append(f"{rtype},{val},DIRECT,no-resolve" if rtype in ("IP-CIDR", "IP-CIDR6") else f"{rtype},{val},DIRECT")
        for rtype, val in pr["proxy"]:
            lines.append(f"{rtype},{val},{G_MAIN}")
        for rtype, val in pr["reject"]:
            lines.append(f"{rtype},{val},REJECT")

    sf_quic_policy = _effective_google_quic_policy(store, profile)
    sf_dl_lines = [
        f"{rtype},{val},{G_DOWNLOAD},no-resolve" if rtype in ("IP-CIDR", "IP-CIDR6") else f"{rtype},{val},{G_DOWNLOAD}"
        for rtype, val in _get_download_cdn_rules(store, profile)
    ]
    if sf_quic_policy == "proxy":
        lines.extend(sf_dl_lines)
        lines.extend(_build_surfboard_google_quic_rules(store, profile, G_AI))
    else:
        lines.extend(_build_surfboard_google_quic_rules(store, profile, G_AI))
        lines.extend(sf_dl_lines)
    for rtype, val in get_merged_ai_google_rules(store):
        lines.append(f"{rtype},{val},{G_AI},no-resolve" if rtype in ("IP-CIDR", "IP-CIDR6") else f"{rtype},{val},{G_AI}")
    for rtype, val in _get_direct_bypass_rules(store, profile):
        lines.append(f"{rtype},{val},DIRECT,no-resolve" if rtype in ("IP-CIDR", "IP-CIDR6") else f"{rtype},{val},DIRECT")
    for rtype, val in GLOBAL_PROXY_RULES:
        lines.append(f"{rtype},{val},{G_MAIN},no-resolve" if rtype in ("IP-CIDR", "IP-CIDR6") else f"{rtype},{val},{G_MAIN}")
    for rtype, val in get_merged_cn_rules(store, max_inline=MAX_INLINE_CN_RULES):
        lines.append(f"{rtype},{val},DIRECT,no-resolve" if rtype in ("IP-CIDR", "IP-CIDR6") else f"{rtype},{val},DIRECT")
    for rtype, val in LAN_AND_CN_DIRECT_RULES:
        lines.append(f"{rtype},{val},DIRECT,no-resolve" if rtype in ("IP-CIDR", "IP-CIDR6") else f"{rtype},{val},DIRECT")

    lines.extend([
        "GEOIP,CN,DIRECT",
        f"FINAL,{G_MAIN}",
        "",
    ])
    return "\n".join(lines), userinfo

