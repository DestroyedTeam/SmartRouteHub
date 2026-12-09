"""Dynamic country & region registry shared by node_auditor and all multi-client compilers.

Automatically recognizes 35+ countries/regions from authoritative Google `Country version`
responses or node names, enabling dynamic per-country proxy group creation when upstreams
add new regions and clean removal when regions disappear.
"""

from dataclasses import dataclass
import re


def _iso_b(code: str) -> str:
    """Strict non-ASCII-letter boundary around 2-letter ISO codes so IE/PL never match IEPL, DE never matches DEDICATED, etc."""
    return rf"(?:^|[^A-Za-z]){code}(?:[^A-Za-z]|$)"


@dataclass(frozen=True)
class CountryDef:
    code: str
    flag: str
    zh_name: str
    group_name: str
    sr_regex: str
    name_re: re.Pattern
    google_names: tuple[str, ...]
    probe_url: str = "https://www.gstatic.com/generate_204"
    core_order: int = 100


def _make_country(
    code: str,
    flag: str,
    zh_name: str,
    group_name: str,
    tokens: str,
    google_names: tuple[str, ...],
    probe_url: str = "https://www.gstatic.com/generate_204",
    core_order: int = 100,
) -> CountryDef:
    pat = rf"(?:{flag}|{tokens}|{_iso_b(code)})"
    return CountryDef(
        code=code,
        flag=flag,
        zh_name=zh_name,
        group_name=group_name,
        sr_regex=pat,
        name_re=re.compile(pat, re.I),
        google_names=google_names,
        probe_url=probe_url,
        core_order=core_order,
    )


# Ordered list: core 7 regions first (core_order 1..7), followed by dynamic global regions (100+)
COUNTRY_DEFS: tuple[CountryDef, ...] = (
    _make_country("HK", "🇭🇰", "香港", "🇭🇰 香港节点", r"香港|Hong\s*Kong", ("hong kong",), core_order=1),
    _make_country("JP", "🇯🇵", "日本", "🇯🇵 日本节点", r"日本|东京|東京|大阪|Japan|Tokyo|Osaka", ("japan",), core_order=2),
    _make_country("SG", "🇸🇬", "新加坡", "🇸🇬 新加坡节点", r"新加坡|狮城|獅城|Singapore", ("singapore",), core_order=3),
    _make_country("US", "🇺🇸", "美国", "🇺🇸 美国节点", r"美国|美國|洛杉矶|洛杉磯|圣何塞|矽谷|硅谷|西雅图|纽约|United\s*States", ("united states",), probe_url="https://chatgpt.com/cdn-cgi/trace", core_order=4),
    _make_country("TW", "🇹🇼", "台湾", "🇹🇼 台湾节点", r"🇨🇳台湾|台[湾灣]|台北|臺北|Taiwan", ("taiwan",), core_order=5),
    _make_country("UK", "🇬🇧", "英国", "🇬🇧 英国节点", r"英国|英國|伦敦|倫敦|United\s*Kingdom|Britain|London", ("united kingdom",), core_order=6),
    _make_country("KR", "🇰🇷", "韩国", "🇰🇷 韩国节点", r"韩国|韓國|首尔|首爾|Korea|Seoul", ("south korea", "korea"), core_order=7),
    # --- Dynamic global countries auto-grouped whenever upstream nodes appear ---
    _make_country("DE", "🇩🇪", "德国", "🇩🇪 德国节点", r"德[国國]|法兰克福|法蘭克福|Germany|Frankfurt", ("germany",)),
    _make_country("FR", "🇫🇷", "法国", "🇫🇷 法国节点", r"法[国國]|巴黎|France|Paris", ("france",)),
    _make_country("NL", "🇳🇱", "荷兰", "🇳🇱 荷兰节点", r"荷[兰蘭]|阿姆斯特丹|Netherlands|Amsterdam", ("netherlands",)),
    _make_country("CA", "🇨🇦", "加拿大", "🇨🇦 加拿大节点", r"加拿大|多伦多|多倫多|温哥华|溫哥華|Canada|Toronto|Vancouver", ("canada",)),
    _make_country("AU", "🇦🇺", "澳大利亚", "🇦🇺 澳大利亚节点", r"澳洲|澳大利[亚亞]|悉尼|墨尔本|Australia|Sydney", ("australia",)),
    _make_country("IN", "🇮🇳", "印度", "🇮🇳 印度节点", r"印度|孟买|孟買|India|Mumbai", ("india",)),
    _make_country("TR", "🇹🇷", "土耳其", "🇹🇷 土耳其节点", r"土耳其|伊斯坦布尔|Turkey|T[üu]rkiye", ("turkey", "türkiye")),
    _make_country("AR", "🇦🇷", "阿根廷", "🇦🇷 阿根廷节点", r"阿根廷|Argentina", ("argentina",)),
    _make_country("BR", "🇧🇷", "巴西", "🇧🇷 巴西节点", r"巴西|圣保罗|聖保羅|Brazil", ("brazil",)),
    _make_country("MY", "🇲🇾", "马来西亚", "🇲🇾 马来西亚节点", r"马来西[亚亞]|馬來西亞|大马|吉隆坡|Malaysia", ("malaysia",)),
    _make_country("TH", "🇹🇭", "泰国", "🇹🇭 泰国节点", r"泰[国國]|曼谷|Thailand|Bangkok", ("thailand",)),
    _make_country("VN", "🇻🇳", "越南", "🇻🇳 越南节点", r"越南|胡志明|河内|Vietnam", ("vietnam",)),
    _make_country("PH", "🇵🇭", "菲律宾", "🇵🇭 菲律宾节点", r"菲律[宾賓]|马尼拉|Philippines", ("philippines",)),
    _make_country("ID", "🇮🇩", "印度尼西亚", "🇮🇩 印尼节点", r"印尼|印度尼西[亚亞]|雅加达|Indonesia|Jakarta", ("indonesia",)),
    _make_country("CH", "🇨🇭", "瑞士", "🇨🇭 瑞士节点", r"瑞士|苏黎世|Switzerland|Zurich", ("switzerland",)),
    _make_country("SE", "🇸🇪", "瑞典", "🇸🇪 瑞典节点", r"瑞典|斯德哥尔摩|Sweden", ("sweden",)),
    _make_country("IT", "🇮🇹", "意大利", "🇮🇹 意大利节点", r"意大利|義大[利利]|米兰|Italy|Milan", ("italy",)),
    _make_country("ES", "🇪🇸", "西班牙", "🇪🇸 西班牙节点", r"西班牙|马德里|Spain|Madrid", ("spain",)),
    _make_country("PL", "🇵🇱", "波兰", "🇵🇱 波兰节点", r"波[兰蘭]|华沙|Poland", ("poland",)),
    _make_country("IE", "🇮🇪", "爱尔兰", "🇮🇪 爱尔兰节点", r"[爱愛][尔爾][兰蘭]|都柏林|Ireland|Dublin", ("ireland",)),
    _make_country("FI", "🇫🇮", "芬兰", "🇫🇮 芬兰节点", r"芬[兰蘭]|赫尔辛基|Finland", ("finland",)),
    _make_country("NO", "🇳🇴", "挪威", "🇳🇴 挪威节点", r"挪威|奥斯陆|Norway", ("norway",)),
    _make_country("RU", "🇷🇺", "俄罗斯", "🇷🇺 俄罗斯节点", r"俄[罗羅]斯|莫斯科|Russia|Moscow", ("russia",)),
    _make_country("AE", "🇦🇪", "阿联酋", "🇦🇪 阿联酋节点", r"阿联酋|阿聯酋|迪拜|Dubai|United\s*Arab\s*Emirates|(?:^|[^A-Za-z])UAE(?:[^A-Za-z]|$)", ("united arab emirates",)),
    _make_country("ZA", "🇿🇦", "南非", "🇿🇦 南非节点", r"南非|约翰内斯堡|South\s*Africa", ("south africa",)),
    _make_country("MX", "🇲🇽", "墨西哥", "🇲🇽 墨西哥节点", r"墨西哥|Mexico", ("mexico",)),
    _make_country("NZ", "🇳🇿", "新西兰", "🇳🇿 新西兰节点", r"新西[兰蘭]|紐西蘭|奥克兰|New\s*Zealand", ("new zealand",)),
    _make_country("CL", "🇨🇱", "智利", "🇨🇱 智利节点", r"智利|圣地亚哥|Chile", ("chile",)),
    _make_country("IL", "🇮🇱", "以色列", "🇮🇱 以色列节点", r"以色列|特拉维夫|Israel", ("israel",)),
    _make_country("PK", "🇵🇰", "巴基斯坦", "🇵🇰 巴基斯坦专线", r"巴基斯坦|卡拉奇|Pakistan|pk-edge", ("pakistan",), probe_url="https://www.cloudflare.com/cdn-cgi/trace"),
)

COUNTRY_BY_CODE: dict[str, CountryDef] = {c.code: c for c in COUNTRY_DEFS}
CORE_COUNTRY_CODES: tuple[str, ...] = ("HK", "JP", "SG", "US", "TW", "UK", "KR")
DYNAMIC_COUNTRY_CODES: tuple[str, ...] = tuple(
    c.code for c in COUNTRY_DEFS if c.code not in CORE_COUNTRY_CODES and c.code != "PK"
)

GOOGLE_COUNTRY_TO_CODE: dict[str, str] = {"china": "CN", "macao": "MO", "macau": "MO"}
for _c in COUNTRY_DEFS:
    for _g in _c.google_names:
        GOOGLE_COUNTRY_TO_CODE[_g.lower()] = _c.code


def detect_country_code(name: str, google_country: str = "") -> str:
    """Resolve canonical country code from authoritative Google Country version (excluding CN) or node name."""
    gc = (google_country or "").strip().lower()
    if gc in GOOGLE_COUNTRY_TO_CODE and GOOGLE_COUNTRY_TO_CODE[gc] not in ("CN", "MO"):
        return GOOGLE_COUNTRY_TO_CODE[gc]
    for c in COUNTRY_DEFS:
        if c.name_re.search(name or ""):
            return c.code
    return "OTHER"
