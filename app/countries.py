"""Dynamic country & region registry shared by node_auditor and all multi-client compilers.

Automatically recognizes 35+ countries/regions from authoritative Google `Country version`
responses or node names, enabling dynamic per-country proxy group creation when upstreams
add new regions and clean removal when regions disappear.
"""

from dataclasses import dataclass
import re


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


# Ordered list: core 7 regions first (core_order 1..7), followed by dynamic global regions (100+)
COUNTRY_DEFS: tuple[CountryDef, ...] = (
    CountryDef(
        code="HK", flag="🇭🇰", zh_name="香港", group_name="🇭🇰 香港节点",
        sr_regex=r"(香港|HK|Hong\s*Kong)",
        name_re=re.compile(r"🇭🇰|香港|Hong\s*Kong|(?:^|[^A-Za-z])HK(?:[^A-Za-z]|$)", re.I),
        google_names=("hong kong",), core_order=1,
    ),
    CountryDef(
        code="JP", flag="🇯🇵", zh_name="日本", group_name="🇯🇵 日本节点",
        sr_regex=r"(日本|东京|東京|大阪|JP|Japan|Tokyo|Osaka)",
        name_re=re.compile(r"🇯🇵|日本|东京|東京|大阪|Japan|Tokyo|Osaka|(?:^|[^A-Za-z])JP(?:[^A-Za-z]|$)", re.I),
        google_names=("japan",), core_order=2,
    ),
    CountryDef(
        code="SG", flag="🇸🇬", zh_name="新加坡", group_name="🇸🇬 新加坡节点",
        sr_regex=r"(新加坡|狮城|獅城|SG|Singapore)",
        name_re=re.compile(r"🇸🇬|新加坡|狮城|獅城|Singapore|(?:^|[^A-Za-z])SG(?:[^A-Za-z]|$)", re.I),
        google_names=("singapore",), core_order=3,
    ),
    CountryDef(
        code="US", flag="🇺🇸", zh_name="美国", group_name="🇺🇸 美国节点",
        sr_regex=r"(美国|美國|洛杉矶|洛杉磯|圣何塞|矽谷|硅谷|西雅图|纽约|US|United\s*States)",
        name_re=re.compile(r"🇺🇸|美国|美國|洛杉矶|洛杉磯|圣何塞|硅谷|西雅图|纽约|United\s*States|(?:^|[^A-Za-z])US(?:[^A-Za-z]|$)", re.I),
        google_names=("united states",), probe_url="https://chatgpt.com/cdn-cgi/trace", core_order=4,
    ),
    CountryDef(
        code="TW", flag="🇹🇼", zh_name="台湾", group_name="🇹🇼 台湾节点",
        sr_regex=r"(台湾|台灣|台北|臺北|TW|Taiwan)",
        name_re=re.compile(r"🇹🇼|🇨🇳台湾|台[湾灣]|台北|臺北|Taiwan|(?:^|[^A-Za-z])TW(?:[^A-Za-z]|$)", re.I),
        google_names=("taiwan",), core_order=5,
    ),
    CountryDef(
        code="UK", flag="🇬🇧", zh_name="英国", group_name="🇬🇧 英国节点",
        sr_regex=r"(英国|英國|伦敦|倫敦|UK|United\s*Kingdom|Britain|London)",
        name_re=re.compile(r"🇬🇧|英国|英國|伦敦|倫敦|United\s*Kingdom|Britain|London|(?:^|[^A-Za-z])UK(?:[^A-Za-z]|$)", re.I),
        google_names=("united kingdom",), core_order=6,
    ),
    CountryDef(
        code="KR", flag="🇰🇷", zh_name="韩国", group_name="🇰🇷 韩国节点",
        sr_regex=r"(韩国|韓國|首尔|首爾|KR|Korea|Seoul)",
        name_re=re.compile(r"🇰🇷|韩国|韓國|首尔|首爾|Korea|Seoul|(?:^|[^A-Za-z])KR(?:[^A-Za-z]|$)", re.I),
        google_names=("south korea", "korea"), core_order=7,
    ),
    # --- Dynamic global countries auto-grouped whenever upstream nodes appear ---
    CountryDef(
        code="DE", flag="🇩🇪", zh_name="德国", group_name="🇩🇪 德国节点",
        sr_regex=r"(德国|德國|法兰克福|DE|Germany|Frankfurt)",
        name_re=re.compile(r"🇩🇪|德[国國]|法兰克福|法蘭克福|Germany|Frankfurt|(?:^|[^A-Za-z])DE(?:[^A-Za-z]|$)", re.I),
        google_names=("germany",),
    ),
    CountryDef(
        code="FR", flag="🇫🇷", zh_name="法国", group_name="🇫🇷 法国节点",
        sr_regex=r"(法国|法國|巴黎|FR|France|Paris)",
        name_re=re.compile(r"🇫🇷|法[国國]|巴黎|France|Paris|(?:^|[^A-Za-z])FR(?:[^A-Za-z]|$)", re.I),
        google_names=("france",),
    ),
    CountryDef(
        code="NL", flag="🇳🇱", zh_name="荷兰", group_name="🇳🇱 荷兰节点",
        sr_regex=r"(荷兰|荷蘭|阿姆斯特丹|NL|Netherlands|Amsterdam)",
        name_re=re.compile(r"🇳🇱|荷[兰蘭]|阿姆斯特丹|Netherlands|Amsterdam|(?:^|[^A-Za-z])NL(?:[^A-Za-z]|$)", re.I),
        google_names=("netherlands",),
    ),
    CountryDef(
        code="CA", flag="🇨🇦", zh_name="加拿大", group_name="🇨🇦 加拿大节点",
        sr_regex=r"(加拿大|多伦多|温哥华|CA|Canada|Toronto|Vancouver)",
        name_re=re.compile(r"🇨🇦|加拿大|多伦多|多倫多|温哥华|溫哥華|Canada|Toronto|Vancouver|(?:^|[^A-Za-z])CA(?:[^A-Za-z]|$)", re.I),
        google_names=("canada",),
    ),
    CountryDef(
        code="AU", flag="🇦🇺", zh_name="澳大利亚", group_name="🇦🇺 澳大利亚节点",
        sr_regex=r"(澳洲|澳大利亚|澳大利亞|悉尼|墨尔本|AU|Australia|Sydney)",
        name_re=re.compile(r"🇦🇺|澳洲|澳大利[亚亞]|悉尼|墨尔本|Australia|Sydney|(?:^|[^A-Za-z])AU(?:[^A-Za-z]|$)", re.I),
        google_names=("australia",),
    ),
    CountryDef(
        code="IN", flag="🇮🇳", zh_name="印度", group_name="🇮🇳 印度节点",
        sr_regex=r"(印度|孟买|IN|India|Mumbai)",
        name_re=re.compile(r"🇮🇳|印度|孟买|孟買|India|Mumbai|(?:^|[^A-Za-z])IN(?:[^A-Za-z]|$)", re.I),
        google_names=("india",),
    ),
    CountryDef(
        code="TR", flag="🇹🇷", zh_name="土耳其", group_name="🇹🇷 土耳其节点",
        sr_regex=r"(土耳其|伊斯坦布尔|TR|Turkey|Türkiye)",
        name_re=re.compile(r"🇹🇷|土耳其|伊斯坦布尔|Turkey|T[üu]rkiye|(?:^|[^A-Za-z])TR(?:[^A-Za-z]|$)", re.I),
        google_names=("turkey", "türkiye"),
    ),
    CountryDef(
        code="AR", flag="🇦🇷", zh_name="阿根廷", group_name="🇦🇷 阿根廷节点",
        sr_regex=r"(阿根廷|AR|Argentina)",
        name_re=re.compile(r"🇦🇷|阿根廷|Argentina|(?:^|[^A-Za-z])AR(?:[^A-Za-z]|$)", re.I),
        google_names=("argentina",),
    ),
    CountryDef(
        code="BR", flag="🇧🇷", zh_name="巴西", group_name="🇧🇷 巴西节点",
        sr_regex=r"(巴西|圣保罗|BR|Brazil)",
        name_re=re.compile(r"🇧🇷|巴西|圣保罗|聖保羅|Brazil|(?:^|[^A-Za-z])BR(?:[^A-Za-z]|$)", re.I),
        google_names=("brazil",),
    ),
    CountryDef(
        code="MY", flag="🇲🇾", zh_name="马来西亚", group_name="🇲🇾 马来西亚节点",
        sr_regex=r"(马来西亚|馬來西亞|大马|吉隆坡|MY|Malaysia)",
        name_re=re.compile(r"🇲🇾|马来西[亚亞]|馬來西亞|大马|吉隆坡|Malaysia|(?:^|[^A-Za-z])MY(?:[^A-Za-z]|$)", re.I),
        google_names=("malaysia",),
    ),
    CountryDef(
        code="TH", flag="🇹🇭", zh_name="泰国", group_name="🇹🇭 泰国节点",
        sr_regex=r"(泰国|泰國|曼谷|TH|Thailand|Bangkok)",
        name_re=re.compile(r"🇹🇭|泰[国國]|曼谷|Thailand|Bangkok|(?:^|[^A-Za-z])TH(?:[^A-Za-z]|$)", re.I),
        google_names=("thailand",),
    ),
    CountryDef(
        code="VN", flag="🇻🇳", zh_name="越南", group_name="🇻🇳 越南节点",
        sr_regex=r"(越南|胡志明|河内|VN|Vietnam)",
        name_re=re.compile(r"🇻🇳|越南|胡志明|河内|Vietnam|(?:^|[^A-Za-z])VN(?:[^A-Za-z]|$)", re.I),
        google_names=("vietnam",),
    ),
    CountryDef(
        code="PH", flag="🇵🇭", zh_name="菲律宾", group_name="🇵🇭 菲律宾节点",
        sr_regex=r"(菲律宾|菲律賓|马尼拉|PH|Philippines)",
        name_re=re.compile(r"🇵🇭|菲律[宾賓]|马尼拉|Philippines|(?:^|[^A-Za-z])PH(?:[^A-Za-z]|$)", re.I),
        google_names=("philippines",),
    ),
    CountryDef(
        code="ID", flag="🇮🇩", zh_name="印度尼西亚", group_name="🇮🇩 印尼节点",
        sr_regex=r"(印尼|印度尼西亚|雅加达|ID|Indonesia|Jakarta)",
        name_re=re.compile(r"🇮🇩|印尼|印度尼西[亚亞]|雅加达|Indonesia|Jakarta|(?:^|[^A-Za-z])ID(?:[^A-Za-z]|$)", re.I),
        google_names=("indonesia",),
    ),
    CountryDef(
        code="CH", flag="🇨🇭", zh_name="瑞士", group_name="🇨🇭 瑞士节点",
        sr_regex=r"(瑞士|苏黎世|CH|Switzerland|Zurich)",
        name_re=re.compile(r"🇨🇭|瑞士|苏黎世|Switzerland|Zurich|(?:^|[^A-Za-z])CH(?:[^A-Za-z]|$)", re.I),
        google_names=("switzerland",),
    ),
    CountryDef(
        code="SE", flag="🇸🇪", zh_name="瑞典", group_name="🇸🇪 瑞典节点",
        sr_regex=r"(瑞典|斯德哥尔摩|SE|Sweden)",
        name_re=re.compile(r"🇸🇪|瑞典|斯德哥尔摩|Sweden|(?:^|[^A-Za-z])SE(?:[^A-Za-z]|$)", re.I),
        google_names=("sweden",),
    ),
    CountryDef(
        code="IT", flag="🇮🇹", zh_name="意大利", group_name="🇮🇹 意大利节点",
        sr_regex=r"(意大利|米兰|IT|Italy|Milan)",
        name_re=re.compile(r"🇮🇹|意大利|義大[利利]|米兰|Italy|Milan|(?:^|[^A-Za-z])IT(?:[^A-Za-z]|$)", re.I),
        google_names=("italy",),
    ),
    CountryDef(
        code="ES", flag="🇪🇸", zh_name="西班牙", group_name="🇪🇸 西班牙节点",
        sr_regex=r"(西班牙|马德里|ES|Spain|Madrid)",
        name_re=re.compile(r"🇪🇸|西班牙|马德里|Spain|Madrid|(?:^|[^A-Za-z])ES(?:[^A-Za-z]|$)", re.I),
        google_names=("spain",),
    ),
    CountryDef(
        code="PL", flag="🇵🇱", zh_name="波兰", group_name="🇵🇱 波兰节点",
        sr_regex=r"(波兰|波蘭|华沙|PL|Poland)",
        name_re=re.compile(r"🇵🇱|波[兰蘭]|华沙|Poland|(?:^|[^A-Za-z])PL(?:[^A-Za-z]|$)", re.I),
        google_names=("poland",),
    ),
    CountryDef(
        code="IE", flag="🇮🇪", zh_name="爱尔兰", group_name="🇮🇪 爱尔兰节点",
        sr_regex=r"(爱尔兰|愛爾蘭|都柏林|IE|Ireland|Dublin)",
        name_re=re.compile(r"🇮🇪|[爱愛][尔爾][兰蘭]|都柏林|Ireland|Dublin|(?:^|[^A-Za-z])IE(?:[^A-Za-z]|$)", re.I),
        google_names=("ireland",),
    ),
    CountryDef(
        code="FI", flag="🇫🇮", zh_name="芬兰", group_name="🇫🇮 芬兰节点",
        sr_regex=r"(芬兰|芬蘭|赫尔辛基|FI|Finland)",
        name_re=re.compile(r"🇫🇮|芬[兰蘭]|赫尔辛基|Finland|(?:^|[^A-Za-z])FI(?:[^A-Za-z]|$)", re.I),
        google_names=("finland",),
    ),
    CountryDef(
        code="NO", flag="🇳🇴", zh_name="挪威", group_name="🇳🇴 挪威节点",
        sr_regex=r"(挪威|奥斯陆|NO|Norway)",
        name_re=re.compile(r"🇳🇴|挪威|奥斯陆|Norway|(?:^|[^A-Za-z])NO(?:[^A-Za-z]|$)", re.I),
        google_names=("norway",),
    ),
    CountryDef(
        code="RU", flag="🇷🇺", zh_name="俄罗斯", group_name="🇷🇺 俄罗斯节点",
        sr_regex=r"(俄罗斯|俄羅斯|莫斯科|RU|Russia|Moscow)",
        name_re=re.compile(r"🇷🇺|俄[罗羅]斯|莫斯科|Russia|Moscow|(?:^|[^A-Za-z])RU(?:[^A-Za-z]|$)", re.I),
        google_names=("russia",),
    ),
    CountryDef(
        code="AE", flag="🇦🇪", zh_name="阿联酋", group_name="🇦🇪 阿联酋节点",
        sr_regex=r"(阿联酋|迪拜|AE|UAE|Dubai)",
        name_re=re.compile(r"🇦🇪|阿联酋|阿聯酋|迪拜|Dubai|UAE|United Arab Emirates|(?:^|[^A-Za-z])AE(?:[^A-Za-z]|$)", re.I),
        google_names=("united arab emirates",),
    ),
    CountryDef(
        code="ZA", flag="🇿🇦", zh_name="南非", group_name="🇿🇦 南非节点",
        sr_regex=r"(南非|约翰内斯堡|ZA|South\s*Africa)",
        name_re=re.compile(r"🇿🇦|南非|约翰内斯堡|South\s*Africa|(?:^|[^A-Za-z])ZA(?:[^A-Za-z]|$)", re.I),
        google_names=("south africa",),
    ),
    CountryDef(
        code="MX", flag="🇲🇽", zh_name="墨西哥", group_name="🇲🇽 墨西哥节点",
        sr_regex=r"(墨西哥|MX|Mexico)",
        name_re=re.compile(r"🇲🇽|墨西哥|Mexico|(?:^|[^A-Za-z])MX(?:[^A-Za-z]|$)", re.I),
        google_names=("mexico",),
    ),
    CountryDef(
        code="NZ", flag="🇳🇿", zh_name="新西兰", group_name="🇳🇿 新西兰节点",
        sr_regex=r"(新西兰|紐西蘭|奥克兰|NZ|New\s*Zealand)",
        name_re=re.compile(r"🇳🇿|新西[兰蘭]|紐西蘭|奥克兰|New\s*Zealand|(?:^|[^A-Za-z])NZ(?:[^A-Za-z]|$)", re.I),
        google_names=("new zealand",),
    ),
    CountryDef(
        code="CL", flag="🇨🇱", zh_name="智利", group_name="🇨🇱 智利节点",
        sr_regex=r"(智利|圣地亚哥|CL|Chile)",
        name_re=re.compile(r"🇨🇱|智利|Chile|(?:^|[^A-Za-z])CL(?:[^A-Za-z]|$)", re.I),
        google_names=("chile",),
    ),
    CountryDef(
        code="IL", flag="🇮🇱", zh_name="以色列", group_name="🇮🇱 以色列节点",
        sr_regex=r"(以色列|特拉维夫|IL|Israel)",
        name_re=re.compile(r"🇮🇱|以色列|Israel|(?:^|[^A-Za-z])IL(?:[^A-Za-z]|$)", re.I),
        google_names=("israel",),
    ),
    CountryDef(
        code="PK", flag="🇵🇰", zh_name="巴基斯坦", group_name="🇵🇰 巴基斯坦专线",
        sr_regex=r"(巴基斯坦|卡拉奇|PK|Pakistan)",
        name_re=re.compile(r"🇵🇰|巴基斯坦|Pakistan|pk-edge|(?:^|[^A-Za-z])PK(?:[^A-Za-z]|$)", re.I),
        google_names=("pakistan",), probe_url="https://www.cloudflare.com/cdn-cgi/trace",
    ),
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
