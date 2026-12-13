"""Canonical routing rules, DNS protection lists, and suffix-pruning merger shared across Clash Meta, Shadowrocket, Karing, and Sing-box."""

import ipaddress
import re

# Generic infrastructure defaults for personal/operator profiles (safe for public repositories).
# Operator-specific private domains, IPs, and custom rules are loaded at runtime from
# `<SR_DATA_DIR>/personal-rules.yaml` or `hub-config.yaml -> personal_rules` (never committed plaintext).
DEFAULT_PERSONAL_DIRECT_RULES = [
    ("DOMAIN-SUFFIX", "aliyun.com"),
    ("DOMAIN-SUFFIX", "argotunnel.com"),
    ("DOMAIN-SUFFIX", "cftunnel.com"),
    ("DOMAIN-SUFFIX", "trycloudflare.com"),
    ("DOMAIN-SUFFIX", "steamserver.net"),
]

DEFAULT_PERSONAL_PROCESS_DIRECT_RULES = [
    ("PROCESS-NAME", "cloudflared"),
]

DEFAULT_PERSONAL_PROXY_RULES: list[tuple[str, str]] = []

DEFAULT_PERSONAL_REJECT_RULES: list[tuple[str, str]] = []

# Domestic encrypted DNS server IPs MUST always route DIRECT (no-resolve) before AI/proxy rules
# so Mihomo with respect-rules: true resolves proxy-server-nameserver & direct-nameserver with zero deadlock.
DOMESTIC_DNS_DIRECT_IPS = [
    ("IP-CIDR", "223.5.5.5/32"),
    ("IP-CIDR", "223.6.6.6/32"),
    ("IP-CIDR", "120.53.53.53/32"),
    ("IP-CIDR", "119.29.29.29/32"),
]

# Overseas anti-fraud / anti-proxy portals & domestic-served CDN download hosts that reject proxy IPs.
# Only domains verified directly reachable from China mainland are listed here
# (GFW-blocked roots such as bandwagonhost.com and cloudcone.com are intentionally excluded).
ANTI_FRAUD_DIRECT_RULES = [
    ("DOMAIN-SUFFIX", "dmit.io"),
    ("DOMAIN-SUFFIX", "bwh81.net"),
    ("DOMAIN-SUFFIX", "bwh88.net"),
    ("DOMAIN-SUFFIX", "bwh89.net"),
    ("DOMAIN-SUFFIX", "kiwivm.64clouds.com"),
    ("DOMAIN-SUFFIX", "racknerd.com"),
    ("DOMAIN-SUFFIX", "greencloudvps.com"),
    ("DOMAIN-SUFFIX", "dl.steam.clngaa.com"),
    ("DOMAIN-SUFFIX", "xz.pphimalayanrt.com"),
]

# Pure static binary / package / auto-updater download CDNs routed to the dedicated
# high-bandwidth, clean, non-HK download group (⚡ 高速下载 CDN) BEFORE AI_GOOGLE_RULES
# and GLOBAL_PROXY_RULES so large 100MB-500MB installers never stall on low-bandwidth
# sticky US AI nodes.
# SECURITY INVARIANT: Strictly exact `DOMAIN` matches ONLY! Login, OAuth, account,
# and API inference hosts (claude.ai, api.anthropic.com, chatgpt.com, auth.openai.com,
# api.openai.com, accounts.google.com, antigravity.google, generativelanguage.googleapis.com,
# cdn.oaistatic.com, cursor.com, github.com, pypi.org) MUST remain untouched in their
# respective AI/Main groups.
HIGH_SPEED_DOWNLOAD_RULES = [
    # Anthropic / Claude Code static release binaries (320MB+)
    ("DOMAIN", "downloads.claude.ai"),
    # OpenAI / Codex CLI / ChatGPT Desktop Sparkle update packages
    ("DOMAIN", "releases.openai.com"),
    ("DOMAIN", "persistent.oaistatic.com"),
    # Antigravity CLI & Desktop / Google public static binary CDNs
    ("DOMAIN", "storage.googleapis.com"),
    ("DOMAIN", "antigravity-cli-auto-updater-974169037036.us-central1.run.app"),
    ("DOMAIN", "antigravity-hub-auto-updater-974169037036.us-central1.run.app"),
    ("DOMAIN", "dl.google.com"),
    ("DOMAIN", "edgedl.me.gvt1.com"),
    ("DOMAIN", "redirector.gvt1.com"),
    # Cursor IDE static installer / update CDNs
    ("DOMAIN", "downloads.cursor.com"),
    ("DOMAIN", "cursor.blob.core.windows.net"),
    # GitHub Releases / Homebrew / Containers / Developer package CDNs
    ("DOMAIN", "release-assets.githubusercontent.com"),
    ("DOMAIN", "objects.githubusercontent.com"),
    ("DOMAIN", "pkg-containers.githubusercontent.com"),
    ("DOMAIN", "codeload.github.com"),
    ("DOMAIN", "ghcr.io"),
    ("DOMAIN", "cdn.playwright.dev"),
    ("DOMAIN", "registry.npmjs.org"),
    ("DOMAIN", "files.pythonhosted.org"),
]

# Google/AI QUIC is deliberately conservative by default.  `reject` forces a
# TCP retry for the known Google/AI surface; `proxy` sends UDP/443 directly to
# the Google/AI group; `allow` leaves the normal domain/IP rules in charge.
# The profile-level `google_quic_policy` overrides the site default while the
# legacy `block_quic_udp443` boolean remains supported for old profiles.
DEFAULT_GOOGLE_QUIC_POLICY = "reject"
GOOGLE_QUIC_DOMAIN_KEYWORDS = ("google", "youtube")
GOOGLE_QUIC_DOMAIN_SUFFIXES = (
    "googlevideo.com",
    "gstatic.com",
    "gvt1.com",
    "gvt2.com",
    "1e100.net",
    "goog",
    "openai.com",
    "chatgpt.com",
    "anthropic.com",
    "claude.ai",
)
GOOGLE_QUIC_CLASH_MATCHERS = tuple(
    [f"(DOMAIN-KEYWORD,{v})" for v in GOOGLE_QUIC_DOMAIN_KEYWORDS]
    + [f"(DOMAIN-SUFFIX,{v})" for v in GOOGLE_QUIC_DOMAIN_SUFFIXES]
)

# Exhaustive AI & Google anti-送中 baseline rules (merged with live upstream MetaCubeX + blackmatrix7 rulesets)
# Strictly placed BEFORE LAN_AND_CN_DIRECT_RULES (DOMAIN-SUFFIX,cn) and GEOIP,CN,DIRECT.
AI_GOOGLE_RULES = [
    # --- OpenAI / ChatGPT / Sora / Arkose / LiveKit ---
    ("DOMAIN-SUFFIX", "openai.com"),
    ("DOMAIN-SUFFIX", "chatgpt.com"),
    ("DOMAIN-SUFFIX", "oaistatic.com"),
    ("DOMAIN-SUFFIX", "oaiusercontent.com"),
    ("DOMAIN-SUFFIX", "sora.com"),
    ("DOMAIN-SUFFIX", "ai.com"),
    ("DOMAIN-SUFFIX", "chatgpt.livekit.cloud"),
    ("DOMAIN-SUFFIX", "host.livekit.cloud"),
    ("DOMAIN-SUFFIX", "turn.livekit.cloud"),
    ("DOMAIN-SUFFIX", "arkoselabs.com"),
    ("DOMAIN-SUFFIX", "statsig.com"),
    ("DOMAIN-SUFFIX", "statsigapi.net"),
    ("DOMAIN-SUFFIX", "featuregates.org"),
    ("DOMAIN-SUFFIX", "auth0.com"),
    ("DOMAIN-SUFFIX", "identrust.com"),
    ("DOMAIN-SUFFIX", "intercom.io"),
    ("DOMAIN-SUFFIX", "intercomcdn.com"),
    ("DOMAIN-SUFFIX", "launchdarkly.com"),
    ("DOMAIN-SUFFIX", "observeit.net"),
    ("DOMAIN-SUFFIX", "segment.io"),
    ("DOMAIN-SUFFIX", "sentry.io"),
    ("DOMAIN-SUFFIX", "stripe.com"),
    ("DOMAIN", "chat.openai.com.cdn.cloudflare.net"),
    ("DOMAIN", "challenges.cloudflare.com"),
    ("DOMAIN", "browser-intake-datadoghq.com"),
    ("DOMAIN", "static.cloudflareinsights.com"),
    ("DOMAIN", "openaiapi-site.azureedge.net"),
    ("DOMAIN", "openaicom.imgix.net"),
    ("DOMAIN", "openaicomproductionae4b.blob.core.windows.net"),
    ("DOMAIN", "production-openaicom-storage.azureedge.net"),
    ("DOMAIN", "openaiassets.blob.core.windows.net"),
    ("DOMAIN-KEYWORD", "openaicom-api"),
    # --- Anthropic / Claude ---
    ("DOMAIN-SUFFIX", "anthropic.com"),
    ("DOMAIN-SUFFIX", "ant.dev"),
    ("DOMAIN-SUFFIX", "claude.ai"),
    ("DOMAIN-SUFFIX", "claude.com"),
    ("DOMAIN-SUFFIX", "claudeusercontent.com"),
    ("DOMAIN", "cdn.usefathom.com"),
    ("DOMAIN", "servd-anthropic-website.b-cdn.net"),
    # --- Google Core / Email / Mobile Auth / Passkeys / Account Manager ---
    ("DOMAIN-SUFFIX", "google.com"),
    ("DOMAIN-SUFFIX", "google.com.sg"),
    ("DOMAIN-SUFFIX", "google.com.jp"),
    ("DOMAIN-SUFFIX", "google.com.hk"),
    ("DOMAIN-SUFFIX", "google.com.tw"),
    ("DOMAIN-SUFFIX", "google.co.jp"),
    ("DOMAIN-SUFFIX", "google.co.uk"),
    ("DOMAIN-SUFFIX", "google.cn"),
    ("DOMAIN-SUFFIX", "googleapis.com"),
    ("DOMAIN-SUFFIX", "googleapis.cn"),
    ("DOMAIN-SUFFIX", "gstatic.com"),
    ("DOMAIN-SUFFIX", "gstatic.cn"),
    ("DOMAIN-SUFFIX", "googleusercontent.com"),
    ("DOMAIN-SUFFIX", "googlevideo.com"),
    ("DOMAIN-SUFFIX", "ggpht.com"),
    ("DOMAIN-SUFFIX", "ggpht.cn"),
    ("DOMAIN-SUFFIX", "gmail.com"),
    ("DOMAIN-SUFFIX", "goog"),
    ("DOMAIN-SUFFIX", "gle"),
    ("DOMAIN-SUFFIX", "g.co"),
    ("DOMAIN-SUFFIX", "goo.gl"),
    ("DOMAIN-SUFFIX", "g.dev"),
    ("DOMAIN-SUFFIX", "g.page"),
    ("DOMAIN-SUFFIX", "page.link"),
    ("DOMAIN-SUFFIX", "1e100.net"),
    ("DOMAIN-SUFFIX", "oauthz.com"),
    ("DOMAIN-SUFFIX", "digitalassetlinks.org"),
    ("DOMAIN-SUFFIX", "keytransparency.com"),
    ("DOMAIN-SUFFIX", "keytransparency.org"),
    ("DOMAIN-SUFFIX", "keytransparency.foo"),
    ("DOMAIN-SUFFIX", "certificate-transparency.org"),
    ("DOMAIN-SUFFIX", "certificate-transparency.dev"),
    ("DOMAIN-SUFFIX", "gsuite.com"),
    ("DOMAIN-SUFFIX", "wallet.com"),
    ("DOMAIN", "docs.new"),
    ("DOMAIN", "sheets.new"),
    ("DOMAIN", "slides.new"),
    ("DOMAIN", "meet.new"),
    ("DOMAIN-SUFFIX", "withgoogle.com"),
    ("DOMAIN-SUFFIX", "xn--ngstr-lra8j.com"),
    ("DOMAIN-SUFFIX", "recaptcha.net"),
    ("DOMAIN-SUFFIX", "google-analytics.com"),
    ("DOMAIN-SUFFIX", "googleadservices.com"),
    ("DOMAIN-SUFFIX", "googlesyndication.com"),
    ("DOMAIN-SUFFIX", "googletagmanager.com"),
    ("DOMAIN-SUFFIX", "googletagservices.com"),
    ("DOMAIN-SUFFIX", "googleweblight.com"),
    ("DOMAIN-SUFFIX", "googlemail.com"),
    ("DOMAIN", "analytics.google.com"),
    ("DOMAIN", "ads.google.com"),
    ("DOMAIN", "adservice.google.com"),
    ("DOMAIN", "fcm.googleapis.com"),
    ("DOMAIN", "mtalk.google.com"),
    ("DOMAIN", "android.clients.google.com"),
    ("DOMAIN", "play.googleapis.com"),
    # --- Google Mobile SDK / Telemetry / Cloud / Android / Chrome / Ads ---
    ("DOMAIN-SUFFIX", "app-measurement.com"),
    ("DOMAIN-SUFFIX", "app-measurement.net"),
    ("DOMAIN-SUFFIX", "app-analytics-services.com"),
    ("DOMAIN-SUFFIX", "app-analytics-services-att.com"),
    ("DOMAIN-SUFFIX", "firebase.com"),
    ("DOMAIN-SUFFIX", "firebase.io"),
    ("DOMAIN-SUFFIX", "firebaseio.com"),
    ("DOMAIN-SUFFIX", "firebaseapp.com"),
    ("DOMAIN-SUFFIX", "crashlytics.com"),
    ("DOMAIN-SUFFIX", "appspot.com"),
    ("DOMAIN-SUFFIX", "cloudfunctions.net"),
    ("DOMAIN-SUFFIX", "run.app"),
    ("DOMAIN-SUFFIX", "web.app"),
    ("DOMAIN-SUFFIX", "cloudproxy.app"),
    ("DOMAIN-SUFFIX", "android.com"),
    ("DOMAIN-SUFFIX", "chrome.com"),
    ("DOMAIN-SUFFIX", "chromium.org"),
    ("DOMAIN-SUFFIX", "ampproject.org"),
    ("DOMAIN-SUFFIX", "ampproject.com"),
    ("DOMAIN-SUFFIX", "ampproject.net"),
    ("DOMAIN-SUFFIX", "widevine.com"),
    ("DOMAIN-SUFFIX", "webpkgcache.com"),
    ("DOMAIN-SUFFIX", "jibemobile.com"),
    ("DOMAIN-SUFFIX", "doubleclick.net"),
    ("DOMAIN-SUFFIX", "2mdn.net"),
    ("DOMAIN-SUFFIX", "admob.com"),
    ("DOMAIN-SUFFIX", "adsense.com"),
    ("DOMAIN-SUFFIX", "adsenseformobileapps.com"),
    ("DOMAIN-SUFFIX", "dartsearch.net"),
    ("DOMAIN-SUFFIX", "cookiechoices.org"),
    ("DOMAIN-SUFFIX", "privacysandbox.com"),
    # --- Google-CN Anti-送中 Domains (MUST precede DOMAIN-SUFFIX,cn & GEOIP,CN!) ---
    ("DOMAIN-SUFFIX", "gstatic-cn.com"),
    ("DOMAIN-SUFFIX", "gstaticcnapps.cn"),
    ("DOMAIN-SUFFIX", "gkecnapps.cn"),
    ("DOMAIN-SUFFIX", "g.cn"),
    ("DOMAIN-SUFFIX", "recaptcha-cn.net"),
    ("DOMAIN-SUFFIX", "app-measurement-cn.com"),
    ("DOMAIN-SUFFIX", "2mdn-cn.net"),
    ("DOMAIN-SUFFIX", "admob-cn.com"),
    ("DOMAIN-SUFFIX", "dartsearch-cn.net"),
    ("DOMAIN-SUFFIX", "doubleclick-cn.net"),
    ("DOMAIN-SUFFIX", "doubleclick.cn"),
    ("DOMAIN", "cn.widevine.com"),
    ("DOMAIN-SUFFIX", "qiao-cn.com"),
    ("DOMAIN-SUFFIX", "gonglchuangl.net"),
    ("DOMAIN-SUFFIX", "gongyichuangyi.net"),
    ("DOMAIN-SUFFIX", "gvt0.com"),
    ("DOMAIN-SUFFIX", "gvt1.com"),
    ("DOMAIN-SUFFIX", "gvt2.com"),
    ("DOMAIN-SUFFIX", "gvt3.com"),
    ("DOMAIN-SUFFIX", "gvt5.com"),
    ("DOMAIN-SUFFIX", "gvt6.com"),
    ("DOMAIN-SUFFIX", "gvt7.com"),
    ("DOMAIN-SUFFIX", "gvt9.com"),
    ("DOMAIN-SUFFIX", "gvt1-cn.com"),
    ("DOMAIN-SUFFIX", "gvt2-cn.com"),
    # --- Google AI / Gemini / Antigravity / YouTube ---
    ("DOMAIN-SUFFIX", "antigravity.google"),
    ("DOMAIN-SUFFIX", "deepmind.com"),
    ("DOMAIN-SUFFIX", "deepmind.google"),
    ("DOMAIN-SUFFIX", "ai.google.dev"),
    ("DOMAIN-SUFFIX", "ai.studio"),
    ("DOMAIN-SUFFIX", "gemma.ai"),
    ("DOMAIN-SUFFIX", "kaggle.com"),
    ("DOMAIN-SUFFIX", "kaggleusercontent.com"),
    ("DOMAIN-SUFFIX", "idx.dev"),
    ("DOMAIN-SUFFIX", "labs.google"),
    ("DOMAIN-SUFFIX", "youtube.com"),
    ("DOMAIN-SUFFIX", "youtube-nocookie.com"),
    ("DOMAIN-SUFFIX", "youtu.be"),
    ("DOMAIN-SUFFIX", "yt.be"),
    ("DOMAIN-SUFFIX", "ytimg.com"),
    ("DOMAIN-SUFFIX", "withyoutube.com"),
    ("DOMAIN-KEYWORD", "antigravity"),
    ("DOMAIN-KEYWORD", "google"),
    ("DOMAIN-KEYWORD", "youtube"),
    ("DOMAIN-KEYWORD", "gmail"),
    ("DOMAIN-KEYWORD", "blogspot"),
    ("DOMAIN-KEYWORD", "recaptcha"),
    ("DOMAIN-KEYWORD", "generativelanguage"),
    # --- Other Mainstream AI Platforms ---
    ("DOMAIN-SUFFIX", "perplexity.ai"),
    ("DOMAIN-SUFFIX", "x.ai"),
    ("DOMAIN-SUFFIX", "grok.com"),
    ("DOMAIN-SUFFIX", "cursor.sh"),
    ("DOMAIN-SUFFIX", "cursor.com"),
    ("DOMAIN-SUFFIX", "poe.com"),
    ("DOMAIN-SUFFIX", "codeium.com"),
    ("DOMAIN-SUFFIX", "windsurf.com"),
    ("DOMAIN-SUFFIX", "copilot.microsoft.com"),
    ("DOMAIN-SUFFIX", "copilot.bing.com"),
    ("DOMAIN-SUFFIX", "meta.ai"),
    ("DOMAIN-SUFFIX", "mistral.ai"),
    ("DOMAIN-SUFFIX", "cohere.ai"),
    ("DOMAIN-SUFFIX", "huggingface.co"),
    # OpenCode / OpenCode Zen (海外受限模型如 Muse Ember 1.1 / Tinsel Alpha 必须走干净海外出口)
    ("DOMAIN-SUFFIX", "opencode.ai"),
    # --- Google Core + Google-CN (203.208.32.0/19) + AS15169 + DNS + Cronet + GoogleFCM IP-CIDRs (no-resolve) ---
    # Strictly precedes GEOIP,CN,DIRECT so cached/hardcoded GMS/Cronet IP connections NEVER leak direct to China!
    ("IP-CIDR", "1.1.1.1/32"),
    ("IP-CIDR", "8.8.8.8/32"),
    ("IP-CIDR", "8.8.4.4/32"),
    ("IP-CIDR", "64.233.160.0/19"),
    ("IP-CIDR", "74.125.0.0/16"),
    ("IP-CIDR", "108.177.0.0/17"),
    ("IP-CIDR", "142.250.0.0/15"),
    ("IP-CIDR", "172.110.32.0/21"),
    ("IP-CIDR", "172.217.0.0/16"),
    ("IP-CIDR", "172.253.0.0/16"),
    ("IP-CIDR", "173.194.0.0/16"),
    ("IP-CIDR", "203.208.32.0/19"),
    ("IP-CIDR", "209.85.128.0/17"),
    ("IP-CIDR", "216.58.192.0/19"),
    ("IP-CIDR", "216.73.80.0/20"),
    ("IP-CIDR", "216.239.32.0/19"),
    # Google AS15169 IPv6 core blocks (prevents dual-stack IPv6 leak on mobile)
    ("IP-CIDR6", "2404:6800::/32"),
    ("IP-CIDR6", "2607:f8b0::/32"),
    ("IP-CIDR6", "2800:3f0::/32"),
    ("IP-CIDR6", "2a00:1450::/32"),
    ("IP-CIDR6", "2c0f:fb50::/32"),
    # GoogleFCM push /32 endpoints (kept for explicitness; supernet-compacted by prune_and_merge_rules)
    ("IP-CIDR", "64.233.177.188/32"),
    ("IP-CIDR", "64.233.186.188/32"),
    ("IP-CIDR", "64.233.187.188/32"),
    ("IP-CIDR", "64.233.188.188/32"),
    ("IP-CIDR", "64.233.189.188/32"),
    ("IP-CIDR", "74.125.23.188/32"),
    ("IP-CIDR", "74.125.24.188/32"),
    ("IP-CIDR", "74.125.28.188/32"),
    ("IP-CIDR", "74.125.127.188/32"),
    ("IP-CIDR", "74.125.137.188/32"),
    ("IP-CIDR", "74.125.203.188/32"),
    ("IP-CIDR", "74.125.204.188/32"),
    ("IP-CIDR", "74.125.206.188/32"),
    ("IP-CIDR", "108.177.125.188/32"),
    ("IP-CIDR", "142.250.4.188/32"),
    ("IP-CIDR", "142.250.10.188/32"),
    ("IP-CIDR", "142.250.31.188/32"),
    ("IP-CIDR", "142.250.96.188/32"),
    ("IP-CIDR", "172.217.194.188/32"),
    ("IP-CIDR", "172.217.218.188/32"),
    ("IP-CIDR", "172.217.219.188/32"),
    ("IP-CIDR", "172.253.63.188/32"),
    ("IP-CIDR", "172.253.122.188/32"),
    ("IP-CIDR", "173.194.175.188/32"),
    ("IP-CIDR", "173.194.218.188/32"),
    ("IP-CIDR", "209.85.233.188/32"),
]

# Global services that must always go through main proxy (avoid accidental CN resolution)
GLOBAL_PROXY_RULES = [
    # Telegram
    ("DOMAIN-SUFFIX", "t.me"),
    ("DOMAIN-SUFFIX", "tdesktop.com"),
    ("DOMAIN-SUFFIX", "telegra.ph"),
    ("DOMAIN-SUFFIX", "telegram.me"),
    ("DOMAIN-SUFFIX", "telegram.org"),
    ("DOMAIN-SUFFIX", "telesco.pe"),
    ("IP-CIDR", "91.108.4.0/22"),
    ("IP-CIDR", "91.108.8.0/22"),
    ("IP-CIDR", "91.108.12.0/22"),
    ("IP-CIDR", "91.108.16.0/22"),
    ("IP-CIDR", "91.108.56.0/22"),
    ("IP-CIDR", "149.154.160.0/20"),
    # Dev / Social / Media / Apple Private Relay
    ("DOMAIN-SUFFIX", "github.com"),
    ("DOMAIN-SUFFIX", "githubusercontent.com"),
    ("DOMAIN-SUFFIX", "githubassets.com"),
    ("DOMAIN-SUFFIX", "github.io"),
    ("DOMAIN-SUFFIX", "x.com"),
    ("DOMAIN-SUFFIX", "twitter.com"),
    ("DOMAIN-SUFFIX", "twimg.com"),
    ("DOMAIN-SUFFIX", "t.co"),
    ("DOMAIN-SUFFIX", "instagram.com"),
    ("DOMAIN-SUFFIX", "cdninstagram.com"),
    ("DOMAIN-SUFFIX", "facebook.com"),
    ("DOMAIN-SUFFIX", "fbcdn.net"),
    ("DOMAIN-SUFFIX", "whatsapp.com"),
    ("DOMAIN-SUFFIX", "whatsapp.net"),
    ("DOMAIN-SUFFIX", "discord.com"),
    ("DOMAIN-SUFFIX", "discord.gg"),
    ("DOMAIN-SUFFIX", "discordapp.com"),
    ("DOMAIN-SUFFIX", "discordapp.net"),
    ("DOMAIN-SUFFIX", "reddit.com"),
    ("DOMAIN-SUFFIX", "redd.it"),
    ("DOMAIN-SUFFIX", "redditstatic.com"),
    ("DOMAIN-SUFFIX", "redditmedia.com"),
    ("DOMAIN-SUFFIX", "wikipedia.org"),
    ("DOMAIN-SUFFIX", "wikimedia.org"),
    ("DOMAIN-SUFFIX", "netflix.com"),
    ("DOMAIN-SUFFIX", "nflxvideo.net"),
    ("DOMAIN-SUFFIX", "nflximg.net"),
    ("DOMAIN-SUFFIX", "nflxso.net"),
    ("DOMAIN-SUFFIX", "disneyplus.com"),
    ("DOMAIN-SUFFIX", "bamgrid.com"),
    ("DOMAIN-SUFFIX", "spotify.com"),
    ("DOMAIN-SUFFIX", "scdn.co"),
    ("DOMAIN-SUFFIX", "tiktok.com"),
    ("DOMAIN-SUFFIX", "tiktokv.com"),
    ("DOMAIN-SUFFIX", "tiktokcdn.com"),
    ("DOMAIN-SUFFIX", "twitch.tv"),
    ("DOMAIN-SUFFIX", "v2ex.com"),
    ("DOMAIN-SUFFIX", "medium.com"),
    ("DOMAIN-SUFFIX", "notion.so"),
    ("DOMAIN-SUFFIX", "docker.io"),
    ("DOMAIN-SUFFIX", "docker.com"),
    ("DOMAIN-SUFFIX", "npmjs.org"),
    ("DOMAIN-SUFFIX", "pypi.org"),
    ("DOMAIN-SUFFIX", "cloudflare.com"),
    ("DOMAIN-SUFFIX", "apple-relay.cloudflare.com"),
    ("DOMAIN-SUFFIX", "apple-relay.fastly-edge.com"),
    ("DOMAIN-SUFFIX", "cp4.cloudflare.com"),
    ("DOMAIN-SUFFIX", "apple-relay.apple.com"),
    ("DOMAIN-SUFFIX", "ipleak.net"),
    ("DOMAIN-SUFFIX", "browserleaks.com"),
    ("DOMAIN-SUFFIX", "whoer.net"),
    ("DOMAIN-SUFFIX", "ip.sb"),
    ("DOMAIN-SUFFIX", "ipinfo.io"),
    ("DOMAIN-SUFFIX", "ifconfig.me"),
]

# Common China mainland / LAN direct rules (before GEOIP,CN so domestic apps stay ultra fast)
LAN_AND_CN_DIRECT_RULES = [
    ("IP-CIDR", "10.0.0.0/8"),
    ("IP-CIDR", "127.0.0.0/8"),
    ("IP-CIDR", "172.16.0.0/12"),
    ("IP-CIDR", "192.168.0.0/16"),
    ("IP-CIDR", "169.254.0.0/16"),
    ("IP-CIDR", "100.64.0.0/10"),
    ("DOMAIN-SUFFIX", "local"),
    ("DOMAIN-SUFFIX", "lan"),
    ("DOMAIN-SUFFIX", "cn"),
    # Major China apps & clouds
    ("DOMAIN-SUFFIX", "qq.com"),
    ("DOMAIN-SUFFIX", "weixin.qq.com"),
    ("DOMAIN-SUFFIX", "wechat.com"),
    ("DOMAIN-SUFFIX", "qpic.cn"),
    ("DOMAIN-SUFFIX", "qlogo.cn"),
    ("DOMAIN-SUFFIX", "gtimg.com"),
    ("DOMAIN-SUFFIX", "tencent.com"),
    ("DOMAIN-SUFFIX", "myqcloud.com"),
    ("DOMAIN-SUFFIX", "aliyuncs.com"),
    ("DOMAIN-SUFFIX", "alicdn.com"),
    ("DOMAIN-SUFFIX", "alibaba.com"),
    ("DOMAIN-SUFFIX", "alipay.com"),
    ("DOMAIN-SUFFIX", "alipayobjects.com"),
    ("DOMAIN-SUFFIX", "taobao.com"),
    ("DOMAIN-SUFFIX", "tmall.com"),
    ("DOMAIN-SUFFIX", "jd.com"),
    ("DOMAIN-SUFFIX", "360buyimg.com"),
    ("DOMAIN-SUFFIX", "baidu.com"),
    ("DOMAIN-SUFFIX", "bdstatic.com"),
    ("DOMAIN-SUFFIX", "bilibili.com"),
    ("DOMAIN-SUFFIX", "bilivideo.com"),
    ("DOMAIN-SUFFIX", "hdslb.com"),
    ("DOMAIN-SUFFIX", "douyin.com"),
    ("DOMAIN-SUFFIX", "bytedance.com"),
    ("DOMAIN-SUFFIX", "byteimg.com"),
    ("DOMAIN-SUFFIX", "xiaohongshu.com"),
    ("DOMAIN-SUFFIX", "xhscdn.com"),
    ("DOMAIN-SUFFIX", "zhihu.com"),
    ("DOMAIN-SUFFIX", "zhimg.com"),
    ("DOMAIN-SUFFIX", "weibo.com"),
    ("DOMAIN-SUFFIX", "sinaimg.cn"),
    ("DOMAIN-SUFFIX", "163.com"),
    ("DOMAIN-SUFFIX", "126.net"),
    ("DOMAIN-SUFFIX", "netease.com"),
    ("DOMAIN-SUFFIX", "meituan.com"),
    ("DOMAIN-SUFFIX", "dianping.com"),
    ("DOMAIN-SUFFIX", "ele.me"),
    ("DOMAIN-SUFFIX", "ctrip.com"),
    ("DOMAIN-SUFFIX", "amap.com"),
    ("DOMAIN-SUFFIX", "mi.com"),
    ("DOMAIN-SUFFIX", "xiaomi.com"),
    ("DOMAIN-SUFFIX", "miui.com"),
    ("DOMAIN-SUFFIX", "oppo.com"),
    ("DOMAIN-SUFFIX", "heytap.com"),
    ("DOMAIN-SUFFIX", "huawei.com"),
    ("DOMAIN-SUFFIX", "feishu.cn"),
    ("DOMAIN-SUFFIX", "dingtalk.com"),
    ("DOMAIN-SUFFIX", "wps.cn"),
    ("DOMAIN-SUFFIX", "deepseek.com"),
    ("DOMAIN-SUFFIX", "moonshot.cn"),
    ("DOMAIN-SUFFIX", "bigmodel.cn"),
    ("DOMAIN-SUFFIX", "doubao.com"),
    ("DOMAIN-SUFFIX", "volces.com"),
    ("DOMAIN-SUFFIX", "volcengine.com"),
    ("DOMAIN-SUFFIX", "zijieapi.com"),
    ("DOMAIN-SUFFIX", "snssdk.com"),
    ("DOMAIN-SUFFIX", "pstatp.com"),
    ("DOMAIN-SUFFIX", "bytegoofy.com"),
    ("DOMAIN-SUFFIX", "npmmirror.com"),
    ("DOMAIN-SUFFIX", "taobao.org"),
    ("DOMAIN-SUFFIX", "127.net"),
    ("DOMAIN-SUFFIX", "netease.im"),
    ("DOMAIN-SUFFIX", "biliapi.net"),
    ("DOMAIN-SUFFIX", "mihoyo.com"),
    ("DOMAIN-SUFFIX", "steamcontent.com"),
    ("DOMAIN-SUFFIX", "todesk.com"),
    ("DOMAIN-SUFFIX", "oray.com"),
    ("DOMAIN-SUFFIX", "sunlogin.net"),
    ("DOMAIN-SUFFIX", "qcloud.com"),
    ("DOMAIN-SUFFIX", "tencent-cloud.net"),
    ("DOMAIN-SUFFIX", "feishucdn.com"),
    ("DOMAIN-SUFFIX", "larkoffice.com"),
    ("DOMAIN-SUFFIX", "kdocs.cn"),
    ("DOMAIN-SUFFIX", "ksyun.com"),
    # Apple CN & direct CDN
    ("DOMAIN-SUFFIX", "icloud-content.com"),
    ("DOMAIN-SUFFIX", "aaplimg.com"),
    ("DOMAIN-SUFFIX", "cdn-apple.com"),
    ("DOMAIN-SUFFIX", "mzstatic.com"),
    ("DOMAIN", "captive.apple.com"),
    ("DOMAIN", "time.apple.com"),
    ("DOMAIN", "ocsp.apple.com"),
    ("DOMAIN", "mesu.apple.com"),
    ("DOMAIN", "updates-http.cdn-apple.com"),
    ("DOMAIN", "gsp-ssl.ls.apple.com"),
    # NTP / connectivity checks
    ("DOMAIN-SUFFIX", "ntp.org"),
]

# Protected domains that MUST resolve via overseas DoH / proxy DNS (never China DNS)
DNS_PROTECT_DOMAINS = [
    # Google core & mobile auth
    "+.google.com",
    "+.google.cn",
    "+.googleapis.com",
    "+.googleapis.cn",
    "+.gstatic.com",
    "+.gstatic.cn",
    "+.gstatic-cn.com",
    "+.gstaticcnapps.cn",
    "+.gkecnapps.cn",
    "+.googleusercontent.com",
    "+.googlevideo.com",
    "+.ggpht.com",
    "+.ggpht.cn",
    "+.gmail.com",
    "+.goog",
    "+.gle",
    "+.g.co",
    "+.goo.gl",
    "+.g.cn",
    "+.g.dev",
    "+.g.page",
    "+.page.link",
    "+.1e100.net",
    "+.oauthz.com",
    "+.digitalassetlinks.org",
    "+.withgoogle.com",
    "+.recaptcha.net",
    "+.recaptcha-cn.net",
    "+.google-analytics.com",
    "+.googleadservices.com",
    "+.googlesyndication.com",
    "+.googletagmanager.com",
    "+.googletagservices.com",
    "+.googleweblight.com",
    "+.googlemail.com",
    "+.analytics.google.com",
    "+.ads.google.com",
    "+.adservice.google.com",
    "+.fcm.googleapis.com",
    "+.mtalk.google.com",
    "+.android.clients.google.com",
    "+.play.googleapis.com",
    # Google mobile SDK / telemetry / CN anti-送中
    "+.app-measurement.com",
    "+.app-measurement.net",
    "+.app-measurement-cn.com",
    "+.app-analytics-services.com",
    "+.app-analytics-services-att.com",
    "+.firebase.com",
    "+.firebase.io",
    "+.firebaseio.com",
    "+.firebaseapp.com",
    "+.crashlytics.com",
    "+.android.com",
    "+.chrome.com",
    "+.doubleclick.net",
    "+.doubleclick-cn.net",
    "+.doubleclick.cn",
    "+.2mdn.net",
    "+.2mdn-cn.net",
    "+.admob.com",
    "+.admob-cn.com",
    "+.gvt0.com",
    "+.gvt1.com",
    "+.gvt2.com",
    "+.gvt3.com",
    "+.gvt5.com",
    "+.gvt6.com",
    "+.gvt7.com",
    "+.gvt9.com",
    "+.gvt1-cn.com",
    "+.gvt2-cn.com",
    # Google AI & YouTube
    "+.antigravity.google",
    "+.deepmind.com",
    "+.deepmind.google",
    "+.ai.studio",
    "+.gemma.ai",
    "+.kaggle.com",
    "+.youtube.com",
    "+.youtube-nocookie.com",
    "+.youtu.be",
    "+.ytimg.com",
    # OpenAI / Anthropic / AI platforms / Social
    "+.openai.com",
    "+.chatgpt.com",
    "+.oaistatic.com",
    "+.oaiusercontent.com",
    "+.sora.com",
    "+.ai.com",
    "+.anthropic.com",
    "+.ant.dev",
    "+.claude.ai",
    "+.claude.com",
    "+.claudeusercontent.com",
    "+.perplexity.ai",
    "+.x.ai",
    "+.grok.com",
    "+.opencode.ai",
    "+.facebook.com",
]

FAKE_IP_FILTER = [
    "+.lan",
    "+.local",
    "localhost.ptlogin2.qq.com",
    "time.*.com",
    "time.*.gov",
    "time.*.edu.cn",
    "time.*.apple.com",
    "ntp.*.com",
    "+.pool.ntp.org",
    "+.push.apple.com",
    "+.market.xiaomi.com",
    "+.argotunnel.com",
    "+.cftunnel.com",
    "+.trycloudflare.com",
]

# Brand-owned single-label TLDs safe for DOMAIN-SUFFIX (blocks accidental generic TLDs like 'cn'/'com'/'app'/'new')
ALLOWED_SINGLE_LABEL_TLDS = {
    "goog",
    "gle",
    "google",
    "youtube",
    "chrome",
    "gmail",
    "android",
}

_VALID_DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*$")


def _has_ancestor_suffix(domain: str, suffix_set: set[str]) -> bool:
    if domain in suffix_set:
        return True
    parts = domain.split(".")
    for i in range(1, len(parts)):
        cand = ".".join(parts[i:])
        if cand in suffix_set:
            return True
    return False


def sanitize_domain(val: str) -> str:
    d = str(val or "").strip().lower()
    if d.startswith("+."):
        d = d[2:]
    d = d.lstrip(".").rstrip(".")
    if not d or "*" in d or "/" in d or ":" in d or " " in d:
        return ""
    if not _VALID_DOMAIN_RE.match(d):
        return ""
    return d


_sanitize_domain = sanitize_domain


def prune_and_merge_rules(rule_tuples: list[tuple[str, str]]) -> list[tuple[str, str]]:
    """
    Merge and compact (rtype, val) rule lists via parent-suffix pruning and IPv4 supernet deduplication.
    Keeps rule lists lightweight for Shadowrocket/Clash/Sing-box while guaranteeing 100% domain & IP coverage.
    """
    raw_suffixes: set[str] = set()
    raw_domains: set[str] = set()
    raw_keywords: set[str] = set()
    raw_cidrs: list[ipaddress.IPv4Network] = []
    raw_cidrs6: list[ipaddress.IPv6Network] = []

    for rtype, val in rule_tuples:
        rt = str(rtype).strip().upper()
        v = str(val).strip()
        if not v:
            continue
        if rt == "DOMAIN-SUFFIX":
            d = _sanitize_domain(v)
            if not d:
                continue
            if "." not in d and d not in ALLOWED_SINGLE_LABEL_TLDS:
                continue
            raw_suffixes.add(d)
        elif rt == "DOMAIN":
            d = _sanitize_domain(v)
            if d and "." in d:
                raw_domains.add(d)
        elif rt == "DOMAIN-KEYWORD":
            kw = v.lower()
            if kw and len(kw) >= 3 and "," not in kw and " " not in kw:
                raw_keywords.add(kw)
        elif rt == "IP-CIDR":
            cidr_str = v.split(",")[0].strip()
            try:
                net = ipaddress.ip_network(cidr_str, strict=False)
                if isinstance(net, ipaddress.IPv4Network):
                    raw_cidrs.append(net)
            except ValueError:
                continue
        elif rt == "IP-CIDR6":
            cidr_str = v.split(",")[0].strip()
            try:
                net6 = ipaddress.ip_network(cidr_str, strict=False)
                if isinstance(net6, ipaddress.IPv6Network):
                    raw_cidrs6.append(net6)
            except ValueError:
                continue

    # 1. Parent-suffix pruning: process shortest (fewest labels) suffixes first
    kept_suffixes: set[str] = set()
    for s in sorted(raw_suffixes, key=lambda x: (x.count("."), x)):
        if not _has_ancestor_suffix(s, kept_suffixes):
            kept_suffixes.add(s)

    # 2. Exact domains: drop any already covered by kept_suffixes
    kept_domains = sorted(d for d in raw_domains if not _has_ancestor_suffix(d, kept_suffixes))

    # 3. Keywords: deduplicate & sort
    kept_keywords = sorted(raw_keywords)

    # 4. IPv4 & IPv6 CIDRs: preserve exact supernet subsumption in O(N * prefix_bits) time
    kept_cidrs: list[ipaddress.IPv4Network] = []
    kept_v4_by_len: dict[int, set[int]] = {}
    for net in sorted(set(raw_cidrs), key=lambda n: (n.prefixlen, int(n.network_address))):
        addr_int = int(net.network_address)
        subsumed = False
        for plen, parent_set in kept_v4_by_len.items():
            if plen <= net.prefixlen:
                shift = 32 - plen
                if ((addr_int >> shift) << shift) in parent_set:
                    subsumed = True
                    break
        if not subsumed:
            kept_cidrs.append(net)
            kept_v4_by_len.setdefault(net.prefixlen, set()).add(addr_int)

    kept_cidrs6: list[ipaddress.IPv6Network] = []
    kept_v6_by_len: dict[int, set[int]] = {}
    for net6 in sorted(set(raw_cidrs6), key=lambda n: (n.prefixlen, int(n.network_address))):
        addr_int6 = int(net6.network_address)
        subsumed6 = False
        for plen, parent_set in kept_v6_by_len.items():
            if plen <= net6.prefixlen:
                shift = 128 - plen
                if ((addr_int6 >> shift) << shift) in parent_set:
                    subsumed6 = True
                    break
        if not subsumed6:
            kept_cidrs6.append(net6)
            kept_v6_by_len.setdefault(net6.prefixlen, set()).add(addr_int6)

    out: list[tuple[str, str]] = []
    for d in kept_domains:
        out.append(("DOMAIN", d))
    for s in sorted(kept_suffixes):
        out.append(("DOMAIN-SUFFIX", s))
    for kw in kept_keywords:
        out.append(("DOMAIN-KEYWORD", kw))
    for net in sorted(kept_cidrs, key=lambda n: (int(n.network_address), n.prefixlen)):
        out.append(("IP-CIDR", str(net)))
    for net6 in sorted(kept_cidrs6, key=lambda n: (int(n.network_address), n.prefixlen)):
        out.append(("IP-CIDR6", str(net6)))
    return out
