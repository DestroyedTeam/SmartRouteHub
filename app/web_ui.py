"""UI Quality OS-crafted, zero-CDN, 3-mode (System/Light/Dark) Web Management Console for SmartRoute Hub."""


def render_web_ui(base_path: str) -> str:
    return f"""<!doctype html>
<html lang="zh-CN" data-theme="system">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover" />
<title>SmartRoute Hub · 全端智能路由与防送中控制台</title>
<style>
  :root {{
    color-scheme: dark light;
    --font-sans: -apple-system, BlinkMacSystemFont, "SF Pro Text", "PingFang SC", "Hiragino Sans GB", "Segoe UI", system-ui, sans-serif;
    --font-mono: "SF Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;

    /* Dark baseline (neural-console) */
    --bg: #090d16;
    --bg-elev: #0f1523;
    --surface: #131b2c;
    --surface-2: #182236;
    --surface-hover: #1e2a42;
    --border: rgba(148, 163, 184, 0.16);
    --border-strong: rgba(148, 163, 184, 0.28);
    --text: #eef3fb;
    --text-2: #b4c2d9;
    --muted: #7f91ad;

    --accent: #5b8cff;
    --accent-soft: rgba(91, 140, 255, 0.15);
    --accent-border: rgba(91, 140, 255, 0.38);

    --ok: #22c55e;
    --ok-soft: rgba(34, 197, 94, 0.13);
    --ok-border: rgba(34, 197, 94, 0.34);
    --ok-text: #4ade80;

    --warn: #f59e0b;
    --warn-soft: rgba(245, 158, 11, 0.14);
    --warn-border: rgba(245, 158, 11, 0.35);
    --warn-text: #fbbf24;

    --err: #ef4444;
    --err-soft: rgba(239, 68, 68, 0.14);
    --err-border: rgba(239, 68, 68, 0.35);
    --err-text: #f87171;

    --radius-sm: 8px;
    --radius-md: 12px;
    --radius-lg: 16px;
    --shadow-card: 0 1px 2px rgba(0, 0, 0, 0.28), 0 8px 24px rgba(0, 0, 0, 0.18);
    --shadow-float: 0 18px 48px rgba(0, 0, 0, 0.48);
    --header-bg: rgba(9, 13, 22, 0.82);
  }}

  @media (prefers-color-scheme: light) {{
    html[data-theme="system"] {{
      --bg: #f4f6fb;
      --bg-elev: #ffffff;
      --surface: #ffffff;
      --surface-2: #f8fafd;
      --surface-hover: #eef2fa;
      --border: rgba(15, 23, 42, 0.10);
      --border-strong: rgba(15, 23, 42, 0.20);
      --text: #0f172a;
      --text-2: #334155;
      --muted: #64748b;
      --accent: #3b6ff5;
      --accent-soft: rgba(59, 111, 245, 0.10);
      --accent-border: rgba(59, 111, 245, 0.32);
      --ok-soft: rgba(22, 163, 74, 0.10);
      --ok-border: rgba(22, 163, 74, 0.28);
      --ok-text: #15803d;
      --warn-soft: rgba(217, 119, 6, 0.10);
      --warn-border: rgba(217, 119, 6, 0.28);
      --warn-text: #b45309;
      --err-soft: rgba(220, 38, 38, 0.09);
      --err-border: rgba(220, 38, 38, 0.28);
      --err-text: #b91c1c;
      --shadow-card: 0 1px 2px rgba(15, 23, 42, 0.05), 0 6px 20px rgba(15, 23, 42, 0.05);
      --shadow-float: 0 20px 50px rgba(15, 23, 42, 0.18);
      --header-bg: rgba(244, 246, 251, 0.86);
    }}
  }}
  html[data-theme="light"] {{
    color-scheme: light;
    --bg: #f4f6fb;
    --bg-elev: #ffffff;
    --surface: #ffffff;
    --surface-2: #f8fafd;
    --surface-hover: #eef2fa;
    --border: rgba(15, 23, 42, 0.10);
    --border-strong: rgba(15, 23, 42, 0.20);
    --text: #0f172a;
    --text-2: #334155;
    --muted: #64748b;
    --accent: #3b6ff5;
    --accent-soft: rgba(59, 111, 245, 0.10);
    --accent-border: rgba(59, 111, 245, 0.32);
    --ok-soft: rgba(22, 163, 74, 0.10);
    --ok-border: rgba(22, 163, 74, 0.28);
    --ok-text: #15803d;
    --warn-soft: rgba(217, 119, 6, 0.10);
    --warn-border: rgba(217, 119, 6, 0.28);
    --warn-text: #b45309;
    --err-soft: rgba(220, 38, 38, 0.09);
    --err-border: rgba(220, 38, 38, 0.28);
    --err-text: #b91c1c;
    --shadow-card: 0 1px 2px rgba(15, 23, 42, 0.05), 0 6px 20px rgba(15, 23, 42, 0.05);
    --shadow-float: 0 20px 50px rgba(15, 23, 42, 0.18);
    --header-bg: rgba(244, 246, 251, 0.86);
  }}
  html[data-theme="dark"] {{ color-scheme: dark; }}

  /* Ghost Rail subtle scrollbars */
  * {{ box-sizing: border-box; scrollbar-width: thin; scrollbar-color: rgba(148,163,184,0.28) transparent; }}
  *::-webkit-scrollbar {{ width: 6px; height: 6px; }}
  *::-webkit-scrollbar-track {{ background: transparent; }}
  *::-webkit-scrollbar-thumb {{ background: rgba(148,163,184,0.28); border-radius: 999px; }}
  *::-webkit-scrollbar-thumb:hover {{ background: rgba(148,163,184,0.48); }}

  body {{
    margin: 0;
    font-family: var(--font-sans);
    background: var(--bg);
    color: var(--text);
    line-height: 1.5;
    -webkit-font-smoothing: antialiased;
  }}

  /* Sticky translucent command header */
  .topbar {{
    position: sticky; top: 0; z-index: 50;
    background: var(--header-bg);
    backdrop-filter: blur(14px); -webkit-backdrop-filter: blur(14px);
    border-bottom: 1px solid var(--border);
  }}
  .topbar-inner {{
    max-width: 1240px; margin: 0 auto; padding: 12px 20px;
    display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 12px;
  }}
  .brand {{ display: flex; align-items: center; gap: 12px; }}
  .brand-mark {{
    width: 36px; height: 36px; border-radius: 10px;
    background: linear-gradient(135deg, #4f80ff 0%, #7c5cff 100%);
    display: grid; place-items: center; color: #fff; font-weight: 700; font-size: 16px;
    box-shadow: 0 4px 14px rgba(91, 140, 255, 0.35);
    flex-shrink: 0;
  }}
  .brand h1 {{ margin: 0; font-size: 17px; font-weight: 650; letter-spacing: -0.01em; display: flex; align-items: center; gap: 8px; }}
  .brand-sub {{ font-size: 12px; color: var(--muted); margin-top: 1px; }}

  .wrap {{ max-width: 1240px; margin: 0 auto; padding: 20px; }}
  .row {{ display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }}
  .between {{ display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap; }}

  /* Badges & pills */
  .pill {{
    display: inline-flex; align-items: center; gap: 5px;
    font-size: 11.5px; font-weight: 550; padding: 3px 9px; border-radius: 999px;
    background: var(--accent-soft); color: var(--accent); border: 1px solid var(--accent-border);
    white-space: nowrap;
  }}
  .pill.ok {{ background: var(--ok-soft); color: var(--ok-text); border-color: var(--ok-border); }}
  .pill.warn {{ background: var(--warn-soft); color: var(--warn-text); border-color: var(--warn-border); }}
  .pill.err {{ background: var(--err-soft); color: var(--err-text); border-color: var(--err-border); }}
  .pill.neutral {{ background: var(--surface-2); color: var(--text-2); border-color: var(--border); }}

  /* Buttons & controls */
  button, .btn {{
    display: inline-flex; align-items: center; justify-content: center; gap: 6px;
    background: var(--accent); color: #fff; border: 1px solid transparent;
    border-radius: var(--radius-sm); padding: 7px 13px;
    font-size: 12.5px; font-weight: 550; font-family: inherit;
    cursor: pointer; transition: all 0.14s ease; white-space: nowrap;
  }}
  button:hover {{ filter: brightness(1.08); }}
  button:active {{ transform: translateY(0.5px); }}
  button:disabled {{ opacity: 0.5; cursor: not-allowed; }}
  button.sec {{ background: var(--surface-2); border-color: var(--border); color: var(--text); }}
  button.sec:hover {{ background: var(--surface-hover); border-color: var(--border-strong); filter: none; }}
  button.danger {{ background: var(--err-soft); border-color: var(--err-border); color: var(--err-text); }}
  button.sm {{ padding: 4px 10px; font-size: 12px; }}

  input, textarea, select {{
    background: var(--bg-elev); border: 1px solid var(--border); color: var(--text);
    border-radius: var(--radius-sm); padding: 7px 10px; font-size: 13px; font-family: inherit;
    transition: border-color 0.14s ease, box-shadow 0.14s ease;
  }}
  input:focus, textarea:focus, select:focus {{
    outline: none; border-color: var(--accent); box-shadow: 0 0 0 3px var(--accent-soft);
  }}
  textarea {{ width: 100%; min-height: 82px; font-family: var(--font-mono); font-size: 12px; resize: vertical; }}
  label {{ font-size: 12px; color: var(--muted); display: block; margin: 10px 0 4px; font-weight: 500; }}

  /* KPI Strip */
  .kpi-grid {{
    display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 14px; margin-bottom: 18px;
  }}
  @media (max-width: 900px) {{ .kpi-grid {{ grid-template-columns: repeat(2, minmax(0, 1fr)); }} }}
  @media (max-width: 520px) {{ .kpi-grid {{ grid-template-columns: 1fr; }} }}
  .kpi {{
    background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius-md);
    padding: 14px 16px; box-shadow: var(--shadow-card); position: relative; overflow: hidden;
  }}
  .kpi-label {{ font-size: 12px; color: var(--muted); display: flex; justify-content: space-between; align-items: center; }}
  .kpi-val {{ font-size: 26px; font-weight: 700; letter-spacing: -0.02em; margin: 6px 0 2px; font-variant-numeric: tabular-nums; }}
  .kpi-sub {{ font-size: 11.5px; color: var(--text-2); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }}
  .kpi.ok .kpi-val {{ color: var(--ok-text); }}
  .kpi.err .kpi-val {{ color: var(--err-text); }}
  .kpi.warn .kpi-val {{ color: var(--warn-text); }}

  /* Section cards */
  .card {{
    background: var(--surface); border: 1px solid var(--border);
    border-radius: var(--radius-lg); padding: 18px; margin-bottom: 18px;
    box-shadow: var(--shadow-card);
  }}
  .card-head {{ display: flex; justify-content: space-between; align-items: flex-start; gap: 12px; flex-wrap: wrap; margin-bottom: 14px; }}
  .card-title {{ margin: 0; font-size: 15.5px; font-weight: 650; display: flex; align-items: center; gap: 8px; }}
  .card-desc {{ font-size: 12px; color: var(--muted); margin-top: 2px; }}

  /* Segmented tabs */
  .seg {{
    display: inline-flex; padding: 3px; border-radius: 10px;
    background: var(--surface-2); border: 1px solid var(--border); gap: 2px; flex-wrap: wrap;
  }}
  .seg-btn {{
    background: transparent; border: 0; color: var(--muted);
    padding: 5px 12px; border-radius: 7px; font-size: 12.5px; font-weight: 550; cursor: pointer;
  }}
  .seg-btn:hover {{ color: var(--text); filter: none; }}
  .seg-btn.active {{ background: var(--accent); color: #fff; box-shadow: 0 2px 8px rgba(91, 140, 255, 0.30); }}

  /* Progress bar for active audit */
  .progress-wrap {{
    display: none; margin: 0 0 14px; padding: 10px 14px; border-radius: var(--radius-md);
    background: var(--accent-soft); border: 1px solid var(--accent-border);
  }}
  .progress-bar-bg {{ height: 6px; border-radius: 999px; background: rgba(148,163,184,0.22); overflow: hidden; margin-top: 8px; }}
  .progress-bar-fill {{ height: 100%; background: var(--accent); border-radius: 999px; width: 0%; transition: width 0.35s ease; }}

  /* Subscription cards grid */
  .sub-grid {{ display: grid; grid-template-columns: repeat(auto-fill, minmax(305px, 1fr)); gap: 12px; }}
  .sub-card {{
    background: var(--surface-2); border: 1px solid var(--border); border-radius: var(--radius-md);
    padding: 13px 14px; display: flex; flex-direction: column; justify-content: space-between; gap: 8px;
    transition: border-color 0.14s ease, transform 0.14s ease;
  }}
  .sub-card:hover {{ border-color: var(--border-strong); }}
  .sub-card-top {{ display: flex; justify-content: space-between; align-items: flex-start; gap: 8px; }}
  .sub-card h3 {{ margin: 0; font-size: 13.5px; font-weight: 650; }}
  .url-box {{
    background: var(--bg-elev); border: 1px solid var(--border); border-radius: 7px;
    padding: 6px 9px; font-family: var(--font-mono); font-size: 11px; color: var(--accent);
    overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
  }}

  /* Node Audit Table */
  .table-wrap {{
    overflow-x: auto; border: 1px solid var(--border); border-radius: var(--radius-md);
    max-height: 480px; overflow-y: auto;
  }}
  table {{ width: 100%; border-collapse: collapse; font-size: 12.5px; }}
  thead th {{
    position: sticky; top: 0; z-index: 2; background: var(--surface-2);
    text-align: left; padding: 9px 11px; color: var(--muted); font-weight: 600; font-size: 11.5px;
    border-bottom: 1px solid var(--border); white-space: nowrap;
  }}
  tbody td {{
    padding: 8px 11px; border-bottom: 1px solid var(--border); vertical-align: middle; white-space: nowrap;
  }}
  tbody tr:last-child td {{ border-bottom: 0; }}
  tbody tr:hover {{ background: var(--surface-hover); }}
  .mono {{ font-family: var(--font-mono); font-size: 11.5px; }}
  .score-bar {{
    display: inline-flex; align-items: center; gap: 6px; font-variant-numeric: tabular-nums; font-weight: 600;
  }}
  .score-track {{ width: 46px; height: 5px; border-radius: 999px; background: rgba(148,163,184,0.22); overflow: hidden; }}
  .score-fill {{ height: 100%; border-radius: 999px; }}

  /* Two-column management grid */
  .two-col {{ display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 16px; }}
  @media (max-width: 880px) {{ .two-col {{ grid-template-columns: 1fr; }} }}
  .item {{
    background: var(--surface-2); border: 1px solid var(--border); border-radius: var(--radius-md);
    padding: 11px 13px; margin-bottom: 10px;
  }}

  /* Auth & Modal & Toast */
  .auth-box {{ max-width: 420px; margin: 90px auto; }}
  .modal-bg {{
    position: fixed; inset: 0; background: rgba(0, 0, 0, 0.65); backdrop-filter: blur(4px);
    display: none; align-items: center; justify-content: center; z-index: 900; padding: 16px;
  }}
  .modal {{
    background: var(--surface); border: 1px solid var(--border-strong); border-radius: var(--radius-lg);
    padding: 20px; max-width: 420px; width: 100%; text-align: center; box-shadow: var(--shadow-float);
  }}
  .modal canvas, .modal img.qr-img {{ background: #fff; padding: 12px; border-radius: 12px; margin: 12px auto; display: block; width: 230px; height: 230px; }}
  #toast {{
    position: fixed; bottom: 22px; right: 22px; background: var(--surface);
    border: 1px solid var(--accent-border); color: var(--text);
    padding: 10px 16px; border-radius: 10px; font-size: 13px; font-weight: 500;
    box-shadow: var(--shadow-float); display: none; z-index: 999;
  }}
  .muted {{ color: var(--muted); font-size: 12px; }}
  .divider {{ border: 0; border-top: 1px solid var(--border); margin: 14px 0; }}
  .empty-state {{ text-align: center; padding: 28px 16px; color: var(--muted); font-size: 13px; }}
</style>
</head>
<body>
<div id="authView" class="wrap" style="display:none;">
  <div class="card auth-box">
    <div class="brand" style="margin-bottom:14px;">
      <div class="brand-mark">SR</div>
      <div>
        <h1>SmartRoute Hub</h1>
        <div class="brand-sub">全端智能聚合订阅与防送中控制台</div>
      </div>
    </div>
    <p class="muted">请输入管理员访问令牌（也可直接打开带 <code>?token=...</code> 的书签）。</p>
    <input id="tokenInput" type="password" placeholder="Admin Token" style="width:100%;" onkeydown="if(event.key==='Enter')saveTokenAndLoad()" />
    <div style="margin-top:12px;"><button style="width:100%;" onclick="saveTokenAndLoad()">进入控制台</button></div>
  </div>
</div>

<div id="mainView" style="display:none;">
  <div class="topbar">
    <div class="topbar-inner">
      <div class="brand">
        <div class="brand-mark">SR</div>
        <div>
          <h1>SmartRoute Hub <span class="pill ok">v2.3.5 全分组小火箭正则与链式前置优化</span></h1>
          <div class="brand-sub" id="baseInfo">加载中...</div>
        </div>
      </div>
      <div class="row">
        <button id="btnRunAudit" onclick="runAuditNow()">🔬 立即体检节点</button>
        <button class="sec" onclick="syncAll()">🔄 同步机场</button>
        <button class="sec" onclick="syncRulesets()">🛡️ 同步规则集</button>
        <button class="sec" onclick="loadState()">↻ 刷新</button>
        <select id="themeSel" aria-label="外观模式" style="width:auto;padding:6px 9px;font-size:12px;" onchange="setTheme(this.value)">
          <option value="system">🌗 跟随系统</option>
          <option value="dark">🌙 深色模式</option>
          <option value="light">☀️ 浅色模式</option>
        </select>
      </div>
    </div>
  </div>

  <div class="wrap">
    <!-- KPI Strip -->
    <div class="kpi-grid">
      <div class="kpi ok">
        <div class="kpi-label"><span>🟢 干净防送中节点</span><span id="kpiUsBadge" class="pill ok">US 0</span></div>
        <div class="kpi-val" id="kpiClean">--</div>
        <div class="kpi-sub" id="kpiPinned">等待首次 ECS 体检...</div>
      </div>
      <div class="kpi err">
        <div class="kpi-label"><span>🔴 已送中（China/HK）</span><span class="pill err">已隔离出 AI 组</span></div>
        <div class="kpi-val" id="kpiPoisoned">--</div>
        <div class="kpi-sub">仅保留于普通日常与 0.1x 隧道</div>
      </div>
      <div class="kpi warn">
        <div class="kpi-label"><span>⚠️ 异常 / 超时节点</span><span class="pill warn">自动池已剔除</span></div>
        <div class="kpi-val" id="kpiAbnormal">--</div>
        <div class="kpi-sub" id="kpiAuditTime">每 8 小时后台自动全量巡检</div>
      </div>
      <div class="kpi">
        <div class="kpi-label"><span>🛡️ Google & AI 防送中规则</span><span id="kpiRsSrc" class="pill">--</span></div>
        <div class="kpi-val" id="kpiRules">--</div>
        <div class="kpi-sub" id="kpiRsTime">MetaCubeX + blackmatrix7 归并</div>
      </div>
    </div>

    <!-- Live Audit Progress Banner -->
    <div id="auditProgressBox" class="progress-wrap">
      <div class="between">
        <strong id="auditProgressTitle" style="font-size:13px;">🔬 正在执行全量节点体检...</strong>
        <span id="auditProgressPct" class="mono">0%</span>
      </div>
      <div class="progress-bar-bg"><div id="auditProgressFill" class="progress-bar-fill"></div></div>
    </div>

    <!-- Subscriptions Matrix -->
    <div class="card">
      <div class="card-head">
        <div>
          <h2 class="card-title">📱 全端统一订阅与二维码矩阵</h2>
          <div class="card-desc">全客户端响应头统一 6h 自动更新 · 配合 ECS 8h 体检 + 确定性粘性排序，确保 iPhone / Android / Mac 零偏移</div>
        </div>
        <div class="seg" id="profileTabs"></div>
      </div>
      <div id="profileMeta" class="row" style="margin-bottom:14px;"></div>
      <div class="row" style="margin-bottom:12px;">
        <div class="seg" id="platformTabs">
          <button class="seg-btn active" onclick="setPlatform('all', this)">全部客户端</button>
          <button class="seg-btn" onclick="setPlatform('ios', this)">iOS (小火箭 / Karing / Hiddify)</button>
          <button class="seg-btn" onclick="setPlatform('android', this)">Android (Karing / Surfboard / Sing-box)</button>
          <button class="seg-btn" onclick="setPlatform('desktop', this)">macOS / Windows (Clash Party / Verge)</button>
        </div>
      </div>
      <div class="sub-grid" id="subCards"></div>
    </div>

    <!-- Node Geo / Purity / Speed Leaderboard -->
    <div class="card">
      <div class="card-head">
        <div>
          <h2 class="card-title">🔬 节点防送中 · IP 纯净度 · 带宽测速排行榜</h2>
          <div class="card-desc" id="auditMetaDesc">按「纯净防送中 → 低风控 → 实测下载带宽 → 延迟」综合排序；粘性主节点自动防抖锁定</div>
        </div>
        <div class="row">
          <span class="muted">快照版本:</span>
          <select id="auditVersionSel" style="width:auto;padding:5px 8px;font-size:12px;"></select>
          <button class="sec sm" onclick="rollbackAuditVersion()">⏪ 切换快照</button>
          <span class="muted">自动巡检周期:</span>
          <select id="auditIntervalSel" style="width:auto;padding:5px 8px;font-size:12px;" onchange="setAuditInterval(this.value)">
            <option value="4">每 4 小时</option>
            <option value="6">每 6 小时</option>
            <option value="8">每 8 小时（推荐）</option>
            <option value="12">每 12 小时</option>
            <option value="24">每 24 小时</option>
          </select>
        </div>
      </div>
      <div class="between" style="margin-bottom:12px;">
        <div class="row">
          <div class="seg" id="statusFilterSeg">
            <button class="seg-btn active" onclick="setAuditFilter('all', this)">全部</button>
            <button class="seg-btn" onclick="setAuditFilter('clean', this)">🟢 干净防送中</button>
            <button class="seg-btn" onclick="setAuditFilter('poisoned', this)">🔴 已送中</button>
            <button class="seg-btn" onclick="setAuditFilter('abnormal', this)">⚠️ 异常</button>
          </div>
          <select id="regionFilterSel" style="width:auto;padding:5px 9px;font-size:12px;" onchange="renderAuditTable()">
            <option value="all">全部地区</option>
            <option value="US">🇺🇸 美国 (US)</option>
            <option value="JP">🇯🇵 日本 (JP)</option>
            <option value="SG">🇸🇬 新加坡 (SG)</option>
            <option value="UR">🏠 UR 家宽专线</option>
            <option value="TW">🇹🇼 台湾 (TW)</option>
            <option value="HK">🇭🇰 香港 (HK)</option>
            <option value="UK">🇬🇧 英国 (UK)</option>
            <option value="KR">🇰🇷 韩国 (KR)</option>
          </select>
        </div>
        <input id="auditSearchInput" type="search" placeholder="搜索节点名 / 出口 IP / ISP..." style="width:230px;padding:6px 10px;font-size:12px;" oninput="renderAuditTable()" />
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>综合分</th>
              <th>节点名称（点击看详细测速 &amp; Top12 解锁）</th>
              <th>状态</th>
              <th>Google 国家</th>
              <th>出口 IP &amp; 类型</th>
              <th>纯净度</th>
              <th>延迟 / 抖动</th>
              <th>↓下行 / ↑上行 / 均值</th>
              <th>Top12 解锁</th>
            </tr>
          </thead>
          <tbody id="auditTableBody">
            <tr><td colspan="9" class="empty-state">加载体检数据中...</td></tr>
          </tbody>
        </table>
      </div>
    </div>

    <!-- Custom Proxies & Upstreams -->
    <div class="two-col">
      <div class="card" style="margin-bottom:0;">
        <div class="card-head">
          <div>
            <h2 class="card-title">🏠 家宽专线 / 自定义节点</h2>
            <div class="card-desc">新增家宽后自动接入前置中转与全端订阅</div>
          </div>
          <span class="pill neutral" id="customCount">0 个</span>
        </div>
        <div id="customList"></div>
        <hr class="divider" />
        <h3 style="margin:0 0 6px;font-size:13.5px;">➕ 添加新家宽 / 自定义节点</h3>
        <label>粘贴节点链接（https:// / socks5:// / vless:// / hysteria2:// / anytls:// / ss://）或 Clash YAML</label>
        <textarea id="newProxyRaw" placeholder="例如：&#10;https://proxy.example.com:7161#🇰🇷 UR-KR-New"></textarea>
        <div class="row" style="margin-top:6px;">
          <div style="flex:1;min-width:140px;">
            <label>归属分组</label>
            <select id="newProxyGroup" style="width:100%;">
              <option value="ur_residential">🏠 家宽专线 (UR / 住宅)</option>
              <option value="custom_residential">🏠 其他家宽 / 自建节点</option>
              <option value="pakistan">🇵🇰 巴基斯坦住宅</option>
            </select>
          </div>
          <div style="flex:1;min-width:140px;">
            <label>前置中转 (dialer-proxy)</label>
            <select id="newProxyRelay" style="width:100%;">
              <option value="true">开启（推荐 · 走机场中转）</option>
              <option value="false">关闭（直连该节点）</option>
            </select>
          </div>
        </div>
        <div style="margin-top:12px;"><button onclick="addCustomProxies()">解析并加入聚合订阅</button></div>
      </div>

      <div class="card" style="margin-bottom:0;">
        <div class="card-head">
          <div>
            <h2 class="card-title">✈️ 上游机场订阅池</h2>
            <div class="card-desc">每 6 小时自动同步并开启防 503 Stale-Safe 缓存保护</div>
          </div>
          <span class="pill neutral" id="upstreamCount">0 个</span>
        </div>
        <div id="upstreamList"></div>
        <hr class="divider" />
        <h3 style="margin:0 0 6px;font-size:13.5px;">➕ 添加新上游机场</h3>
        <label>机场名称</label>
        <input id="newUpName" style="width:100%;" placeholder="例如：新机场A" />
        <label>订阅 URL</label>
        <input id="newUpUrl" style="width:100%;" placeholder="https://..." />
        <div class="row" style="margin-top:6px;">
          <div style="flex:1;min-width:130px;">
            <label>User-Agent</label>
            <input id="newUpUa" style="width:100%;" value="clash-verge/v2.0.0" />
          </div>
          <div style="flex:1;min-width:130px;">
            <label>拉取通道</label>
            <select id="newUpRelay" style="width:100%;">
              <option value="false">ECS 直连拉取</option>
              <option value="true">经中转拉取（绕 SubWall）</option>
            </select>
          </div>
        </div>
        <div style="margin-top:12px;"><button onclick="addUpstream()">添加并立即同步</button></div>
      </div>
    </div>

    <!-- Rulesets Footer Card -->
    <div class="card" style="margin-top:18px;">
      <div class="card-head" style="margin-bottom:8px;">
        <div>
          <h2 class="card-title">🛡️ 权威防送中规则集来源（MetaCubeX + blackmatrix7）</h2>
          <div class="card-desc" id="rulesetMeta">每 24 小时自动经中转同步并执行后缀去重裁剪</div>
        </div>
        <span class="pill ok" id="rulesetBadge">加载中...</span>
      </div>
      <div class="row" id="rulesetChips"></div>
    </div>
  </div>
</div>

<!-- Node Detailed Metrics & Top-12 Unlock Modal -->
<div id="nodeModal" class="modal-bg" onclick="if(event.target===this)this.style.display='none'">
  <div class="modal" style="max-width:620px;text-align:left;">
    <div class="between" style="margin-bottom:10px;">
      <div>
        <h3 id="nmTitle" style="margin:0;font-size:15.5px;"></h3>
        <div id="nmSub" class="muted" style="margin-top:2px;"></div>
      </div>
      <button class="sec sm" onclick="document.getElementById('nodeModal').style.display='none'">关闭</button>
    </div>
    <div id="nmBody"></div>
  </div>
</div>

<!-- QR Modal -->
<div id="qrModal" class="modal-bg" onclick="if(event.target===this)this.style.display='none'">
  <div class="modal">
    <h3 id="qrTitle" style="margin:0 0 4px;font-size:15px;"></h3>
    <div id="qrSub" class="muted"></div>
    <div id="qrBox" style="margin:12px auto;"></div>
    <div class="url-box" id="qrUrlText" style="margin:10px 0;"></div>
    <div class="row" style="justify-content:center;margin-top:10px;">
      <button onclick="copyText(document.getElementById('qrUrlText').textContent)">复制链接</button>
      <button class="sec" onclick="document.getElementById('qrModal').style.display='none'">关闭</button>
    </div>
  </div>
</div>
<div id="toast"></div>

<script>
const BASE = {base_path!r}.replace(/\\/+$/, '');
let STATE = null;
let ACTIVE_PROFILE = null;
let ACTIVE_PLATFORM = 'all';
let AUDIT_STATUS_FILTER = 'all';
let POLL_TIMER = null;

function initTheme() {{
  const saved = localStorage.getItem('sr_theme') || 'system';
  document.documentElement.setAttribute('data-theme', saved);
  const sel = document.getElementById('themeSel');
  if (sel) sel.value = saved;
}}
function setTheme(v) {{
  localStorage.setItem('sr_theme', v);
  document.documentElement.setAttribute('data-theme', v);
}}
initTheme();

function getToken() {{
  const u = new URLSearchParams(location.search).get('token');
  if (u) {{
    localStorage.setItem('sr_admin_token', u);
    history.replaceState(null, '', location.pathname);
    return u;
  }}
  return localStorage.getItem('sr_admin_token') || '';
}}

function toast(msg) {{
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.style.display = 'block';
  clearTimeout(window._tt);
  window._tt = setTimeout(() => el.style.display = 'none', 2800);
}}

async function api(path, opts={{}}) {{
  const tok = getToken();
  const headers = Object.assign({{'Content-Type': 'application/json', 'X-Admin-Token': tok}}, opts.headers || {{}});
  const r = await fetch(BASE + path, Object.assign({{}}, opts, {{headers}}));
  if (r.status === 401) {{
    document.getElementById('authView').style.display = 'block';
    document.getElementById('mainView').style.display = 'none';
    throw new Error('Unauthorized');
  }}
  const data = await r.json();
  if (!r.ok) throw new Error(data.error || ('HTTP ' + r.status));
  return data;
}}

function saveTokenAndLoad() {{
  const v = document.getElementById('tokenInput').value.trim();
  if (!v) return;
  localStorage.setItem('sr_admin_token', v);
  loadState();
}}

function fmtBytes(n) {{
  if (!n) return '0 B';
  const u = ['B','KB','MB','GB','TB'];
  let i = 0, x = Number(n);
  while (x >= 1024 && i < u.length - 1) {{ x /= 1024; i++; }}
  return x.toFixed(2) + ' ' + u[i];
}}

function fmtTime(ts) {{
  if (!ts) return '尚未执行';
  return new Date(ts * 1000).toLocaleString('zh-CN');
}}

function esc(s) {{
  return String(s || '').replace(/[&<>"']/g, c => ({{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}}[c]));
}}

function copyText(text) {{
  navigator.clipboard.writeText(text).then(() => toast('已复制到剪贴板')).catch(() => {{
    const ta = document.createElement('textarea'); ta.value = text; document.body.appendChild(ta);
    ta.select(); document.execCommand('copy'); ta.remove(); toast('已复制到剪贴板');
  }});
}}

function setPlatform(plat, btn) {{
  ACTIVE_PLATFORM = plat;
  document.querySelectorAll('#platformTabs .seg-btn').forEach(b => b.classList.remove('active'));
  if (btn) btn.classList.add('active');
  renderSubscriptions();
}}

function setAuditFilter(st, btn) {{
  AUDIT_STATUS_FILTER = st;
  document.querySelectorAll('#statusFilterSeg .seg-btn').forEach(b => b.classList.remove('active'));
  if (btn) btn.classList.add('active');
  renderAuditTable();
}}

async function loadState() {{
  try {{
    STATE = await api('/api/state');
    document.getElementById('authView').style.display = 'none';
    document.getElementById('mainView').style.display = 'block';
    if (!ACTIVE_PROFILE && STATE.profiles.length) ACTIVE_PROFILE = STATE.profiles[0].id;
    render();
    handleAuditPolling();
  }} catch (e) {{
    if (e.message !== 'Unauthorized') toast('加载失败: ' + e.message);
  }}
}}

function handleAuditPolling() {{
  const prog = (STATE && STATE.audit && STATE.audit.progress) || {{}};
  const box = document.getElementById('auditProgressBox');
  const btn = document.getElementById('btnRunAudit');
  if (prog.running) {{
    box.style.display = 'block';
    btn.disabled = true;
    const stageMap = {{
      starting_mihomo: '正在启动隔离体检引擎...',
      geo_and_connectivity: '阶段 1/3 · 检测 Google 送中真值与连通延迟',
      geo_and_services: '阶段 1/3 · 检测 3x RTT/抖动 + Google 送中 + Top12 海外服务解锁',
      retry_abnormal: '阶段 1.5/3 · 异常节点低并发指数退避复测（最多复测 2 次，含首轮共 3 轮）',
      ip_purity: '阶段 2/3 · 批量评估出口 IP 纯净度与住宅属性',
      speed_test: '阶段 3/3 · 全员 Cloudflare 小/中/大文件下行 + 上行带宽实测',
    }};
    const tot = prog.total || 1;
    const pct = Math.min(100, Math.round(((prog.done || 0) / tot) * 100));
    document.getElementById('auditProgressTitle').textContent = `🔬 ${{stageMap[prog.stage] || prog.stage}} (${{prog.done || 0}}/${{prog.total || 0}})`;
    document.getElementById('auditProgressPct').textContent = pct + '%';
    document.getElementById('auditProgressFill').style.width = pct + '%';
    if (!POLL_TIMER) {{
      POLL_TIMER = setTimeout(async () => {{
        POLL_TIMER = null;
        await loadState();
      }}, 2200);
    }}
  }} else {{
    box.style.display = 'none';
    btn.disabled = false;
    if (POLL_TIMER) {{ clearTimeout(POLL_TIMER); POLL_TIMER = null; }}
  }}
}}

function render() {{
  const baseUrl = (STATE.site.public_base_url || (location.origin + BASE)).replace(/\\/+$/, '');
  const ah = STATE.site.audit_interval_hours || 8;
  document.getElementById('baseInfo').textContent = `${{baseUrl}} · 体检每 ${{ah}}h 自动巡检 · 订阅头 6h 同步对齐`;
  const selAh = document.getElementById('auditIntervalSel');
  if (selAh) selAh.value = String(ah);

  // KPI strip
  const aud = STATE.audit || {{}};
  const sum = aud.summary || {{}};
  const pinned = aud.pinned_primary || {{}};
  document.getElementById('kpiClean').textContent = sum.total ? sum.clean : '--';
  document.getElementById('kpiUsBadge').textContent = `🇺🇸 美国干净 ${{sum.clean_us || 0}} 个`;
  document.getElementById('kpiPinned').textContent = pinned.us_sticky ? `美国主粘性锁定: ${{pinned.us_sticky}}` : '尚未完成首次体检';
  document.getElementById('kpiPoisoned').textContent = sum.total ? sum.poisoned : '--';
  document.getElementById('kpiAbnormal').textContent = sum.total ? sum.abnormal : '--';
  document.getElementById('kpiAuditTime').textContent = aud.updated_at ? `最近体检: ${{fmtTime(aud.updated_at)}} (耗时 ${{aud.duration_s || 0}}s)` : '点击右上角立即体检';

  const rs = STATE.rulesets || {{}};
  document.getElementById('kpiRules').textContent = rs.merged_ai_google_count || 0;
  document.getElementById('kpiRsSrc').textContent = `${{rs.synced_sources || 0}}/${{rs.total_sources || 0}} 源`;
  document.getElementById('kpiRsTime').textContent = `最近规则同步: ${{fmtTime(rs.latest_updated_at)}}`;

  // Profile Tabs
  const tabsEl = document.getElementById('profileTabs');
  tabsEl.innerHTML = '';
  for (const p of STATE.profiles) {{
    const b = document.createElement('button');
    b.className = 'seg-btn' + (p.id === ACTIVE_PROFILE ? ' active' : '');
    b.textContent = p.name + (p.include_personal_rules ? ' 🔒' : ' 🤝');
    b.onclick = () => {{ ACTIVE_PROFILE = p.id; renderSubscriptions(); renderProfileTabs(); }};
    tabsEl.appendChild(b);
  }}

  const verWrap = (STATE.audit && STATE.audit.versions) || {{ active_version: '', versions: [] }};
  const verSel = document.getElementById('auditVersionSel');
  if (verSel) {{
    const list = verWrap.versions || [];
    verSel.innerHTML = list.length
      ? list.map(v => `<option value="${{esc(v.version_id)}}" ${{v.active ? 'selected' : ''}}>${{v.active ? '● ' : ''}}${{esc(v.version_id)}} (${{v.summary?.clean ?? 0}}干净/${{v.summary?.total ?? 0}})</option>`).join('')
      : '<option value="">尚无历史快照</option>';
  }}
  renderSubscriptions();
  renderAuditTable();
  renderCustomAndUpstreams();
  renderRulesets();
}}

function renderProfileTabs() {{
  const tabsEl = document.getElementById('profileTabs');
  tabsEl.innerHTML = '';
  for (const p of STATE.profiles) {{
    const b = document.createElement('button');
    b.className = 'seg-btn' + (p.id === ACTIVE_PROFILE ? ' active' : '');
    b.textContent = p.name + (p.include_personal_rules ? ' 🔒' : ' 🤝');
    b.onclick = () => {{ ACTIVE_PROFILE = p.id; renderProfileTabs(); renderSubscriptions(); }};
    tabsEl.appendChild(b);
  }}
}}

function renderSubscriptions() {{
  const baseUrl = (STATE.site.public_base_url || (location.origin + BASE)).replace(/\\/+$/, '');
  const prof = STATE.profiles.find(x => x.id === ACTIVE_PROFILE) || STATE.profiles[0];
  if (!prof) return;

  const hasUr = (prof.include_custom_groups || []).includes('ur_residential');
  const aiDef = prof.ai_google_default || 'us_sticky';
  const showSpeed = prof.show_speed_in_name !== false;
  const isCompactName = (prof.node_name_style || 'compact').toLowerCase() !== 'raw';
  document.getElementById('profileMeta').innerHTML = `
    <span class="pill ${{prof.include_personal_rules ? 'ok' : 'neutral'}}">${{prof.include_personal_rules ? '含个人直连与 Colab 隧道' : '纯净共享版（0 隐私泄露）'}}</span>
    <span class="pill ${{hasUr ? 'ok' : 'warn'}}">${{hasUr ? '已启用 UR 家宽' : '未启用 UR 家宽'}}</span>
    <span class="pill ${{isCompactName ? 'ok' : 'neutral'}}">${{isCompactName ? '清爽英文缩写命名（JP 01）' : '原始机场节点名（raw）'}}</span>
    <span class="pill ${{showSpeed ? 'ok' : 'neutral'}}">${{showSpeed ? '节点名含 ✅/🔴送中 与 Mbps · ms 实测' : '已关闭速率/延迟后缀（保留 ✅/🔴送中/⚠️ 状态标记）'}}</span>
    <div class="row" style="gap:6px;">
      <span class="muted">AI/Google 粘性出口:</span>
      <select style="width:auto;padding:4px 8px;font-size:12px;" onchange="setAiDefault('${{prof.id}}', this.value)">
        <option value="us_sticky" ${{aiDef==='us_sticky'?'selected':''}}>🇺🇸 美国 · 粘性固定（优先推荐）</option>
        <option value="jp_sticky" ${{aiDef==='jp_sticky'?'selected':''}}>🇯🇵 日本 · 粘性固定</option>
        <option value="sg_sticky" ${{aiDef==='sg_sticky'?'selected':''}}>🇸🇬 新加坡 · 粘性固定</option>
        <option value="ur_us" ${{aiDef==='ur_us'?'selected':''}}>🇺🇸 UR-美国家宽（单 IP）</option>
        <option value="ur_kr" ${{aiDef==='ur_kr'?'selected':''}}>🇰🇷 UR-韩国家宽（单 IP）</option>
        <option value="ur_uk" ${{aiDef==='ur_uk'?'selected':''}}>🇬🇧 UR-英国家宽（单 IP）</option>
        <option value="ur_group" ${{aiDef==='ur_group'?'selected':''}}>🏠 家宽专线组</option>
        <option value="follow_main" ${{aiDef==='follow_main'?'selected':''}}>🚀 跟随主选择</option>
      </select>
    </div>
    <button class="sec sm" onclick="toggleNameStyle('${{prof.id}}')">${{isCompactName ? '切回原始节点名' : '启用清爽命名'}}</button>
    <button class="sec sm" onclick="toggleSpeedTag('${{prof.id}}')">${{showSpeed ? '隐藏带宽与延迟' : '开启带宽与延迟'}}</button>
    <button class="sec sm" onclick="toggleProfileUr('${{prof.id}}')">${{hasUr ? '关闭 UR 家宽' : '开启 UR 家宽'}}</button>
    <button class="sec sm" onclick="toggleProfilePk('${{prof.id}}')">${{prof.include_pakistan ? '关闭巴基斯坦' : '开启巴基斯坦'}}</button>
  `;

  const tok = prof.token;
  const allCards = [
    {{ plat: ['ios','android','desktop'], tag: '自动适配', title: '⚡ 万能自动识别订阅', desc: '按客户端 UA 自动输出 Clash / Shadowrocket / Surfboard / Hiddify / Sing-box', url: `${{baseUrl}}/sub/${{tok}}` }},
    {{ plat: ['desktop','android'], tag: 'macOS / Win / Android 首选', title: '🖥️ Clash Party / FlClash / CMFA / Mihomo', desc: '安卓原生满血 Mihomo 首选 FlClash / CMFA：完整支持 dialer-proxy 链式前置 + 粘性 fallback + 高速下载 CDN', url: `${{baseUrl}}/sub/${{tok}}/clash.yaml` }},
    {{ plat: ['ios','android','desktop'], tag: '轻量通用', title: '📱 Karing（iOS / Android / 桌面）', desc: '默认清爽英文缩写命名 + ✅/🔴送中 + Mbps · ms（注意：Karing 不支持订阅内 dialer-proxy / fallback，链式自建/家宽请用 FlClash / CMFA / 小火箭）', url: `${{baseUrl}}/sub/${{tok}}/karing.yaml` }},
    {{ plat: ['ios'], tag: 'iOS 小火箭 · 节点', title: '🚀 Shadowrocket 聚合订阅', desc: '自动打标 ✅ 干净节点与 Mbps 带宽，刷新订阅即同步最新干净池', url: `${{baseUrl}}/sub/${{tok}}/shadowrocket.yaml` }},
    {{ plat: ['ios'], tag: 'iOS 小火箭 · 规则', title: '⚙️ Shadowrocket 远程配置 (.conf)', desc: '方案 B（首页 PROXY + AI 自动粘性美国 ^✅ 动态正则，一次导入免维护）', url: `${{baseUrl}}/sub/${{tok}}/shadowrocket.conf?rulesets=1` }},
    {{ plat: ['android'], tag: 'Android Surfboard', title: '🏄 Surfboard 托管配置 (.conf)', desc: '自带 6h #!MANAGED-CONFIG 自动更新 + 粘性 fallback + 防送中规则', url: `${{baseUrl}}/sub/${{tok}}/surfboard.conf` }},
    {{ plat: ['ios','android','desktop'], tag: 'Sing-box 1.12+', title: '🛡️ Hiddify / Sing-box（SFI / SFA）', desc: '原生 Sing-box 1.12 JSON（高容忍粘性出口 + detour 家宽；旧版加 ?no_anytls=1）', url: `${{baseUrl}}/sub/${{tok}}/singbox.json` }},
    {{ plat: ['android','desktop'], tag: '通用 Base64', title: '🔗 Universal URI（v2rayN / v2rayNG / Nekobox）', desc: '标准 Base64 节点列表，已按 ECS 综合评分与干净度排好序', url: `${{baseUrl}}/sub/${{tok}}/uri.txt` }},
  ];

  const cards = ACTIVE_PLATFORM === 'all' ? allCards : allCards.filter(c => c.plat.includes(ACTIVE_PLATFORM));
  const subEl = document.getElementById('subCards');
  subEl.innerHTML = '';
  for (const c of cards) {{
    const d = document.createElement('div');
    d.className = 'sub-card';
    d.innerHTML = `
      <div>
        <div class="sub-card-top">
          <h3>${{c.title}}</h3>
          <span class="pill neutral">${{c.tag}}</span>
        </div>
        <div class="muted" style="margin-top:4px;">${{c.desc}}</div>
        <div class="url-box" title="${{esc(c.url)}}">${{esc(c.url)}}</div>
      </div>
      <div class="row">
        <button class="sm" onclick='copyText(${{JSON.stringify(c.url)}})'>复制链接</button>
        <button class="sec sm" onclick='showQr(${{JSON.stringify(c.title)}}, ${{JSON.stringify(c.desc)}}, ${{JSON.stringify(c.url)}})'>扫码导入</button>
      </div>
    `;
    subEl.appendChild(d);
  }}
}}

function renderAuditTable() {{
  const tbody = document.getElementById('auditTableBody');
  const aud = (STATE && STATE.audit) || {{}};
  const rawNodes = Object.values(aud.nodes || {{}});
  const pinnedSet = new Set(Object.values(aud.pinned_primary || {{}}));

  if (!rawNodes.length) {{
    tbody.innerHTML = '<tr><td colspan="9" class="empty-state">尚未运行 ECS 全量体检，请点击右上角「🔬 立即体检节点」。</td></tr>';
    return;
  }}

  const regFilter = document.getElementById('regionFilterSel').value;
  const kw = (document.getElementById('auditSearchInput').value || '').trim().toLowerCase();
  const stOrder = {{ clean: 0, poisoned: 1, abnormal: 2 }};

  let list = rawNodes.filter(n => {{
    if (AUDIT_STATUS_FILTER !== 'all' && n.status !== AUDIT_STATUS_FILTER) return false;
    if (regFilter === 'UR' && !n.is_custom) return false;
    if (regFilter !== 'all' && regFilter !== 'UR' && n.region !== regFilter) return false;
    if (kw) {{
      const hay = `${{n.name}} ${{n.exit_ip}} ${{n.google_country}} ${{n.isp}} ${{n.org}}`.toLowerCase();
      if (!hay.includes(kw)) return false;
    }}
    return true;
  }});

  list.sort((a, b) => {{
    const pa = pinnedSet.has(a.name) ? 0 : 1;
    const pb = pinnedSet.has(b.name) ? 0 : 1;
    if (pa !== pb) return pa - pb;
    const sa = stOrder[a.status] ?? 9, sb = stOrder[b.status] ?? 9;
    if (sa !== sb) return sa - sb;
    if ((b.composite_score || 0) !== (a.composite_score || 0)) return (b.composite_score || 0) - (a.composite_score || 0);
    return (a.latency_ms || 9999) - (b.latency_ms || 9999);
  }});

  if (!list.length) {{
    tbody.innerHTML = '<tr><td colspan="9" class="empty-state">当前筛选条件下没有匹配节点。</td></tr>';
    return;
  }}

  tbody.innerHTML = list.map(n => {{
    const score = Number(n.composite_score || 0);
    const barColor = n.status === 'clean' ? 'var(--ok)' : (n.status === 'poisoned' ? 'var(--err)' : 'var(--warn)');
    const stPill = n.status === 'clean'
      ? '<span class="pill ok">🟢 干净</span>'
      : (n.status === 'poisoned' ? '<span class="pill err">🔴 送中</span>' : '<span class="pill warn">⚠️ 异常</span>');
    const pinTag = pinnedSet.has(n.name) ? ' <span class="pill">📌 粘性主</span>' : '';
    const ipType = n.ip_type === 'residential' ? '🏠 住宅' : (n.ip_type === 'mobile' ? '📱 移动' : (n.exit_ip ? '☁️ 机房' : '-'));
    const latStr = n.latency_ms ? `${{n.latency_ms}}ms` + (n.jitter_ms ? ` <span class="muted">±${{n.jitter_ms}}</span>` : '') : '-';
    const dl = Number(n.download_mbps || n.speed_mbps || 0);
    const ul = Number(n.upload_mbps || 0);
    const avg = Number(n.speed_mbps || 0);
    const spStr = (dl > 0 || ul > 0)
      ? `<div>↓<strong>${{dl.toFixed(1)}}</strong> / ↑<strong>${{ul.toFixed(1)}}</strong> M</div><div class="muted">均 ${{avg.toFixed(1)}}Mbps · 大${{Number(n.speed_large_mbps||0).toFixed(1)}}</div>`
      : '-';
    const uc = Number(n.unlock_count || 0);
    const unlockCls = uc >= 10 ? 'ok' : (uc >= 6 ? 'warn' : 'neutral');
    const unlockStr = `<span class="pill ${{unlockCls}}">${{uc}}/12</span>`;
    return `
      <tr style="cursor:pointer;" onclick='openNodeDetail(${{JSON.stringify(n.name)}})'>
        <td>
          <div class="score-bar">
            <div class="score-track"><div class="score-fill" style="width:${{Math.min(100, Math.max(4, score))}}%;background:${{barColor}};"></div></div>
            <span>${{score.toFixed(1)}}</span>
          </div>
        </td>
        <td><strong>${{esc(n.name)}}</strong>${{pinTag}}<div class="muted">${{esc(n.source || '')}} · 点此看详细指标</div></td>
        <td>${{stPill}}</td>
        <td>${{esc(n.google_country || (n.google_captcha ? 'CAPTCHA' : '-'))}}</td>
        <td>
          <div class="mono">${{esc(n.exit_ip || '-')}} <span class="muted">${{ipType}}</span></div>
          <div class="muted" style="max-width:190px;overflow:hidden;text-overflow:ellipsis;">${{esc(n.isp || n.org || '')}}</div>
        </td>
        <td class="mono">${{n.purity_score ?? 0}} / 100</td>
        <td class="mono">${{latStr}}</td>
        <td class="mono">${{spStr}}</td>
        <td>${{unlockStr}}</td>
      </tr>
    `;
  }}).join('');
}}

function renderCustomAndUpstreams() {{
  const cpEl = document.getElementById('customList');
  document.getElementById('customCount').textContent = `${{STATE.custom_proxies.length}} 个`;
  cpEl.innerHTML = STATE.custom_proxies.length ? '' : '<div class="empty-state">暂无自定义节点</div>';
  for (const c of STATE.custom_proxies) {{
    const div = document.createElement('div');
    div.className = 'item';
    div.innerHTML = `
      <div class="between">
        <div>
          <strong>${{esc(c.name)}}</strong>
          <span class="pill ${{c.enabled ? 'ok' : 'err'}}">${{c.enabled ? '启用' : '停用'}}</span>
          <span class="pill neutral">${{c.use_relay ? '走前置中转' : '直连'}}</span>
        </div>
        <div class="row">
          <button class="sec sm" onclick="toggleCustom('${{c.id}}','use_relay')">切中转</button>
          <button class="sec sm" onclick="toggleCustom('${{c.id}}','enabled')">${{c.enabled ? '停用' : '启用'}}</button>
          <button class="danger sm" onclick="delCustom('${{c.id}}')">删除</button>
        </div>
      </div>
      <div class="mono muted" style="margin-top:4px;">${{esc((c.proxy.type||'').toUpperCase())}} · ${{esc(c.proxy.server)}}:${{c.proxy.port}} · 分组: ${{esc(c.group)}}</div>
    `;
    cpEl.appendChild(div);
  }}

  const upEl = document.getElementById('upstreamList');
  document.getElementById('upstreamCount').textContent = `${{STATE.upstreams.length}} 个`;
  upEl.innerHTML = '';
  for (const u of STATE.upstreams) {{
    const ui = u.userinfo || {{}};
    const used = (ui.upload || 0) + (ui.download || 0);
    const stCls = (u.last_status || '').startsWith('ok') ? 'ok' : (u.proxy_count > 0 ? 'warn' : 'err');
    const div = document.createElement('div');
    div.className = 'item';
    div.innerHTML = `
      <div class="between">
        <div>
          <strong>${{esc(u.name)}}</strong>
          <span class="pill ${{stCls}}">${{esc(u.last_status)}} · ${{u.proxy_count}} 节点</span>
          ${{(u.consecutive_failures || 0) > 0 ? `<span class="pill err">连续失败 ${{u.consecutive_failures}} 次（已保底上次缓存）</span>` : ''}}
        </div>
        <div class="row">
          <button class="sec sm" onclick="syncOne('${{u.id}}')">同步</button>
          <button class="sec sm" onclick="toggleUp('${{u.id}}')">${{u.enabled ? '停用' : '启用'}}</button>
        </div>
      </div>
      <div class="muted" style="margin-top:5px;">
        最近更新: ${{fmtTime(u.updated_at)}}${{ui.total ? ` · 流量: ${{fmtBytes(used)}} / ${{fmtBytes(ui.total)}}` : ''}}${{u.last_diff && u.last_diff.has_changes ? ` · 最近变更: +${{u.last_diff.added_count||0}} / -${{u.last_diff.removed_count||0}} / ~${{u.last_diff.changed_count||0}}` : ''}}
      </div>
      ${{u.last_error ? `<div class="muted" style="color:var(--err-text);margin-top:4px;">错误: ${{esc(u.last_error)}}</div>` : ''}}
    `;
    upEl.appendChild(div);
  }}
}}

function renderRulesets() {{
  const rs = STATE.rulesets || {{}};
  document.getElementById('rulesetBadge').textContent = `已归并 ${{rs.merged_ai_google_count || 0}} 条 · ${{rs.synced_sources || 0}}/${{rs.total_sources || 0}} 源`;
  document.getElementById('rulesetMeta').textContent = `每 24 小时经中转拉取上游权威列表并执行后缀裁剪（严格置于 CN 直连前） · 最近同步: ${{fmtTime(rs.latest_updated_at)}}`;
  const chips = document.getElementById('rulesetChips');
  chips.innerHTML = '';
  for (const s of (rs.sources || [])) {{
    const cls = (s.last_status || '').startsWith('ok') ? 'ok' : (s.rule_count > 0 ? 'warn' : 'neutral');
    const sp = document.createElement('span');
    sp.className = 'pill ' + cls;
    sp.title = s.last_error || s.last_status || '';
    sp.textContent = `${{s.label}} (${{s.rule_count || 0}})`;
    chips.appendChild(sp);
  }}
}}

async function runAuditNow() {{
  try {{
    const r = await api('/api/audit/run', {{method: 'POST', body: '{{}}'}});
    toast(r.started ? '已启动全量节点体检（约 40 秒）...' : '体检正在运行中...');
    await loadState();
  }} catch (e) {{ toast('启动体检失败: ' + e.message); }}
}}
async function setAuditInterval(hours) {{
  await api('/api/audit/settings', {{method: 'POST', body: JSON.stringify({{audit_interval_hours: Number(hours)}})}});
  toast(`已设置每 ${{hours}} 小时自动体检全部节点`);
  loadState();
}}
async function syncAll() {{ toast('正在同步全部上游机场...'); await api('/api/sync', {{method:'POST', body:'{{}}'}}); toast('全部机场同步完成'); loadState(); }}
async function syncRulesets() {{ toast('正在同步 MetaCubeX & blackmatrix7 规则集...'); const r = await api('/api/rulesets/sync', {{method:'POST', body:'{{}}'}}); toast(`规则集同步完成：归并 ${{r.merged_count || 0}} 条`); loadState(); }}
async function syncOne(id) {{ toast('正在同步...'); await api('/api/sync/' + id, {{method:'POST', body:'{{}}'}}); toast('同步完成'); loadState(); }}
async function toggleUp(id) {{ await api('/api/upstreams/' + id + '/toggle', {{method:'POST', body:'{{}}'}}); loadState(); }}
async function toggleCustom(id, field) {{ await api('/api/custom-proxies/' + id + '/toggle', {{method:'POST', body: JSON.stringify({{field}})}}); loadState(); }}
async function delCustom(id) {{ if (!confirm('确认删除该自定义节点？')) return; await api('/api/custom-proxies/' + id, {{method:'DELETE'}}); toast('已删除'); loadState(); }}
async function toggleProfileUr(pid) {{ await api('/api/profiles/' + pid + '/toggle-group', {{method:'POST', body: JSON.stringify({{group:'ur_residential'}})}}); loadState(); }}
async function toggleProfilePk(pid) {{ await api('/api/profiles/' + pid + '/toggle-pakistan', {{method:'POST', body:'{{}}'}}); loadState(); }}
async function toggleSpeedTag(pid) {{ await api('/api/profiles/' + pid + '/toggle-speed-tag', {{method:'POST', body:'{{}}'}}); toast('已切换节点名带宽与延迟标签，刷新订阅即生效'); loadState(); }}
async function toggleNameStyle(pid) {{ await api('/api/profiles/' + pid + '/toggle-name-style', {{method:'POST', body:'{{}}'}}); toast('已切换节点命名风格（清爽 / 原始），刷新订阅即生效'); loadState(); }}
async function setAiDefault(pid, val) {{ await api('/api/profiles/' + pid + '/ai-default', {{method:'POST', body: JSON.stringify({{ai_google_default: val}})}}); toast('已更新 AI/Google 粘性默认出口'); loadState(); }}

async function addCustomProxies() {{
  const raw = document.getElementById('newProxyRaw').value.trim();
  if (!raw) return toast('请先粘贴节点链接或 YAML');
  const group = document.getElementById('newProxyGroup').value;
  const use_relay = document.getElementById('newProxyRelay').value === 'true';
  try {{
    const res = await api('/api/custom-proxies', {{method:'POST', body: JSON.stringify({{raw, group, use_relay}})}});
    document.getElementById('newProxyRaw').value = '';
    toast(`成功添加 ${{res.added}} 个节点`);
    loadState();
  }} catch (e) {{ toast(e.message); }}
}}

async function addUpstream() {{
  const name = document.getElementById('newUpName').value.trim();
  const url = document.getElementById('newUpUrl').value.trim();
  const user_agent = document.getElementById('newUpUa').value.trim();
  const use_relay = document.getElementById('newUpRelay').value === 'true';
  if (!name || !url) return toast('请填写名称和订阅 URL');
  toast('正在添加并首次同步...');
  try {{
    await api('/api/upstreams', {{method:'POST', body: JSON.stringify({{name, url, user_agent, use_relay}})}});
    document.getElementById('newUpName').value = '';
    document.getElementById('newUpUrl').value = '';
    toast('已添加并同步完成');
    loadState();
  }} catch (e) {{ toast(e.message); }}
}}

function openNodeDetail(name) {{
  const aud = (STATE && STATE.audit) || {{}};
  const n = (aud.nodes || {{}})[name];
  if (!n) return;
  document.getElementById('nmTitle').textContent = n.name;
  document.getElementById('nmSub').textContent = `${{n.source || ''}} · 出口 ${{n.exit_ip || '-'}} (${{n.isp || n.org || n.ip_type || '-'}}) · 检测时间: ${{fmtTime(n.checked_at)}}`;
  const catalog = aud.service_catalog || [
    ['google','Google'],['gemini','Gemini'],['aistudio','AI Studio'],['chatgpt','ChatGPT'],
    ['claude','Claude'],['opencode','OpenCode'],['youtube','YouTube'],['netflix','Netflix'],
    ['disney','Disney+'],['github','GitHub'],['x','X / Twitter'],['perplexity','Perplexity']
  ];
  const svcs = n.services || {{}};
  const svcHtml = catalog.map(([k, label]) => {{
    const s = svcs[k] || {{ok: false, detail: '-'}};
    return `<div class="item" style="margin:0;padding:8px 10px;">
      <div class="between"><strong style="font-size:12.5px;">${{esc(label)}}</strong><span class="pill ${{s.ok ? 'ok' : 'err'}}">${{s.ok ? '✓ 可用' : '✕ 受限'}}</span></div>
      <div class="muted mono" style="margin-top:3px;">${{esc(s.detail || '-')}}</div>
    </div>`;
  }}).join('');
  document.getElementById('nmBody').innerHTML = `
    <div style="display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:8px;margin-bottom:12px;">
      <div class="item" style="margin:0;padding:9px 11px;">
        <div class="muted">小文件 (100KB)</div>
        <div class="mono" style="font-size:15px;font-weight:700;">${{Number(n.speed_small_mbps||0).toFixed(1)}} Mbps</div>
      </div>
      <div class="item" style="margin:0;padding:9px 11px;">
        <div class="muted">中文件 (1MB)</div>
        <div class="mono" style="font-size:15px;font-weight:700;">${{Number(n.speed_medium_mbps||0).toFixed(1)}} Mbps</div>
      </div>
      <div class="item" style="margin:0;padding:9px 11px;">
        <div class="muted">大文件 (5MB)</div>
        <div class="mono" style="font-size:15px;font-weight:700;">${{Number(n.speed_large_mbps||0).toFixed(1)}} Mbps</div>
      </div>
      <div class="item" style="margin:0;padding:9px 11px;">
        <div class="muted">加权下行 / 上行</div>
        <div class="mono" style="font-size:13.5px;font-weight:700;">↓${{Number(n.download_mbps||0).toFixed(1)}} / ↑${{Number(n.upload_mbps||0).toFixed(1)}} M</div>
      </div>
      <div class="item" style="margin:0;padding:9px 11px;">
        <div class="muted">上下行平均带宽</div>
        <div class="mono" style="font-size:15px;font-weight:700;color:var(--ok-text);">${{Number(n.speed_mbps||0).toFixed(1)}} Mbps</div>
      </div>
      <div class="item" style="margin:0;padding:9px 11px;">
        <div class="muted">RTT 延迟 / 抖动</div>
        <div class="mono" style="font-size:13.5px;font-weight:700;">${{n.latency_ms||0}}ms / ±${{n.jitter_ms||0}}ms</div>
      </div>
    </div>
    <div class="muted" style="margin-bottom:6px;font-weight:600;">🌍 Top 12 国外主流 AI 与权威服务解锁矩阵 (${{n.unlock_count||0}}/12)</div>
    <div style="display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:8px;">${{svcHtml}}</div>
  `;
  document.getElementById('nodeModal').style.display = 'flex';
}}

async function rollbackAuditVersion() {{
  const sel = document.getElementById('auditVersionSel');
  const vid = sel ? sel.value : '';
  if (!vid) return;
  try {{
    const r = await api('/api/audit/rollback', {{ method: 'POST', body: JSON.stringify({{ version_id: vid }}) }});
    if (r.ok) {{ toast('已原子切换到快照 ' + vid); await loadState(); }}
    else toast(r.error || '切换失败');
  }} catch (e) {{ toast(e.message); }}
}}

let _lastQrBlobUrl = null;
async function showQr(title, sub, url) {{
  document.getElementById('qrTitle').textContent = title;
  document.getElementById('qrSub').textContent = sub;
  document.getElementById('qrUrlText').textContent = url;
  const box = document.getElementById('qrBox');
  box.innerHTML = '<div class="muted" style="padding:40px 0;">生成二维码中...</div>';
  document.getElementById('qrModal').style.display = 'flex';
  try {{
    // SR-F04: Pass admin token via X-Admin-Token header instead of query string
    const resp = await fetch(`${{BASE}}/api/qr.svg?text=${{encodeURIComponent(url)}}`, {{
      headers: {{ 'X-Admin-Token': getToken() }}
    }});
    if (!resp.ok) throw new Error('HTTP ' + resp.status);
    const svgText = await resp.text();
    if (_lastQrBlobUrl) URL.revokeObjectURL(_lastQrBlobUrl);
    _lastQrBlobUrl = URL.createObjectURL(new Blob([svgText], {{ type: 'image/svg+xml' }}));
    box.innerHTML = `<img class="qr-img" src="${{_lastQrBlobUrl}}" alt="QR Code" />`;
  }} catch (e) {{
    box.innerHTML = `<div class="muted" style="color:var(--err-text);">二维码加载失败: ${{esc(e.message)}}</div>`;
  }}
}}

loadState();
</script>
</body>
</html>
"""
