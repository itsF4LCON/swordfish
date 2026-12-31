use std::collections::HashSet;

use serde::Serialize;

use crate::report::{FindingJson, Report};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ExposureScope {
    Local,
    Pushed,
    Public,
}

pub fn classify_exposure(refs: &[String], public_remotes: &HashSet<String>) -> ExposureScope {
    let mut pushed = false;
    for r in refs {
        if let Some(rest) = r.strip_prefix("refs/remotes/") {
            pushed = true;
            if let Some(remote_name) = rest.split('/').next() {
                if public_remotes.contains(remote_name) {
                    return ExposureScope::Public;
                }
            }
        }
    }
    if pushed {
        ExposureScope::Pushed
    } else {
        ExposureScope::Local
    }
}

#[derive(Serialize)]
struct HtmlPayload<'a> {
    repository: &'a str,
    head: Option<&'a str>,
    generated_at: &'a str,
    show_secrets: bool,
    axis_start: i64,
    axis_end: i64,
    stats: &'a crate::report::StatsJson,
    findings: Vec<HtmlFinding<'a>>,
}

#[derive(Serialize)]
struct HtmlFinding<'a> {
    #[serde(flatten)]
    finding: &'a FindingJson,
    exposure: ExposureScope,
    start_ts: Option<i64>,
    end_ts: Option<i64>,
}

pub fn render_html(
    report: &Report,
    history_start: Option<i64>,
    now: i64,
    public_remotes: &HashSet<String>,
    show_secrets: bool,
) -> String {
    let mut min_ts = history_start.unwrap_or(now);
    let mut max_ts = now;

    let findings: Vec<HtmlFinding<'_>> = report
        .findings
        .iter()
        .map(|f| {
            let exposure = classify_exposure(&f.refs, public_remotes);
            let start_ts = f
                .introduced
                .as_ref()
                .map(|i| crate::report::parse_rfc3339(&i.date));
            let live = f.status == "live_in_head" || f.status == "live_on_other_ref";
            let end_ts = match (start_ts, &f.removed, live) {
                (None, _, _) => None,
                (Some(_), Some(r), false) => Some(crate::report::parse_rfc3339(&r.date)),
                (Some(_), _, _) => Some(now),
            };
            if let Some(s) = start_ts {
                min_ts = min_ts.min(s);
            }
            if let Some(e) = end_ts {
                max_ts = max_ts.max(e);
            }
            HtmlFinding {
                finding: f,
                exposure,
                start_ts,
                end_ts,
            }
        })
        .collect();

    if max_ts <= min_ts {
        max_ts = min_ts + 86_400;
    }

    let payload = HtmlPayload {
        repository: &report.repository,
        head: report.head.as_deref(),
        generated_at: &report.generated_at,
        show_secrets,
        axis_start: min_ts,
        axis_end: max_ts,
        stats: &report.stats,
        findings,
    };

    let json = serde_json::to_string(&payload).expect("html payload serializes");
    let safe_json = escape_script_json(&json);
    let safe_repo = escape_html(&report.repository);
    let banner = if show_secrets {
        r#"<div class="warning-banner" role="alert">WARNING: <code>--show-secrets</code> was enabled. Full secret values are embedded in this report — handle and store with care.</div>"#
    } else {
        ""
    };

    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>swordfish — {safe_repo}</title>
<style>
:root {{
  --bg: #0d1117;
  --surface: #161b22;
  --surface-2: #1f2630;
  --border: #30363d;
  --text: #e6edf3;
  --muted: #8b949e;
  --public: #f85149;
  --pushed: #d29922;
  --local: #58a6ff;
  --green: #3fb950;
  --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
}}
* {{ box-sizing: border-box; }}
body {{
  margin: 0;
  background: var(--bg);
  color: var(--text);
  font-family: var(--sans);
  font-size: 14px;
  line-height: 1.5;
}}
.warning-banner {{
  background: #490202;
  border-bottom: 2px solid var(--public);
  color: #ffdcd7;
  padding: 12px 24px;
  font-weight: 600;
  text-align: center;
}}
.warning-banner code {{
  font-family: var(--mono);
  background: rgba(255,255,255,0.12);
  padding: 2px 6px;
  border-radius: 4px;
}}
.container {{
  max-width: 1400px;
  margin: 0 auto;
  padding: 24px;
}}
header {{
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: baseline;
  gap: 12px;
  margin-bottom: 16px;
}}
h1 {{
  margin: 0;
  font-size: 20px;
  font-weight: 700;
  letter-spacing: -0.01em;
}}
h1 .repo {{
  font-family: var(--mono);
  font-weight: 400;
  color: var(--muted);
  font-size: 15px;
  margin-left: 8px;
}}
.meta {{
  color: var(--muted);
  font-size: 12px;
  font-family: var(--mono);
}}
.cards {{
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
  gap: 10px;
  margin-bottom: 18px;
}}
.card {{
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 12px 14px;
}}
.card .num {{
  font-size: 22px;
  font-weight: 700;
  font-family: var(--mono);
}}
.card .lbl {{
  color: var(--muted);
  font-size: 12px;
}}
.card.c-public .num {{ color: var(--public); }}
.card.c-pushed .num {{ color: var(--pushed); }}
.card.c-local .num {{ color: var(--local); }}
.controls {{
  display: flex;
  flex-wrap: wrap;
  gap: 10px;
  align-items: center;
  margin-bottom: 14px;
}}
.search {{
  flex: 1 1 240px;
  background: var(--surface);
  color: var(--text);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 7px 12px;
  font-size: 13px;
}}
.pill-group {{
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}}
.pill {{
  background: var(--surface);
  color: var(--muted);
  border: 1px solid var(--border);
  border-radius: 999px;
  padding: 5px 11px;
  font-size: 12px;
  cursor: pointer;
}}
.pill.active {{
  background: var(--surface-2);
  color: var(--text);
  border-color: var(--local);
}}
.legend {{
  display: flex;
  flex-wrap: wrap;
  gap: 16px;
  font-size: 12px;
  color: var(--muted);
  margin-bottom: 12px;
}}
.dot {{
  display: inline-block;
  width: 10px;
  height: 10px;
  border-radius: 3px;
  margin-right: 6px;
  vertical-align: middle;
}}
.dot.public {{ background: var(--public); }}
.dot.pushed {{ background: var(--pushed); }}
.dot.local {{ background: var(--local); }}
.timeline-box {{
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 8px;
  overflow: hidden;
}}
.axis-row {{
  display: grid;
  grid-template-columns: 340px 1fr;
  border-bottom: 1px solid var(--border);
  background: var(--surface-2);
  font-size: 11px;
  color: var(--muted);
  font-family: var(--mono);
}}
.axis-label {{
  padding: 8px 12px;
  border-right: 1px solid var(--border);
}}
.axis-ticks {{
  position: relative;
  height: 32px;
}}
.tick {{
  position: absolute;
  top: 8px;
  transform: translateX(-50%);
  white-space: nowrap;
}}
.tick.first {{ transform: none; left: 4px !important; }}
.tick.last {{ transform: translateX(-100%); left: calc(100% - 4px) !important; }}
.row-wrap {{
  border-bottom: 1px solid var(--border);
  content-visibility: auto;
  contain-intrinsic-size: 46px;
}}
.row-wrap:last-child {{ border-bottom: none; }}
.row {{
  display: grid;
  grid-template-columns: 340px 1fr;
  align-items: center;
  cursor: pointer;
  min-height: 44px;
}}
.row:hover {{ background: rgba(255,255,255,0.03); }}
.row-info {{
  padding: 7px 12px;
  border-right: 1px solid var(--border);
  overflow: hidden;
}}
.row-top {{
  display: flex;
  align-items: center;
  gap: 6px;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}}
.rule {{
  font-weight: 600;
  font-size: 13px;
}}
.secret {{
  font-family: var(--mono);
  font-size: 12px;
  color: #79c0ff;
  overflow: hidden;
  text-overflow: ellipsis;
}}
.row-sub {{
  display: flex;
  gap: 6px;
  margin-top: 2px;
  font-size: 11px;
  color: var(--muted);
}}
.badge {{
  padding: 1px 6px;
  border-radius: 4px;
  font-size: 10px;
  font-weight: 600;
  text-transform: uppercase;
  font-family: var(--mono);
}}
.b-public {{ background: rgba(248,81,73,0.18); color: #ff7b72; }}
.b-pushed {{ background: rgba(210,153,34,0.18); color: #e3b341; }}
.b-local {{ background: rgba(88,166,255,0.18); color: #79c0ff; }}
.b-critical {{ background: rgba(248,81,73,0.28); color: #ff7b72; }}
.b-high {{ background: rgba(210,153,34,0.24); color: #e3b341; }}
.b-medium {{ background: rgba(88,166,255,0.20); color: #79c0ff; }}
.b-low {{ background: rgba(139,148,158,0.16); color: var(--muted); }}
.b-status {{ background: rgba(139,148,158,0.16); color: var(--text); }}
.track {{
  position: relative;
  height: 44px;
  margin: 0 12px;
}}
.bar {{
  position: absolute;
  top: 14px;
  height: 16px;
  border-radius: 4px;
  min-width: 4px;
}}
.bar.public {{ background: var(--public); }}
.bar.pushed {{ background: var(--pushed); }}
.bar.local {{ background: var(--local); }}
.bar.live {{ box-shadow: 0 0 0 1px rgba(255,255,255,0.35); }}
.orphan-bar {{
  position: absolute;
  top: 12px;
  left: 0;
  right: 0;
  height: 20px;
  border: 1px dashed var(--border);
  border-radius: 4px;
  color: var(--muted);
  font-size: 11px;
  font-family: var(--mono);
  display: flex;
  align-items: center;
  padding: 0 8px;
}}
.detail {{
  background: var(--bg);
  border-top: 1px solid var(--border);
  padding: 12px 16px;
  font-family: var(--mono);
  font-size: 12px;
  display: grid;
  grid-template-columns: 120px 1fr;
  gap: 4px 12px;
}}
.detail .k {{ color: var(--muted); }}
.detail .v {{ word-break: break-all; display: flex; align-items: center; flex-wrap: wrap; gap: 8px; }}
.action-btn {{
  background: var(--surface-2);
  color: var(--text);
  border: 1px solid var(--border);
  border-radius: 5px;
  padding: 2px 8px;
  font-size: 11px;
  font-family: var(--sans);
  cursor: pointer;
  text-decoration: none;
  display: inline-block;
}}
.action-btn:hover {{ border-color: var(--local); color: #79c0ff; }}
.export-group {{ display: flex; gap: 6px; }}
.empty {{
  padding: 40px 24px;
  text-align: center;
  color: var(--green);
  font-weight: 600;
}}
footer {{
  margin-top: 18px;
  color: var(--muted);
  font-size: 12px;
  display: flex;
  justify-content: space-between;
}}
@media (max-width: 820px) {{
  .axis-row, .row {{ grid-template-columns: 1fr; }}
  .axis-label, .row-info {{ border-right: none; border-bottom: 1px solid var(--border); }}
}}
</style>
</head>
<body>
{banner}
<div class="container">
  <header>
    <h1>swordfish <span class="repo" id="repo-name"></span></h1>
    <div class="meta" id="scan-meta"></div>
  </header>
  <section class="cards" id="cards"></section>
  <div class="controls">
    <input class="search" id="search" type="search" placeholder="Filter by rule, path, author, ref, or fingerprint..." aria-label="Filter findings">
    <div class="pill-group" id="exposure-pills"></div>
    <div class="pill-group" id="status-pills"></div>
    <div class="export-group">
      <button type="button" class="pill" id="export-json">Export JSON</button>
      <button type="button" class="pill" id="export-csv">Export CSV</button>
    </div>
  </div>
  <div class="legend">
    <span><i class="dot public"></i>Public remote (known public host in git config)</span>
    <span><i class="dot pushed"></i>Pushed (reachable from <code>refs/remotes/*</code>)</span>
    <span><i class="dot local"></i>Local only</span>
  </div>
  <main class="timeline-box">
    <div class="axis-row">
      <div class="axis-label" id="count-label">Findings</div>
      <div class="axis-ticks" id="axis-ticks"></div>
    </div>
    <div id="rows"></div>
  </main>
  <footer>
    <span id="gen-at"></span>
    <span>See you, space cowboy...</span>
  </footer>
</div>
<script id="swordfish-data" type="application/json">{safe_json}</script>
<script>
(function () {{
  const data = JSON.parse(document.getElementById('swordfish-data').textContent);
  document.getElementById('repo-name').textContent = data.repository + ' (HEAD -> ' + (data.head || 'unborn') + ')';
  const s = data.stats;
  document.getElementById('scan-meta').textContent =
    s.commits + ' commits · ' + s.refs + ' refs · ' + s.unique_blobs + ' blobs' +
    (s.orphan_blobs ? ' (' + s.orphan_blobs + ' orphan)' : '') + ' · ' + s.elapsed_ms + ' ms';
  document.getElementById('gen-at').textContent = 'Generated ' + data.generated_at;

  const counts = {{ public: 0, pushed: 0, local: 0, live: 0, unreachable: 0 }};
  for (const f of data.findings) {{
    counts[f.exposure] = (counts[f.exposure] || 0) + 1;
    if (f.status === 'live_in_head' || f.status === 'live_on_other_ref') counts.live++;
    if (f.status === 'unreachable_only') counts.unreachable++;
  }}

  const cardsEl = document.getElementById('cards');
  const cardDefs = [
    ['Total findings', data.findings.length, ''],
    ['Public remote', counts.public, 'c-public'],
    ['Pushed remote', counts.pushed, 'c-pushed'],
    ['Local only', counts.local, 'c-local'],
    ['Live on a branch', counts.live, ''],
    ['Unreachable only', counts.unreachable, '']
  ];
  for (const [lbl, num, cls] of cardDefs) {{
    const d = document.createElement('div');
    d.className = 'card ' + cls;
    const n = document.createElement('div'); n.className = 'num'; n.textContent = String(num);
    const l = document.createElement('div'); l.className = 'lbl'; l.textContent = lbl;
    d.append(n, l);
    cardsEl.appendChild(d);
  }}

  const span = Math.max(1, data.axis_end - data.axis_start);
  const ticksEl = document.getElementById('axis-ticks');
  const tickCount = 5;
  for (let i = 0; i <= tickCount; i++) {{
    const frac = i / tickCount;
    const ts = Math.round(data.axis_start + frac * span);
    const t = document.createElement('span');
    t.className = 'tick' + (i === 0 ? ' first' : i === tickCount ? ' last' : '');
    t.style.left = (frac * 100).toFixed(2) + '%';
    t.textContent = new Date(ts * 1000).toISOString().slice(0, 10);
    ticksEl.appendChild(t);
  }}

  let expFilter = 'all';
  let statusFilter = 'all';
  let query = '';

  function makePills(container, items, getVal, setVal) {{
    for (const [val, label] of items) {{
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'pill' + (getVal() === val ? ' active' : '');
      btn.textContent = label;
      btn.addEventListener('click', () => {{
        setVal(val);
        for (const b of container.children) b.classList.remove('active');
        btn.classList.add('active');
        render();
      }});
      container.appendChild(btn);
    }}
  }}

  makePills(document.getElementById('exposure-pills'), [
    ['all', 'All exposure'],
    ['public', 'Public'],
    ['pushed', 'Pushed'],
    ['local', 'Local']
  ], () => expFilter, v => expFilter = v);

  makePills(document.getElementById('status-pills'), [
    ['all', 'All status'],
    ['live_in_head', 'Live in HEAD'],
    ['live_on_other_ref', 'Other ref'],
    ['removed_but_in_history', 'Removed'],
    ['unreachable_only', 'Unreachable']
  ], () => statusFilter, v => statusFilter = v);

  document.getElementById('search').addEventListener('input', (e) => {{
    query = e.target.value.trim().toLowerCase();
    render();
  }});

  const searchHaystacks = data.findings.map(f => ([
    f.rule_id,
    f.description,
    f.fingerprint,
    f.status,
    f.reachable_via,
    f.introduced ? f.introduced.path + ' ' + f.introduced.author.name + ' ' + f.introduced.author.email + ' ' + f.introduced.commit : '',
    f.removed ? f.removed.path + ' ' + f.removed.author.name + ' ' + f.removed.commit : '',
    f.refs.join(' '),
    f.reflogs.join(' ')
  ].join(' ').toLowerCase()));

  function buildDetail(f) {{
    const det = document.createElement('div');
    det.className = 'detail';
    const add = (k, v) => {{
      const dk = document.createElement('div'); dk.className = 'k'; dk.textContent = k;
      const dv = document.createElement('div'); dv.className = 'v'; dv.textContent = v;
      det.append(dk, dv);
    }};
    add('fingerprint', f.fingerprint);
    add('description', f.description);
    add('status', f.status + ' (via ' + f.reachable_via + ', exposure: ' + f.exposure + ')');
    if (f.introduced) {{
      const loc = f.introduced.line != null ? f.introduced.path + ':' + f.introduced.line : f.introduced.path;
      add('introduced', f.introduced.date + ' · ' + f.introduced.commit + ' · ' + f.introduced.author.name + ' <' + f.introduced.author.email + '> · ' + loc);
    }} else {{
      add('introduced', 'unknown (orphan blob — never committed)');
    }}
    if (f.removed) {{
      add('removed', f.removed.date + ' · ' + f.removed.commit + ' · ' + f.removed.author.name + ' <' + f.removed.author.email + '> · from ' + f.removed.path);
    }} else if (f.introduced) {{
      add('removed', 'never');
    }}
    if (f.exposure_days != null) {{
      add('exposure_days', f.exposure_days.toFixed(2) + ' days');
    }}
    if (f.refs.length) add('refs', f.refs.join(', '));
    if (f.reflogs.length) add('reflogs', f.reflogs.join(', '));
    add('locations', f.locations.map(l => (l.path ? l.path + ':' + l.line : 'orphan blob') + ' (' + l.blob.slice(0, 10) + ')').join(', '));
    if (f.verification) add('verified', f.verification.status + ' — ' + f.verification.detail);
    if (f.remediation) {{
      add('blast radius', f.remediation.blast_radius);
      if (f.remediation.revoke_url && f.remediation.revoke_url.startsWith('https:' + '//')) {{
        const dk = document.createElement('div'); dk.className = 'k'; dk.textContent = 'revoke at';
        const dv = document.createElement('div'); dv.className = 'v';
        const a = document.createElement('a');
        a.className = 'action-btn';
        a.href = f.remediation.revoke_url;
        a.target = '_blank';
        a.rel = 'noopener noreferrer';
        a.textContent = 'Open revocation page ->';
        const urlSpan = document.createElement('span');
        urlSpan.textContent = f.remediation.revoke_url;
        dv.append(a, urlSpan);
        det.append(dk, dv);
      }}
      if (f.remediation.purge_command) {{
        const dk = document.createElement('div'); dk.className = 'k'; dk.textContent = 'purge cmd';
        const dv = document.createElement('div'); dv.className = 'v';
        const code = document.createElement('span');
        code.textContent = f.remediation.purge_command;
        const copyBtn = document.createElement('button');
        copyBtn.type = 'button';
        copyBtn.className = 'action-btn';
        copyBtn.textContent = 'Copy';
        copyBtn.addEventListener('click', (ev) => {{
          ev.stopPropagation();
          if (navigator.clipboard) {{
            navigator.clipboard.writeText(f.remediation.purge_command).then(() => {{
              copyBtn.textContent = 'Copied!';
              setTimeout(() => copyBtn.textContent = 'Copy', 1500);
            }});
          }}
        }});
        dv.append(code, copyBtn);
        det.append(dk, dv);
      }}
    }}
    return det;
  }}

  let lastFiltered = [];
  const rowsEl = document.getElementById('rows');
  const countLabel = document.getElementById('count-label');

  function downloadFile(filename, content, mime) {{
    const blob = new Blob([content], {{ type: mime }});
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }}

  document.getElementById('export-json').addEventListener('click', () => {{
    downloadFile('swordfish-filtered.json', JSON.stringify(lastFiltered, null, 2), 'application/json');
  }});

  document.getElementById('export-csv').addEventListener('click', () => {{
    const esc = (v) => '"' + String(v == null ? '' : v).replace(/"/g, '""') + '"';
    const header = ['fingerprint','rule_id','status','exposure','reachable_via','introduced_commit','introduced_date','path','removed_commit','exposure_days','revoke_url'];
    const lines = [header.join(',')];
    for (const f of lastFiltered) {{
      lines.push([
        f.fingerprint,
        f.rule_id,
        f.status,
        f.exposure,
        f.reachable_via,
        f.introduced ? f.introduced.commit : '',
        f.introduced ? f.introduced.date : '',
        f.introduced ? f.introduced.path : '',
        f.removed ? f.removed.commit : '',
        f.exposure_days != null ? f.exposure_days : '',
        f.remediation && f.remediation.revoke_url ? f.remediation.revoke_url : ''
      ].map(esc).join(','));
    }}
    downloadFile('swordfish-filtered.csv', lines.join('\n') + '\n', 'text/csv');
  }});

  function render() {{
    const frag = document.createDocumentFragment();
    lastFiltered = [];
    let shown = 0;
    for (let i = 0; i < data.findings.length; i++) {{
      const f = data.findings[i];
      if (expFilter !== 'all' && f.exposure !== expFilter) continue;
      if (statusFilter !== 'all' && f.status !== statusFilter) continue;
      if (query && !searchHaystacks[i].includes(query)) continue;
      lastFiltered.push(f);
      shown++;

      const wrap = document.createElement('div');
      wrap.className = 'row-wrap';
      const row = document.createElement('div');
      row.className = 'row';

      const info = document.createElement('div');
      info.className = 'row-info';
      const top = document.createElement('div');
      top.className = 'row-top';
      const rule = document.createElement('span'); rule.className = 'rule'; rule.textContent = f.rule_id;
      const sec = document.createElement('span'); sec.className = 'secret'; sec.textContent = f.secret;
      top.append(rule, sec);

      const sub = document.createElement('div');
      sub.className = 'row-sub';
      const svb = document.createElement('span'); svb.className = 'badge b-' + f.severity; svb.textContent = f.severity;
      const eb = document.createElement('span'); eb.className = 'badge b-' + f.exposure; eb.textContent = f.exposure;
      const sb = document.createElement('span'); sb.className = 'badge b-status'; sb.textContent = f.status.replace(/_/g, ' ');
      sub.append(svb, eb, sb);
      if (f.exposure_days != null) {{
        const days = document.createElement('span');
        days.textContent = f.exposure_days.toFixed(1) + 'd';
        sub.appendChild(days);
      }}
      info.append(top, sub);

      const track = document.createElement('div');
      track.className = 'track';
      if (f.start_ts != null && f.end_ts != null) {{
        const left = ((f.start_ts - data.axis_start) / span) * 100;
        const width = Math.max(0.4, ((f.end_ts - f.start_ts) / span) * 100);
        const bar = document.createElement('div');
        const live = f.status === 'live_in_head' || f.status === 'live_on_other_ref';
        bar.className = 'bar ' + f.exposure + (live ? ' live' : '');
        bar.style.left = Math.max(0, Math.min(99.6, left)).toFixed(3) + '%';
        bar.style.width = Math.min(100 - Math.max(0, left), width).toFixed(3) + '%';
        bar.title = f.rule_id + ' · ' + f.exposure + ' · ' + f.status;
        track.appendChild(bar);
      }} else {{
        const ob = document.createElement('div');
        ob.className = 'orphan-bar';
        ob.textContent = 'orphan blob (no commit timestamp)';
        track.appendChild(ob);
      }}

      row.append(info, track);
      wrap.appendChild(row);

      let detailEl = null;
      row.addEventListener('click', () => {{
        if (detailEl) {{
          detailEl.remove();
          detailEl = null;
        }} else {{
          detailEl = buildDetail(f);
          wrap.appendChild(detailEl);
        }}
      }});
      frag.appendChild(wrap);
    }}

    rowsEl.replaceChildren();
    if (shown === 0) {{
      const empty = document.createElement('div');
      empty.className = 'empty';
      empty.textContent = data.findings.length === 0 ? 'No secrets found.' : 'No findings match the current filter.';
      rowsEl.appendChild(empty);
    }} else {{
      rowsEl.appendChild(frag);
    }}
    countLabel.textContent = 'Findings (' + shown + ' / ' + data.findings.length + ')';
  }}

  render();
}})();
</script>
</body>
</html>
"#
    )
}

fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn escape_script_json(s: &str) -> String {
    s.replace('&', "\\u0026")
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exposure_scope_distinguishes_local_pushed_and_public() {
        let public: HashSet<String> = ["origin".to_string()].into_iter().collect();
        assert_eq!(
            classify_exposure(&["refs/heads/main".into()], &public),
            ExposureScope::Local
        );
        assert_eq!(
            classify_exposure(&["refs/remotes/corp/main".into()], &public),
            ExposureScope::Pushed
        );
        assert_eq!(
            classify_exposure(
                &["refs/heads/main".into(), "refs/remotes/origin/main".into()],
                &public
            ),
            ExposureScope::Public
        );
    }

    #[test]
    fn script_json_escaping_prevents_script_breakout() {
        let escaped = escape_script_json(r#"{"a":"</script><img src=x>&"}"#);
        assert!(!escaped.contains("</script>"));
        assert!(!escaped.contains('<'));
        assert!(!escaped.contains('>'));
        assert!(!escaped.contains('&'));
    }

    #[test]
    fn renders_1000_findings_quickly_and_validly() {
        use crate::report::{Author, IntroducedJson, LocationJson, StatsJson, Tool};
        let findings: Vec<FindingJson> = (0..1000)
            .map(|i| FindingJson {
                fingerprint: format!("{i:064x}"),
                rule_id: "aws-access-key-id".to_string(),
                description: "AWS access key ID".to_string(),
                secret: "AKIA****".to_string(),
                redacted: true,
                severity: "high",
                status: if i % 3 == 0 {
                    "live_in_head"
                } else if i % 3 == 1 {
                    "removed_but_in_history"
                } else {
                    "unreachable_only"
                },
                reachable_via: if i % 3 == 2 { "dangling" } else { "refs" },
                introduced: (i % 10 != 0).then(|| IntroducedJson {
                    commit: format!("{i:040x}"),
                    author: Author {
                        name: "Alice".to_string(),
                        email: "alice@example.com".to_string(),
                    },
                    date: "2025-01-01T00:00:00Z".to_string(),
                    path: format!("src/file_{i}.env"),
                    line: Some(1),
                }),
                removed: None,
                exposure_days: (i % 10 != 0).then_some(30.0),
                refs: if i % 4 == 0 {
                    vec!["refs/remotes/origin/main".to_string()]
                } else {
                    vec!["refs/heads/main".to_string()]
                },
                reflogs: Vec::new(),
                locations: vec![LocationJson {
                    path: (i % 10 != 0).then(|| format!("src/file_{i}.env")),
                    blob: format!("{i:040x}"),
                    line: 1,
                }],
                verification: None,
                remediation: crate::remediate::RemediationJson {
                    revoke_url: Some(
                        "https://console.aws.amazon.com/iam/home#/security_credentials",
                    ),
                    blast_radius: "Reachable from 1 local branch".to_string(),
                    purge_command: None,
                },
            })
            .collect();
        let report = Report {
            schema_version: 1,
            tool: Tool {
                name: "swordfish",
                version: env!("CARGO_PKG_VERSION"),
            },
            repository: "/tmp/stress".to_string(),
            head: Some("refs/heads/main".to_string()),
            generated_at: "2025-02-01T00:00:00Z".to_string(),
            stats: StatsJson {
                refs: 2,
                commits: 1000,
                unique_blobs: 1000,
                orphan_blobs: 100,
                scanned_blobs: 1000,
                skipped_binary: 0,
                skipped_too_large: 0,
                skipped_allowlisted: 0,
                skipped_missing: 0,
                findings: findings.len(),
                elapsed_ms: 42,
            },
            findings,
        };
        let public: HashSet<String> = ["origin".to_string()].into_iter().collect();
        let started = std::time::Instant::now();
        let html = render_html(&report, Some(1_735_689_600), 1_738_368_000, &public, false);
        assert!(started.elapsed().as_secs() < 2);
        assert!(html.starts_with("<!DOCTYPE html>"));
        assert!(html.contains("</html>"));
        assert!(html.contains("\"findings\":1000"));
    }
}
