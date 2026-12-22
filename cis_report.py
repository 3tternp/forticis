"""Report writers: self-contained interactive HTML, CSV and plain text."""
import csv
import html
import os
import re
from datetime import datetime

from cis_engine import VERSION, counts, evidence_text, score

E = html.escape
RISKS = ("Critical", "High", "Medium", "Low")
ORDER = {"Fail": 0, "Manual": 1, "Pass": 2}

CSS = """
:root{--bg:#f4f6f9;--card:#fff;--ink:#17202a;--mute:#5d6b7a;--line:#dde3ea;--code:#f7f9fb;--hit:#fff1b8;
--accent:#1557b0;--pass:#1e7d45;--fail:#b3261e;--manual:#9a5b00}
:root[data-theme=dark]{--bg:#10151b;--card:#19212a;--ink:#e6edf3;--mute:#93a1b0;--line:#2c3947;--code:#121920;
--hit:#4d4013;--accent:#6cb0ff;--pass:#5fd08c;--fail:#ff8a80;--manual:#ffbd59}
*{box-sizing:border-box}[hidden]{display:none!important}
body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.5 system-ui,Segoe UI,Arial,sans-serif}
main{max-width:1100px;margin:auto;padding:20px}
header{display:flex;flex-wrap:wrap;justify-content:space-between;gap:8px;align-items:center}
h1{font-size:22px;margin:0}.meta{color:var(--mute);overflow-wrap:anywhere}
button,select,input{font:inherit;color:var(--ink);background:var(--card);border:1px solid var(--line);border-radius:6px;padding:6px 10px}
button{cursor:pointer}button:hover{border-color:var(--accent)}
:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin:16px 0}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px;text-align:left}
.card b{display:block;font-size:28px}.card[aria-pressed=true]{border:2px solid var(--accent)}
.toolbar{position:sticky;top:0;z-index:2;background:var(--bg);padding:10px 0;display:flex;flex-wrap:wrap;gap:8px;align-items:center}
.toolbar input[type=search]{flex:1;min-width:180px}
.finding{background:var(--card);border:1px solid var(--line);border-left:5px solid var(--line);border-radius:8px;margin:8px 0}
.finding.Pass{border-left-color:var(--pass)}.finding.Fail{border-left-color:var(--fail)}.finding.Manual{border-left-color:var(--manual)}
.finding>summary{display:grid;grid-template-columns:76px 82px 1fr 70px;gap:10px;padding:10px 12px;cursor:pointer;align-items:center}
.badge{font-weight:700}.Pass .badge{color:var(--pass)}.Fail .badge{color:var(--fail)}.Manual .badge{color:var(--manual)}
.risk{color:var(--mute);font-size:12px;text-align:right}
.body{padding:0 14px 14px;border-top:1px solid var(--line)}
dl{display:grid;grid-template-columns:130px 1fr;gap:6px 12px}dt{color:var(--mute)}dd{margin:0}
.evidence{border:1px solid var(--line);border-radius:6px;background:var(--code)}
.evidence>summary{padding:6px 10px;cursor:pointer;font-weight:600}
.evidence ul{margin:0;padding:4px 10px 4px 28px}
pre{margin:0;padding:8px 0;overflow-x:auto;font:12px/1.6 Consolas,Menlo,monospace}
pre span{display:block;white-space:pre;padding:0 10px}pre span.hit{background:var(--hit);font-weight:700}
pre span.ip{display:inline;padding:0}
pre i{display:inline-block;width:52px;color:var(--mute);font-style:normal;user-select:none}
.actions{margin-top:10px;display:flex;gap:8px}
.finding.dismissed{opacity:.55}
body.no-evidence .evidence{display:none}
body.masked .ip{filter:blur(5px);user-select:none}
.empty{padding:30px;text-align:center;color:var(--mute)}
@media(max-width:640px){.finding>summary{grid-template-columns:64px 70px 1fr}.risk{display:none}dl{grid-template-columns:1fr}}
@media print{.toolbar,.actions,button{display:none}body{background:#fff}pre span{white-space:pre-wrap}.finding{break-inside:avoid}}
"""

JS = """
(function(){
var $=function(s){return document.querySelector(s)},all=function(s){return Array.from(document.querySelectorAll(s))};
var key='forticis:'+document.body.dataset.host,hidden=new Set();
try{hidden=new Set(JSON.parse(localStorage.getItem(key)||'[]'))}catch(e){}
var items=all('.finding'),status='';
function apply(){
 var q=$('#q').value.trim().toLowerCase(),risk=$('#risk').value,dom=$('#domain').value,shown=0;
 items.forEach(function(f){
  var off=hidden.has(f.dataset.id);
  f.classList.toggle('dismissed',off);
  f.querySelector('.hide').textContent=off?'Unhide finding':'Hide finding';
  var ok=(!status||f.dataset.status===status)&&(!risk||f.dataset.risk===risk)&&(!dom||f.dataset.domain===dom)
   &&(!$('#nopass').checked||f.dataset.status!=='Pass')&&(!off||$('#showhidden').checked)
   &&(!q||f.textContent.toLowerCase().indexOf(q)>=0);
  f.hidden=!ok;if(ok)shown++;
 });
 $('#count').textContent=shown+' of '+items.length+' shown'+(hidden.size?' · '+hidden.size+' hidden by you':'');
 $('.empty').hidden=shown>0;
 all('.card[data-status]').forEach(function(c){c.setAttribute('aria-pressed',c.dataset.status===status)});
}
all('.card[data-status]').forEach(function(c){c.onclick=function(){status=status===c.dataset.status?'':c.dataset.status;apply()}});
['#q','#risk','#domain','#nopass','#showhidden'].forEach(function(s){$(s).addEventListener('input',apply)});
all('.hide').forEach(function(b){b.onclick=function(){
 var id=b.closest('.finding').dataset.id;hidden.has(id)?hidden.delete(id):hidden.add(id);
 try{localStorage.setItem(key,JSON.stringify(Array.from(hidden)))}catch(e){}
 apply()}});
$('#expand').onclick=function(){var open=items.some(function(f){return !f.hidden&&!f.open});
 items.forEach(function(f){if(!f.hidden){f.open=open;var e=f.querySelector('.evidence');if(e)e.open=open}})};
$('#evidence').onclick=function(){var off=document.body.classList.toggle('no-evidence');this.textContent=off?'Show evidence':'Hide evidence'};
$('#mask').onclick=function(){var on=document.body.classList.toggle('masked');this.textContent=on?'Show IPs':'Mask IPs'};
$('#theme').onclick=function(){var r=document.documentElement;r.dataset.theme=r.dataset.theme==='dark'?'':'dark'};
if(window.matchMedia&&matchMedia('(prefers-color-scheme: dark)').matches)document.documentElement.dataset.theme='dark';
var opened=[];
window.addEventListener('beforeprint',function(){opened=all('details:not([open])');opened.forEach(function(d){d.open=true})});
window.addEventListener('afterprint',function(){opened.forEach(function(d){d.open=false})});
apply();
})();
"""


def _mask_spans(text):
    """Escape text and wrap IPv4 addresses so the viewer can blur them."""
    return re.sub(r"\b((?:\d{1,3}\.){3}\d{1,3})\b", r'<span class="ip">\1</span>', E(text))


def _code(rows):
    out, previous = [], None
    for number, text, hit in rows:
        if previous is not None and number > previous + 1:
            out.append("<span><i>⋯</i></span>")
        out.append(f'<span class="ln{" hit" if hit else ""}"><i>{number}</i>{_mask_spans(text)}</span>')
        previous = number
    return "".join(out)


def _finding(f):
    notes = "".join(f"<li>{_mask_spans(n)}</li>" for n in f["notes"])
    notes = f"<ul>{notes}</ul>" if notes else ""
    code = f"<pre>{_code(f['evidence'])}</pre>" if f["evidence"] else ""
    lines = len(f["evidence"])
    label = f"Evidence · {lines} config line{'s' if lines != 1 else ''}" if lines else "Evidence · no matching config lines"
    return f"""<details class="finding {f['status']}" data-id="{E(f['id'])}" data-status="{f['status']}" data-risk="{f['risk']}" data-domain="{E(f['domain'])}">
<summary><span class="badge">{f['status']}</span><span>{E(f['id'])}</span><span>{E(f['title'])}</span><span class="risk">{f['risk']}</span></summary>
<div class="body">
<dl><dt>Description</dt><dd>{E(f['description'])}</dd><dt>Business impact</dt><dd>{E(f['impact'])}</dd>
<dt>Remediation</dt><dd>{E(f['remediation'])}</dd><dt>Fix type</dt><dd>{E(f['fix'])}</dd><dt>Domain</dt><dd>{E(f['domain'])}</dd></dl>
<details class="evidence"{' open' if f['status'] == 'Fail' else ''}><summary>{label}</summary>{notes}{code}</details>
<div class="actions"><button type="button" class="hide">Hide finding</button></div>
</div></details>"""


def render_html(report):
    findings = sorted(report["findings"], key=lambda f: (ORDER[f["status"]], RISKS.index(f["risk"])))
    n = counts(findings)
    domains = list(dict.fromkeys(f["domain"] for f in report["findings"]))
    cards = f'<div class="card"><b>{score(findings)}%</b>Score (Pass / Pass+Fail)</div>' + "".join(
        f'<button type="button" class="card" data-status="{s}"><b>{n[s]}</b>{s}</button>' for s in ("Fail", "Manual", "Pass"))
    options = lambda values: "".join(f"<option>{E(v)}</option>" for v in values)
    redaction = "Secrets and IPv4 addresses were removed." if report["redact_network"] else \
        "Secrets are removed. IP addresses and names remain in this file; “Mask IPs” only blurs them on screen."
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>CIS FortiGate Report · {E(report['host'])}</title><style>{CSS}</style></head>
<body data-host="{E(report['host'])}"><main>
<header><div><h1>CIS FortiGate 7.0.x Compliance Report</h1>
<div class="meta">Device <b>{E(report['host'])}</b> · Source {E(report['source'])} · Generated {E(report['generated'])} · v{VERSION}</div></div>
<button type="button" id="theme">Light / dark</button></header>
<section class="cards">{cards}</section>
<div class="toolbar">
<input type="search" id="q" placeholder="Search findings and evidence" aria-label="Search findings">
<select id="risk" aria-label="Risk"><option value="">All risks</option>{options(RISKS)}</select>
<select id="domain" aria-label="Domain"><option value="">All domains</option>{options(domains)}</select>
<label><input type="checkbox" id="nopass"> Hide passed</label>
<label><input type="checkbox" id="showhidden"> Show hidden</label>
<button type="button" id="expand">Expand / collapse all</button>
<button type="button" id="evidence">Hide evidence</button>
<button type="button" id="mask">Mask IPs</button>
<span class="meta" id="count" role="status"></span>
</div>
{''.join(_finding(f) for f in findings)}
<div class="empty" hidden>No findings match these filters.</div>
<p class="meta">Line numbers refer to the audited file. Highlighted lines drive the verdict. {redaction}</p>
</main><script>{JS}</script></body></html>"""


def _cell(value):
    """Keep spreadsheet programs from treating a value as a formula."""
    return "'" + value if value[:1] in "=+-@\t" else value


def write_csv(report, path):
    fields = ("id", "title", "domain", "risk", "status", "fix", "description", "impact", "remediation")
    with open(path, "w", newline="", encoding="utf-8-sig") as handle:
        writer = csv.writer(handle)
        writer.writerow([*fields, "evidence"])
        for f in report["findings"]:
            writer.writerow([_cell(f[k]) for k in fields] + [_cell(evidence_text(f))])


def write_text(report, path):
    with open(path, "w", encoding="utf-8") as handle:
        for f in report["findings"]:
            handle.write(f"[{f['status']}] {f['id']} {f['title']} ({f['risk']})\n{evidence_text(f)}\n\n")


def save_reports(report, out_dir):
    os.makedirs(out_dir, exist_ok=True)
    host = re.sub(r"[^A-Za-z0-9_-]+", "_", report["host"])[:60] or "FortiGate"
    stem = os.path.join(out_dir, f"cis_report_{host}_{datetime.now().strftime('%Y%m%d_%H%M%S_%f')}")
    paths = {"html": stem + ".html", "csv": stem + ".csv", "txt": stem + ".txt"}
    with open(paths["html"], "w", encoding="utf-8") as handle:
        handle.write(render_html(report))
    write_csv(report, paths["csv"])
    write_text(report, paths["txt"])
    return paths
