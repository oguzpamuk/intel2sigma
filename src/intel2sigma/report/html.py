"""Self-contained HTML report (no external assets, light and dark mode)."""

from __future__ import annotations

from jinja2 import Environment, select_autoescape
from markupsafe import Markup
from pygments import highlight
from pygments.formatters import HtmlFormatter
from pygments.lexers import YamlLexer

from .. import __version__
from ..enrich.virustotal import gui_link
from ..models import RuleResult, RuleStatus, RunResult

_formatter = HtmlFormatter(nowrap=True, classprefix="y-")


def _yaml_html(text: str) -> Markup:
    return Markup(highlight(text, YamlLexer(), _formatter))


def _money(value: float | None) -> str:
    return "n/a" if value is None else f"${value:.4f}"


def _logsource(r: RuleResult) -> str:
    ls = r.rule.get("logsource") or {}
    return " / ".join(str(ls[k]) for k in ("product", "category", "service") if ls.get(k))


TEMPLATE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>intel2sigma report: {{ doc.title }}</title>
<style>
:root {
  --bg: #f6f7f9; --surface: #ffffff; --surface-2: #f0f2f5; --border: #dfe3e8;
  --text: #16191d; --muted: #5d6673; --accent: #3b47c9; --accent-soft: #e8eafc;
  --ok: #17744a; --ok-bg: #e0f3e9; --warn: #8a5a00; --warn-bg: #fbefd0;
  --bad: #a62b2b; --bad-bg: #fbe3e3; --code-bg: #f4f5f8;
  --k: #3b47c9; --s: #17744a; --c: #8a919c;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #0f1114; --surface: #171a1f; --surface-2: #1f232a; --border: #2b3038;
    --text: #e7e9ec; --muted: #98a1ad; --accent: #8e98ff; --accent-soft: #23274a;
    --ok: #6fd3a0; --ok-bg: #13301f; --warn: #f0c060; --warn-bg: #3a2c0c;
    --bad: #ff8f8f; --bad-bg: #3d1717; --code-bg: #12151a;
    --k: #9aa3ff; --s: #7bd3a5; --c: #6d7683;
  }
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--text);
  font: 15px/1.55 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; }
.wrap { max-width: 1000px; margin: 0 auto; padding: 40px 20px 64px; }
header .brand { font: 600 13px/1 ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  color: var(--accent); letter-spacing: .04em; }
h1 { font-size: 26px; line-height: 1.25; margin: 10px 0 8px; font-weight: 650; text-wrap: balance; }
h2 { font-size: 18px; margin: 44px 0 6px; font-weight: 650; }
h2 small { font-weight: 400; color: var(--muted); font-size: 14px; margin-left: 6px; }
p.note { color: var(--muted); margin: 0 0 14px; }
.meta { color: var(--muted); font-size: 13.5px; display: flex; flex-wrap: wrap; gap: 4px 18px; }
.meta a { color: inherit; word-break: break-all; }
.stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr)); gap: 12px; margin: 28px 0 0; }
.stat { background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 14px 16px; }
.stat b { display: block; font-size: 26px; font-weight: 650; line-height: 1.1; font-variant-numeric: tabular-nums; }
.stat span { color: var(--muted); font-size: 13px; }
.stat.ok b { color: var(--ok); } .stat.warn b { color: var(--warn); } .stat.bad b { color: var(--bad); }
.card { background: var(--surface); border: 1px solid var(--border); border-radius: 10px;
  padding: 18px 20px; margin: 12px 0; }
.card h3 { margin: 0 0 8px; font-size: 16px; font-weight: 600; }
.row { display: flex; flex-wrap: wrap; gap: 6px; align-items: center; margin-bottom: 10px; }
.pill { font-size: 12px; font-weight: 600; padding: 2px 9px; border-radius: 999px;
  background: var(--surface-2); color: var(--muted); white-space: nowrap; }
.pill.valid, .pill.malicious-no { background: var(--ok-bg); color: var(--ok); }
.pill.enriched { background: var(--accent-soft); color: var(--accent); }
.stat.info b { color: var(--accent); }
.added { margin: 0 0 12px; padding: 10px 12px; border: 1px solid var(--border); border-radius: 8px; font-size: 13.5px; }
.added h4 { margin: 0 0 6px; font-size: 11.5px; font-weight: 600; letter-spacing: .03em; text-transform: uppercase; color: var(--accent); }
.added ul { margin: 0; padding-left: 18px; } .added li + li { margin-top: 6px; }
.added code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px;
  background: var(--surface-2); padding: 1px 5px; border-radius: 4px; overflow-wrap: anywhere; }
.added .src { color: var(--muted); display: block; }
.added.quiet h4 { color: var(--muted); }
.pill.review, .pill.unknown { background: var(--warn-bg); color: var(--warn); }
.pill.rejected, .pill.malicious { background: var(--bad-bg); color: var(--bad); }
.pill.benign { background: var(--ok-bg); color: var(--ok); }
.pill.tag { background: var(--accent-soft); color: var(--accent); font-weight: 500;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 11.5px; }
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12.5px; }
.desc { margin: 0 0 10px; }
blockquote { margin: 0 0 12px; padding: 8px 12px; border-left: 3px solid var(--border);
  background: var(--surface-2); color: var(--muted); font-size: 13.5px; border-radius: 0 6px 6px 0;
  overflow-wrap: anywhere; }
blockquote::before { content: "Evidence from the report"; display: block; font-size: 11.5px;
  font-weight: 600; letter-spacing: .03em; text-transform: uppercase; margin-bottom: 2px; }
ul.issues { margin: 0 0 12px; padding-left: 18px; font-size: 13.5px; }
ul.issues li.err { color: var(--bad); } ul.issues li.wrn { color: var(--warn); }
details { border: 1px solid var(--border); border-radius: 8px; overflow: hidden; }
summary { cursor: pointer; padding: 8px 12px; font-size: 13px; font-weight: 600; color: var(--muted);
  display: flex; justify-content: space-between; align-items: center; gap: 12px; user-select: none; }
summary .mono { min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
summary button { flex: none; }
summary:hover { color: var(--text); }
summary button { font: inherit; font-size: 12px; border: 1px solid var(--border); background: var(--surface);
  color: var(--muted); border-radius: 6px; padding: 2px 10px; cursor: pointer; }
summary button:hover { color: var(--text); border-color: var(--muted); }
pre { margin: 0; padding: 14px 16px; background: var(--code-bg); overflow-x: auto;
  font: 12.5px/1.6 ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; border-top: 1px solid var(--border); }
.y-nt { color: var(--k); } .y-s, .y-l { color: var(--s); } .y-c1, .y-c { color: var(--c); } .y-p { color: var(--muted); }
.tablewrap.flat { border: 0; border-radius: 0; border-top: 1px solid var(--border); }
details.plain { background: var(--surface); }
.empty { background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 18px 20px; margin-top: 28px; }
.empty b { display: block; margin-bottom: 4px; }
.tablewrap { overflow-x: auto; background: var(--surface); border: 1px solid var(--border); border-radius: 10px; }
table { border-collapse: collapse; width: 100%; font-size: 13.5px; }
th, td { text-align: left; padding: 9px 14px; border-bottom: 1px solid var(--border); vertical-align: top; }
th { font-size: 12px; font-weight: 600; color: var(--muted); letter-spacing: .03em; text-transform: uppercase;
  background: var(--surface-2); white-space: nowrap; }
tr:last-child td { border-bottom: 0; }
td.num, th.num { text-align: right; font-variant-numeric: tabular-nums; white-space: nowrap; }
td.val { overflow-wrap: anywhere; min-width: 180px; }
td.vt { white-space: nowrap; } td.vt a { color: var(--accent); text-decoration: none; } td.vt a:hover { text-decoration: underline; }
tr.total td { font-weight: 650; }
footer { margin-top: 48px; color: var(--muted); font-size: 13px; border-top: 1px solid var(--border); padding-top: 16px; }
</style>
</head>
<body>
<div class="wrap">
<header>
  <div class="brand">intel2sigma report</div>
  <h1>{{ doc.title }}</h1>
  <div class="meta">
    {% if doc.source.startswith('http') %}<a href="{{ doc.source }}" rel="noopener noreferrer">{{ doc.source }}</a>
    {% else %}<span>{{ doc.source }}</span>{% endif %}
    <span>{{ "{:,}".format(doc.word_count) }} words extracted</span>
    <span>{{ res.generated_at }}</span>
    <span>{{ res.model }}</span>
    <span>{{ res.duration_s }}s</span>
  </div>
</header>

<div class="stats">
  <div class="stat ok"><b>{{ valid|length }}</b><span>Valid rules</span></div>
  <div class="stat {{ 'info' if enriched }}"><b>{{ enriched|length }}</b><span>Enriched</span></div>
  <div class="stat {{ 'warn' if review }}"><b>{{ review|length }}</b><span>Need review</span></div>
  <div class="stat {{ 'bad' if rejected }}"><b>{{ rejected|length }}</b><span>Rejected</span></div>
  <div class="stat"><b>{{ res.skipped|length }}</b><span>Skipped candidates</span></div>
  <div class="stat"><b>{{ malicious }}</b><span>Malicious IOCs</span></div>
  <div class="stat"><b>{{ money(total.cost_usd) }}</b><span>{{ total.calls }} AI calls</span></div>
</div>

{% if not res.rules %}
<div class="empty">
  <b>No rules were generated from this report.</b>
  The file source.txt holds exactly what the model saw ({{ "{:,}".format(doc.word_count) }} words).
  If the article is longer than that, the page was only partly extracted; save it as a PDF and run intel2sigma on the PDF.
  Otherwise the report does not contain concrete observables; the skipped candidates below say what was missing.
</div>
{% endif %}

{% macro rule_card(r) %}
<div class="card">
  <h3>{{ r.title }}</h3>
  <div class="row">
    <span class="pill {{ r.status.value }}">{{ r.status.value }}</span>
    <span class="pill">{{ r.kind }}</span>
    <span class="pill">level: {{ r.rule.get('level', '?') }}</span>
    <span class="pill">{{ logsource(r) }}</span>
    {% if r.kind == 'behavior' and r.total_values %}<span class="pill">{{ r.report_values }} of {{ r.total_values }} values from report</span>{% endif %}
    {% if r.attempts > 1 %}<span class="pill">{{ r.attempts }} attempts</span>{% endif %}
    {% for t in r.rule.get('tags', []) %}<span class="pill tag">{{ t }}</span>{% endfor %}
  </div>
  {% if r.rule.get('description') %}<p class="desc">{{ r.rule['description'] }}</p>{% endif %}
  {% if r.evidence %}<blockquote>{{ r.evidence }}</blockquote>{% endif %}
  {% set variants = r.additions|selectattr('is_variant')|list %}
  {% set extensions = r.additions|rejectattr('is_variant')|list %}
  {% if variants %}
  <div class="added quiet">
    <h4>Variants of report values</h4>
    <ul>
    {% for a in variants %}
      <li>{% for v in a.values %}<code>{{ v }}</code> {% endfor %}<span class="src">Variant of <code>{{ a.of }}</code>. {{ a.reason }}</span></li>
    {% endfor %}
    </ul>
  </div>
  {% endif %}
  {% if extensions %}
  <div class="added">
    <h4>Added from model knowledge, not in the report</h4>
    <ul>
    {% for a in extensions %}
      <li>{% for v in a.values %}<code>{{ v }}</code> {% endfor %}<br>{{ a.reason }}
      {% if a.source %}<span class="src">Source stated by the model (not verified): {{ a.source }}</span>{% endif %}</li>
    {% endfor %}
    </ul>
  </div>
  {% endif %}
  {% if r.errors or r.warnings %}
  <ul class="issues">
    {% for e in r.errors %}<li class="err">{{ e }}</li>{% endfor %}
    {% for w in r.warnings %}<li class="wrn">{{ w }}</li>{% endfor %}
  </ul>
  {% endif %}
  <details {{ 'open' if r.status.value in ('valid', 'enriched') and r.kind == 'behavior' }}>
    <summary><span class="mono">{{ r.path or 'rule.yml' }}</span><button type="button" data-copy>Copy</button></summary>
    <pre><code>{{ yaml_html(r.yaml) }}</code></pre>
  </details>
</div>
{% endmacro %}

{% if valid %}
<h2>Rules <small>{{ valid|length }}</small></h2>
<p class="note">Built on values from the report. Where a rule lists variants, they are other spellings or encodings of a report value.</p>
{% for r in valid %}{{ rule_card(r) }}{% endfor %}
{% endif %}

{% if enriched %}
<h2>Enriched rules <small>{{ enriched|length }}</small></h2>
<p class="note">These add detection content the report does not mention, from the model's own knowledge. Each added value is listed with the model's reason and, where given, its source. Sources are stated by the model and are not verified.</p>
{% for r in enriched %}{{ rule_card(r) }}{% endfor %}
{% endif %}

{% if review %}
<h2>Rules that need review <small>{{ review|length }}</small></h2>
<p class="note">Valid Sigma, but some matched values are neither in the report nor explained by the model. Check them before use.</p>
{% for r in review %}{{ rule_card(r) }}{% endfor %}
{% endif %}

{% if rejected %}
<h2>Rejected rules <small>{{ rejected|length }}</small></h2>
<p class="note">These failed validation after all retries and were saved to the rejected folder.</p>
{% for r in rejected %}{{ rule_card(r) }}{% endfor %}
{% endif %}

{% if res.suggestions %}
<h2>Knowledge-based suggestions <small>{{ res.suggestions|length }} not generated</small></h2>
<p class="note">The report names these behaviors without giving values to match on. Run again with <span class="mono">--knowledge-rules</span> to have rules written for them from the model's own detection knowledge.</p>
<div class="tablewrap"><table>
  <tr><th>Behavior</th><th>Why a rule is possible</th></tr>
  {% for c in res.suggestions %}<tr><td>{{ c.title }}</td><td>{{ c.reason }}</td></tr>{% endfor %}
</table></div>
{% endif %}

{% if res.skipped %}
<h2>Skipped candidates <small>{{ res.skipped|length }}</small></h2>
<p class="note">Behaviors the report mentions that were not turned into rules.</p>
<div class="tablewrap"><table>
  <tr><th>Candidate</th><th>Why it was skipped</th></tr>
  {% for c in res.skipped %}<tr><td>{{ c.title }}</td><td>{{ c.reason }}</td></tr>{% endfor %}
</table></div>
{% endif %}

{% if res.indicators %}
<h2>Indicators <small>{{ res.indicators|length }}</small></h2>
<p class="note">Only indicators marked malicious are written into IOC rules. The same list is in iocs.csv. The verdict reflects how the report presents the indicator{% if vt_used %}; the VirusTotal column shows how many engines flag it today{% else %}. Run with <span class="mono">--virustotal</span> to add detection counts{% endif %}.</p>
<div class="tablewrap"><table>
  <tr><th>Type</th><th>Value</th><th>Verdict</th><th>Reason</th><th>VirusTotal</th></tr>
  {% for i in res.indicators %}
  <tr><td class="mono">{{ i.type.value }}</td><td class="mono val">{{ i.value }}</td>
  <td><span class="pill {{ i.verdict.value }}">{{ i.verdict.value }}</span></td><td>{{ i.verdict_reason }}</td>
  <td class="vt">{% set vt = i.vt %}<a href="{{ vt.link if vt and vt.link else vt_link(i) }}" rel="noopener noreferrer" target="_blank">{% if vt and vt.summary %}<span class="pill {{ 'malicious' if vt.found and vt.malicious > 0 else ('benign' if vt.found else '') }}">{{ vt.summary }}</span>{% else %}open{% endif %}</a></td></tr>
  {% endfor %}
</table></div>
{% endif %}

{% if res.excluded_values %}
<h2>Excluded values <small>{{ res.excluded_values|length }}</small></h2>
<p class="note">These matched an indicator pattern but are references or legitimate services. They are not indicators and are not used in any rule.</p>
<details class="plain">
  <summary><span>Show excluded values</span></summary>
  <div class="tablewrap flat"><table>
    <tr><th>Type</th><th>Value</th><th>Why it was excluded</th></tr>
    {% for i in res.excluded_values %}
    <tr><td class="mono">{{ i.type.value }}</td><td class="mono val">{{ i.value }}</td><td>{{ i.verdict_reason }}</td></tr>
    {% endfor %}
  </table></div>
</details>
{% endif %}

{% if res.usage %}
<h2>Token usage</h2>
<div class="tablewrap"><table>
  <tr><th>Stage</th><th class="num">Calls</th><th class="num">Input</th><th class="num">Cache write</th>
  <th class="num">Cache read</th><th class="num">Output</th><th class="num">Cost</th></tr>
  {% for name, u in res.usage.items() %}
  <tr><td>{{ name }}</td><td class="num">{{ u.calls }}</td><td class="num">{{ "{:,}".format(u.input_tokens) }}</td>
  <td class="num">{{ "{:,}".format(u.cache_write_tokens) }}</td><td class="num">{{ "{:,}".format(u.cache_read_tokens) }}</td>
  <td class="num">{{ "{:,}".format(u.output_tokens) }}</td><td class="num">{{ money(u.cost_usd) }}</td></tr>
  {% endfor %}
  <tr class="total"><td>Total</td><td class="num">{{ total.calls }}</td><td class="num">{{ "{:,}".format(total.input_tokens) }}</td>
  <td class="num">{{ "{:,}".format(total.cache_write_tokens) }}</td><td class="num">{{ "{:,}".format(total.cache_read_tokens) }}</td>
  <td class="num">{{ "{:,}".format(total.output_tokens) }}</td><td class="num">{{ money(total.cost_usd) }}</td></tr>
</table></div>
{% endif %}

<footer>
  Generated by intel2sigma {{ version }}. Rules are written by an AI model and marked experimental;
  test them against your own telemetry before deploying.
</footer>
</div>
<script>
document.querySelectorAll('button[data-copy]').forEach(function (btn) {
  btn.addEventListener('click', function (ev) {
    ev.preventDefault();
    var code = btn.closest('details').querySelector('pre').innerText;
    navigator.clipboard.writeText(code).then(function () {
      btn.textContent = 'Copied';
      setTimeout(function () { btn.textContent = 'Copy'; }, 1500);
    });
  });
});
</script>
</body>
</html>
"""

_env = Environment(autoescape=select_autoescape(default=True, default_for_string=True))
_template = _env.from_string(TEMPLATE)


def render_html(res: RunResult) -> str:
    return _template.render(
        res=res,
        doc=res.document,
        valid=res.rules_with(RuleStatus.VALID),
        enriched=res.rules_with(RuleStatus.ENRICHED),
        review=res.rules_with(RuleStatus.REVIEW),
        rejected=res.rules_with(RuleStatus.REJECTED),
        malicious=sum(1 for i in res.iocs if i.verdict.value == "malicious"),
        total=res.total_usage,
        money=_money,
        logsource=_logsource,
        yaml_html=_yaml_html,
        vt_link=gui_link,
        vt_used=any(i.vt and i.vt.queried for i in res.iocs),
        version=__version__,
    )
