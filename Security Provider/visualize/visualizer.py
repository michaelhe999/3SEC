#!/usr/bin/env python3
"""
Turn decrypted FHE security results into self-contained HTML reports.

For every <name>.json in the decrypted folder this writes <name>.html (same folder
by default), plus an index.html comparing all datasets.

Usage:
    python3 visualize.py                       # default: ../../Company/FHE/decrypted
    python3 visualize.py --input path/to/decrypted
    python3 visualize.py --input path/to/decrypted --out path/to/reports --no-index

Pure standard library; the HTML files need no internet connection or JavaScript.
"""

import argparse
import html
import json
import math
import sys
from datetime import datetime
from pathlib import Path

DEFAULT_INPUT = "../../Company/FHE/decrypted"

# --- Constants mirrored from schema.h (used only to derive/annotate values) ---
R_MAX = 5000.0         # R_total at which the score reaches 0
K_COMPLIANCE = 50.0    # R_C = K * ((1 - compliance) + penalty)
K_TREND = 0.5          # R_T = K * T_negative

# Reference "worst case" values behind the normalised 0-100 scores (cfg::NORM_* in schema.h).
NORM_REF = {"v_risk_score": 3000, "v_risk_adjusted_score": 4000, "d_risk_score": 500,
            "d_adjusted_score": 500, "r_cross_score": 2500}

# The five recommendation flags: (text, label, max, threshold). Same thresholds
# as cfg::FLAGS in schema.h, so the meters show why a recommendation fired.
RECOMMENDATIONS = [
    ("Prioritize critical vulnerability remediation", "Vulnerability risk (V\u2032)", 4000.0, 1200.0),
    ("Update vulnerable dependencies",                "Dependency risk (adjusted)", 400.0,  120.0),
    ("Improve CI/CD compliance",                      "Compliance risk",            100.0,   25.0),
    ("Rotate exposed credentials",                    "Secret risk",                400.0,   80.0),
    ("Address deteriorating security trends",         "Negative trend",             500.0,   50.0),
]

BANDS = [  # (min score, label, css color var)
    (85, "Low risk",      "var(--c-great)"),
    (65, "Moderate risk", "var(--c-good)"),
    (40, "Elevated risk", "var(--c-warn)"),
    (15, "High risk",     "var(--c-high)"),
    (-1e9, "Critical risk", "var(--c-bad)"),
]

FEATURE_GROUPS = [
    ("Vulnerabilities", ["critical_count", "high_count", "medium_count", "low_count",
                         "exploitable_count", "exposed_count", "fixable_count"]),
    ("Dependencies", ["vulnerable_dependencies", "direct_dependencies",
                      "transitive_dependencies", "unpatched_dependencies",
                      "dependency_impact"]),
    ("Secrets", ["secret_count", "production_secret_count",
                 "high_risk_secret_count", "remediated_secret_count"]),
    ("Policies & CI", ["policy_pass_count", "policy_fail_count", "mandatory_fail_count",
                       "branch_protection_failures", "ci_security_failures"]),
]

PRETTY = {
    "critical_count": "Critical vulnerabilities", "high_count": "High vulnerabilities",
    "medium_count": "Medium vulnerabilities", "low_count": "Low vulnerabilities",
    "exploitable_count": "Exploitable", "exposed_count": "Exposed",
    "fixable_count": "Fixable", "vulnerable_dependencies": "Vulnerable dependencies",
    "direct_dependencies": "Direct dependencies", "transitive_dependencies": "Transitive dependencies",
    "unpatched_dependencies": "Unpatched dependencies", "dependency_impact": "Dependency impact",
    "secret_count": "Secrets found", "production_secret_count": "Production secrets",
    "high_risk_secret_count": "High-risk secrets", "remediated_secret_count": "Remediated secrets",
    "policy_pass_count": "Policies passed", "policy_fail_count": "Policies failed",
    "mandatory_fail_count": "Mandatory failures", "branch_protection_failures": "Branch protection failures",
    "ci_security_failures": "CI security failures",
}

HIGHER_IS_BETTER = {"policy_pass_count", "remediated_secret_count"}
NEUTRAL = {"fixable_count"}          # more fixable findings is neither good nor bad
EPS = 0.005                          # |x| below this is displayed/treated as zero


# ----------------------------------------------------------------- formatting
def clamp(x, lo, hi):
    return max(lo, min(hi, x))


def num(x, digits=2):
    """Clean number formatting: no '-0.0', no trailing zeros."""
    if x is None or (isinstance(x, float) and math.isnan(x)):
        return "\u2014"
    if abs(x) < EPS:
        return "0"
    s = f"{x:,.{digits}f}"
    if "." in s:                       # only strip decimals, never integer zeros ("5,000")
        s = s.rstrip("0").rstrip(".")
    return s


def esc(s):
    return html.escape(str(s))


def band_for(score):
    for lo, label, color in BANDS:
        if score >= lo:
            return label, color
    return BANDS[-1][1], BANDS[-1][2]


def derived(scalars):
    """Pull out the per-category risk terms, deriving the two the provider doesn't output."""
    g = lambda k: scalars.get(k)
    comp, pen = g("c_compliance"), g("c_penalty")
    r_c = K_COMPLIANCE * ((1 - comp) + pen) if comp is not None and pen is not None else None
    t_neg = g("t_negative")
    r_t = K_TREND * t_neg if t_neg is not None else None
    return {
        "R_V": g("v_risk_adjusted"), "R_D": g("d_adjusted"), "R_C": r_c,
        "R_S": g("s_risk"), "R_cross": g("r_cross"), "R_T": r_t,
    }


# ------------------------------------------------------------------ components
def gauge(score, color):
    frac = clamp(score, 0, 100) / 100
    arc = math.pi * 90
    fg = (f'<path d="M20 110 A90 90 0 0 1 200 110" fill="none" stroke="{color}" '
          f'stroke-width="16" stroke-linecap="round" '
          f'stroke-dasharray="{frac * arc:.1f} {arc:.1f}"/>') if frac > 0 else ""
    return (f'<svg viewBox="0 0 220 128" class="gauge" role="img" '
            f'aria-label="Security score {score:.0f} out of 100">'
            f'<path d="M20 110 A90 90 0 0 1 200 110" fill="none" stroke="var(--track)" '
            f'stroke-width="16" stroke-linecap="round"/>{fg}'
            f'<text x="110" y="96" text-anchor="middle" class="g-num">{score:.0f}</text>'
            f'<text x="110" y="120" text-anchor="middle" class="g-sub">out of 100</text></svg>')


def meter(value, maxv, thr):
    over = value is not None and value > thr
    pct = clamp((value or 0) / maxv, 0, 1) * 100
    tick = clamp(thr / maxv, 0, 1) * 100
    cls = "over" if over else "under"
    return (f'<div class="meter" title="threshold {num(thr)}"><div class="fill {cls}" '
            f'style="width:{pct:.1f}%"></div><div class="tick" style="left:{tick:.1f}%"></div></div>')


def breakdown(d, r_total):
    parts = [
        ("Vulnerabilities", d["R_V"], "var(--p1)"),
        ("Dependencies", d["R_D"], "var(--p2)"),
        ("Compliance", d["R_C"], "var(--p3)"),
        ("Secrets", d["R_S"], "var(--p4)"),
        ("Cross-category", d["R_cross"], "var(--p5)"),
        ("Trend", d["R_T"], "var(--p6)"),
    ]
    parts = [(n, v, c) for n, v, c in parts if v is not None]
    total = sum(max(v, 0) for _, v, _ in parts) or 1.0
    segs = "".join(
        f'<div class="seg" style="width:{max(v, 0) / total * 100:.2f}%;background:{c}" '
        f'title="{esc(n)}: {num(v)}"></div>' for n, v, c in parts)
    legend = "".join(
        f'<li><span class="sw" style="background:{c}"></span>{esc(n)}'
        f'<b>{num(v)}</b><i>{max(v, 0) / total * 100:.0f}%</i></li>' for n, v, c in parts)
    resid = ""
    if r_total is not None:
        diff = r_total - sum(v for _, v, _ in parts)
        if abs(diff) > max(1.0, 0.01 * abs(r_total)):
            resid = (f'<p class="note">Components differ from R_total by {num(diff)} '
                     f'(polynomial approximation error or a different weighting).</p>')
    return f'<div class="stack">{segs}</div><ul class="legend">{legend}</ul>{resid}'


def judge(key, slope, delta):
    """Return (status, sign): status in worse/better/stable/neutral."""
    s = slope if slope is not None and abs(slope) >= EPS else (delta or 0.0)
    if abs(s) < EPS:
        return "stable", 0
    sign = 1 if s > 0 else -1
    if key in NEUTRAL:
        return "neutral", sign
    good = (sign > 0) == (key in HIGHER_IS_BETTER)
    return ("better" if good else "worse"), sign


def trend_row(key, t):
    ma, ema = t.get("trend_ma"), t.get("trend_ema")
    delta, slope = t.get("trend_delta"), t.get("trend_slope")
    status, sign = judge(key, slope, delta)
    arrow = {1: "\u25B2", -1: "\u25BC", 0: "\u25AC"}[sign]
    label = {"worse": "worsening", "better": "improving", "stable": "stable", "neutral": "changing"}[status]

    pct_txt, bar = "", ""
    if delta is not None and ma is not None and abs(ma) > 1e-9 and abs(delta) >= EPS:
        pct = delta / abs(ma) * 100
        pct_txt = f'<span class="pct">{pct:+.1f}%</span>'
        w = min(abs(pct), 25) / 25 * 50
        side = "left:50%" if pct > 0 else "right:50%"
        bar = f'<div class="dfill {status}" style="{side};width:{w:.1f}%"></div>'
    return (f'<tr><td class="fname">{esc(PRETTY.get(key, key.replace("_", " ").title()))}</td>'
            f'<td class="n">{num(ma)}</td><td class="n">{num(ema)}</td>'
            f'<td class="n">{num(delta)} {pct_txt}</td><td class="n">{num(slope)}</td>'
            f'<td class="dcell"><div class="dbar"><div class="mid"></div>{bar}</div></td>'
            f'<td><span class="badge {status}">{arrow} {label}</span></td></tr>'), status


def trends_section(trends):
    if not trends:
        return ""
    seen, groups = set(), []
    for title, keys in FEATURE_GROUPS:
        present = [k for k in keys if k in trends]
        seen.update(present)
        if present:
            groups.append((title, present))
    rest = [k for k in trends if k not in seen]
    if rest:
        groups.append(("Other", rest))

    counts = {"worse": 0, "better": 0, "stable": 0, "neutral": 0}
    body = ""
    for title, keys in groups:
        body += f'<tr class="grp"><th colspan="7">{esc(title)}</th></tr>'
        for k in keys:
            row, status = trend_row(k, trends[k])
            counts[status] += 1
            body += row

    pills = (f'<span class="pill worse">{counts["worse"]} worsening</span>'
             f'<span class="pill better">{counts["better"]} improving</span>'
             f'<span class="pill stable">{counts["stable"] + counts["neutral"]} stable / neutral</span>')
    return f'''
<section class="card wide">
  <h2>Historical trends <small>across the four scans</small></h2>
  <div class="pills">{pills}</div>
  <div class="tablewrap"><table class="trends">
    <thead><tr><th>Feature</th><th>Moving avg</th><th>EMA</th><th>Change (new\u2212old)</th>
    <th>Slope / scan</th><th class="dh">Relative change</th><th>Direction</th></tr></thead>
    <tbody>{body}</tbody></table></div>
  <p class="note">Change = newest scan minus oldest. Slope = least-squares trend per scan.
  EMA uses the weights from the specification (0.5, 0.25, 0.125, 0.0625), which sum to
  0.9375, so a flat series reads about 6% below its moving average. Colour shows whether the
  movement is good or bad for security (e.g. more passing policies is good); it is always paired
  with an arrow and a label.</p>
</section>'''


# ----------------------------------------------------------------------- page
CSS = """
:root{--bg:#f5f6f8;--card:#fff;--text:#1b1f27;--muted:#5d6675;--border:#e1e4ea;--track:#e6e9ef;
--c-great:#1f9d55;--c-good:#4c9a2a;--c-warn:#d99a00;--c-high:#e0661a;--c-bad:#d0342c;
--worse:#d0342c;--better:#1f9d55;--stable:#7a8394;--neutral:#5a7bd6;
--p1:#d0342c;--p2:#e0661a;--p3:#d99a00;--p4:#8a5cd0;--p5:#2f7fd1;--p6:#2aa198;
--ok-bg:#e8f6ee;--warn-bg:#fdecea}
@media (prefers-color-scheme:dark){:root{--bg:#12151b;--card:#1b2029;--text:#e8ebf1;--muted:#98a2b3;
--border:#2b3240;--track:#2b3240;--c-great:#3dd17e;--c-good:#7ccf4a;--c-warn:#f2b92b;--c-high:#ff8a45;
--c-bad:#ff6b61;--worse:#ff6b61;--better:#3dd17e;--stable:#98a2b3;--neutral:#7f9cf0;
--p1:#ff6b61;--p2:#ff8a45;--p3:#f2b92b;--p4:#b38cf0;--p5:#5fa6f5;--p6:#4fd1c5;
--ok-bg:#16301f;--warn-bg:#35191a}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);
font:15px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
.wrap{max-width:1120px;margin:0 auto;padding:28px 20px 60px}
header h1{margin:0;font-size:24px}
header p{margin:4px 0 0;color:var(--muted)}
.grid{display:grid;gap:18px;margin-top:20px;grid-template-columns:repeat(12,1fr)}
.card{background:var(--card);border:1px solid var(--border);border-radius:14px;padding:20px;grid-column:span 12}
.card h2{margin:0 0 12px;font-size:16px}
.card h2 small{font-weight:400;color:var(--muted);margin-left:6px}
@media(min-width:860px){.s4{grid-column:span 4}.s8{grid-column:span 8}.s6{grid-column:span 6}}
.hero{text-align:center}
.gauge{width:100%;max-width:260px}
.g-num{font-size:46px;font-weight:700;fill:var(--text)}
.g-sub{font-size:12px;fill:var(--muted)}
.band{display:inline-block;margin-top:4px;padding:3px 12px;border-radius:99px;color:#fff;font-weight:600;font-size:14px}
.kv{color:var(--muted);font-size:13px;margin-top:10px}
.stack{display:flex;height:22px;border-radius:7px;overflow:hidden;background:var(--track)}
.seg{height:100%}
.legend{list-style:none;padding:0;margin:14px 0 0;display:grid;gap:6px}
.legend li{display:flex;align-items:center;gap:8px}
.legend b{margin-left:auto;font-variant-numeric:tabular-nums}
.legend i{width:40px;text-align:right;color:var(--muted);font-style:normal;font-variant-numeric:tabular-nums}
.sw{width:11px;height:11px;border-radius:3px;display:inline-block}
.load{margin-top:16px}
.load .row{display:flex;justify-content:space-between;color:var(--muted);font-size:13px;margin-bottom:4px}
.bar{height:10px;border-radius:6px;background:var(--track);overflow:hidden}
.bar>div{height:100%;border-radius:6px}
.recs{list-style:none;margin:0;padding:0;display:grid;gap:10px}
.rec{border:1px solid var(--border);border-radius:10px;padding:12px 14px}
.rec.fire{background:var(--warn-bg);border-color:transparent}
.rec.clear{background:var(--ok-bg);border-color:transparent}
.rec .top{display:flex;gap:10px;align-items:center;font-weight:600}
.rec .ico{font-size:16px;width:20px;text-align:center}
.rec.fire .ico{color:var(--worse)}.rec.clear .ico{color:var(--better)}
.rec .tag{margin-left:auto;white-space:nowrap;font-size:12px;font-weight:600;color:var(--muted)}
.rec .why{display:flex;align-items:center;gap:10px;margin-top:8px;font-size:12.5px;color:var(--muted)}
.rec .why .m{flex:1}
.meter{position:relative;height:8px;border-radius:5px;background:var(--track);overflow:visible}
.meter .fill{height:100%;border-radius:5px}
.fill.over{background:var(--worse)}.fill.under{background:var(--better)}
.meter .tick{position:absolute;top:-4px;width:2px;height:16px;background:var(--text);opacity:.55;border-radius:1px}
.metrics{display:grid;gap:12px;grid-template-columns:repeat(auto-fit,minmax(200px,1fr))}
.metric{border:1px solid var(--border);border-radius:10px;padding:12px 14px}
.metric .l{font-size:12.5px;color:var(--muted)}
.metric .v{font-size:26px;font-weight:700;font-variant-numeric:tabular-nums}
.metric .d{font-size:12px;color:var(--muted)}
.nscore{margin-top:8px;font-size:12.5px;color:var(--muted)}
.nscore b{color:var(--text);font-size:14px}.nscore i{font-style:normal;margin-left:4px}
.nbar{height:6px;border-radius:4px;background:var(--track);margin-top:4px;overflow:hidden}
.nbar>div{height:100%;border-radius:4px}
.tablewrap{overflow-x:auto}
table.trends{width:100%;border-collapse:collapse;font-size:14px}
.trends th,.trends td{padding:7px 10px;border-bottom:1px solid var(--border);text-align:left;white-space:nowrap}
.trends thead th{font-size:12px;color:var(--muted);font-weight:600}
.trends .n{text-align:right;font-variant-numeric:tabular-nums}
.trends th.dh{text-align:center}
.trends tr.grp th{background:var(--bg);font-size:12px;letter-spacing:.04em;text-transform:uppercase;color:var(--muted)}
.fname{font-weight:500}
.pct{color:var(--muted);font-size:12px;margin-left:4px}
.dcell{width:150px}
.dbar{position:relative;height:10px;background:var(--track);border-radius:5px;min-width:120px}
.dbar .mid{position:absolute;left:50%;top:-2px;width:1px;height:14px;background:var(--muted);opacity:.6}
.dfill{position:absolute;top:0;height:100%}
.dfill.worse{background:var(--worse)}.dfill.better{background:var(--better)}
.dfill.stable{background:var(--stable)}.dfill.neutral{background:var(--neutral)}
.badge{font-size:12px;font-weight:600;padding:2px 9px;border-radius:99px;border:1px solid currentColor}
.badge.worse{color:var(--worse)}.badge.better{color:var(--better)}
.badge.stable{color:var(--stable)}.badge.neutral{color:var(--neutral)}
.pills{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px}
.pill{font-size:13px;font-weight:600;padding:3px 12px;border-radius:99px;border:1px solid currentColor}
.pill.worse{color:var(--worse)}.pill.better{color:var(--better)}.pill.stable{color:var(--stable)}
.note{color:var(--muted);font-size:12.5px;margin:12px 0 0}
footer{margin-top:26px;color:var(--muted);font-size:12.5px}
a{color:var(--p5)}
table.index{width:100%;border-collapse:collapse}
.index th,.index td{padding:10px 12px;border-bottom:1px solid var(--border);text-align:left}
.index .n{text-align:right;font-variant-numeric:tabular-nums}
"""


def page(title, body):
    return (f'<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
            f'<meta name="viewport" content="width=device-width,initial-scale=1">'
            f'<title>{esc(title)}</title><style>{CSS}</style></head>'
            f'<body><div class="wrap">{body}</div></body></html>')


def metric(label, value, desc="", score=None, ref=None):
    chip = ""
    if score is not None:
        sc = clamp(score, 0, 100)
        band, color = band_for(sc)
        tip = f"0 = at or beyond {num(ref, 0)}; 100 = no risk" if ref else ""
        chip = (f'<div class="nscore" title="{esc(tip)}"><span><b>{sc:.0f}</b>/100 '
                f'<i>{esc(band)}</i></span><div class="nbar"><div style="width:{sc:.1f}%;'
                f'background:{color}"></div></div></div>')
    return (f'<div class="metric"><div class="l">{esc(label)}</div>'
            f'<div class="v">{value}</div><div class="d">{esc(desc)}</div>{chip}</div>')


def build_report(name, data):
    s = data.get("scalars", {})
    score = s.get("score")
    r_total = s.get("r_total")
    d = derived(s)
    fired = set(data.get("recommendations", []))

    # ---- hero
    if score is not None:
        band, color = band_for(score)
        hero = (f'<section class="card hero s4"><h2>Security score</h2>{gauge(score, color)}'
                f'<div><span class="band" style="background:{color}">{esc(band)}</span></div>')
    else:
        hero = '<section class="card hero s4"><h2>Security score</h2><p>No score in file.</p>'
    if r_total is not None:
        load = clamp(r_total / R_MAX, 0, 1) * 100
        hero += (f'<div class="load"><div class="row"><span>Risk load</span>'
                 f'<span>{num(r_total, 0)} / {num(R_MAX, 0)}</span></div>'
                 f'<div class="bar"><div style="width:{load:.1f}%;background:var(--c-high)"></div></div></div>')
    hero += '</section>'

    # ---- breakdown
    brk = (f'<section class="card s8"><h2>Where the risk comes from'
           f'<small>share of total risk load</small></h2>{breakdown(d, r_total)}</section>')

    # ---- recommendations
    cat_values = [d["R_V"], d["R_D"], d["R_C"], d["R_S"], s.get("t_negative")]
    items = ""
    for (text, label, mx, thr), val in zip(RECOMMENDATIONS, cat_values):
        on = text in fired
        icon = "\u26A0" if on else "\u2713"
        status_cls = "fire" if on else "clear"
        status_txt = "ACTION SUGGESTED" if on else "No action needed"
        why = ""
        if val is not None:
            why = (f'<div class="why"><span>{esc(label)}: <b>{num(val)}</b> '
                   f'(threshold {num(thr)})</span><div class="m">{meter(val, mx, thr)}</div></div>')
        items += (f'<li class="rec {status_cls}"><div class="top">'
                  f'<span class="ico">{icon}</span>{esc(text)}'
                  f'<span class="tag">{status_txt}</span></div>{why}</li>')
    unknown = [r for r in fired if r not in {t for t, *_ in RECOMMENDATIONS}]
    for r in unknown:
        items += (f'<li class="rec fire"><div class="top"><span class="ico">\u26A0</span>{esc(r)}'
                  f'<span class="tag">ACTION SUGGESTED</span></div></li>')
    recs = (f'<section class="card s6"><h2>Recommendations<small>{len(fired)} of '
            f'{len(RECOMMENDATIONS)} triggered</small></h2><ul class="recs">{items}</ul>'
            f'<p class="note">The tick on each meter is the threshold at which the provider\u2019s '
            f'encrypted flag switches on.</p></section>')

    # ---- metric cards
    def sc(key):
        """kwargs for metric(): the normalised score, if the provider produced it."""
        return {"score": s[key], "ref": NORM_REF[key]} if s.get(key) is not None else {}

    comp = s.get("c_compliance")
    comp_txt = f"{comp * 100:.0f}%" if comp is not None else "\u2014"
    cards = "".join([
        metric("Vulnerability risk", num(s.get("v_risk")), "10\u00b7crit + 6\u00b7high + 3\u00b7med + low", **sc("v_risk_score")),
        metric("Exposure-adjusted (V\u2032)", num(s.get("v_risk_adjusted")), "adds exposure & exploitability", **sc("v_risk_adjusted_score")),
        metric("Dependency risk", num(s.get("d_risk")), "3\u00b7direct + 2\u00b7transitive + 5\u00b7unpatched", **sc("d_risk_score")),
        metric("Dependency adjusted", num(s.get("d_adjusted")), "adds impact \u00d7 unpatched", **sc("d_adjusted_score")),
        metric("Policy compliance", comp_txt, "share of policies passing"),
        metric("Compliance penalty", num(s.get("c_penalty")), "weighted failures, 0 (none) to 1"),
        metric("Secret risk", num(s.get("s_risk")), "open, production & high-risk secrets"),
        metric("Negative trend", num(s.get("t_negative")), "0 = improving or flat"),
        metric("Cross-category risk", num(s.get("r_cross")), "risks that compound each other", **sc("r_cross_score")),
    ])
    has_scores = any(s.get(k) is not None for k in NORM_REF)
    score_note = ('<p class="note">The 0\u2013100 bars rescale raw risk numbers so they are easy to judge: '
                  '100 means no risk, 0 means at or beyond a reference worst case (hover for the value). '
                  'Raw numbers are unchanged.</p>') if has_scores else ""
    metrics = (f'<section class="card s6"><h2>Key metrics</h2><div class="metrics">{cards}</div>'
               f'{score_note}</section>')

    head = (f'<header><h1>{esc(name)}</h1><p>Security assessment decrypted from FHE results'
            f' \u00b7 generated {datetime.now():%Y-%m-%d %H:%M}</p>'
            f'<p><a href="index.html">\u2190 all datasets</a></p></header>')

    body = (head + f'<div class="grid">{hero}{brk}{recs}'
            f'{metrics}'
            f'{trends_section(data.get("trends", {}))}</div>'
            f'<footer>Values are CKKS approximations; expect small numerical error. '
            f'Source: {esc(name)}.json</footer>')
    return page(f"{name} \u2013 security report", body), (score, r_total, len(fired))


def build_index(rows):
    trs = ""
    for name, (score, r_total, nrec) in sorted(rows.items()):
        if score is None:
            badge = "\u2014"
        else:
            band, color = band_for(score)
            badge = f'<span class="band" style="background:{color};margin:0">{esc(band)}</span>'
        trs += (f'<tr><td><a href="{esc(name)}.html">{esc(name)}</a></td>'
                f'<td class="n">{num(score, 1)}</td><td>{badge}</td>'
                f'<td class="n">{num(r_total, 0)}</td><td class="n">{nrec}</td></tr>')
    body = (f'<header><h1>Security reports</h1><p>{len(rows)} dataset(s) \u00b7 '
            f'generated {datetime.now():%Y-%m-%d %H:%M}</p></header>'
            f'<section class="card" style="margin-top:20px"><div class="tablewrap">'
            f'<table class="index"><thead><tr><th>Dataset</th><th class="n">Score</th><th>Rating</th>'
            f'<th class="n">Risk load</th><th class="n">Recommendations</th></tr></thead>'
            f'<tbody>{trs}</tbody></table></div></section>')
    return page("Security reports", body)


# ------------------------------------------------------------------------ main
def find_input(arg):
    if arg:
        return Path(arg).expanduser()
    here = Path(__file__).resolve().parent
    for base in (here, Path.cwd()):
        cand = (base / DEFAULT_INPUT).resolve()
        if cand.is_dir():
            return cand
    return (here / DEFAULT_INPUT).resolve()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--input", help=f"folder of decrypted JSON files (default {DEFAULT_INPUT})")
    ap.add_argument("--out", help="output folder (default: same as input)")
    ap.add_argument("--no-index", action="store_true", help="do not write index.html")
    args = ap.parse_args()

    src = find_input(args.input)
    if not src.is_dir():
        sys.exit(f"Input folder not found: {src}")
    # dst = Path(args.out).expanduser() if args.out else src
    dst = Path("output")
    dst.mkdir(parents=True, exist_ok=True)

    rows = {}
    for path in sorted(src.glob("*.json")):
        try:
            data = json.loads(path.read_text())
            if not isinstance(data, dict) or "scalars" not in data:
                raise ValueError("no 'scalars' section")
            doc, summary = build_report(path.stem, data)
        except Exception as e:  # keep going if one file is malformed
            print(f"skipped {path.name}: {e}", file=sys.stderr)
            continue
        out = dst / f"{path.stem}.html"
        out.write_text(doc, encoding="utf-8")
        rows[path.stem] = summary
        print(f"wrote {out}")

    if not rows:
        sys.exit(f"No usable decrypted JSON files in {src}")
    if not args.no_index:
        (dst / "index.html").write_text(build_index(rows), encoding="utf-8")
        print(f"wrote {dst / 'index.html'}")


if __name__ == "__main__":
    main()