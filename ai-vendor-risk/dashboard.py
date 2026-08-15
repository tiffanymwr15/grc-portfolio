"""
Vendor AI risk dashboard
========================
Visual, browser-based dashboard for vendor_ai_risk_register.db.

Design context: see .impeccable.md (dark, verdict-first, mauve accent,
Playfair Display + Inter, no environment noise in the UI).

Usage:
    py -3.13 dashboard.py
    # open http://127.0.0.1:5002

The register is populated by ai_risk_register.py ingest.
"""

import os
import sqlite3
import sys

try:
    from flask import Flask, render_template
except ImportError:
    print("\n  Flask is required. Install it with:")
    print('     pip install flask\n')
    sys.exit(1)

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
DB_FILE = os.path.join(SCRIPT_DIR, "vendor_ai_risk_register.db")
TEMPLATE_DIR = os.path.join(SCRIPT_DIR, "templates")
STATIC_DIR = os.path.join(SCRIPT_DIR, "static")

app = Flask(__name__, template_folder=TEMPLATE_DIR, static_folder=STATIC_DIR)

DOMAIN_TITLES = {
    "MDS": "Model Security",
    "DSP": "Data Security & Privacy",
    "STA": "Supply Chain",
    "LOG": "Logging & Monitoring",
    "SEF": "Incident Response",
}

RATING_LABELS = {
    "unacceptable": "Unacceptable",
    "high_risk": "High risk",
    "conditional": "Conditional",
    "watch": "Watch",
    "acceptable": "Acceptable",
}


def severity_label(score):
    if score >= 30:
        return "CRITICAL"
    if score >= 22:
        return "HIGH"
    if score >= 12:
        return "MEDIUM"
    return "LOW"


def vendor_rating(by_severity):
    if by_severity["CRITICAL"] > 0:
        return "unacceptable"
    if by_severity["HIGH"] >= 5:
        return "high_risk"
    if by_severity["HIGH"] > 0:
        return "conditional"
    if by_severity["MEDIUM"] > 0 or by_severity["LOW"] > 0:
        return "watch"
    return "acceptable"


def get_conn():
    conn = sqlite3.connect(DB_FILE)
    conn.row_factory = sqlite3.Row
    return conn


def load_risks():
    if not os.path.exists(DB_FILE):
        return []
    conn = get_conn()
    with conn:
        rows = conn.execute(
            """
            SELECT risk_id, title, vendor_id, vendor_name, ai_system_type,
                   ai_phase, risk_category, likelihood, impact, complexity,
                   score, owner, status, detection_source, related_controls
            FROM ai_risks
            ORDER BY score DESC
            """
        ).fetchall()
    conn.close()
    risks = []
    for row in rows:
        risk = dict(row)
        parts = risk["risk_id"].split("-")
        domain = parts[1] if len(parts) > 1 else ""
        risk["domain"] = DOMAIN_TITLES.get(domain, domain)
        risk["domain_id"] = domain
        risk["severity"] = severity_label(risk["score"])
        risks.append(risk)
    return risks


def build_summary(risks):
    vendors = {}
    for risk in risks:
        vendor = vendors.setdefault(
            risk["vendor_id"],
            {
                "name": risk.get("vendor_name") or risk["vendor_id"],
                "product": risk.get("ai_system_type"),
                "risks": 0,
                "by_severity": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0},
                "max_score": 0,
            },
        )
        vendor["risks"] += 1
        vendor["by_severity"][risk["severity"]] += 1
        vendor["max_score"] = max(vendor["max_score"], risk["score"])

    for vendor in vendors.values():
        vendor["rating"] = vendor_rating(vendor["by_severity"])
        vendor["rating_label"] = RATING_LABELS[vendor["rating"]]
        total = vendor["risks"]
        vendor["bar"] = [
            (label.lower(), vendor["by_severity"][label] / total * 100 if total else 0)
            for label in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
        ]

    matrix = {domain: {v: 0 for v in vendors} for domain in DOMAIN_TITLES.values()}
    for risk in risks:
        if risk["domain"] in matrix:
            matrix[risk["domain"]][risk["vendor_id"]] += 1

    return {
        "total": len(risks),
        "critical": sum(1 for r in risks if r["severity"] == "CRITICAL"),
        "high": sum(1 for r in risks if r["severity"] == "HIGH"),
        "vendors": dict(
            sorted(vendors.items(), key=lambda kv: -kv[1]["max_score"])
        ),
        "domain_matrix": matrix,
        "vendor_order": [vid for vid, _ in sorted(vendors.items(), key=lambda kv: -kv[1]["max_score"])],
    }


@app.route("/")
def dashboard():
    risks = load_risks()
    return render_template(
        "dashboard.html",
        risks=risks[:50],
        summary=build_summary(risks),
    )


HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>AI Vendor Risk</title>
  <link rel="preconnect" href="https://fonts.googleapis.com">
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
  <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=Playfair+Display:wght@500;600&display=swap" rel="stylesheet">
  <link rel="stylesheet" href="/static/style.css?v=2">
</head>
<body>
  <div class="container">
    <header>
      <div class="eyebrow">Vendor due diligence &middot; CSA AICM / AI-CAIQ lite</div>
      <h1>AI Vendor Risk</h1>
      <p class="framing">A 35-question subset of AICM v1.1.1 / AI-CAIQ v1.1.0 across model security,
        data lifecycle, supply chain, logging, and incident response. Scores are a local triage aid,
        not a CSA STAR for AI rating.</p>
    </header>

    {% if not summary.vendors %}
    <section class="panel">
      <p class="no-data">No risks yet. Ingest a vendor questionnaire to populate the register.</p>
    </section>
    {% else %}

    <section class="vendors">
      {% for vid, v in summary.vendors.items() %}
      <article class="vendor-card rating-{{ v.rating }}">
        <div class="vendor-top">
          <h2 class="vendor-name">{{ v.name }}</h2>
          <span class="rating-pill">{{ v.rating_label }}</span>
        </div>
        <div class="vendor-product">{{ v.product }}</div>
        <div class="vendor-meta">
          <span><strong>{{ v.risks }}</strong> open gaps</span>
          <span>top score <strong>{{ v.max_score }}</strong></span>
        </div>
        <div class="severity-bar" aria-label="severity mix">
          {% for sev, pct in v.bar %}
          {% if pct > 0 %}<span class="seg {{ sev }}" style="width: {{ '%.1f' % pct }}%"></span>{% endif %}
          {% endfor %}
        </div>
        <div class="severity-counts">
          {% if v.by_severity.CRITICAL %}<span class="c crit">{{ v.by_severity.CRITICAL }} critical</span>{% endif %}
          {% if v.by_severity.HIGH %}<span class="c high">{{ v.by_severity.HIGH }} high</span>{% endif %}
          {% if v.by_severity.MEDIUM %}<span class="c med">{{ v.by_severity.MEDIUM }} medium</span>{% endif %}
          {% if v.by_severity.LOW %}<span class="c low">{{ v.by_severity.LOW }} low</span>{% endif %}
        </div>
      </article>
      {% endfor %}
    </section>

    <section class="panel">
      <h2 class="section-title">Where the gaps are</h2>
      <p class="section-sub">Open findings per AICM domain, per vendor.</p>
      <table class="data-table matrix">
        <thead>
          <tr>
            <th>AICM domain</th>
            {% for vid in summary.vendor_order %}
            <th>{{ summary.vendors[vid].name }}</th>
            {% endfor %}
          </tr>
        </thead>
        <tbody>
          {% for domain, cells in summary.domain_matrix.items() %}
          <tr>
            <td>{{ domain }}</td>
            {% for vid in summary.vendor_order %}
            {% set n = cells[vid] %}
            <td class="heat heat-{{ [n, 4]|min }}">{{ n if n else "" }}</td>
            {% endfor %}
          </tr>
          {% endfor %}
        </tbody>
      </table>
    </section>

    <section class="panel">
      <h2 class="section-title">Top risks</h2>
      <p class="section-sub">Highest-scoring open items across vendors. Score = likelihood &times; impact &times; complexity.</p>
      <table class="data-table risks">
        <tbody>
          {% for r in risks %}
          <tr class="sev-{{ r.severity.lower() }}">
            <td class="r-title">
              {{ r.title }}
              <span class="r-sub">{{ r.vendor_name or r.vendor_id }} &middot; {{ r.domain }} &middot; {{ r.related_controls.split(";")[0] }}</span>
            </td>
            <td class="r-math">{{ r.likelihood }} &times; {{ r.impact }} &times; {{ r.complexity }}</td>
            <td class="r-score">{{ r.score }}</td>
            <td class="r-badge"><span class="badge {{ r.severity.lower() }}">{{ r.severity }}</span></td>
          </tr>
          {% endfor %}
        </tbody>
      </table>
    </section>

    <footer>
      Question text and ISO 42001 / NIST AI RMF mappings from the CSA AICM machine-readable bundle.
      NYDFS and MITRE ATLAS references are analyst overlays, not CSA content. Sample vendors are fictional.
    </footer>
    {% endif %}
  </div>
</body>
</html>
"""

CSS = """
:root {
  --bg: #16121a;
  --panel: #1e1924;
  --panel-2: #251f2c;
  --text: #ece7ee;
  --muted: #a89eb0;
  --faint: #6f6478;
  --accent: #c9a0b0;
  --accent-dim: rgba(201, 160, 176, 0.14);
  --critical: #d16b78;
  --high: #cf9464;
  --medium: #c2b25c;
  --low: #7fb083;
  --line: #322a3a;
}
* { box-sizing: border-box; margin: 0; padding: 0; }
body {
  background: var(--bg);
  color: var(--text);
  font-family: 'Inter', system-ui, sans-serif;
  line-height: 1.55;
  -webkit-font-smoothing: antialiased;
}
.container { max-width: 980px; margin: 0 auto; padding: 56px 28px 40px; }

header { margin-bottom: 40px; }
.eyebrow {
  color: var(--accent);
  font-size: 12px; font-weight: 600;
  letter-spacing: 0.12em; text-transform: uppercase;
  margin-bottom: 14px;
}
header h1 {
  font-family: 'Playfair Display', Georgia, serif;
  font-size: 44px; font-weight: 600;
  letter-spacing: -0.01em;
  margin-bottom: 14px;
}
.framing { color: var(--muted); font-size: 14.5px; max-width: 640px; }

.vendors {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
  gap: 16px;
  margin-bottom: 32px;
}
.vendor-card {
  background: var(--panel);
  border: 1px solid var(--line);
  border-radius: 12px;
  padding: 22px 22px 20px;
}
.vendor-card.rating-unacceptable, .vendor-card.rating-high_risk { border-top: 2px solid var(--high); }
.vendor-card.rating-conditional { border-top: 2px solid var(--medium); }
.vendor-card.rating-watch, .vendor-card.rating-acceptable { border-top: 2px solid var(--low); }
.vendor-top { display: flex; justify-content: space-between; align-items: baseline; gap: 10px; }
.vendor-name {
  font-family: 'Playfair Display', Georgia, serif;
  font-size: 21px; font-weight: 600;
}
.rating-pill {
  font-size: 11px; font-weight: 600;
  letter-spacing: 0.06em; text-transform: uppercase;
  padding: 4px 10px; border-radius: 999px;
  background: var(--accent-dim); color: var(--accent);
  white-space: nowrap;
}
.vendor-product { color: var(--muted); font-size: 13px; margin: 6px 0 14px; }
.vendor-meta { display: flex; gap: 16px; font-size: 13px; color: var(--muted); margin-bottom: 14px; }
.vendor-meta strong { color: var(--text); font-variant-numeric: tabular-nums; }
.severity-bar { display: flex; height: 6px; border-radius: 3px; overflow: hidden; background: var(--panel-2); }
.seg.critical { background: var(--critical); }
.seg.high { background: var(--high); }
.seg.medium { background: var(--medium); }
.seg.low { background: var(--low); }
.severity-counts { display: flex; gap: 12px; margin-top: 10px; font-size: 12px; color: var(--muted); }
.severity-counts .crit { color: var(--critical); }
.severity-counts .high { color: var(--high); }
.severity-counts .med { color: var(--medium); }
.severity-counts .low { color: var(--low); }

.panel {
  background: var(--panel);
  border: 1px solid var(--line);
  border-radius: 12px;
  padding: 24px;
  margin-bottom: 24px;
}
.section-title { font-family: 'Playfair Display', Georgia, serif; font-size: 20px; font-weight: 600; }
.section-sub { color: var(--muted); font-size: 13px; margin: 4px 0 16px; }

.data-table { width: 100%; border-collapse: collapse; font-size: 13.5px; }
.data-table th {
  color: var(--faint); font-size: 11px; font-weight: 600;
  letter-spacing: 0.08em; text-transform: uppercase;
  text-align: left; padding: 0 12px 10px;
  border-bottom: 1px solid var(--line);
}
.data-table td { padding: 11px 12px; border-bottom: 1px solid var(--line); }
.data-table tr:last-child td { border-bottom: none; }

.matrix td:not(:first-child), .matrix th:not(:first-child) { text-align: center; }
.matrix td { font-variant-numeric: tabular-nums; }
.heat { border-radius: 4px; }
.heat-1 { background: rgba(194, 178, 92, 0.10); }
.heat-2 { background: rgba(194, 178, 92, 0.16); }
.heat-3 { background: rgba(207, 148, 100, 0.16); color: #e0b58c; }
.heat-4 { background: rgba(207, 148, 100, 0.24); color: #e0b58c; font-weight: 600; }

.risks .r-title { max-width: 0; }
.r-sub { display: block; color: var(--faint); font-size: 12px; margin-top: 2px; }
.r-math { color: var(--muted); font-variant-numeric: tabular-nums; white-space: nowrap; width: 70px; }
.r-score { font-weight: 700; font-variant-numeric: tabular-nums; font-size: 15px; width: 40px; }
.r-badge { width: 90px; }
tr.sev-critical td { border-left: 2px solid var(--critical); }
tr.sev-high td { border-left: 2px solid var(--high); }
tr.sev-medium td { border-left: 2px solid rgba(194, 178, 92, 0.5); }
tr.sev-low td { border-left: 2px solid rgba(127, 176, 131, 0.5); }
.badge {
  font-size: 10.5px; font-weight: 600; letter-spacing: 0.05em;
  padding: 3px 9px; border-radius: 999px;
}
.badge.critical { background: rgba(209, 107, 120, 0.16); color: var(--critical); }
.badge.high { background: rgba(207, 148, 100, 0.16); color: var(--high); }
.badge.medium { background: rgba(194, 178, 92, 0.14); color: var(--medium); }
.badge.low { background: rgba(127, 176, 131, 0.14); color: var(--low); }

footer {
  color: var(--faint); font-size: 12px;
  padding: 8px 4px 24px; max-width: 720px;
}
.no-data { color: var(--muted); }
"""


def create_templates():
    os.makedirs(TEMPLATE_DIR, exist_ok=True)
    os.makedirs(STATIC_DIR, exist_ok=True)
    with open(os.path.join(TEMPLATE_DIR, "dashboard.html"), "w", encoding="utf-8") as f:
        f.write(HTML_TEMPLATE)
    with open(os.path.join(STATIC_DIR, "style.css"), "w", encoding="utf-8") as f:
        f.write(CSS)


if __name__ == "__main__":
    create_templates()
    print("\n  AI Vendor Risk Dashboard")
    print("  http://127.0.0.1:5002")
    print("  Ctrl+C to stop\n")
    app.run(debug=False, host="127.0.0.1", port=5002, use_reloader=False)
