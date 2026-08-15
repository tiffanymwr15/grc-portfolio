"""
Vendor AI risk register
=======================
SQLite register for AI vendor due-diligence gaps, same scoring model as
the portfolio ai_risk_register.py (likelihood x impact x complexity).

Intake is a scored AI-CAIQ lite questionnaire. Catalog lookups stay in
catalog_mapper.py. This file is the system of record.

Usage:
    py -3.13 ai_risk_register.py
    py -3.13 ai_risk_register.py ingest sample_data/vendor_harbor.json
    py -3.13 ai_risk_register.py list
    py -3.13 ai_risk_register.py vendor harbor
    py -3.13 ai_risk_register.py summary
    py -3.13 ai_risk_register.py export
"""

import csv
import json
import os
import sqlite3
import sys
from datetime import datetime

from catalog_mapper import load_catalog

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "tools"))
from policy_engine import score_responses

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
DB_FILE = os.path.join(SCRIPT_DIR, "vendor_ai_risk_register.db")
CSV_EXPORT_FILE = os.path.join(SCRIPT_DIR, "vendor_ai_risk_register_export.csv")

DOMAIN_PHASE = {
    "MDS": "Training / model ops",
    "DSP": "Data lifecycle",
    "STA": "Supply chain",
    "LOG": "Operations / monitoring",
    "SEF": "Incident response",
}

DOMAIN_CATEGORY = {
    "MDS": "Security",
    "DSP": "Privacy",
    "STA": "Security",
    "LOG": "Security",
    "SEF": "Compliance",
}

INIT_SQL = """
CREATE TABLE IF NOT EXISTS ai_risks (
    risk_id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    description TEXT,
    vendor_id TEXT NOT NULL,
    vendor_name TEXT,
    ai_system_type TEXT NOT NULL,
    ai_phase TEXT NOT NULL,
    risk_category TEXT NOT NULL,
    likelihood INTEGER NOT NULL,
    impact INTEGER NOT NULL,
    complexity INTEGER,
    score INTEGER NOT NULL,
    owner TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'IDENTIFIED',
    detection_source TEXT,
    related_controls TEXT,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT DEFAULT CURRENT_TIMESTAMP
);
"""


def init_db():
    conn = sqlite3.connect(DB_FILE)
    with conn:
        conn.execute(INIT_SQL)
        conn.execute("CREATE INDEX IF NOT EXISTS idx_vendor ON ai_risks(vendor_id)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_status ON ai_risks(status)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_score ON ai_risks(score)")
    return conn


def get_connection():
    if not os.path.exists(DB_FILE):
        init_db()
    return sqlite3.connect(DB_FILE)


def calculate_score(likelihood, impact, complexity=3):
    base_score = likelihood * impact
    complexity_factor = 1.0 + ((complexity - 1) * 0.125)
    return round(base_score * complexity_factor)


def severity_label(score):
    if score >= 30:
        return "CRITICAL"
    if score >= 22:
        return "HIGH"
    if score >= 12:
        return "MEDIUM"
    return "LOW"


def gap_to_scores(finding):
    weight = int(finding.get("scoring_weight") or 2)
    complexity = min(5, max(1, weight + 1))
    answer = finding.get("answer")
    sev = finding.get("default_gap_severity", "medium")
    if answer in {"no", "missing"}:
        likelihood, impact = (4, 5) if sev == "high" else (3, 4)
    elif answer == "partial":
        likelihood, impact = 3, 3
    else:
        likelihood, impact = 2, 3
    return likelihood, impact, complexity


def create_ai_risk(**fields):
    score = calculate_score(fields["likelihood"], fields["impact"], fields.get("complexity", 3))
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    conn = get_connection()
    with conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO ai_risks (
                risk_id, title, description, vendor_id, vendor_name,
                ai_system_type, ai_phase, risk_category, likelihood, impact,
                complexity, score, owner, status, detection_source,
                related_controls, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                fields["risk_id"],
                fields["title"],
                fields.get("description", ""),
                fields["vendor_id"],
                fields.get("vendor_name"),
                fields["ai_system_type"],
                fields["ai_phase"],
                fields["risk_category"],
                fields["likelihood"],
                fields["impact"],
                fields.get("complexity", 3),
                score,
                fields.get("owner") or "unassigned",
                fields.get("status", "IDENTIFIED"),
                fields.get("detection_source"),
                fields.get("related_controls"),
                now,
                now,
            ),
        )
    return score


def row_to_dict(row):
    keys = [
        "risk_id", "title", "description", "vendor_id", "vendor_name",
        "ai_system_type", "ai_phase", "risk_category", "likelihood", "impact",
        "complexity", "score", "owner", "status", "detection_source",
        "related_controls", "created_at", "updated_at",
    ]
    return dict(zip(keys, row))


def list_risks(vendor_id=None, min_score=None, status=None):
    sql = "SELECT * FROM ai_risks WHERE 1=1"
    params = []
    if vendor_id:
        sql += " AND vendor_id = ?"
        params.append(vendor_id)
    if min_score is not None:
        sql += " AND score >= ?"
        params.append(min_score)
    if status:
        sql += " AND status = ?"
        params.append(status)
    sql += " ORDER BY score DESC"
    conn = get_connection()
    with conn:
        rows = conn.execute(sql, params).fetchall()
    return [row_to_dict(row) for row in rows]


def print_risk(risk):
    label = severity_label(risk["score"])
    print(
        f"  [{label:<8}] {risk['risk_id']:<24} {risk['vendor_id']:<12} "
        f"L{risk['likelihood']}xI{risk['impact']}xC{risk['complexity']}={risk['score']}  {risk['title']}"
    )


def ingest_assessment(path, owner="assessor"):
    with open(path, encoding="utf-8") as f:
        assessment = json.load(f)
    findings = score_responses(assessment)
    vendor_id = assessment.get("vendor_id") or "unknown"
    vendor_name = assessment.get("vendor_name") or vendor_id
    product = assessment.get("product") or "AI vendor product"
    added = 0
    for finding in findings:
        if not finding.get("gap"):
            continue
        likelihood, impact, complexity = gap_to_scores(finding)
        maps = finding.get("framework_mappings") or {}
        related = [finding["aicm_control_id"]]
        related.extend(maps.get("nist_ai_rmf") or [])
        related.extend(maps.get("iso_iec_42001") or [])
        create_ai_risk(
            risk_id=f"{vendor_id}-{finding['policy_id']}",
            title=finding["aicm_control_title"],
            description=(
                f"AI-CAIQ {finding['policy_id']}: {finding['question']} "
                f"Answer={finding['answer']}; evidence="
                f"{'yes' if finding.get('evidence_present') else 'no'}."
            ),
            vendor_id=vendor_id,
            vendor_name=vendor_name,
            ai_system_type=product,
            ai_phase=DOMAIN_PHASE.get(finding["aicm_domain"], finding["aicm_domain"]),
            risk_category=DOMAIN_CATEGORY.get(finding["aicm_domain"], "Security"),
            likelihood=likelihood,
            impact=impact,
            complexity=complexity,
            owner=assessment.get("assessor") or owner,
            detection_source="AI-CAIQ lite assessment",
            related_controls="; ".join(related),
        )
        added += 1
    return added, vendor_id


def print_summary():
    risks = list_risks()
    print(f"\n  Vendor AI risk register: {len(risks)} risks")
    if not risks:
        print("  Empty. Ingest a sample questionnaire first.\n")
        return
    by_sev = {}
    by_vendor = {}
    for risk in risks:
        label = severity_label(risk["score"])
        by_sev[label] = by_sev.get(label, 0) + 1
        by_vendor[risk["vendor_id"]] = by_vendor.get(risk["vendor_id"], 0) + 1
    print("  By severity:")
    for label in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        print(f"    {label}: {by_sev.get(label, 0)}")
    print("  By vendor:")
    for vendor, count in sorted(by_vendor.items()):
        print(f"    {vendor}: {count}")
    print()


def _csv_safe(value):
    # Neutralize spreadsheet formula injection (=, +, -, @, tab, CR) on export.
    if isinstance(value, str) and value[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + value
    return value


def export_csv(filepath=CSV_EXPORT_FILE):
    risks = list_risks()
    if not risks:
        print("  Nothing to export.")
        return
    fieldnames = list(risks[0].keys())
    with open(filepath, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows({k: _csv_safe(v) for k, v in row.items()} for row in risks)
    print(f"  Wrote {len(risks)} rows to {filepath}")


def interactive_menu():
    print("\n  Vendor AI Risk Register")
    print("  Scoring: likelihood x impact x complexity (same as portfolio AI register)")
    while True:
        print("\n  Commands: ingest | list | vendor | high | summary | export | mapper | exit")
        choice = input("  Choice: ").strip().lower()
        if choice in ("exit", "quit", "0"):
            print("  Goodbye!")
            break
        elif choice == "ingest":
            path = input("  Path to vendor JSON: ").strip()
            if path:
                n, vid = ingest_assessment(path)
                print(f"  Ingested {n} gaps for {vid}.")
        elif choice == "list":
            risks = list_risks()
            print(f"\n  All risks ({len(risks)}):")
            for risk in risks:
                print_risk(risk)
        elif choice == "vendor":
            vid = input("  vendor_id: ").strip()
            risks = list_risks(vendor_id=vid)
            print(f"\n  {vid} ({len(risks)}):")
            for risk in risks:
                print_risk(risk)
        elif choice == "high":
            risks = list_risks(min_score=22)
            print(f"\n  HIGH/CRITICAL ({len(risks)}):")
            for risk in risks:
                print_risk(risk)
        elif choice == "summary":
            print_summary()
        elif choice == "export":
            export_csv()
        elif choice == "mapper":
            cid = input("  AICM ID (e.g. MDS-01): ").strip()
            from catalog_mapper import lookup_control
            _, controls = load_catalog()
            lookup_control(controls, cid)
        else:
            print("  Unknown command.")


def main():
    init_db()
    args = sys.argv[1:]
    if not args:
        interactive_menu()
        return
    cmd = args[0]
    if cmd == "ingest" and len(args) > 1:
        n, vid = ingest_assessment(args[1])
        print(f"Ingested {n} gaps for {vid} into {DB_FILE}")
    elif cmd == "list":
        for risk in list_risks():
            print_risk(risk)
    elif cmd == "vendor" and len(args) > 1:
        for risk in list_risks(vendor_id=args[1]):
            print_risk(risk)
    elif cmd == "high":
        for risk in list_risks(min_score=22):
            print_risk(risk)
    elif cmd == "summary":
        print_summary()
    elif cmd == "export":
        export_csv(args[1] if len(args) > 1 else CSV_EXPORT_FILE)
    else:
        print(__doc__)


if __name__ == "__main__":
    main()
