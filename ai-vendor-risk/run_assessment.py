"""
Run an AICM / AI-CAIQ-lite vendor assessment.

Usage:
    py -3.13 run_assessment.py sample_data/vendor_northstar.json
"""

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "tools"))

from compliance_mapper import enrich_findings
from policy_engine import score_responses
from report_builder import generate_report, save_report
from risk_scorer import score_findings


def load_assessment(path: str) -> dict:
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def run(path: str, output_dir: str = "reports") -> dict:
    assessment = load_assessment(path)
    findings = score_responses(assessment)
    scored = score_findings(findings)
    enriched = enrich_findings(scored)
    report = generate_report(assessment, enriched)
    json_path, md_path = save_report(report, output_dir)

    print("=" * 70)
    print(f"AI VENDOR RISK  {assessment.get('vendor_name')} ({assessment.get('vendor_id')})")
    print("=" * 70)
    print(f"Rating: {report['rating']}")
    print(f"Scored: {report['summary']['questions_scored']}  Gaps: {report['summary']['gaps']}")
    print(f"Severity: {report['summary']['severity_breakdown']}")
    print()
    print("Domain coverage:")
    for domain, data in sorted(report["summary"]["domain_coverage"].items()):
        print(f"  {domain:4} {data['coverage']:.0%}  gaps={data['gaps']}/{data['questions']}")
    print()
    print("Open gaps:")
    for finding in enriched:
        if not finding.get("gap"):
            continue
        print(
            f"  [{finding['severity'].upper():8}] {finding['policy_id']:10} "
            f"{finding['aicm_control_id']} {finding['answer']}"
        )
    print()
    print(f"Saved: {md_path}")
    print(f"Saved: {json_path}")
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description="Score a vendor AI-CAIQ-lite questionnaire.")
    parser.add_argument("assessment", help="Path to vendor response JSON")
    parser.add_argument("--output-dir", default="reports")
    args = parser.parse_args()
    run(args.assessment, args.output_dir)


if __name__ == "__main__":
    main()
