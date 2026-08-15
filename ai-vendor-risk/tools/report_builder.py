"""Due-diligence report for a scored vendor AI-CAIQ-lite assessment."""

import json
import os
import re
from collections import defaultdict
from datetime import datetime, timezone


def _utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _utcnow_stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")


def _domain_rollup(findings: list) -> dict:
    buckets = defaultdict(lambda: {"gap_weight": 0, "max_weight": 0, "gaps": 0, "questions": 0})
    for finding in findings:
        domain = finding["aicm_domain"]
        buckets[domain]["questions"] += 1
        buckets[domain]["max_weight"] += finding["scoring_weight"]
        if finding.get("gap"):
            buckets[domain]["gaps"] += 1
            buckets[domain]["gap_weight"] += finding["scoring_weight"]
        buckets[domain]["title"] = finding["aicm_domain_title"]
    rollup = {}
    for domain, data in buckets.items():
        coverage = 1 - (data["gap_weight"] / data["max_weight"]) if data["max_weight"] else 1
        rollup[domain] = {
            "title": data["title"],
            "questions": data["questions"],
            "gaps": data["gaps"],
            "coverage": round(coverage, 3),
        }
    return rollup


def overall_rating(findings: list) -> str:
    if any(f.get("gap") and f.get("severity") == "critical" for f in findings):
        return "unacceptable"
    high_gaps = [f for f in findings if f.get("gap") and f.get("severity") in {"high", "critical"}]
    if len(high_gaps) >= 5:
        return "high_risk"
    if high_gaps:
        return "conditional"
    if any(f.get("gap") for f in findings):
        return "watch"
    return "acceptable"


def generate_report(assessment: dict, findings: list) -> dict:
    gaps = [f for f in findings if f.get("gap")]
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for finding in gaps:
        severity_counts[finding.get("severity", "info")] += 1

    rating = overall_rating(findings)
    follow_ups = []
    for finding in sorted(gaps, key=lambda x: x.get("score", 0), reverse=True):
        follow_ups.append(
            {
                "question_id": finding["policy_id"],
                "control": finding["aicm_control_id"],
                "ask": (
                    f"Provide evidence for {finding['aicm_control_title']} "
                    f"({finding['aicm_control_id']}). Current answer: {finding['answer']}."
                ),
            }
        )

    return {
        "report_type": "vendor_due_diligence",
        "generated_at": _utcnow_iso(),
        "catalog": {
            "name": "CSA AICM / AI-CAIQ lite subset",
            "aicm_version": "1.1.1",
            "ai_caiq_version": "1.1.0",
        },
        "vendor": {
            "id": assessment.get("vendor_id"),
            "name": assessment.get("vendor_name"),
            "product": assessment.get("product"),
            "assessor": assessment.get("assessor"),
        },
        "rating": rating,
        "summary": {
            "questions_scored": len(findings),
            "gaps": len(gaps),
            "severity_breakdown": severity_counts,
            "domain_coverage": _domain_rollup(findings),
        },
        "findings": findings,
        "follow_up_items": follow_ups[:15],
        "limitations": [
            "This report scores a 35-question subset of CSA AICM v1.1.1 / AI-CAIQ v1.1.0, not the full 247-control matrix.",
            "Numeric scores are local implementation logic. They are not CSA STAR for AI ratings.",
            "NYDFS and MITRE ATLAS rows are analyst overlays, not CSA-published mappings.",
        ],
    }


def render_markdown(report: dict) -> str:
    vendor = report["vendor"]["name"]
    lines = [
        f"# AI vendor due-diligence assessment: {vendor}",
        "",
        f"**Date:** {report['generated_at'][:10]}",
        f"**Vendor:** {vendor} ({report['vendor'].get('product') or 'n/a'})",
        f"**Assessor:** {report['vendor'].get('assessor') or 'n/a'}",
        f"**Overall rating:** {report['rating']}",
        "",
        "## Framework",
        "",
        "This assessment operationalizes a scoped subset of the Cloud Security Alliance "
        "AI Controls Matrix (AICM) v1.1.1 and the Consensus Assessment Initiative "
        "Questionnaire for AI (AI-CAIQ) v1.1.0. It is not a new control taxonomy and "
        "it is not a CSA STAR for AI certification.",
        "",
        "ISO/IEC 42001 and NIST AI RMF / AI 600-1 citations come from CSA's published "
        "machine-readable mappings. NYDFS citations are an analyst overlay to the "
        "NYDFS Industry Letter of 10 December 2024. MITRE ATLAS technique IDs appear "
        "only on high/critical gaps as threat context.",
        "",
        "## Summary",
        "",
        f"- Questions scored: {report['summary']['questions_scored']}",
        f"- Gaps: {report['summary']['gaps']}",
        f"- Severity: {report['summary']['severity_breakdown']}",
        "",
        "| Domain | Coverage | Gaps | Questions |",
        "|---|---|---|---|",
    ]
    for domain, data in sorted(report["summary"]["domain_coverage"].items()):
        lines.append(
            f"| {domain} {data['title']} | {data['coverage']:.0%} | {data['gaps']} | {data['questions']} |"
        )

    lines += ["", "## Findings with rationale", ""]
    for finding in report["findings"]:
        if not finding.get("gap"):
            continue
        lines += [
            f"### {finding['policy_id']} — {finding['aicm_control_title']}",
            "",
            f"- **AICM:** {finding['aicm_control_id']} ({finding['aicm_domain']})",
            f"- **AI-CAIQ question:** {finding['question']}",
            f"- **Vendor answer:** {finding['answer']}",
            f"- **Evidence attached:** {'yes' if finding.get('evidence_present') else 'no'}",
            f"- **Score / severity:** {finding.get('score')} / {finding.get('severity')}",
            "",
            "**Rationale:** "
            + _rationale(finding),
            "",
        ]
        compliance = finding.get("compliance") or {}
        if compliance:
            lines.append("| Framework | References | Source |")
            lines.append("|---|---|---|")
            for details in compliance.values():
                refs = "; ".join(details["references"])
                lines.append(
                    f"| {details['framework_name']} | {refs} | {details['source']} |"
                )
            lines.append("")

    lines += ["## Follow-up items", ""]
    for item in report["follow_up_items"]:
        lines.append(f"- `{item['question_id']}` ({item['control']}): {item['ask']}")

    lines += ["", "## Limitations", ""]
    for note in report["limitations"]:
        lines.append(f"- {note}")
    lines.append("")
    return "\n".join(lines)


def _rationale(finding: dict) -> str:
    if finding["answer"] in {"no", "missing"}:
        return (
            "The vendor did not attest that this AICM control is in place. "
            "Treat as a control gap until a yes/partial answer is backed by evidence."
        )
    if finding["answer"] == "partial" and not finding.get("evidence_present"):
        return (
            "The vendor claimed partial implementation but did not attach evidence, "
            "so the residual gap stays open for procurement review."
        )
    if finding["answer"] == "partial":
        return (
            "Partial implementation is scored as an open gap. Confirm compensating "
            "controls before relying on this vendor in production."
        )
    return (
        "The vendor answered yes without evidence. For due diligence this is treated "
        "as unverified and remains a gap until artifacts are provided."
    )


def _safe_vendor_id(vendor_id: str | None) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", vendor_id or "vendor")
    return cleaned.strip("._-") or "vendor"


def save_report(report: dict, output_dir: str = "reports") -> tuple[str, str]:
    os.makedirs(output_dir, exist_ok=True)
    stamp = _utcnow_stamp()
    vendor = _safe_vendor_id(report["vendor"]["id"])
    json_path = os.path.join(output_dir, f"{vendor}_{stamp}.json")
    md_path = os.path.join(output_dir, f"{vendor}_{stamp}.md")
    output_root = os.path.abspath(output_dir)
    for path in (json_path, md_path):
        if not os.path.abspath(path).startswith(output_root + os.sep):
            raise ValueError("Refusing to write report outside output_dir")
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
    with open(md_path, "w", encoding="utf-8") as f:
        f.write(render_markdown(report))
    return json_path, md_path


if __name__ == "__main__":
    demo_assessment = {"vendor_id": "demo", "vendor_name": "Demo Co", "product": "Chat"}
    demo_findings = [
        {
            "policy_id": "SEF-03.1",
            "aicm_control_id": "SEF-03",
            "aicm_domain": "SEF",
            "aicm_domain_title": "Security Incident Management",
            "aicm_control_title": "Incident Response Plans",
            "question": "Are incident response plans documented?",
            "answer": "no",
            "evidence_present": False,
            "gap": True,
            "scoring_weight": 3,
            "score": 88,
            "severity": "high",
            "compliance": {},
        }
    ]
    report = generate_report(demo_assessment, demo_findings)
    print(render_markdown(report)[:600])
