"""Weighted severity scoring for questionnaire gaps (trust-agent pattern)."""

import os

import yaml


def load_thresholds():
    config_path = os.path.join(
        os.path.dirname(__file__), "..", "context", "risk_thresholds.yaml"
    )
    with open(config_path, encoding="utf-8") as f:
        return yaml.safe_load(f)


def score_finding(finding: dict) -> dict:
    config = load_thresholds()
    factors = config["scoring_factors"]

    if not finding.get("gap"):
        return {
            "score": 0.0,
            "severity": "info",
            "factors": {"skipped": "no_gap"},
        }

    answer_key = finding.get("answer")
    if answer_key == "missing":
        answer_key = "no"

    gap_score = factors["gap_severity"]["values"].get(
        finding.get("default_gap_severity", "medium"), 55
    )
    answer_score = factors["answer"]["values"].get(answer_key, 100)
    if finding.get("evidence_present"):
        evidence_score = factors["evidence"]["values"]["present"]
    elif answer_key in {"yes", "partial"}:
        evidence_score = factors["evidence"]["values"]["missing_on_yes_or_partial"]
    else:
        evidence_score = factors["evidence"]["values"]["not_required"]

    total = (
        gap_score * factors["gap_severity"]["weight"]
        + answer_score * factors["answer"]["weight"]
        + evidence_score * factors["evidence"]["weight"]
    )

    severity = "info"
    for level in ["critical", "high", "medium", "low", "info"]:
        if total >= config["risk_levels"][level]["min_score"]:
            severity = level
            break

    return {
        "score": round(total, 2),
        "severity": severity,
        "factors": {
            "gap_severity": finding.get("default_gap_severity"),
            "answer": answer_key,
            "evidence_present": finding.get("evidence_present"),
        },
    }


def score_findings(findings: list) -> list:
    scored = []
    for finding in findings:
        result = score_finding(finding)
        scored.append({**finding, **result})
    return scored


if __name__ == "__main__":
    sample = {
        "gap": True,
        "default_gap_severity": "high",
        "answer": "no",
        "evidence_present": False,
    }
    print(score_finding(sample))
