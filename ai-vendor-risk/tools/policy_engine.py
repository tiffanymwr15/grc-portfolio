"""Score vendor AI-CAIQ-lite answers against required AICM controls.

Input is questionnaire responses, not live LLM prompts.
Control language lives in context/questionnaire.yaml (CSA AICM / AI-CAIQ).
"""

import os

import yaml

VALID_ANSWERS = {"yes", "partial", "no", "not_applicable"}


def load_questionnaire():
    config_path = os.path.join(
        os.path.dirname(__file__), "..", "context", "questionnaire.yaml"
    )
    with open(config_path, encoding="utf-8") as f:
        return yaml.safe_load(f)


def _index_questions(catalog: dict) -> dict:
    return {q["id"]: q for q in catalog["questions"]}


def score_responses(assessment: dict) -> list:
    catalog = load_questionnaire()
    questions = _index_questions(catalog)
    raw_responses = assessment.get("responses", [])
    responses = {}
    for resp in raw_responses:
        qid = resp.get("question_id")
        if qid in responses:
            raise ValueError(f"Duplicate question_id in responses: {qid}")
        responses[qid] = resp
    findings = []

    for qid, question in questions.items():
        resp = responses.get(qid)
        if resp is None:
            findings.append(_finding(question, assessment, "no", None, missing=True))
            continue

        answer = str(resp.get("answer", "")).strip().lower()
        if answer not in VALID_ANSWERS:
            raise ValueError(
                f"Invalid answer '{resp.get('answer')}' for {qid}; "
                f"expected one of {sorted(VALID_ANSWERS)}"
            )
        if answer == "not_applicable":
            continue
        findings.append(
            _finding(question, assessment, answer, resp.get("evidence"), missing=False)
        )

    return findings


def _finding(question: dict, assessment: dict, answer: str, evidence, missing: bool) -> dict:
    evidence_text = (evidence or "").strip() if isinstance(evidence, str) else evidence
    has_evidence = bool(evidence_text)
    if answer == "no" or missing:
        gap = True
        policy_relevance = "direct_violation"
    elif answer == "partial":
        gap = True
        policy_relevance = "potential_violation"
    else:
        gap = not has_evidence
        policy_relevance = "best_practice" if has_evidence else "potential_violation"

    return {
        "policy_id": question["id"],
        "aicm_control_id": question["aicm_control_id"],
        "aicm_domain": question["aicm_domain"],
        "aicm_domain_title": question["aicm_domain_title"],
        "aicm_control_title": question["aicm_control_title"],
        "question": question["question"],
        "answer": "missing" if missing else answer,
        "evidence_present": has_evidence,
        "gap": gap,
        "scoring_weight": question["scoring_weight"],
        "default_gap_severity": question["default_gap_severity"],
        "policy_relevance": policy_relevance,
        "vendor_id": assessment.get("vendor_id"),
        "vendor_name": assessment.get("vendor_name"),
        "framework_mappings": question.get("framework_mappings", {}),
        "atlas_context": question.get("atlas_context"),
        "sources": question.get("sources", {}),
    }


if __name__ == "__main__":
    demo = {
        "vendor_id": "demo",
        "vendor_name": "Demo",
        "responses": [
            {"question_id": "MDS-01.1", "answer": "no", "evidence": ""},
            {"question_id": "SEF-03.1", "answer": "yes", "evidence": ""},
        ],
    }
    for finding in score_responses(demo):
        if finding["policy_id"] in {"MDS-01.1", "SEF-03.1"}:
            print(
                f"[{finding['answer']}] {finding['policy_id']} "
                f"gap={finding['gap']} evidence={finding['evidence_present']}"
            )
