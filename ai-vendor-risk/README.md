# AI Vendor Risk Toolkit

A small GRC suite for **AI vendor due diligence**. It is a scoped implementation of the Cloud Security Alliance [AI Controls Matrix (AICM)](https://cloudsecurityalliance.org/artifacts/ai-controls-matrix-v1-1) v1.1.1 and [AI-CAIQ](https://cloudsecurityalliance.org/artifacts/ai-controls-matrix-v1-1) v1.1.0, not a new control taxonomy and not CSA STAR for AI. *Still a work in progress*

## What it is

Third-party AI tools show up in an organization faster than procurement questionnaires can keep up. A security or GRC analyst needs a repeatable way to ask vendors the same questions, score the answers, and say something defensible about the result.

This toolkit does that in four steps:

1. **Ask.** A 35-question YAML catalog, built from the CSA AI-CAIQ machine-readable bundle, covering five domains: model security, data security and privacy, supply chain, logging and monitoring, and incident response.
2. **Score.** A pipeline detects gaps in a vendor's answers (a `no`, a missing answer, or a `yes` with no evidence) and weights them by control severity.
3. **Map.** Every gap carries its ISO/IEC 42001 and NIST AI RMF references from CSA, plus NYDFS and MITRE ATLAS overlays added as analyst judgment.
4. **Decide.** Gaps land in a SQLite risk register, the system of record, and a Flask dashboard renders each vendor's risk posture for review.

Sample vendors are fictional. The pipeline is the point.

```mermaid
flowchart LR
    Q[context/questionnaire.yaml<br/>35-question AICM lite catalog] --> PE[tools/policy_engine.py<br/>gap detection]
    V[sample_data/vendor_*.json<br/>vendor answers] --> PE
    PE --> RS[tools/risk_scorer.py<br/>severity weighting]
    RS --> CM[tools/compliance_mapper.py<br/>ISO 42001 / NIST AI RMF mappings<br/>NYDFS / ATLAS overlays]
    CM --> REG[ai_risk_register.py<br/>SQLite register, system of record]
    CM --> MEMO[run_assessment.py<br/>markdown reviewer memo]
    REG --> DASH[dashboard.py<br/>Flask risk dashboard]
    Q --> MAP[catalog_mapper.py<br/>control crosswalk lookups]
```

The three tools you actually operate day to day:

| Tool | Same idea as | What it does |
|---|---|---|
| `catalog_mapper.py` | portfolio `control_mapper.py` | Look up AICM controls and map them to ISO/IEC 42001, NIST AI RMF / AI 600-1, with NYDFS and MITRE ATLAS overlays |
| `ai_risk_register.py` | portfolio `ai_risk_register.py` | SQLite register of vendor AI risks. Likelihood × impact × complexity. Ingests questionnaire gaps as register rows |
| `dashboard.py` | portfolio `grc_dashboard.py` | Flask dashboard over the register: per-vendor rating cards, domain gap matrix, top risks |

Questionnaire YAML in `context/` is the catalog. Markdown from `run_assessment.py` is an optional reviewer memo. The **system of record is the register**.

## Framework mapping

| Layer | Source |
|---|---|
| Control IDs and AI-CAIQ question text | CSA AICM v1.1.1 / AI-CAIQ v1.1.0 lite subset (35 questions: MDS, DSP, STA, LOG, SEF) |
| ISO/IEC 42001 and NIST AI RMF / AI 600-1 | CSA machine-readable mappings |
| NYDFS Industry Letter 2024-12-10 | Analyst overlay |
| MITRE ATLAS 2026.07 | Analyst overlay on high-risk model/data gaps |

See [NOTICE.md](NOTICE.md).

## Install

Python 3.10+ (`py -3.13` in this environment).

```bash
cd ai-vendor-risk
py -3.13 -m pip install -r requirements.txt
```

## Catalog mapper

```bash
py -3.13 catalog_mapper.py              # menu
py -3.13 catalog_mapper.py MDS-01       # lookup
py -3.13 catalog_mapper.py list
py -3.13 catalog_mapper.py search poison
py -3.13 catalog_mapper.py stats
```

## Risk register

```bash
py -3.13 ai_risk_register.py ingest sample_data/vendor_harbor.json
py -3.13 ai_risk_register.py ingest sample_data/vendor_northstar.json
py -3.13 ai_risk_register.py ingest sample_data/vendor_redline.json
py -3.13 ai_risk_register.py summary
py -3.13 ai_risk_register.py vendor harbor
py -3.13 ai_risk_register.py high
py -3.13 ai_risk_register.py export
```

Scoring matches the portfolio AI register: base `likelihood × impact`, then a complexity factor from 1.0 to 1.5.

Ingest maps `no` / missing answers and unverified `yes`/`partial` (no evidence) to `IDENTIFIED` risks. `not_applicable` is skipped.

Sample vendors are fictional.

## Dashboard

```bash
py -3.13 dashboard.py
# open http://127.0.0.1:5002
```

Reads the register and renders verdict-first vendor cards (rating pill, severity mix), a domain × vendor gap matrix, and the top-scoring open risks. No file paths or environment details appear in the UI, so screenshots are safe to share.

## Optional reviewer memo

```bash
py -3.13 run_assessment.py sample_data/vendor_harbor.json
```

Writes markdown under `reports/`. An example is `examples/sample-harbor-report.md`. Use this when someone wants a narrative packet. Do not treat it as the live register.

## Layout

```
ai-vendor-risk/
  catalog_mapper.py          # crosswalk lookups
  ai_risk_register.py        # SQLite register + ingest
  dashboard.py               # Flask dashboard over the register
  run_assessment.py          # optional markdown memo
  context/questionnaire.yaml # CSA lite catalog
  sample_data/               # fictional vendor answers
  tools/                     # gap detection used by ingest
```

## Honest limits

- 35 questions, not the full 247-control AICM
- No live vendor APIs
- Scores are local implementation logic, not STAR for AI
- NYDFS and ATLAS rows are overlays, not CSA maps

## License

MIT for the code. AICM/AI-CAIQ wording remains CSA's. See [LICENSE](LICENSE) and [NOTICE.md](NOTICE.md).
