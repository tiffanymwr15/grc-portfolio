# Threat Model: AI Vendor Risk Toolkit

**Date:** 2026-08-14
**Framework:** STRIDE
**Scope:** All toolkit components — `catalog_mapper.py`, `ai_risk_register.py`, `run_assessment.py`, `tools/` pipeline, `dashboard.py`, the SQLite register, and the YAML catalog
**Author:** AI-assisted threat model

---

## Executive Summary

The AI Vendor Risk Toolkit is a local, single-user CLI and Flask dashboard for AI vendor due diligence. It ingests vendor questionnaire responses as JSON files, scores gaps against a YAML catalog, stores findings in a SQLite register, and renders a dashboard on localhost. There are no network calls out, no authentication system, and no multi-tenant concerns; the trust story is about what comes *in* as data.

The realistic attack surface is narrow but real: vendor response files are untrusted input the moment a real vendor fills in a questionnaire, and their content flows into a SQLite database, generated markdown memos, and an HTML dashboard. The highest-priority findings are the path traversal and injection risks along that data flow, plus the Flask debug server, which must never be reachable beyond localhost.

Overall risk posture is low for portfolio use (fictional sample data, local execution) and moderate for real operational use (real vendor submissions containing sensitive assessment detail). The P1 mitigations are mostly already implemented in code; this report verifies and documents them, and lists what remains before the tool handles real vendor data.

## System Overview

### Architecture

Single-machine Python application. CLI tools read a YAML control catalog and vendor answer JSON files, run a gap-detection and scoring pipeline (`tools/`), and write results into a SQLite register. A Flask app reads the register and serves an HTML dashboard on `127.0.0.1:5002`. An optional memo builder writes markdown reports to a local `reports/` directory.

### Data Flow Diagram

```mermaid
flowchart LR
  subgraph untrusted["Untrusted input"]
    vendor["Vendor (real use)"]
    vjson["vendor_*.json response file"]
  end
  subgraph trusted["Local machine, single user"]
    cli["CLI tools + tools/ pipeline"]
    catalog["questionnaire.yaml catalog"]
    reg[("vendor_ai_risk_register.db")]
    memo["reports/*.md memo"]
    flask["dashboard.py Flask server"]
    browser["Analyst browser 127.0.0.1:5002"]
  end
  subgraph publish["Outward facing"]
    gh["GitHub repo (public)"]
  end
  vendor -->|"questionnaire answers"| vjson
  vjson -->|"ingest"| cli
  catalog -->|"controls, mappings"| cli
  cli -->|"scored risks"| reg
  cli -->|"markdown"| memo
  reg -->|"read-only queries"| flask
  flask -->|"HTML"| browser
  cli -->|"git push, code only"| gh
```

- The `Untrusted input` zone is the main boundary: vendor JSON is attacker-controlled in real use and reaches the pipeline, the register, the memo, and the dashboard.
- The edge from `cli` to `gh` must carry code and fictional samples only; the register and real vendor data must never cross it (enforced by `.gitignore`, verified by pre-publish scan).
- `flask` binds to localhost only; there is no auth, so the loopback binding is the entire access control.

### Trust Boundaries

1. **Vendor JSON file → pipeline.** Content is untrusted. Controls: JSON parsing only (no `eval`), parameterized SQL, Jinja autoescaping, filename sanitization.
2. **Local process → SQLite register.** Register contents are sensitive in real use (a vendor's failing answers). Controls: file permissions of the host OS only; no encryption or integrity protection.
3. **Flask server → browser.** Loopback-only, no authentication. Anyone with local access can read the dashboard.
4. **Working tree → public GitHub.** Controls: `.gitignore` for `*.db` and exports, manual secrets scan before push.

### User Roles

| Role | Access |
|---|---|
| Analyst (the user) | Full local access: run CLI, edit catalog, read register, view dashboard |
| Vendor (real use) | No system access; influences the system only through questionnaire answer content |
| Public (GitHub visitors) | Read-only view of code and fictional sample data; must never see real register contents |

## Assets

| Asset | Sensitivity | Location | Owner |
|---|---|---|---|
| Register contents (real vendor gaps, scores) | High in real use; fictional in portfolio use | `vendor_ai_risk_register.db` | Analyst |
| Vendor questionnaire answers | Medium-High (vendor's security posture) | `sample_data/*.json` (fictional), real files in real use | Analyst |
| Catalog and scoring logic | Low (intended public) | `context/`, `tools/` | Analyst |
| Analyst machine integrity | High | Host OS | Analyst |

## Entry Points

| Entry Point | Protocol | Authentication | Trust Level |
|---|---|---|---|
| Vendor JSON ingest (`ai_risk_register.py ingest`, `run_assessment.py`) | Local file | N/A (file system) | Untrusted content |
| Catalog YAML load | Local file | N/A | Trusted (analyst-authored), but see T-004 |
| Flask dashboard routes (`/`, `/static/*`) | HTTP on 127.0.0.1:5002 | None | Local only |
| `catalog_mapper.py` CLI input (lookup/search strings) | argv / stdin | N/A | Analyst-controlled |

## Threat Analysis

### Summary

| Risk Level | Count |
|---|---|
| Critical | 0 |
| High | 2 |
| Medium | 4 |
| Low | 4 |
| **Total** | **10** |

### Threats

#### T-001: Stored HTML/JS injection via vendor answer content
- **Category:** Tampering
- **Component:** `dashboard.py` / `templates/dashboard.html`
- **Description:** A vendor submits answer text containing HTML or JavaScript (e.g. in free-text evidence fields). If any template renders vendor-controlled strings without escaping, the script executes in the analyst's browser when the dashboard is viewed.
- **Attack vector:** Crafted `evidence` or answer strings in the vendor JSON, ingested into the register, then rendered by Jinja.
- **Likelihood:** Medium
- **Impact:** Medium
- **Risk:** Medium
- **Mitigation:** Rely on Jinja2 autoescaping (on by default for `.html` templates); never mark vendor fields `|safe`. Verify the reviewer's finding. Add a CSP meta tag as defense in depth.
- **Priority:** P1
- **Status:** Implemented (autoescape default), pending verification

#### T-002: Path traversal via `vendor_id` in report filenames
- **Category:** Tampering / Elevation of privilege
- **Component:** `tools/report_builder.py`
- **Description:** The memo writer derives its output filename from `vendor_id`. A crafted ID like `../../evil` could write a markdown file outside `reports/`, potentially overwriting files.
- **Attack vector:** Vendor-controlled or analyst-typo'd `vendor_id` in the response JSON passed to `run_assessment.py`.
- **Likelihood:** Medium
- **Impact:** High
- **Risk:** High
- **Mitigation:** `_safe_vendor_id()` strips path separators and non-alphanumerics; output path is resolved and checked to stay under `reports/`. Verify containment logic holds on Windows (`os.path.commonpath` semantics).
- **Priority:** P1
- **Status:** Implemented, pending verification

#### T-003: SQL injection through ingested fields
- **Category:** Tampering
- **Component:** `ai_risk_register.py`
- **Description:** Vendor-supplied strings (`vendor_name`, `title`, answer text) are inserted into SQLite. If any query interpolates values with f-strings instead of bound parameters, a crafted string alters query logic and could corrupt or exfiltrate register contents.
- **Attack vector:** Malicious string in the vendor JSON at ingest time.
- **Likelihood:** Low
- **Impact:** High
- **Risk:** Medium
- **Mitigation:** Use parameterized queries (`?` placeholders) everywhere; audit for f-string SQL.
- **Priority:** P1
- **Status:** Implemented, pending verification

#### T-004: Unsafe YAML deserialization of the catalog
- **Category:** Elevation of privilege
- **Component:** `tools/policy_engine.py`, `catalog_mapper.py`
- **Description:** `yaml.load` with an unsafe loader permits arbitrary object construction and code execution. The shipped catalog is analyst-authored, but the tool documents the catalog as swappable; a third-party or tampered catalog would then execute code at load time.
- **Attack vector:** Convincing the analyst to run the tool against a modified `questionnaire.yaml`.
- **Likelihood:** Low
- **Impact:** High
- **Risk:** Medium
- **Mitigation:** Use `yaml.safe_load` (or `CSafeLoader`) exclusively; reject catalogs that fail schema expectations.
- **Priority:** P1
- **Status:** Implemented, pending verification

#### T-005: Flask debug server reachable beyond localhost
- **Category:** Elevation of privilege
- **Component:** `dashboard.py`
- **Description:** Running with `debug=True` exposes the Werkzeug interactive debugger, which allows arbitrary code execution for anyone who can reach the port. Binding to `127.0.0.1` contains this, but rebinding to `0.0.0.0` for a demo would turn a convenience feature into remote code execution.
- **Attack vector:** Analyst rebinds the host to demo on a projector or LAN; an attacker on the network hits `/console` or triggers an exception.
- **Likelihood:** Medium
- **Impact:** High
- **Risk:** High
- **Mitigation:** Keep `host="127.0.0.1"` hardcoded (current state); add a startup warning if the host is ever changed while debug is on; document "never demo with debug on a network interface."
- **Priority:** P1
- **Status:** Partially implemented (localhost binding hardcoded; no warning on change)

#### T-006: Sensitive register committed to the public repo
- **Category:** Information disclosure
- **Component:** Git working tree / `.gitignore`
- **Description:** In real use the register and CSV exports contain vendor names and failing answers. Committing them to the public portfolio repo would disclose assessment data and undermine the portfolio's credibility.
- **Attack vector:** Accidental `git add -A`; not an external attacker.
- **Likelihood:** Medium
- **Impact:** Medium
- **Risk:** Medium
- **Mitigation:** `.gitignore` covers `*.db` and `*_export.csv` (verified in the 2026-08-14 ship: staged tree contained no db or reports). Re-run the secrets/paths scan before every publish.
- **Priority:** P1
- **Status:** Implemented

#### T-007: Markdown injection in reviewer memos
- **Category:** Tampering
- **Component:** `tools/report_builder.py`
- **Description:** Vendor-controlled strings flow into generated markdown. A vendor can embed links or images (`![x](http://attacker/pixel)`) that phone home or phish when a reviewer opens the memo in a rendered viewer.
- **Attack vector:** Crafted answer/evidence text in the vendor JSON.
- **Likelihood:** Medium
- **Impact:** Low
- **Risk:** Low
- **Mitigation:** Treat generated memos as untrusted content; a follow-up pass could escape `[`/`]`/`(` in vendor strings. Low priority given memos are internal.
- **Priority:** P3
- **Status:** Not started

#### T-008: Register tampering by anyone with local file access
- **Category:** Tampering / Repudiation
- **Component:** `vendor_ai_risk_register.db`
- **Description:** SQLite has no authentication or integrity checking. Anyone (or any process) with write access to the file can alter scores or delete findings without a trace, and the dashboard will faithfully render the altered state.
- **Attack vector:** Local malware, shared machine, or accidental modification.
- **Likelihood:** Low
- **Impact:** Medium
- **Risk:** Low
- **Mitigation:** Accept for portfolio use. For operational use: OS file permissions, periodic exports with hashes, or move to a database with access control.
- **Priority:** P3
- **Status:** Accepted (documented)

#### T-009: Denial of service via oversized or deeply nested inputs
- **Category:** Denial of service
- **Component:** Ingest pipeline (`tools/policy_engine.py`)
- **Description:** A multi-gigabyte or pathologically nested vendor JSON could exhaust memory or hang parsing. Impact is limited to the analyst's own session.
- **Attack vector:** Malformed vendor file.
- **Likelihood:** Low
- **Impact:** Low
- **Risk:** Low
- **Mitigation:** Accept; add a file-size sanity check at ingest if real vendors ever submit directly.
- **Priority:** P3
- **Status:** Not started

#### T-010: Dependency vulnerabilities (PyYAML, Flask)
- **Category:** Elevation of privilege (via supply chain)
- **Component:** `requirements.txt`
- **Description:** The tool pins `PyYAML<7` and `Flask>=3.0,<4`. Known CVEs in either would affect the local install; there is no automated scanning.
- **Attack vector:** Exploiting a disclosed vulnerability in a pinned dependency via crafted input files.
- **Likelihood:** Low
- **Impact:** Medium
- **Risk:** Low
- **Mitigation:** Enable GitHub Dependabot on the repo (free, one click); review pins quarterly.
- **Priority:** P2
- **Status:** Not started

## Risk Matrix

|  | Low Impact | Medium Impact | High Impact |
|---|---|---|---|
| **High Likelihood** | — | — | — |
| **Medium Likelihood** | T-007 | T-001, T-006 | T-002, T-005 |
| **Low Likelihood** | T-009 | T-008, T-010 | T-003, T-004 |

## Mitigation Roadmap

### P1 — Immediate (0-30 days)
- [x] T-001: Jinja autoescaping, no `|safe` on vendor fields (verify in security review)
- [x] T-002: `_safe_vendor_id` + output-dir containment (verify in security review)
- [x] T-003: Parameterized SQL throughout (verify in security review)
- [x] T-004: `yaml.safe_load` only (verify in security review)
- [x] T-005: Hardcoded `127.0.0.1` binding (done); add debug-mode warning
- [x] T-006: `.gitignore` for register/exports + pre-publish scan (done 2026-08-14)

### P2 — Short-term (30-90 days)
- [ ] T-010: Enable Dependabot on the repo
- [ ] T-005: Startup guard that refuses `debug=True` with a non-loopback host

### P3 — Long-term (90+ days)
- [ ] T-007: Escape markdown metacharacters in vendor strings in memos
- [ ] T-008: Document accepted risk; revisit if real vendor data is ingested
- [ ] T-009: Ingest file-size sanity check

## Assumptions and Limitations

- Single-user, single-machine deployment is assumed; no multi-user access model exists or is planned.
- Sample vendor data is fictional; impact ratings for T-006 assume what *real* data would mean, since the tool is designed to be reused.
- The CSA catalog content is treated as trusted input authored by the analyst; T-004 covers the case where that changes.
- Network egress was out of scope: the tool makes no outbound calls, and no LLM components exist in the data path, so OWASP LLM/ATLAS frameworks were not applied. If an LLM summarization step is ever added to `run_assessment.py`, re-run this model with OWASP GenAI LLM Top 10.
