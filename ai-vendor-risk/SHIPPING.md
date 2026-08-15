# Shipping: AI Vendor Risk Toolkit

| Step | Status | Date | Notes |
|---|---|---|---|
| 1. Security review | done | 2026-08-14 | Agent review: no CRITICAL/HIGH. Fixed MEDIUM (Flask debug=True → False) and LOW (CSV formula injection in export). Accepted LOW: assessor name in fictional sample data is intentional attribution. INFO: dependency pins reviewed, Dependabot noted in threat model P2. |
| 2. Threat model | done | 2026-08-14 | `threat-model-report.md`, STRIDE, 10 threats. |
| 3. README and repo polish | done | 2026-08-14 | Mermaid pipeline diagram, "What it is" explainer, dashboard section. Parent repo README links here under "Related Project: AI Vendor Due Diligence". |
| 4. GitHub | done | 2026-08-14 | Pushed to `tiffanymwr15/grc-portfolio` (public), user approved. |
| 5. Website portfolio card | done | 2026-08-14 | Card added to `portfolio/dist/index.html` after AI Threat Model Generator section. Deploy pending via `/deploy-site` (its own approval gate). |
| 6. Announce drafts | done | 2026-08-14 | `Substack\substack-2026-08-14-ai-vendor-risk.md` with LinkedIn + Bluesky copy. Not published. |
