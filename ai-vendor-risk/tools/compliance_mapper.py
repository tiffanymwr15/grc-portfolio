"""Attach CSA AICM→NIST AI RMF / ISO 42001 maps plus analyst NYDFS/ATLAS overlays."""


def enrich_findings(findings: list) -> list:
    enriched = []
    for finding in findings:
        maps = finding.get("framework_mappings") or {}
        compliance = {}
        if maps.get("nist_ai_rmf"):
            compliance["nist_ai_rmf"] = {
                "framework_name": "NIST AI RMF / AI 600-1",
                "references": maps["nist_ai_rmf"],
                "source": "CSA AICM machine-readable mapping",
            }
        if maps.get("iso_iec_42001"):
            compliance["iso_iec_42001"] = {
                "framework_name": "ISO/IEC 42001:2023",
                "references": maps["iso_iec_42001"],
                "source": "CSA AICM machine-readable mapping",
            }
        if maps.get("nydfs_ai"):
            compliance["nydfs_ai"] = {
                "framework_name": "NYDFS AI cybersecurity guidance",
                "references": maps["nydfs_ai"],
                "source": "Analyst overlay (not published by CSA)",
            }
        atlas = finding.get("atlas_context")
        if atlas and finding.get("gap") and finding.get("severity") in {
            "high",
            "critical",
        }:
            compliance["mitre_atlas"] = {
                "framework_name": "MITRE ATLAS (context only)",
                "references": [atlas],
                "source": "Analyst overlay using ATLAS 2026.07; not a CSA mapping",
            }
        enriched.append({**finding, "compliance": compliance})
    return enriched


if __name__ == "__main__":
    demo = [
        {
            "policy_id": "MDS-01.1",
            "gap": True,
            "severity": "high",
            "atlas_context": "AML.T0020 Training Data Poisoning",
            "framework_mappings": {
                "nist_ai_rmf": ["MAP 1.1"],
                "iso_iec_42001": ["42001: A.6.2.6"],
                "nydfs_ai": ["DFS Industry Letter 2024-12-10"],
            },
        }
    ]
    print(enrich_findings(demo)[0]["compliance"].keys())
