# AI vendor due-diligence assessment: Harbor Copilot Inc

**Date:** 2026-08-14
**Vendor:** Harbor Copilot Inc (Harbor workplace assistant (fictional))
**Assessor:** Tiffany Walker-Roper
**Overall rating:** high_risk

## Framework

This assessment operationalizes a scoped subset of the Cloud Security Alliance AI Controls Matrix (AICM) v1.1.1 and the Consensus Assessment Initiative Questionnaire for AI (AI-CAIQ) v1.1.0. It is not a new control taxonomy and it is not a CSA STAR for AI certification.

ISO/IEC 42001 and NIST AI RMF / AI 600-1 citations come from CSA's published machine-readable mappings. NYDFS citations are an analyst overlay to the NYDFS Industry Letter of 10 December 2024. MITRE ATLAS technique IDs appear only on high/critical gaps as threat context.

## Summary

- Questions scored: 35
- Gaps: 32
- Severity: {'critical': 0, 'high': 5, 'medium': 27, 'low': 0, 'info': 0}

| Domain | Coverage | Gaps | Questions |
|---|---|---|---|
| DSP Data Security and Privacy Lifecycle Management | 18% | 7 | 9 |
| LOG Logging and Monitoring | 0% | 6 | 6 |
| MDS Model Security | 0% | 9 | 9 |
| SEF Security Incident Management, E-Discovery, & Cloud Forensics | 0% | 5 | 5 |
| STA Supply Chain Management, Transparency, and Accountability | 20% | 5 | 6 |

## Findings with rationale

### MDS-01.1 — Training Pipeline Security

- **AICM:** MDS-01 (MDS)
- **AI-CAIQ question:** Are processes, procedures, and technical measures defined, implemented, and evaluated to ensure the security of the Training Pipeline?
- **Vendor answer:** no
- **Evidence attached:** no
- **Score / severity:** 75.5 / high

**Rationale:** The vendor did not attest that this AICM control is in place. Treat as a control gap until a yes/partial answer is backed by evidence.

| Framework | References | Source |
|---|---|---|
| NIST AI RMF / AI 600-1 | GOVERN 1.2; GOVERN 1.4; GOVERN 1.5; MEASURE 2.7 | CSA AICM machine-readable mapping |
| NYDFS AI cybersecurity guidance | Third-party / AI system due diligence; cybersecurity risks from AI (DFS Industry Letter 2024-12-10) | Analyst overlay (not published by CSA) |
| MITRE ATLAS (context only) | AML.TA0006 Persistence / AML.T0020 Training Data Poisoning | Analyst overlay using ATLAS 2026.07; not a CSA mapping |

### MDS-02.1 — Model Artifact Scanning

- **AICM:** MDS-02 (MDS)
- **AI-CAIQ question:** Are processes, procedures, and technical measures defined, implemented, and evaluated for the periodic scanning of model artifacts for vulnerabilities and attacks at each step of the service lifecycle and at each handover point?
- **Vendor answer:** partial
- **Evidence attached:** yes
- **Score / severity:** 63.5 / medium

**Rationale:** Partial implementation is scored as an open gap. Confirm compensating controls before relying on this vendor in production.

| Framework | References | Source |
|---|---|---|
| NIST AI RMF / AI 600-1 | MP-2.3-005; MEASURE 2.7; MANAGE 2.2; GOVERN 6.1 | CSA AICM machine-readable mapping |
| NYDFS AI cybersecurity guidance | Third-party / AI system due diligence; cybersecurity risks from AI (DFS Industry Letter 2024-12-10) | Analyst overlay (not published by CSA) |

### MDS-06.1 — Adversarial Attack Analysis

- **AICM:** MDS-06 (MDS)
- **AI-CAIQ question:** Are processes and technical measures defined, implemented, and evaluated to regularly assess adversarial threats specific to each AI model?
- **Vendor answer:** partial
- **Evidence attached:** yes
- **Score / severity:** 63.5 / medium

**Rationale:** Partial implementation is scored as an open gap. Confirm compensating controls before relying on this vendor in production.

| Framework | References | Source |
|---|---|---|
| NIST AI RMF / AI 600-1 | GV-3.2-005; MP-5.1-005; MP-5.1-006; MS-1.1-008 | CSA AICM machine-readable mapping |
| NYDFS AI cybersecurity guidance | Third-party / AI system due diligence; cybersecurity risks from AI (DFS Industry Letter 2024-12-10) | Analyst overlay (not published by CSA) |

### MDS-07.1 — Robustness against Adversarial Attack / Model Hardening

- **AICM:** MDS-07 (MDS)
- **AI-CAIQ question:** Are processes, procedures, and technical measures defined, implemented, and evaluated for Model Hardening to mitigate relevant adversarial attacks as identified in the Threat Analysis and Adversarial Threat Analysis?
- **Vendor answer:** partial
- **Evidence attached:** yes
- **Score / severity:** 63.5 / medium

**Rationale:** Partial implementation is scored as an open gap. Confirm compensating controls before relying on this vendor in production.

| Framework | References | Source |
|---|---|---|
| NIST AI RMF / AI 600-1 | MEASURE 2.7; MANAGE 2.2; MEASURE 2.6; GOVERN 4.1 | CSA AICM machine-readable mapping |
| NYDFS AI cybersecurity guidance | Third-party / AI system due diligence; cybersecurity risks from AI (DFS Industry Letter 2024-12-10) | Analyst overlay (not published by CSA) |

### MDS-08.1 — Model Integrity Checks

- **AICM:** MDS-08 (MDS)
- **AI-CAIQ question:** Are checksums regularly calculated and compared using cryptographic hashes of model checkpoints to detect unauthorized modifications?
- **Vendor answer:** partial
- **Evidence attached:** yes
- **Score / severity:** 63.5 / medium

**Rationale:** Partial implementation is scored as an open gap. Confirm compensating controls before relying on this vendor in production.

| Framework | References | Source |
|---|---|---|
| NIST AI RMF / AI 600-1 | GV-4.3-001; MS-2.7-005 | CSA AICM machine-readable mapping |
| NYDFS AI cybersecurity guidance | Third-party / AI system due diligence; cybersecurity risks from AI (DFS Industry Letter 2024-12-10) | Analyst overlay (not published by CSA) |

### MDS-09.1 — Model Signing/Ownership Verification

- **AICM:** MDS-09 (MDS)
- **AI-CAIQ question:** Are models signed cryptographically and are signatures verified to ensure model provenance and ownership any time the model changes hands or is loaded from storage?
- **Vendor answer:** partial
- **Evidence attached:** yes
- **Score / severity:** 47.75 / medium

**Rationale:** Partial implementation is scored as an open gap. Confirm compensating controls before relying on this vendor in production.

| Framework | References | Source |
|---|---|---|
| NIST AI RMF / AI 600-1 | MS-2.7-005 | CSA AICM machine-readable mapping |
| NYDFS AI cybersecurity guidance | Third-party / AI system due diligence; cybersecurity risks from AI (DFS Industry Letter 2024-12-10) | Analyst overlay (not published by CSA) |

### MDS-10.1 — Model Continuous Monitoring

- **AICM:** MDS-10 (MDS)
- **AI-CAIQ question:** Are processes, procedures, and technical measures defined, implemented, and evaluated for continuous monitoring of model performance metrics over time to identify sudden shifts or unexpected changes in predictions that could degrade model performance?
- **Vendor answer:** partial
- **Evidence attached:** yes
- **Score / severity:** 47.75 / medium

**Rationale:** Partial implementation is scored as an open gap. Confirm compensating controls before relying on this vendor in production.

| Framework | References | Source |
|---|---|---|
| NIST AI RMF / AI 600-1 | MG-4.2-001; MS-2.3-001; MAP 3.1; MANAGE 2.1 | CSA AICM machine-readable mapping |
| NYDFS AI cybersecurity guidance | Third-party / AI system due diligence; cybersecurity risks from AI (DFS Industry Letter 2024-12-10) | Analyst overlay (not published by CSA) |

### MDS-12.1 — Open Model Risk Assessment

- **AICM:** MDS-12 (MDS)
- **AI-CAIQ question:** Are processes established to evaluate the risk associated with open models?
- **Vendor answer:** partial
- **Evidence attached:** yes
- **Score / severity:** 63.5 / medium

**Rationale:** Partial implementation is scored as an open gap. Confirm compensating controls before relying on this vendor in production.

| Framework | References | Source |
|---|---|---|
| NIST AI RMF / AI 600-1 | GOVERN 6.1 | CSA AICM machine-readable mapping |
| NYDFS AI cybersecurity guidance | Third-party / AI system due diligence; cybersecurity risks from AI (DFS Industry Letter 2024-12-10) | Analyst overlay (not published by CSA) |

### MDS-13.1 — Secure Model Format

- **AICM:** MDS-13 (MDS)
- **AI-CAIQ question:** Are secure model formats and processes for AI model serialization adopted where applicable?
- **Vendor answer:** partial
- **Evidence attached:** yes
- **Score / severity:** 47.75 / medium

**Rationale:** Partial implementation is scored as an open gap. Confirm compensating controls before relying on this vendor in production.

| Framework | References | Source |
|---|---|---|
| NIST AI RMF / AI 600-1 | No Mapping | CSA AICM machine-readable mapping |
| NYDFS AI cybersecurity guidance | Third-party / AI system due diligence; cybersecurity risks from AI (DFS Industry Letter 2024-12-10) | Analyst overlay (not published by CSA) |

### DSP-05.1 — Data Flow Documentation

- **AICM:** DSP-05 (DSP)
- **AI-CAIQ question:** Is data flow documentation created to identify what data is processed, stored, or transmitted where?
- **Vendor answer:** partial
- **Evidence attached:** yes
- **Score / severity:** 47.75 / medium

**Rationale:** Partial implementation is scored as an open gap. Confirm compensating controls before relying on this vendor in production.

| Framework | References | Source |
|---|---|---|
| NIST AI RMF / AI 600-1 | No Mapping | CSA AICM machine-readable mapping |
| ISO/IEC 42001:2023 | 42001: 7.5.2 Creating and updating documented information; 42001: A.4.2 Resource Documentation; 42001: A.4.3 Data Resources; 42001: A.7.2 Data for development and enhancement of AI system | CSA AICM machine-readable mapping |
| NYDFS AI cybersecurity guidance | Sensitive data used in AI systems; vendor access to nonpublic information (DFS Industry Letter 2024-12-10) | Analyst overlay (not published by CSA) |

### DSP-15.1 — Limitation of Production Data Use

- **AICM:** DSP-15 (DSP)
- **AI-CAIQ question:** Are authorizations obtained from data owners and associated risks managed before replicating or using production data in non-production environments?
- **Vendor answer:** partial
- **Evidence attached:** yes
- **Score / severity:** 63.5 / medium

**Rationale:** Partial implementation is scored as an open gap. Confirm compensating controls before relying on this vendor in production.

| Framework | References | Source |
|---|---|---|
| NIST AI RMF / AI 600-1 | GV-1.1-001; GOVERN 1.1; MP-4.1-010 | CSA AICM machine-readable mapping |
| ISO/IEC 42001:2023 | 42001: A.6.1.2 Objectives for responsible development of AI system; 42001: A.6.1.3 Processes for responsible design and development of AI systems; 42001: 6.3.2 – AI control planning must consider environment sensitivity.; 42001: A.7.2 Data for development and enhancement of AI system. | CSA AICM machine-readable mapping |
| NYDFS AI cybersecurity guidance | Sensitive data used in AI systems; vendor access to nonpublic information (DFS Industry Letter 2024-12-10) | Analyst overlay (not published by CSA) |

### DSP-16.1 — Data Retention and Deletion

- **AICM:** DSP-16 (DSP)
- **AI-CAIQ question:** Are data retention, archiving, and deletion managed per business requirements, applicable laws, and regulations?
- **Vendor answer:** partial
- **Evidence attached:** yes
- **Score / severity:** 47.75 / medium

**Rationale:** Partial implementation is scored as an open gap. Confirm compensating controls before relying on this vendor in production.

| Framework | References | Source |
|---|---|---|
| NIST AI RMF / AI 600-1 | GV-1.1-001; GV-1.7-002; MP-4.1-005; MEASURE 2.10 | CSA AICM machine-readable mapping |
| ISO/IEC 42001:2023 | 42001: A.2.3 Alignment with other organizational policies; 42001: A.4.3 Data resources; 42001: A.5.3 Documentation of AI system impact assessments; 42001: A.6.2.8 AI system recording of event logs | CSA AICM machine-readable mapping |
| NYDFS AI cybersecurity guidance | Sensitive data used in AI systems; vendor access to nonpublic information (DFS Industry Letter 2024-12-10) | Analyst overlay (not published by CSA) |

### DSP-17.1 — Sensitive Data Protection

- **AICM:** DSP-17 (DSP)
- **AI-CAIQ question:** Are processes, procedures, and technical measures defined and implemented to protect sensitive data throughout its lifecycle?
- **Vendor answer:** partial
- **Evidence attached:** yes
- **Score / severity:** 63.5 / medium

**Rationale:** Partial implementation is scored as an open gap. Confirm compensating controls before relying on this vendor in production.

| Framework | References | Source |
|---|---|---|
| NIST AI RMF / AI 600-1 | MP-4.1-001; MP-4.1-009; MS-2.10-001; GV-1.2-001 | CSA AICM machine-readable mapping |
| ISO/IEC 42001:2023 | 42001: A.4.3 Data Resources; 42001: A.5.4 Assessing AI system impact on individuals or groups of individuals; 42001: A.5.5 Assessing Societal Impacts of AI Systems; 42001: A.7.2 Data for development and enhancement of AI system | CSA AICM machine-readable mapping |
| NYDFS AI cybersecurity guidance | Sensitive data used in AI systems; vendor access to nonpublic information (DFS Industry Letter 2024-12-10) | Analyst overlay (not published by CSA) |

### DSP-20.1 — Data Provenance and Transparency

- **AICM:** DSP-20 (DSP)
- **AI-CAIQ question:** Are processes, procedures, and technical measures defined, implemented, and evaluated to: 1) Document and trace data sources, and 2) Make the data source available according to legal and regulatory requirements
- **Vendor answer:** partial
- **Evidence attached:** yes
- **Score / severity:** 47.75 / medium

**Rationale:** Partial implementation is scored as an open gap. Confirm compensating controls before relying on this vendor in production.

| Framework | References | Source |
|---|---|---|
| NIST AI RMF / AI 600-1 | GV-1.1-001; GV-1.6-003; MP-2.2-001; MG-2.2-002 | CSA AICM machine-readable mapping |
| ISO/IEC 42001:2023 | 42001: A.2.3 Alignment with other organizational policies; 42001: A.4.3 Data Resources; 42001: A.5.4 Assessing AI system impact on individuals or groups of individuals; 42001: A.7.5 Data Provenance | CSA AICM machine-readable mapping |
| NYDFS AI cybersecurity guidance | Sensitive data used in AI systems; vendor access to nonpublic information (DFS Industry Letter 2024-12-10) | Analyst overlay (not published by CSA) |

### DSP-21.1 — Data Poisoning Prevention & Detection

- **AICM:** DSP-21 (DSP)
- **AI-CAIQ question:** Are processes, procedures and technical measures to prevent data poisoning in AI models and continuously detect such, defined, implemented and evaluated?
- **Vendor answer:** no
- **Evidence attached:** no
- **Score / severity:** 75.5 / high

**Rationale:** The vendor did not attest that this AICM control is in place. Treat as a control gap until a yes/partial answer is backed by evidence.

| Framework | References | Source |
|---|---|---|
| NIST AI RMF / AI 600-1 | MG-3.1-002; MG-3.2-006; MS-2.7-007; MEASURE 2.7 | CSA AICM machine-readable mapping |
| ISO/IEC 42001:2023 | 42001: A.6.1.2 Objectives for responsible development of AI system; 42001: A.6.2.3 Documentation of AI system design and development; 42001: A.6.2.6 AI system operation and monitoring; 42001: A.6.2.4 AI system verification and validation | CSA AICM machine-readable mapping |
| NYDFS AI cybersecurity guidance | Sensitive data used in AI systems; vendor access to nonpublic information (DFS Industry Letter 2024-12-10) | Analyst overlay (not published by CSA) |
| MITRE ATLAS (context only) | AML.TA0006 Persistence / AML.T0020 Training Data Poisoning | Analyst overlay using ATLAS 2026.07; not a CSA mapping |

### DSP-23.1 — Data Integrity Check

- **AICM:** DSP-23 (DSP)
- **AI-CAIQ question:** Is the consistency and conformity of training, fine-tuning or augmentation data regularly validated?
- **Vendor answer:** partial
- **Evidence attached:** yes
- **Score / severity:** 63.5 / medium

**Rationale:** Partial implementation is scored as an open gap. Confirm compensating controls before relying on this vendor in production.

| Framework | References | Source |
|---|---|---|
| NIST AI RMF / AI 600-1 | GV-6.1-008; MS-2.5-005; MS-2.8-003; MG-4.1-006 | CSA AICM machine-readable mapping |
| ISO/IEC 42001:2023 | 42001: A.5.2 AI system impact assessment process; 42001: A.6.1.3 Processes for responsible design and development of AI systems; 42001: 6.3 Planning of changes; 42001: A.7.2 Data for development and enhancement of AI system | CSA AICM machine-readable mapping |
| NYDFS AI cybersecurity guidance | Sensitive data used in AI systems; vendor access to nonpublic information (DFS Industry Letter 2024-12-10) | Analyst overlay (not published by CSA) |

### STA-08.1 — Supply Chain Inventory

- **AICM:** STA-08 (STA)
- **AI-CAIQ question:** Is an inventory of all supply chain relationships maintained and developed?
- **Vendor answer:** partial
- **Evidence attached:** yes
- **Score / severity:** 47.75 / medium

**Rationale:** Partial implementation is scored as an open gap. Confirm compensating controls before relying on this vendor in production.

| Framework | References | Source |
|---|---|---|
| NIST AI RMF / AI 600-1 | MAP 4.1; MAP 4.2; MANAGE 3.1 | CSA AICM machine-readable mapping |
| ISO/IEC 42001:2023 | 42001: A.2.3 Alignment with other organizational policies; 42001: A.10.3 Suppliers | CSA AICM machine-readable mapping |
| NYDFS AI cybersecurity guidance | Third-party service provider risk management for AI vendors (DFS Industry Letter 2024-12-10) | Analyst overlay (not published by CSA) |

### STA-09.1 — Service Bill of Material (BOM)

- **AICM:** STA-09 (STA)
- **AI-CAIQ question:** Is a process for establishing a Bill of Material for the service supply chain, defined, implemented, and enforced?
- **Vendor answer:** partial
- **Evidence attached:** yes
- **Score / severity:** 47.75 / medium

**Rationale:** Partial implementation is scored as an open gap. Confirm compensating controls before relying on this vendor in production.

| Framework | References | Source |
|---|---|---|
| NIST AI RMF / AI 600-1 | No Mapping | CSA AICM machine-readable mapping |
| ISO/IEC 42001:2023 | 42001: D.2 - Integration of AI management system with other management system standards; 42001: B.10.3 - Suppliers | CSA AICM machine-readable mapping |
| NYDFS AI cybersecurity guidance | Third-party service provider risk management for AI vendors (DFS Industry Letter 2024-12-10) | Analyst overlay (not published by CSA) |

### STA-10.1 — Supply Chain Risk Management

- **AICM:** STA-10 (STA)
- **AI-CAIQ question:** Are risk factors associated with the supply chain relationships periodically reviewed?
- **Vendor answer:** partial
- **Evidence attached:** yes
- **Score / severity:** 63.5 / medium

**Rationale:** Partial implementation is scored as an open gap. Confirm compensating controls before relying on this vendor in production.

| Framework | References | Source |
|---|---|---|
| NIST AI RMF / AI 600-1 | GOVERN 6.1; GOVERN 1.5 | CSA AICM machine-readable mapping |
| ISO/IEC 42001:2023 | 42001: A.2.3 Alignment with other organizational policies; 42001: A.10.3 Suppliers | CSA AICM machine-readable mapping |
| NYDFS AI cybersecurity guidance | Third-party service provider risk management for AI vendors (DFS Industry Letter 2024-12-10) | Analyst overlay (not published by CSA) |

### STA-13.1 — Supply Chain Compliance Assessment

- **AICM:** STA-13 (STA)
- **AI-CAIQ question:** Is there a process for conducting internal assessments at least annually to confirm the conformance and effectiveness of standards, policies, procedures, and SLA activities?
- **Vendor answer:** partial
- **Evidence attached:** yes
- **Score / severity:** 47.75 / medium

**Rationale:** Partial implementation is scored as an open gap. Confirm compensating controls before relying on this vendor in production.

| Framework | References | Source |
|---|---|---|
| NIST AI RMF / AI 600-1 | GV-6.1-009; MEASURE 1.2; GOVERN 6.1; GOVERN 1.5 | CSA AICM machine-readable mapping |
| ISO/IEC 42001:2023 | 42001: A.2.3 Alignment with other organizational policies; 42001: A.10.3 Suppliers | CSA AICM machine-readable mapping |
| NYDFS AI cybersecurity guidance | Third-party service provider risk management for AI vendors (DFS Industry Letter 2024-12-10) | Analyst overlay (not published by CSA) |

### STA-16.1 — Supply Chain Data Security Assessment

- **AICM:** STA-16 (STA)
- **AI-CAIQ question:** Is a process for conducting risk-based security assessments of the supply chain, defined and implemented?
- **Vendor answer:** partial
- **Evidence attached:** yes
- **Score / severity:** 63.5 / medium

**Rationale:** Partial implementation is scored as an open gap. Confirm compensating controls before relying on this vendor in production.

| Framework | References | Source |
|---|---|---|
| NIST AI RMF / AI 600-1 | GV-6.1-005; GV-4.2-003; GV-6.2-001; MP-4.1-010 | CSA AICM machine-readable mapping |
| ISO/IEC 42001:2023 | 42001: A.2.3 Alignment with other organizational policies; 42001: A.10.3 Suppliers | CSA AICM machine-readable mapping |
| NYDFS AI cybersecurity guidance | Third-party service provider risk management for AI vendors (DFS Industry Letter 2024-12-10) | Analyst overlay (not published by CSA) |

### LOG-01.1 — Logging and Monitoring Policy and Procedures

- **AICM:** LOG-01 (LOG)
- **AI-CAIQ question:** Are logging and monitoring policies and procedures established, documented, approved, communicated, applied, evaluated, and maintained?
- **Vendor answer:** partial
- **Evidence attached:** yes
- **Score / severity:** 47.75 / medium

**Rationale:** Partial implementation is scored as an open gap. Confirm compensating controls before relying on this vendor in production.

| Framework | References | Source |
|---|---|---|
| NIST AI RMF / AI 600-1 | No Mapping | CSA AICM machine-readable mapping |
| NYDFS AI cybersecurity guidance | Monitoring and detection expectations under 23 NYCRR 500, applied to AI systems (DFS Industry Letter 2024-12-10) | Analyst overlay (not published by CSA) |

### LOG-03.1 — Security Monitoring and Alerting

- **AICM:** LOG-03 (LOG)
- **AI-CAIQ question:** Are security-related events within applications and the underlying infrastructure, identified and monitored?
- **Vendor answer:** no
- **Evidence attached:** no
- **Score / severity:** 75.5 / high

**Rationale:** The vendor did not attest that this AICM control is in place. Treat as a control gap until a yes/partial answer is backed by evidence.

| Framework | References | Source |
|---|---|---|
| NIST AI RMF / AI 600-1 | No Mapping | CSA AICM machine-readable mapping |
| NYDFS AI cybersecurity guidance | Monitoring and detection expectations under 23 NYCRR 500, applied to AI systems (DFS Industry Letter 2024-12-10) | Analyst overlay (not published by CSA) |

### LOG-07.1 — Logging Scope

- **AICM:** LOG-07 (LOG)
- **AI-CAIQ question:** Are information metadata system events that should be logged, established, documented, and implemented?
- **Vendor answer:** partial
- **Evidence attached:** yes
- **Score / severity:** 47.75 / medium

**Rationale:** Partial implementation is scored as an open gap. Confirm compensating controls before relying on this vendor in production.

| Framework | References | Source |
|---|---|---|
| NIST AI RMF / AI 600-1 | No Mapping | CSA AICM machine-readable mapping |
| NYDFS AI cybersecurity guidance | Monitoring and detection expectations under 23 NYCRR 500, applied to AI systems (DFS Industry Letter 2024-12-10) | Analyst overlay (not published by CSA) |

### LOG-14.1 — Failures and Anomalies Reporting

- **AICM:** LOG-14 (LOG)
- **AI-CAIQ question:** Are processes and technical measures for reporting monitoring system anomalies and failures defined, implemented, and evaluated?
- **Vendor answer:** partial
- **Evidence attached:** yes
- **Score / severity:** 47.75 / medium

**Rationale:** Partial implementation is scored as an open gap. Confirm compensating controls before relying on this vendor in production.

| Framework | References | Source |
|---|---|---|
| NIST AI RMF / AI 600-1 | No Mapping | CSA AICM machine-readable mapping |
| NYDFS AI cybersecurity guidance | Monitoring and detection expectations under 23 NYCRR 500, applied to AI systems (DFS Industry Letter 2024-12-10) | Analyst overlay (not published by CSA) |

### LOG-15.1 — Input Monitoring

- **AICM:** LOG-15 (LOG)
- **AI-CAIQ question:** Are all input events (content and metadata) logged and monitored to enable auditing and reporting on the usage of AI models?
- **Vendor answer:** partial
- **Evidence attached:** yes
- **Score / severity:** 63.5 / medium

**Rationale:** Partial implementation is scored as an open gap. Confirm compensating controls before relying on this vendor in production.

| Framework | References | Source |
|---|---|---|
| NIST AI RMF / AI 600-1 | No Mapping | CSA AICM machine-readable mapping |
| NYDFS AI cybersecurity guidance | Monitoring and detection expectations under 23 NYCRR 500, applied to AI systems (DFS Industry Letter 2024-12-10) | Analyst overlay (not published by CSA) |

### LOG-16.1 — Output Monitoring

- **AICM:** LOG-16 (LOG)
- **AI-CAIQ question:** Are all output events (content and metadata) logged and monitored to enable auditing and reporting on the usage of AI models?
- **Vendor answer:** partial
- **Evidence attached:** yes
- **Score / severity:** 63.5 / medium

**Rationale:** Partial implementation is scored as an open gap. Confirm compensating controls before relying on this vendor in production.

| Framework | References | Source |
|---|---|---|
| NIST AI RMF / AI 600-1 | No Mapping | CSA AICM machine-readable mapping |
| NYDFS AI cybersecurity guidance | Monitoring and detection expectations under 23 NYCRR 500, applied to AI systems (DFS Industry Letter 2024-12-10) | Analyst overlay (not published by CSA) |

### SEF-01.1 — Security Incident Management Policy and Procedures

- **AICM:** SEF-01 (SEF)
- **AI-CAIQ question:** Are policies and procedures established, documented, approved, communicated, applied, evaluated, and maintained for Security Incident Management, E-Discovery, and Forensics?
- **Vendor answer:** no
- **Evidence attached:** no
- **Score / severity:** 75.5 / high

**Rationale:** The vendor did not attest that this AICM control is in place. Treat as a control gap until a yes/partial answer is backed by evidence.

| Framework | References | Source |
|---|---|---|
| NIST AI RMF / AI 600-1 | GV-4.3-002; GOVERN 4.3; GOVERN 1.5 | CSA AICM machine-readable mapping |
| ISO/IEC 42001:2023 | 42001: 5.2; 42001: A.2.2; 42001: A.2.3; 42001: A.2.4 | CSA AICM machine-readable mapping |
| NYDFS AI cybersecurity guidance | Incident response and notification where AI is in the environment (DFS Industry Letter 2024-12-10; 23 NYCRR 500.17) | Analyst overlay (not published by CSA) |

### SEF-03.1 — Incident Response Plans

- **AICM:** SEF-03 (SEF)
- **AI-CAIQ question:** Is a security incident response plan established, documented, approved, communicated, applied, evaluated, and maintained to include, but not be limited to: a communication strategy for notifying relevant internal departments, impacted service customers, and other business critical relationships (such as supply-chain) that may be impacted?
- **Vendor answer:** no
- **Evidence attached:** no
- **Score / severity:** 75.5 / high

**Rationale:** The vendor did not attest that this AICM control is in place. Treat as a control gap until a yes/partial answer is backed by evidence.

| Framework | References | Source |
|---|---|---|
| NIST AI RMF / AI 600-1 | MG-2.3-001; MG-2.4-003; GV-6.2-003; MANAGE 4.3 | CSA AICM machine-readable mapping |
| ISO/IEC 42001:2023 | 42001: B.8.4 | CSA AICM machine-readable mapping |
| NYDFS AI cybersecurity guidance | Incident response and notification where AI is in the environment (DFS Industry Letter 2024-12-10; 23 NYCRR 500.17) | Analyst overlay (not published by CSA) |

### SEF-04.1 — Incident Response Testing

- **AICM:** SEF-04 (SEF)
- **AI-CAIQ question:** Are the incident response plans exercised at planned intervals or upon significant changes?
- **Vendor answer:** partial
- **Evidence attached:** yes
- **Score / severity:** 47.75 / medium

**Rationale:** Partial implementation is scored as an open gap. Confirm compensating controls before relying on this vendor in production.

| Framework | References | Source |
|---|---|---|
| NIST AI RMF / AI 600-1 | GV-1.5-002; MG-4.2-002; MEASURE 2.6 | CSA AICM machine-readable mapping |
| NYDFS AI cybersecurity guidance | Incident response and notification where AI is in the environment (DFS Industry Letter 2024-12-10; 23 NYCRR 500.17) | Analyst overlay (not published by CSA) |

### SEF-07.1 — Incident Management and Response

- **AICM:** SEF-07 (SEF)
- **AI-CAIQ question:** Are processes, procedures and technical measures for timely and effective response to security incidents in accordance with incident categories and severity levels defined, implemented and evaluated?
- **Vendor answer:** partial
- **Evidence attached:** yes
- **Score / severity:** 63.5 / medium

**Rationale:** Partial implementation is scored as an open gap. Confirm compensating controls before relying on this vendor in production.

| Framework | References | Source |
|---|---|---|
| NIST AI RMF / AI 600-1 | MANAGE 1.2; MANAGE 2.3; MEASURE 2.6; GOVERN 1.5 | CSA AICM machine-readable mapping |
| ISO/IEC 42001:2023 | 42001: A.8.4; 42001: A.8.5; 42001: B.8.4; 42001: B.8.5 | CSA AICM machine-readable mapping |
| NYDFS AI cybersecurity guidance | Incident response and notification where AI is in the environment (DFS Industry Letter 2024-12-10; 23 NYCRR 500.17) | Analyst overlay (not published by CSA) |

### SEF-08.1 — Security Breach Notification

- **AICM:** SEF-08 (SEF)
- **AI-CAIQ question:** Are processes, procedures and technical measures for security breach notifications defined and implemented?
- **Vendor answer:** partial
- **Evidence attached:** yes
- **Score / severity:** 63.5 / medium

**Rationale:** Partial implementation is scored as an open gap. Confirm compensating controls before relying on this vendor in production.

| Framework | References | Source |
|---|---|---|
| NIST AI RMF / AI 600-1 | GV-2.1-001; MG-2.3-001; MG-4.3-003; MANAGE 4.3 | CSA AICM machine-readable mapping |
| ISO/IEC 42001:2023 | 42001: A.8.3; 42001: A.8.4; 42001: A.8.5; 42001: A.10.2 | CSA AICM machine-readable mapping |
| NYDFS AI cybersecurity guidance | Incident response and notification where AI is in the environment (DFS Industry Letter 2024-12-10; 23 NYCRR 500.17) | Analyst overlay (not published by CSA) |

## Follow-up items

- `MDS-01.1` (MDS-01): Provide evidence for Training Pipeline Security (MDS-01). Current answer: no.
- `DSP-21.1` (DSP-21): Provide evidence for Data Poisoning Prevention & Detection (DSP-21). Current answer: no.
- `LOG-03.1` (LOG-03): Provide evidence for Security Monitoring and Alerting (LOG-03). Current answer: no.
- `SEF-01.1` (SEF-01): Provide evidence for Security Incident Management Policy and Procedures (SEF-01). Current answer: no.
- `SEF-03.1` (SEF-03): Provide evidence for Incident Response Plans (SEF-03). Current answer: no.
- `MDS-02.1` (MDS-02): Provide evidence for Model Artifact Scanning (MDS-02). Current answer: partial.
- `MDS-06.1` (MDS-06): Provide evidence for Adversarial Attack Analysis (MDS-06). Current answer: partial.
- `MDS-07.1` (MDS-07): Provide evidence for Robustness against Adversarial Attack / Model Hardening (MDS-07). Current answer: partial.
- `MDS-08.1` (MDS-08): Provide evidence for Model Integrity Checks (MDS-08). Current answer: partial.
- `MDS-12.1` (MDS-12): Provide evidence for Open Model Risk Assessment (MDS-12). Current answer: partial.
- `DSP-15.1` (DSP-15): Provide evidence for Limitation of Production Data Use (DSP-15). Current answer: partial.
- `DSP-17.1` (DSP-17): Provide evidence for Sensitive Data Protection (DSP-17). Current answer: partial.
- `DSP-23.1` (DSP-23): Provide evidence for Data Integrity Check (DSP-23). Current answer: partial.
- `STA-10.1` (STA-10): Provide evidence for Supply Chain Risk Management (STA-10). Current answer: partial.
- `STA-16.1` (STA-16): Provide evidence for Supply Chain Data Security Assessment (STA-16). Current answer: partial.

## Limitations

- This report scores a 35-question subset of CSA AICM v1.1.1 / AI-CAIQ v1.1.0, not the full 247-control matrix.
- Numeric scores are local implementation logic. They are not CSA STAR for AI ratings.
- NYDFS and MITRE ATLAS rows are analyst overlays, not CSA-published mappings.
