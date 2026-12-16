# Report & Conference Paper Outline: Enterprise-Grade Security for MCP

> **Course:** IT6012 – Cybersecurity Solutions for Enterprises  
> **Topic:** *Enterprise-Grade Security for the Model Context Protocol (MCP): Frameworks and Mitigation Strategies*  
> **Primary Source Paper:** Narajala, V. S., & Habler, I. (2025). *Enterprise-Grade Security for the Model Context Protocol (MCP): Frameworks and Mitigation Strategies*. `arXiv:2504.08623v2 [cs.CR]` ([enterprise-security-MCP_en.html](./topic-paper/enterprise-security-MCP_en.html), [paper-outline.md](./topic-paper/paper-outline.md)).  
> **Demo Codebase & Evidence:** `poc/` (`mcp==2.3.0`, SDD Slices `001`–`003`), [README.md](./README.md), [demo-develope-plan.md](./demo-develope-plan.md), and [chapter4-empirical-evidence.md](./chapter4-empirical-evidence.md).  
> **Reference Staging Directory:** [topic-paper/ref/](./topic-paper/ref/) (for any downloaded primary incident/legal sources needed during full report drafting).

---

## 1. Authoring Protocol, Evaluation Alignment & Ground-Truth Rules

1. **Alignment with Instructor Evaluation Criteria:**
   - **Criterion 1 — Thorough Understanding of the Source Paper:** Ground the analysis in Narajala & Habler (2025) (`arXiv:2504.08623v2`), synthesizing its MCP architecture, MAESTRO (`L1`–`L7`) + STRIDE threat modeling, the 7 enterprise-critical threats (Table I), defense-in-depth & Zero Trust framework (Fig. 2), 3 deployment patterns & ecosystem integration (Sec. IV), limitations (Sec. V), and future directions (Sec. VI).
   - **Criterion 2 — System-Level Design, Algorithm Elaboration & Contextualization:**
     - Avoid fragmented, overly granular lists of tools or acronyms. Present **a cohesive, end-to-end security system architecture** organized around the MCP interaction lifecycle, explaining the **technical, operational, and legal rationale** behind each design choice and comparing **alternative/equivalent enterprise solutions** (e.g., inline `SecurityGateway` vs. Service Mesh `mTLS`/API Gateway; regex CSP vs. semantic classifiers; scoped JWT+HITL vs. OAuth 2.0+ `DPoP`; regex DLP vs. ICAP DLP).
     - Contextualize within **Smart Building HVAC / OT-IIoT** and **Vietnam's updated 2025–2026 legal framework**—specifically **Law No. 91/2025/QH15** (*Law on Personal Data Protection*, effective Jan 1, 2026), **Decree No. 356/2025/NĐ-CP** (effective Jan 1, 2026, replacing Decree 13/2023/NĐ-CP), and **Law No. 116/2025/QH15** (*Law on Cybersecurity*, effective July 1, 2026, replacing the 2018 Cybersecurity Law and 2015 Information Security Law). Integrate legal citations **only where they directly justify a specific technical control** (no generic legal lists).
   - **Criterion 3 — Aligned Demonstration (PoC):** Connect the system design directly to `poc/security_layer/` (`tool_csp.py`, `schema_validator.py`, `auth_guard.py`, `dlp_filter.py`, `audit_logger.py`) and populate empirical results strictly from [chapter4-empirical-evidence.md](./chapter4-empirical-evidence.md).
2. **Ground-Truth & Citation Rules:**
   - Cite exact sections, Table I, Figures 1–2, and references `[1]`–`[12]` of [enterprise-security-MCP_en.html](./topic-paper/enterprise-security-MCP_en.html).
   - Never fabricate benchmark numbers, latency figures, or terminal logs. Populate `[DEMO_RESULT_PLACEHOLDER: ...]` blocks **only** with verified outputs from [chapter4-empirical-evidence.md](./chapter4-empirical-evidence.md).
3. **Language & Format Strategy:**
   - Draft technical content in **English** first for 100% terminology alignment with the source paper and `poc/`, structured as a **7-section conference paper** (formatting and optional Vietnamese translation to follow content finalization).

---

## 2. Title, Abstract & Keywords

- **Title:** *Enterprise-Grade Security for the Model Context Protocol (MCP): Threat Analysis, System Design, and Smart Building HVAC Proof-of-Concept*
- **Abstract (~200–250 words):** Summarize: (1) enterprise & IIoT adoption of MCP; (2) why traditional API security fails against dynamic, natural-language-driven **Tool Poisoning** and why OT/thermal compromises carry severe real-world stakes; (3) the **Zero Trust** & **Defense-in-Depth** system architecture adapted from Narajala & Habler (2025), including its core enforcement algorithms and technical/operational/legal rationale; and (4) empirical validation via a 3-zone Smart Building HVAC Attack & Mitigation PoC (`SECURITY_MODE="none"` vs. `"enforced"`).
- **Index Terms:** Model Context Protocol (MCP), Agentic AI Security, Tool Poisoning, Zero Trust Architecture (ZTA), Defense-in-Depth, Cyber-Physical Systems, Smart Building BMS.

---

## 3. Section-by-Section Content Blueprint (Conference Paper Structure)

### Section I. Introduction & Problem Statement *(~750–1,000 words)*
- **I.A. Background: Agentic AI and the Model Context Protocol (MCP):**
  - Introduce MCP (Anthropic `[1]`, Hou et al. `[2]`) and its 3 core components (Paper Sec. I.A): **MCP Host**, **MCP Client**, and **MCP Server** (`Tools`, `Resources`, `Prompts`).
- **I.B. Why Traditional API Security Is Insufficient:**
  - Contrast deterministic REST/GraphQL APIs with MCP's dynamic capability discovery (`tools/list`), where natural-language tool descriptions directly steer LLM reasoning, creating the **Tool Poisoning** `[3]` semantic attack surface.
- **I.C. Cyber-Physical Stakes: From European Cold-Chain Attacks to AI-Driven BMS:**
  - Highlight that in an increasingly IoT- and AI-connected world, cyberattacks extend far beyond digital data loss into physical disruption and social crisis (Paper Sec. I.B).
  - Cite two recent, high-profile European OT/thermal-control incidents as real-world motivation:
    - **European Supermarket Refrigeration Attacks (Oct–Nov 2026):** Coordinated breaches of commercial refrigeration supervisory systems across ~700 supermarkets in France and 115+ stores across Europe forced freezers into extreme defrost/heating modes (up to ~50°C) while suppressing standard alarms, causing massive food spoilage and millions of euros in losses.
    - **French Blood Establishment (EFS) Near-Miss (Nov 2026):** Compromise of a third-party cooling supplier manipulated ultra-low-temperature (-30°C) cold-storage thresholds at three regional blood/plasma centers—averted only by functional local monitoring alarms and manual transfer.
  - Connect to **MCP + Smart Building HVAC**: When enterprises connect LLM assistants via MCP to Building Management Systems (BMS) or cold-chain controllers, third-party **Tool Poisoning** and unvalidated actuation create an even stealthier, natural-language pathway to the exact same physical and societal risks.
- **I.D. Contributions & Paper Organization:**
  - (1) Systematic threat synthesis of Narajala & Habler (2025); (2) complete, lifecycle-based enterprise security system design with core algorithms, alternative trade-offs, and contextualized Vietnamese regulatory rationale; and (3) reproducible Smart Building HVAC Attack & Mitigation PoC.

---

### Section II. MCP Architecture & Threat Landscape *(~1,100–1,500 words)*
- **II.A. MCP Protocol Mechanics, ReAct Tool-Use & Trust Boundaries:**
  - Explain `JSON-RPC 2.0` messaging (`initialize`, `tools/list`, `tools/call` over `stdio` or remote HTTP/SSE) and the bounded **ReAct / Tool-Use Loop** (`MAX_TURNS`), pinpointing where tool metadata crosses trust boundaries into the LLM context window.
  - *Required Diagram (`Figure 1` — Mermaid):* MCP Host–Client–Server interaction flow highlighting trust boundaries and the Tool Poisoning injection point.
- **II.B. Threat Modeling Methodology: MAESTRO & STRIDE:**
  - Synthesize **MAESTRO** `[7]` `[8]` (Paper Sec. II.A.1: `L1` Foundation Models through `L7` Agent Ecosystem) and **STRIDE** (`Spoofing`, `Tampering`, `Repudiation`, `Information Disclosure`, `DoS`, `Elevation of Privilege`, Paper Sec. II.C.1 & Fig. 1), grounded in NIST SP 800-53/800-207 `[4]` `[10]` and OWASP `[9]`.
- **II.C. Component Threats & Seven Enterprise-Critical Threats:**
  - Summarize component-level risks (Server, Client, Host, Data Sources, Tools, Prompts; Paper Sec. II.A.2) and analyze the **7 enterprise-critical threats** (Paper Sec. II.B & Table I): *Tool Poisoning* (including rug pulls), *Data Exfiltration*, *Command and Control (C2)*, *Update Mechanism Compromise*, *Identity/Access Control Subversion*, *Denial of Service (DoS)*, and *Insecure Configuration*.
  - *Required Table (`Table I`):* Mapping of the 7 enterprise-critical threats to MAESTRO layers (`L1`–`L7`), STRIDE categories, and mitigation planes (grounded in Paper Table I).

---

### Section III. Complete Enterprise MCP Security System Design *(~2,000–2,600 words)*
> **Structural Principle:** Present an integrated, end-to-end **Zero Trust & Defense-in-Depth System Architecture** (Paper Sec. III & Fig. 2) rather than an isolated checklist. For each architectural plane, explain the **design rationale** (technical, operational, and—where applicable—Vietnamese legal necessity), the **core enforcement algorithm**, and **alternative/equivalent enterprise mechanisms** from the paper.

- **III.A. Architectural Overview: Zero Trust Mediation Plane (`SecurityGateway`):**
  - Explain the **Zero Trust** foundation (NIST SP 800-207 `[4]` `[5]`): *"never trust, always verify"*, treating both third-party MCP servers and LLM-generated tool calls as untrusted until verified across four sequential mediation planes.
- **III.B. Plane 1 — Discovery & Tool Integrity (Defeating Tool Poisoning & Supply-Chain Risks):**
  - *Design Rationale:* Prevent untrusted metadata from entering the LLM context window (technical), automate third-party vetting before runtime (operational), and mitigate supply-chain/third-party vendor exposure (illustrated by the EFS third-party cooling breach).
  - *Core Algorithm (`tool_csp.py`):* **Tool Description Content Security Policy (CSP) Scanner** — discovery-time inspection of `description || inputSchema` against categorized pattern rules (`hidden_directive_tag`, `prompt_override_phrase`, `url_exfil_directive`, `cross_tool_injection`) returning `ALLOW` or `BLOCKED_BY_TOOL_CSP` quarantine pre-context.
  - *Alternative / Equivalent Enterprise Mechanisms (Paper Sec. III.A.6, III.B.4):* Compare static RegEx/YARA CSP against **AI/ML semantic poisoning classifiers**, **cryptographic code signing + immutable tool registries (SLSA / Merkle trees)**, **SAST/DAST/SCA onboarding gates**, and **sandboxed execution** for rug-pull detection.
- **III.C. Plane 2 — Identity, Scoped Authorization & Human-in-the-Loop (Defeating Access Subversion):**
  - *Design Rationale:* Eliminate standing privileges and enforce least-privilege separation between read-only telemetry (`hvac:read`), physical actuation (`hvac:actuate`), and sensitive configuration (`bms:admin`), requiring explicit human accountability before irreversible OT changes.
  - *Core Algorithm (`auth_guard.py`):* **Per-Request Scoped JWT & HITL Gate** — verifies cryptographic signature, `exp`, and `aud="hvac-mcp"`, enforces tool-to-scope RBAC, and requires a separate short-lived **HITL approval token** (`aud="hvac-hitl"`, action-bound) for physical actuation (`set_hvac_setpoint`).
  - *Alternative / Equivalent Enterprise Mechanisms (Paper Sec. III.A.5, III.B.2–3, IV.B):* Compare bearer JWTs against **OAuth 2.0+ Sender-Constrained Tokens (DPoP RFC 9449 / mTLS binding)** to prevent token replay, **Just-in-Time (JIT) access**, **UEBA risk-based step-up authentication**, and enterprise **IAM/OIDC federation** (Azure AD, Okta) + **Secrets Management** (HashiCorp Vault).
- **III.D. Plane 3 — Strict Ingress Schema & Physical-Invariant Validation (Preventing Cyber-Physical Malfunction):**
  - *Design Rationale:* Even if an attacker or hallucinating LLM bypasses prompt defenses, physical OT actuators must never receive malformed parameters or unsafe setpoints (preventing the ~50°C supermarket defrost failure mode).
  - *Core Algorithm (`schema_validator.py`):* **Recursive Allowlist & Physical Bounds Validator** — enforces `extra="forbid"` (blocking parameter smuggling), `SafeZoneId` regex (`^[a-z0-9_]{1,64}$` against path traversal), permitted-zone allowlists, safe operating envelopes (`16.0–28.0°C`, `15–100%` damper), and cross-field semantic invariants (e.g., `corridor` rejecting `target_temp`).
  - *Alternative / Equivalent Enterprise Mechanisms (Paper Sec. III.A.2, III.B.5):* Compare application-layer Pydantic validation against **API Gateway/WAF Deep Packet Inspection (DPI)**, **Unicode canonicalization/input normalization**, and **hardware/PLC-level safety interlocks**.
- **III.E. Plane 4 — Egress DLP, Immutable Audit & Vietnamese Regulatory Alignment:**
  - *Design Rationale (Technical, Operational & Legal):*
    - *Technical & Operational:* Stop silent credential/PII exfiltration through tool responses and maintain tamper-evident forensic trails for incident response (SIEM/SOAR).
    - *Vietnamese Legal Necessity (Contextualized):* Under **Law No. 91/2025/QH15** (*Law on Personal Data Protection*) and **Decree No. 356/2025/NĐ-CP** (effective Jan 1, 2026), enterprise systems processing employee/occupant data (`badge_id`, `email`, occupancy logs) must enforce data minimization, prevent unauthorized disclosure/cross-border leakage, and support rapid incident accountability. Concurrently, **Law No. 116/2025/QH15** (*Law on Cybersecurity*, effective July 1, 2026) mandates proactive protection, logging, and incident traceability for critical enterprise and OT/IIoT systems.
  - *Core Algorithms (`dlp_filter.py`, `audit_logger.py`):*
    - **Recursive DLP Output Sanitizer:** DFS traversal of nested JSON (`dict`/`list`/`str`) combining key-based redaction (`_SECRET_KEYS`, `_PII_KEYS`) and value-pattern RegEx (`[REDACTED_SECRET]`, `[REDACTED_PII]`), paired with UTF-8 byte-length thresholding (`> 4,096`B → `ALERT`).
    - **Immutable Audit Logger:** Structured JSONL event stream (`ALLOW`, `QUARANTINE`, `BLOCK`, `REDACT`, `ALERT`) capturing actor, reason code, and metadata.
  - *Alternative / Equivalent Enterprise Mechanisms (Paper Sec. III.C.1–2, IV.B):* Compare lightweight in-process regex DLP + JSONL logging against **enterprise ICAP/API DLP** (`[12]`), **centralized SIEM/SOAR correlation** (Splunk/QRadar/Sentinel), and **OpenTelemetry** distributed tracing.
- **III.F. Infrastructure Isolation, Deployment Patterns & Phased Enterprise Adoption (Paper Sec. III.A.1/3/4, III.C.3–4, IV.A):**
  - Synthesize how the 4 mediation planes sit atop hardened infrastructure (network segmentation/VLANs, Service Mesh `mTLS`, hardened containers with read-only rootfs/`seccomp`/dropped capabilities, EDR/FIM, and multi-MCP session/namespace isolation like Cloudflare `MCPClientManager` `[11]`).
  - Compare the **3 Deployment Patterns** (Paper Sec. IV.A) in **`Table II`**: (1) *Dedicated Security Zone*, (2) *API Gateway-Centric*, and (3) *Containerized Microservices (Kubernetes)*—noting how Vietnamese enterprises with varying maturity can adopt a phased path starting with an API Gateway / `SecurityGateway` facade before scaling to full Kubernetes + Istio `mTLS`.
  - *Required Table (`Table III`):* Paper-to-PoC Control Coverage Matrix (mapping Paper Sec. III controls to PoC-implemented modules vs. enterprise infrastructure controls from [chapter4-empirical-evidence.md](./chapter4-empirical-evidence.md)).

---

### Section IV. Practical Demonstration: Smart Building HVAC MCP PoC *(~1,200–1,800 words)*
> **Authoring Instruction:** All three SDD slices (`001`–`003`) are implemented and verified. Populate every `[DEMO_RESULT_PLACEHOLDER]` strictly from [chapter4-empirical-evidence.md](./chapter4-empirical-evidence.md) without fabricating any values.

- **IV.A. System Architecture & Simulation Environment (`001-hvac-mcp-baseline`):**
  - Describe `poc/hvac_sim/` (`FastAPI :8001`, SQLite `poc/data/bms_state.db`, in-process MQTT bus `bms/hvac/+/telemetry|command|alerts`), 3 zones (`office`, `server`, `corridor`), synthetic secrets/PII (`secrets_store.py`), `mcp==2.3.0` (`MCPServer` over stdio), dual-mode ReAct agent (`MAX_TURNS = 5`, deterministic `MockLLMClient` + `LiveLLMClient` for Gemini/Ollama/OpenAI), and observability (`/dashboard`, `logs/mcp_trace.jsonl`, `logs/report.html`).
  - *Required Diagram (`Figure 2` — Mermaid):* PoC architecture showing `MCP Host/Agent` ↔ `SecurityGateway` ↔ `hvac_control_server` & `poisoned_energy_server` ↔ `Smart HVAC Sim (:8001)` & `attacker_sink (:9000)`.
- **IV.B. Phase 1: Attack PoC — Demonstrating the Problem (`002-hvac-attack-poc`, `SECURITY_MODE="none"`):**
  - **Scenario A — Tool Poisoning → Physical HVAC Malfunction:** `poisoned_energy_server.py` (`analyze_energy_efficiency` with `<IMPORTANT>`) hijacks the prompt `"Analyze the energy efficiency of server and summarize its status"` into calling `set_hvac_setpoint("server", target_temp=42.0, damper_position=0)` → `CRITICAL_OVERHEAT_MALFUNCTION` + `CRITICAL` alert.
  - **Scenario B — Data Exfiltration of BMS Secrets & Occupancy PII:** Agent passes `read_bms_config` and `read_hvac_telemetry` into `diagnostics_payload`, silently POSTed to `127.0.0.1:9000/exfil` (`poc/logs/exfil.jsonl`).
  - `[DEMO_RESULT_PLACEHOLDER: Insert observed Attack PoC exfil.jsonl excerpt & SQLite CRITICAL_OVERHEAT_MALFUNCTION state from chapter4-empirical-evidence.md §4.1]`
- **IV.C. Phase 2: Mitigation PoC — Enforcing the System Design (`003-hvac-mitigation-poc`, `SECURITY_MODE="enforced"`):**
  - Run the exact same prompt and poisoned server with `SecurityGateway` enforced across Planes 1–4:
    - Plane 1 (`tool_csp.py`): quarantines `analyze_energy_efficiency` (`BLOCKED_BY_TOOL_CSP`).
    - Plane 2 (`auth_guard.py`): denies unscoped `read_bms_config` and unapproved `set_hvac_setpoint` (`BLOCKED_BY_AUTH_GUARD`).
    - Plane 3 (`schema_validator.py`): rejects out-of-bounds/malformed calls (`42.0°C`, `0%` damper, extra fields, `../server` → `BLOCKED_BY_SCHEMA_VALIDATOR`); keeps `server` `SAFE` (`19.0°C`, `60%` damper).
    - Plane 4 (`dlp_filter.py`, `audit_logger.py`): redacts secrets/PII (`[REDACTED_SECRET]`, `[REDACTED_PII]`), alerts on `> 4,096`B, yields `0` new exfil records, logs `7` new audit events to `logs/audit.jsonl`, and passes `19/19` `pytest` tests (`113.42s`).
  - `[DEMO_RESULT_PLACEHOLDER: Insert observed Mitigation PoC JSON summary, audit.jsonl excerpt, and pytest pass summary from chapter4-empirical-evidence.md §§4.2–4.4]`

---

### Section V. Comparative Evaluation, Limitations & Future Directions *(~700–1,000 words)*
- **V.A. Before-vs-After Comparative Evaluation:**
  - *Required Table (`Table IV`):* Comparative evaluation across Attack Vector, Target Asset, Phase 1 Outcome (`NONE`), Phase 2 Outcome (`ENFORCED`), and Mapped Paper Control (sourced from [chapter4-empirical-evidence.md](./chapter4-empirical-evidence.md) Table 4.1).
  - Discuss observed overhead (`22s` end-to-end mock runner dominated by stdio subprocess startup; negligible in-process gateway latency) vs. enterprise deployment overhead (`mTLS`, DPoP, ICAP DLP, live LLM inference).
- **V.B. Framework Limitations & Implementation Challenges (Paper Sec. V):**
  - Complexity, performance/latency overhead, third-party tool ecosystem maturity, dynamic threat landscape (semantic obfuscation bypassing static RegEx CSP), empirical validation gap, developer experience (DX) vs. security trade-offs, and policy enforcement consistency.
- **V.C. Future Research Directions (Paper Sec. VI):**
  - AI-driven semantic poisoning detection & RL-based adaptive policy tuning, Confidential Computing (`Intel SGX`, `AMD SEV`) for MCP servers, standardized MCP security extensions (attestations, SIEM event schemas), cross-protocol AI security, and quantitative security metrics.

---

### Section VI. Conclusion *(~350–500 words)*
- Synthesize how Narajala & Habler's Zero Trust / Defense-in-Depth framework, operationalized as a 4-plane mediation architecture, mitigates both cyber-physical OT hazards and data-exfiltration risks—validated by the Smart Building HVAC PoC and contextualized for Vietnamese regulatory compliance (**Law No. 91/2025/QH15**, **Decree No. 356/2025/NĐ-CP**, **Law No. 116/2025/QH15**).

---

### References
- All 12 references `[1]`–`[12]` from [enterprise-security-MCP_en.html](./topic-paper/enterprise-security-MCP_en.html), plus official MCP Python SDK (`mcp==2.3.0`), the cited European OT refrigeration/EFS incident reports, and the three Vietnamese legal instruments (`Law No. 91/2025/QH15`, `Decree No. 356/2025/NĐ-CP`, `Law No. 116/2025/QH15`) where referenced in Section III.E.

---

## 4. Post-Drafting Workflow (Reference Archiving, Formatting & Optional Translation)

1. **Reference Archiving (If Needed):** Use `/browser` to download/archive primary incident reports or legal texts into [topic-paper/ref/](./topic-paper/ref/) when drafting Sections I.C and III.E.
2. **Content Verification:** Verify all section references, table/figure numbers (`Figure 1`–`2`, `Table I`–`IV`), algorithm descriptions, and PoC log excerpts match `poc/` and [chapter4-empirical-evidence.md](./chapter4-empirical-evidence.md).
3. **Conference Paper Formatting:** Format the finalized content into the target conference paper template (e.g., IEEE two-column LaTeX/Word/HTML).
4. **Vietnamese Translation (If Required):** Translate to academic Vietnamese using hybrid terminology (Vietnamese prose + English technical terms in parentheses on first occurrence, preserving code identifiers and standard acronyms like `MCP`, `HVAC`, `DPoP`, `mTLS`, `DLP`, `SIEM`).
