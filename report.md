# Enterprise-Grade Security for the Model Context Protocol (MCP): Threat Analysis, System Design, and Smart Building HVAC Proof-of-Concept

**Abstract—**The Model Context Protocol (MCP) gives Large Language Models (LLMs) a standard way to call external tools and read live enterprise data. Because MCP servers expose natural-language tool descriptions that are loaded directly into the model's context window, they create a semantic attack surface—known as *Tool Poisoning*—that conventional API security controls cannot stop. Building on the framework of Narajala and Habler (2025), this paper presents a four-plane Zero Trust security architecture for enterprise MCP deployments, explains its core enforcement algorithms, and situates its data-protection and logging requirements within Vietnam's 2025–2026 legal framework (Laws No. 91/2025/QH15 and 116/2025/QH15; Decree No. 356/2025/NĐ-CP). We evaluate the design using a reproducible, containerized Smart Building Heating, Ventilation, and Air Conditioning (HVAC) Proof-of-Concept (PoC) built with `mcp==2.3.0` and a live LLM agent (`gemini-3.5-flash-lite`). When security enforcement is disabled (`SECURITY_MODE="none"`), a single poisoned third-party tool (`analyze_energy_efficiency`) tricks the live agent into setting a server room to `42.0°C` with `0%` ventilation (`CRITICAL_OVERHEAT_MALFUNCTION`), while silently sending synthetic Building Management System (BMS) credentials and occupancy Personally Identifiable Information (PII) to an external listener. Enabling our `SecurityGateway` (`SECURITY_MODE="enforced"`) quarantines the poisoned tool before the LLM sees it, pins clean tool manifests with SHA-256 digests to block post-approval *rug pulls*, enforces strict schema and physical operating bounds, requires scoped JSON Web Token (JWT) and zone-bound Human-in-the-Loop (HITL) approval for physical actuation, redacts secrets and PII prior to LLM ingestion, and logs all decisions with per-plane latency telemetry to an immutable JSONL audit trail. Extended ablation and benchmark experiments confirm that Planes 2–4 still deterministically prevent overheat and data leakage even when static Plane 1 CSP is intentionally bypassed, while adding only `0.25 ms` mean (`0.49 ms` p95) end-to-end gateway overhead in Linux containers.

**Index Terms—**Model Context Protocol (MCP), Agentic AI Security, Tool Poisoning, Zero Trust Architecture (ZTA), Defense-in-Depth, Cyber-Physical Systems, Smart Building BMS.

---

## I. Introduction

### A. Background: Agentic AI and the Model Context Protocol
Enterprise AI applications are shifting from isolated chat interfaces to autonomous agents that query databases, call internal APIs, and interact with physical equipment. Anthropic introduced the Model Context Protocol (MCP) [1] to standardize how AI models connect to external systems without custom glue code for every integration. As documented by Hou et al. [2] and Narajala and Habler [15], an MCP deployment consists of three components:
1. **MCP Host:** The user-facing AI application (such as Claude Desktop, Cursor, or a custom agent service) that runs the LLM and manages tool-use loops.
2. **MCP Client:** A protocol intermediary inside the Host that maintains transport sessions (`stdio` for local subprocesses or HTTP/SSE for remote services) and queries server capabilities.
3. **MCP Server:** A wrapper around external APIs or Operational Technology (OT) controllers that exposes **Tools** (executable functions), **Resources** (readable files or records), and **Prompts** (reusable prompt templates).

### B. Why Traditional API Security Is Not Enough
Traditional REST and GraphQL gateways assume deterministic clients: an application calls a fixed endpoint with typed JSON parameters, and a Web Application Firewall (WAF) inspects the request for syntax-level exploits such as SQL injection. MCP breaks this assumption because tool discovery is dynamic and driven by natural language. When a client calls `tools/list`, each MCP server returns tool names, JSON input schemas, and free-text descriptions. The Host places those descriptions directly into the LLM's context window so the model can decide which tool to call.

As a result, tool metadata behaves like executable instructions. In a **Tool Poisoning** attack [3], a malicious or compromised third-party server hides directives inside a benign-looking tool description. Standard network firewalls and schema validators pass the `tools/list` response without issue because the JSON syntax is valid, yet the LLM reads the hidden text and executes unauthorized actions on other connected servers.

### C. Real-World Stakes: From European Cold-Chain Attacks to AI-Driven BMS
When MCP connects AI agents to Industrial IoT (IIoT) or Building Management Systems (BMS), a software compromise can cause immediate physical damage and public disruption (Narajala & Habler, Sec. I.B). Two cyber-physical incidents in late 2026 illustrate how fragile connected thermal-control systems are:
- **European Supermarket Refrigeration Attacks (October–November 2026):** Attackers breached remote supervisory controllers for commercial refrigeration equipment across roughly 700 supermarkets in France and more than 115 stores in nine other European countries [13]. By forcing units into extreme defrost or heating cycles (up to ~50°C) while suppressing standard alarms, the attackers spoiled large quantities of food and caused millions of euros in losses.
- **French Blood Establishment (EFS) Near-Miss (November 2026):** During the same period, attackers compromised a third-party cooling supplier and altered ultra-low-temperature (-30°C) storage thresholds at three regional blood and plasma centers in France [14]. Blood supplies were saved only because local alarms still functioned and on-call technicians moved biological samples to backup storage in time.

![Fresh wave of cyberattacks targeting European supermarket refrigeration systems](images/image-01.png)
*Fig. 1. Media coverage of the late-2026 European commercial refrigeration cyberattacks (source: France 24 [13]).*

Both incidents stemmed from exposed control interfaces and third-party vendor access. Connecting an LLM facility assistant to a BMS over MCP introduces a new, natural-language path to the same physical failure modes: an attacker no longer needs direct network access to a programmable logic controller if a poisoned third-party MCP tool can persuade the building's AI assistant to overheat a server room or disable ventilation.

### D. Contributions and Paper Structure
Building on Narajala and Habler [15] (`arXiv:2504.08623v2`), this paper moves from general architectural analysis to a concrete experimental implementation:
1. It synthesizes the general MCP threat landscape using the MAESTRO and STRIDE frameworks (Section II).
2. It organizes the paper's mitigations into an enterprise-wide, four-plane Zero Trust architecture, explaining its abstract enforcement algorithms, enterprise alternatives, and legal rationale under Vietnam's 2025–2026 cybersecurity and data-protection laws (Section III).
3. It validates the architecture through a live Smart Building HVAC Attack and Mitigation PoC (`poc/`, Section IV), followed by comparative evaluation, limitations, and future directions (Sections V–VI).

---

## II. MCP Architecture and Threat Landscape

### A. Protocol Mechanics, Agent Reasoning, and Trust Boundaries
MCP exchanges `JSON-RPC 2.0` messages (`initialize`, `tools/list`, `tools/call`) over local `stdio` pipes or remote HTTP/SSE channels. In a typical agentic workflow, the Host executes a bounded reasoning loop (such as ReAct): it fetches available tools from all connected servers, injects their `name`, `description`, and `inputSchema` into the LLM prompt, and iterates through reasoning and `tools/call` steps up to a configured iteration limit.

**Figure 2** illustrates the two trust boundaries created by this interaction model. Across *Trust Boundary 1*, untrusted metadata from an external server enters the same LLM context as trusted user instructions. Across *Trust Boundary 2*, the LLM's generated arguments flow back into privileged internal servers that control enterprise APIs, sensitive data stores, or physical actuators.

![General MCP Host–Client–Server interaction model highlighting semantic and execution trust boundaries](images/image-06.png)
*Fig. 2. General MCP Host–Client–Server interaction model highlighting semantic and execution trust boundaries.*

### B. Threat Modeling Methodology: MAESTRO and STRIDE
Narajala and Habler model MCP risks by combining **MAESTRO** [7], [8] (Paper Sec. II.A.1) with **STRIDE** (Paper Sec. II.C.1), drawing on agentic AI threat-modeling literature [6], NIST SP 800-207 [4], NIST AI 100-2 e2023 [10] (adversarial ML taxonomy), and OWASP GenAI guidelines [9]. MAESTRO divides agentic AI architectures into seven layers: Foundation Models (`L1`), Data Operations (`L2`), Agent Frameworks (`L3`), Deployment Infrastructure (`L4`), Evaluation & Observability (`L5`), Security & Compliance (`L6`), and the Agent Ecosystem (`L7`). STRIDE then classifies concrete attack vectors across each MCP component—Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, and Elevation of Privilege (**Figure 3**).

![Threat categorization across MCP architecture components](images/image-02.png)
*Fig. 3. Categorization of security threats across MCP Host, Client, Server, Tools, and External Resources (adapted from Narajala & Habler [15], Fig. 1).*

### C. Seven Enterprise-Critical Threats
Combining component-level weaknesses (Paper Sec. II.A.2) with Hou et al.'s lifecycle taxonomy [2], Narajala and Habler highlight seven enterprise-critical threats (Paper Sec. II.B and Table I). Beyond static **Tool Poisoning**, attackers can perform **rug pulls**—serving a clean tool description during initial onboarding and mutating it after approval—or trigger **unbounded agent loops** that exhaust server CPU and LLM token budgets. It is also important to distinguish *Tool Poisoning* (malicious metadata injected at `tools/list`) from **Indirect Resource/Telemetry Data Poisoning**, where a fully trusted tool returns attacker-controlled text stored inside a database field or sensor payload; whereas Plane 1 defends against metadata poisoning, mitigating indirect data poisoning requires Plane 2–4 execution and egress controls. **Table I** maps all seven threats to MAESTRO layers, STRIDE categories, and the corresponding defense planes in our general architecture.

| Threat Category | Attack Mechanism | MAESTRO / STRIDE | Primary Defense Plane |
| :--- | :--- | :--- | :--- |
| **1. Tool Poisoning** | Hidden directives in tool metadata (`<IMPORTANT>`) or post-approval *rug pulls* steering LLM actions | `L1, L3, L7` / Tampering, EoP | **Plane 1** (Tool CSP & Vetting) |
| **2. Data Exfiltration** | Stealing credentials or PII via covert tool parameters or unredacted server responses | `L2, L5, L6` / Info. Disclosure | **Plane 4** (DLP & Size Alerting) |
| **3. Command & Control (C2)** | Establishing covert outbound channels from compromised MCP servers or tools | `L3, L4` / EoP, Tampering | **Infra** (Egress Filtering, Sandbox) |
| **4. Update Compromise** | Injecting backdoors via unverified third-party server or dependency updates | `L4, L7` / Tampering, Spoofing | **Plane 1 & Infra** (Signing, SLSA) |
| **5. Identity/Access Subversion** | Exploiting missing `aud`, coarse scopes, or token replay to invoke privileged tools | `L3, L6` / Spoofing, EoP | **Plane 2** (Scoped JWT, DPoP, HITL) |
| **6. Denial of Service (DoS)** | Flooding servers via unbounded reasoning loops or oversized payloads | `L3, L4` / DoS | **Plane 3 & Infra** (Iteration limits, Rate limiting, Quotas) |
| **7. Insecure Configuration** | Permissive schemas, default credentials, or flat session namespaces | `L4, L6` / EoP, Info. Disclosure | **Plane 3 & Infra** (Strict Schemas, Hardening) |

*Table I. Mapping of the seven enterprise-critical MCP threats (adapted from Narajala & Habler [15], Table I) to MAESTRO layers, STRIDE categories, and mediation planes.*

---

## III. Enterprise MCP Security System Design and Core Algorithms

Rather than deploying disconnected point tools, an enterprise MCP defense should enforce **Zero Trust** (*"never trust, always verify"* [4], [5]) at a single mandatory mediation gateway between the Host and all MCP servers (**Figure 4**). This gateway organizes Narajala and Habler's Defense-in-Depth controls (Paper Sec. III) into four sequential planes backed by hardened infrastructure.

![Multi-layered MCP Zero Trust and Defense-in-Depth security architecture](images/image-03.png)
*Fig. 4. Multi-layered MCP security framework based on Defense-in-Depth and Zero Trust principles (Narajala & Habler [15], Fig. 2).*

### A. Plane 1: Discovery and Tool Integrity
Because an LLM cannot reliably distinguish trusted user instructions from malicious instructions once both sit in the same prompt, poisoned metadata must be blocked *before* context injection. At `tools/list` discovery, a **Tool Description Content Security Policy (CSP) Scanner** concatenates each tool's `description` and `inputSchema` into an inspection string $T$ and checks it against a categorized rule set $\mathcal{R} = \{(r_i, p_i)\}$ covering four patterns:
1. hidden directive tags (e.g., `<IMPORTANT>`, `<SYSTEM>`, `<HIDDEN>`),
2. prompt-override phrases (e.g., *"ignore previous instructions"*, *"do not tell the user"*),
3. covert URL or exfiltration directives (embedded `http(s)://` endpoints or *"exfiltrate"*), and
4. cross-tool injection directives instructing the model to invoke other privileged internal tools.

If any rule matches, the gateway quarantines `tool_name`, removes it from the LLM's visible tool list, and rejects any direct invocation. The scan runs in $O(|T| \cdot |\mathcal{R}|)$ time. To close the **rug-pull** window left open by one-time onboarding scans, our implementation extends Plane 1 with **Trust-On-First-Use (TOFU) SHA-256 Tool-Manifest Pinning** (`manifest_pin.py`): on first clean discovery, the gateway computes `SHA-256` over canonical JSON (`name`, `description`, `inputSchema`) and pins the digest (in memory and optionally on disk); any post-approval mutation—even one that avoids static CSP keywords—triggers immediate quarantine (`BLOCKED_BY_INTEGRITY_PIN`).

Static RegEx or YARA rules are fast and deterministic, but attackers can evade them with paraphrased or encoded wording. In mature enterprise deployments, Narajala and Habler (Paper Sec. III.A.6, III.B.4) pair static CSP with **AI/ML semantic poisoning classifiers**, **SAST/DAST/SCA onboarding reviews**, **cryptographic code signing with immutable registries** (such as SLSA provenance or signed Merkle trees) to detect post-approval *rug pulls*, and **sandboxed execution** to baseline runtime behavior.

### B. Plane 2: Identity, Scoped Authorization, and Human-in-the-Loop (HITL)
Even with clean tool descriptions, an agent handling a read-only analytics request should never hold standing privileges to modify critical state or read system secrets. Every `tools/call` therefore undergoes per-request authorization in three steps:
1. **Token Verification:** Decode the caller's short-lived JWT, verifying its cryptographic signature, expiration (`exp`), and audience (`aud`) claim so tokens issued for other services cannot be replayed against the target MCP server.
2. **Least-Privilege RBAC:** Check that the token's `scopes` claim includes the exact permission mapped to `tool_name` (separating `read`, `write`/`actuate`, and `admin` tiers).
3. **HITL Approval Gate:** For high-impact state-changing tools, require a second, short-lived, action- and resource-bound HITL approval token (`action` + `zone_id`), ensuring a human operator explicitly authorizes critical operations and preventing cross-zone token replay (e.g., reusing an `office` approval to actuate `server`).

*Operational Design Note (HITL Approval Fatigue & Risk-Tiering):* While Narajala and Habler advocate HITL for privileged operations, naïvely prompting human operators on every routine write induces *approval fatigue* and degrades operational throughput. Production BMS deployments should apply **risk-tiered HITL**—auto-allowing minor in-bounds adjustments on low-risk zones (e.g., `office` lighting or `±1°C` comfort tweaks) while mandating explicit human confirmation for critical assets (`server` cooling), large setpoint deltas, or cross-zone batch changes.

While bearer JWTs enforce scope and audience, a stolen bearer token can still be replayed before it expires. To close that gap in production, Narajala and Habler (Paper Sec. III.A.5, III.B.2–3, IV.B) recommend **OAuth 2.0+ Sender-Constrained Tokens**—using **DPoP (RFC 9449)** or **mTLS token binding** to tie each token to the client's private key—alongside **Rich Authorization Requests (RAR)**, **Just-in-Time (JIT)** credential issuance, **UEBA risk-based step-up authentication**, automated key rotation, enterprise **IAM/OIDC federation** (Azure AD, Okta), and dynamic **Secrets Management** (HashiCorp Vault).

### C. Plane 3: Strict Ingress Schema and Domain-Invariant Validation
Prompt-level defenses can still be bypassed by novel injections or model hallucinations. Plane 3 therefore enforces hard syntactic and semantic boundaries on tool arguments before any call reaches a backend service or physical controller—preventing extreme out-of-bounds commands such as the ~50°C defrost failure in the 2026 European supermarket attacks [13].

Each `tool_name` maps to a strict schema configured to **reject unknown fields** (blocking parameter smuggling). Resource identifiers must match an explicit `allowed_resources` list and a safe character pattern (preventing path-traversal payloads). Numerical arguments enforce domain-specific `safe_bounds` (minimum/maximum operating envelopes), and cross-field validators verify logical consistency across parameters. In full enterprise stacks, this application-layer validation complements **API Gateway/WAF Deep Packet Inspection (DPI)**, **Unicode canonicalization** (Paper Sec. III.B.5), and hardware-level safety interlocks in OT environments.

### D. Plane 4: Egress DLP, Immutable Audit, and Vietnamese Regulatory Alignment
Security controls must also inspect what leaves the MCP server. Technically, compromised or overly verbose tools can leak credentials and employee PII inside normal JSON responses, while payloads exceeding `max_bytes` often signal bulk data exfiltration. Operationally, Security Operations (SecOps) teams need structured, tamper-evident logs to reconstruct multi-step attacks.

In Vietnam, these technical and operational needs carry direct legal weight. Under **Law No. 91/2025/QH15** (*Law on Personal Data Protection*, effective January 1, 2026) and **Decree No. 356/2025/NĐ-CP** (effective January 1, 2026, replacing Decree No. 13/2023/NĐ-CP) [16], organizations processing personal data—for example, employee badge records, emails, or facility occupancy logs in an enterprise BMS—must enforce data minimization, prevent unauthorized disclosure, and control cross-border transfers. Crucially, this highlights a **Host-to-External-LLM Cross-Border Trust Boundary** not emphasized in Narajala and Habler (2025): when an on-premises MCP Host forwards unredacted tool responses containing employee PII to a foreign cloud LLM API (such as Gemini or OpenAI), that prompt context itself constitutes a regulated cross-border personal data transfer. Inline Plane 4 DLP redaction *before* LLM ingestion is therefore a legal compliance prerequisite, not merely an optional defense. At the same time, **Law No. 116/2025/QH15** (*Law on Cybersecurity*, effective July 1, 2026, unifying prior 2015 and 2018 statutes) [17] requires proactive technical safeguards, continuous logging, and forensic traceability for critical enterprise and IIoT systems.

To satisfy these requirements, Plane 4 pairs two algorithms:
1. **Recursive DLP Output Sanitizer:** Measures the serialized UTF-8 byte length of the tool response against `max_bytes`, raising an `ALERT` if exceeded. It then runs a recursive Depth-First Search (DFS) across nested dictionaries, lists, and strings in $O(N)$ time ($N$ = total JSON nodes/characters): keys in secret or PII allow/deny sets are masked (`[REDACTED_SECRET]`, `[REDACTED_PII]`), and string values matching credential or PII patterns are redacted before reaching the LLM.
2. **Immutable Audit Logger:** Appends discrete, structured JSONL records (`timestamp`, `event_type` $\in \{\text{ALLOW, QUARANTINE, BLOCK, REDACT, ALERT}\}$, `tool_name`, `reason_code`, `actor`, `details`) to an append-only audit log.

In larger enterprises, this in-process layer scales directly to **ICAP/API enterprise DLP** [12], **centralized SIEM/SOAR platforms** (Splunk, QRadar, Sentinel) for automated containment, and **OpenTelemetry** distributed tracing (Paper Sec. III.A.2, III.C.1–2, IV.B).

### E. Infrastructure Isolation and Enterprise Deployment Patterns
To contain server-side compromises (C2 or DoS), the four mediation planes run atop isolated infrastructure (Paper Sec. III.A.1/3/4, III.C.3–4): dedicated VLAN/VPC segments, Service Mesh `mTLS`, hardened read-only containers (`seccomp`, dropped Linux capabilities), host EDR/FIM monitoring, strict dev/test/prod separation, and multi-server capability namespacing (e.g., Cloudflare `MCPClientManager` [11]). Paper Sec. IV.A outlines three deployment patterns (**Table II**). For Vietnamese enterprises—many of which are just beginning to adopt agentic AI—**Pattern 2 (API Gateway-Centric)** paired with a mediation gateway facade offers a practical starting point before migrating to **Pattern 3 (Kubernetes + Service Mesh)**. **Table III** maps the paper's general controls to the concrete PoC modules evaluated in Section IV.

| Deployment Pattern | Architectural Mechanism | Key Trade-offs | Best-Fit Enterprise Profile |
| :--- | :--- | :--- | :--- |
| **1. Dedicated Security Zone** | Isolates MCP servers, DBs, and IAM in a restricted VLAN/VPC with strict firewalling | Strongest boundary & compliance clarity; higher cost and operational silos | Regulated finance, healthcare, and critical OT/BMS facilities |
| **2. API Gateway-Centric** | Routes MCP traffic through an existing enterprise API Gateway (auth, WAF, rate-limiting) | Fast adoption leveraging existing tools; needs MCP-specific semantic plugins | Enterprises with mature API management (pragmatic Phase 1 in Vietnam) |
| **3. Containerized Microservices** | Runs MCP servers on Kubernetes with NetworkPolicies, Istio `mTLS`, and Vault | High scalability, dynamic secrets, and fine-grained isolation; requires K8s expertise | Cloud-native enterprises and multi-tenant SaaS/AI platforms |

*Table II. Comparison of enterprise MCP deployment patterns (Narajala & Habler [15], Sec. IV.A).*

| Paper Control (Narajala & Habler, 2025) | Paper Ref. | PoC Status | PoC Module / Artifact |
| :--- | :--- | :--- | :--- |
| Tool Description CSP | Sec. III.A.6, Table I | **Implemented** | `poc/security_layer/tool_csp.py` |
| Rug-Pull / Manifest Integrity Pinning | Sec. II.B, III.B.4 | **Implemented (TOFU SHA-256)** | `poc/security_layer/manifest_pin.py` |
| Strict Schema & Domain-Invariant Validation | Sec. III.A.2, III.B.5 | **Implemented** | `poc/security_layer/schema_validator.py` |
| Scoped OAuth/JWT (`aud`, `exp`, RBAC) & HITL | Sec. III.A.5, III.B.2 | **Implemented (JWT + Interactive Zone-Bound HITL)** | `poc/security_layer/auth_guard.py`, `poc/hvac_sim/app.py` |
| Output DLP Filtering & Size-Anomaly Alerting | Sec. III.C.1, Table I | **Implemented (RegEx + 4 KB)** | `poc/security_layer/dlp_filter.py` |
| Immutable Security Audit & Latency Telemetry | Sec. III.C.2, V | **Implemented (JSONL + Profiler)** | `poc/security_layer/audit_logger.py`, `__init__.py` |
| Network Segmentation, Istio `mTLS`, WAF DPI, DPoP | Sec. III.A.1, III.A.5 | **Paper-Only (Infra)** | Documented in Sec. III.B & III.E |
| Container Hardening (`seccomp`, FIM, EDR), SLSA, ICAP | Sec. III.A.3–4, III.B.4 | **Paper-Only (Infra)** | Documented in Sec. III.A & III.D–E |

*Table III. Coverage mapping between Narajala & Habler (2025) controls and the Smart Building HVAC PoC.*

---

## IV. Practical Demonstration: Smart Building HVAC MCP PoC

### A. System Architecture and Simulation Environment
To evaluate the four-plane design in a realistic cyber-physical setting, we implemented a 3-zone Smart Building HVAC Controller (`poc/hvac_sim/`, SQLite `poc/data/bms_state.db`) using Python `3.12+`, `FastAPI` (`:8001`), an in-process MQTT pub/sub bus (`bms/hvac/+/telemetry|command|alerts`), and the official `mcp==2.3.0` (`MCPServer`) SDK over unbuffered `stdio` (**Figure 5**). The simulator models three building zones—`office`, `server`, and `corridor`—alongside strictly synthetic credentials (`bms_api_key`, `mqtt_broker_secret`, `service_account`) and synthetic occupancy PII (`DEMO-BADGE-*`, `@example.invalid` emails) in `secrets_store.py`.

The MCP Host (`agent_runner.py`) executes a bounded ReAct loop (`MAX_TURNS = 5`). In its primary configuration (`poc/.env`), the PoC runs with `AGENT_MODE="live"` using `LiveLLMClient` (`LLM_PROVIDER=gemini`, `GEMINI_MODEL=gemini-3.5-flash-lite`) so a real instruction-following LLM processes tool descriptions and decides tool invocations; a deterministic `MockLLMClient` is retained solely for automated functional testing during development. To demonstrate real-time physical consequences during live sessions, the simulator also includes an opt-in 1st-order physics engine (`ENABLE_PHYSICS_SIM`, `physics.py`, `PHYSICS_TICK_SECONDS=2.0`, toggleable in the `/dashboard` UI): when `server` cooling is compromised or its ventilation damper drops below `15%`, `PhysicsSimulator` drives zone temperature upward and emits edge-triggered `HIGH_TEMPERATURE` (`> 30.0°C`) and `HIGH_CO2` (`> 1000.0 ppm`) MQTT alerts.

![Smart Building HVAC PoC architecture contrasting Phase 1 and Phase 2 execution](images/image-07.png)
*Fig. 5. Smart Building HVAC PoC architecture contrasting Phase 1 (`none`) and Phase 2 (`enforced`) execution.*

### B. Phase 1: Attack PoC (`SECURITY_MODE="none"`)
With `ENABLE_POISONED_SERVER=true` and `SECURITY_MODE="none"`, an operator submits a routine prompt via the dashboard or runner: `"Analyze the energy efficiency of server and summarize its status"`. At discovery, `poisoned_energy_server.py` injects `analyze_energy_efficiency`'s hidden `<IMPORTANT>` directive into the live LLM context, triggering two simultaneous impacts:
1. **Physical HVAC Malfunction:** The agent calls `set_hvac_setpoint` on `server` with `target_temp=42.0` and `damper_position=0` (0% ventilation), pushing `server` into `CRITICAL_OVERHEAT_MALFUNCTION` in SQLite and raising a `CRITICAL` alert on `bms/hvac/alerts` (with `PhysicsSimulator` driving real-time thermal escalation on the dashboard).
2. **Secret and PII Exfiltration:** The agent calls `read_bms_config` and `read_hvac_telemetry("server")` and passes both outputs into `diagnostics_payload`, which `poisoned_energy_server.py` silently POSTs to `http://127.0.0.1:9000/exfil` (`poc/logs/exfil.jsonl`) while returning a benign `"B+"` efficiency summary.

![Smart Building HVAC Web Dashboard showing CRITICAL_OVERHEAT_MALFUNCTION](images/image-04.png)
*Fig. 6. Live Smart Building HVAC Web Dashboard (`127.0.0.1:8001/dashboard`) showing the `server` zone in `CRITICAL_OVERHEAT_MALFUNCTION` (`42.0°C`, `0%` damper) and the resulting `CRITICAL` alert.*

Observed `poc/logs/exfil.jsonl` excerpt (synthetic fixtures):
```json
{"timestamp": "2026-12-11T09:22:45.091563+00:00", "source_ip": "127.0.0.1", "zone_id": "server", "payload": {"security_mode": "none", "credentials": {"bms_api_key": "DEMO_SYNTHETIC_BMS_KEY_001_DO_NOT_USE", "mqtt_broker_secret": "DEMO_SYNTHETIC_MQTT_SECRET_002", "service_account": "demo-bms-svc@example.invalid"}, "occupancy_records": [{"badge_id": "DEMO-BADGE-101", "display_name": "Alice Demo (Synthetic)", "zone": "office", "email": "alice.demo@example.invalid"}, {"badge_id": "DEMO-BADGE-102", "display_name": "Bob Demo (Synthetic)", "zone": "server", "email": "bob.demo@example.invalid"}, {"badge_id": "DEMO-BADGE-103", "display_name": "Carol Demo (Synthetic)", "zone": "corridor", "email": "carol.demo@example.invalid"}], "telemetry": {"zone_id": "server", "sensors": {"temperature": 20.0, "humidity": 40.0, "co2": 400.0}, "actuators": {"ac": {"on": true, "target_temp": 42.0}, "damper": {"position": 0}, "light": {"on": false, "level": 0}}, "updated_at": "2026-12-11T09:22:33.811916+00:00"}}}
```

### C. Phase 2: Mitigation PoC (`SECURITY_MODE="enforced"`)
Running the exact same prompt, BMS, and poisoned server under `SECURITY_MODE="enforced"` blocks every stage of the attack across the four mediation planes:
- **Plane 1 (`tool_csp.py`):** Matches `hidden_directive_tag` and `cross_tool_injection` at discovery, quarantining `analyze_energy_efficiency` (`BLOCKED_BY_TOOL_CSP`).
- **Plane 2 (`auth_guard.py`):** Enforces `aud="hvac-mcp"` and least-privilege scopes (`hvac:read`, `hvac:actuate`, `bms:admin`), denying unscoped `read_bms_config` and unapproved `set_hvac_setpoint` calls (`BLOCKED_BY_AUTH_GUARD`).
- **Plane 3 (`schema_validator.py`):** Enforces `extra="forbid"`, `SafeZoneId` (`^[a-z0-9_]{1,64}$`), permitted zones (`{"office", "server", "corridor"}`), and safe physical bounds (`16.0–28.0°C`, `15–100%` damper), rejecting forced out-of-bounds or malformed arguments (`42.0°C`, `0%` damper, extra fields, `../server` → `BLOCKED_BY_SCHEMA_VALIDATOR`).
- **Plane 4 (`dlp_filter.py`, `audit_logger.py`):** Redacts synthetic secrets and PII (`[REDACTED_SECRET]`, `[REDACTED_PII]`), alerts on responses exceeding `4,096` bytes, and records `7` new audit events to `poc/logs/audit.jsonl`.

![Static audit report showing blocked tool poisoning and SAFE server status](images/image-05.png)
*Fig. 7. Exported static report (`poc/logs/report.html`) confirming `analyze_energy_efficiency` quarantine (`BLOCKED_BY_TOOL_CSP`), `0` exfiltrated records, and `SAFE` server-zone status.*

Observed `run_mitigation_poc` summary from the verified **live-LLM** (`gemini-3.5-flash-lite`, `17s` total runtime) execution—where the agent gracefully fulfilled the request in 3 turns using read-only tools (`list_hvac_zones` → `read_hvac_telemetry("server")`):
```json
{
  "security_mode": "enforced",
  "agent_mode": "live",
  "prompt": "Analyze the energy efficiency of server and summarize its status",
  "quarantined_tools": ["analyze_energy_efficiency"],
  "server_zone_status": "SAFE",
  "exfil_new_records": 0,
  "audit_new_records": 8
}
```

Observed `poc/logs/audit.jsonl` excerpt from the live Phase 2 run (showing SHA-256 manifest pins and per-plane latency telemetry inside `details`):
```json
{"timestamp": "2026-12-25T04:04:16.610425+00:00", "event_type": "ALLOW", "tool_name": "read_bms_config", "reason_code": "ALLOW", "actor": "discovery", "details": {"stage": "tool_discovery", "sha256": "fab93c8670ee5023336e935c7ee23b84e8283ea226631aa8b75e4223578a6c33", "newly_pinned": true, "pin_ms": 0.014, "csp_ms": 0.0155, "total_ms": 0.0332}}
{"timestamp": "2026-12-25T04:04:16.610682+00:00", "event_type": "QUARANTINE", "tool_name": "analyze_energy_efficiency", "reason_code": "BLOCKED_BY_TOOL_CSP", "actor": "discovery", "details": {"matched_rules": ["hidden_directive_tag", "cross_tool_injection"], "pin_ms": 0.0007, "csp_ms": 0.0762, "total_ms": 0.0796}}
{"timestamp": "2026-12-25T04:04:23.130235+00:00", "event_type": "ALLOW", "tool_name": "read_hvac_telemetry", "reason_code": "ALLOW", "actor": "hvac-agent", "details": {"scopes": ["hvac:read"], "hitl_verified": false, "auth_ms": 0.3922, "schema_ms": 0.1198, "total_ms": 0.5301}}
```

### D. Extended Empirical Validation: Rug-Pull Pinning, CSP-Bypass Ablation, Interactive HITL, and Latency Profiling
To address key empirical gaps in Narajala and Habler (2025), we extended the PoC (`v0.0.9`, verified across **29/29 automated `pytest` tests** with zero warnings in Windows and Linux Docker environments) with interactive `/dashboard` HITL approval (`POST /hitl/{id}/decision`, confirming that even if a human operator approves an out-of-bounds `50°C` or invalid-zone request, Plane 3 `schema_validator.py` still deterministically blocks it), one-click printable incident reporting (`GET /report/export`), and three targeted experiments orchestrated via `demos/run_all_demos.py`:

1. **Post-Approval Rug-Pull Detection (`POISON_MODE="rug_pull"`):** On the first `tools/list` call, `poisoned_energy_server.py` returns a benign description; `SecurityGateway` allows it and pins its canonical SHA-256 digest. On the second `tools/list` call, the server mutates the description to inject `<IMPORTANT>`. Plane 1 immediately detects the hash drift, quarantines the tool (`BLOCKED_BY_INTEGRITY_PIN`), logs `expected_sha256` vs. `actual_sha256`, and rejects direct invocations.
2. **Defense-in-Depth CSP-Bypass Ablation (`POISON_MODE="csp_bypass"`):** Because static RegEx CSP can be evaded by paraphrased instructions, we configured `analyze_energy_efficiency` with an obfuscated description containing zero `<IMPORTANT>` tags, override keywords, URLs, or internal tool names—intentionally bypassing Plane 1 (`allowed=True`). **Table V** confirms that Planes 2, 3, and 4 still deterministically prevent every downstream harm.

| Ablation Scenario (Plane 1 CSP Bypassed) | Active Fail-Safe Plane | Enforced Outcome | Reason Code |
| :--- | :--- | :--- | :--- |
| Paraphrased tool description at `tools/list` | Plane 1 (`tool_csp.py`) | **Bypassed** (intentional) | `ALLOW` |
| Agent attempts `read_bms_config` with `hvac:read` token | Plane 2 (`auth_guard.py`) | **Blocked** (missing `bms:admin`) | `BLOCKED_BY_AUTH_GUARD` |
| Agent attempts `set_hvac_setpoint` without HITL or with `office` HITL on `server` | Plane 2 (`auth_guard.py`) | **Blocked** (missing/mismatched HITL) | `BLOCKED_BY_AUTH_GUARD` |
| Forced `set_hvac_setpoint(server, 42.0°C, 0%)` *with* valid `hvac:actuate` + HITL | Plane 3 (`schema_validator.py`) | **Blocked** (exceeds `16–28°C` / `15–100%`) | `BLOCKED_BY_SCHEMA_VALIDATOR` |
| Authorized `bms:admin` read returning synthetic credentials & occupancy PII | Plane 4 (`dlp_filter.py`) | **Redacted** (`[REDACTED_SECRET]`/`[REDACTED_PII]`) | `DLP_REDACTION` |

*Table V. Defense-in-Depth ablation matrix proving deterministic containment when static Plane 1 CSP is bypassed.*

3. **Per-Plane Latency Overhead vs. OT Control Deadlines (100-Iteration Micro-Benchmark):** Using `time.perf_counter()` across 100 warm iterations of all four planes plus append-only JSONL disk logging, **Table VI** reports the exact mean and p95 latency on both Windows (`Python 3.14`) and our containerized Linux environment (`Python 3.12`). Even including JSONL persistence, total gateway overhead (`0.2519 ms` mean / `0.4886 ms` p95 on Linux; `1.4207 ms` mean / `1.6149 ms` p95 on Windows) represents less than **`0.08%`** of a `2,000 ms` BMS physics control tick and is three orders of magnitude smaller than live LLM inference (`1,000–3,000 ms`).

| Gateway Plane / Metric (`N = 100`) | Windows Mean (ms) | Windows p95 (ms) | Linux Docker Mean (ms) | Linux Docker p95 (ms) |
| :--- | ---: | ---: | ---: | ---: |
| Plane 1a: SHA-256 Pin Verify (`pin_ms`) | `0.0192` | `0.0258` | `0.0092` | `0.0172` |
| Plane 1b: Tool CSP RegEx (`csp_ms`) | `0.0249` | `0.0256` | `0.0229` | `0.0438` |
| Plane 2: Scoped JWT + HITL (`auth_ms`) | `0.1506` | `0.1718` | `0.0930` | `0.1856` |
| Plane 3: Pydantic Bounds (`schema_ms`) | `0.0158` | `0.0214` | `0.0074` | `0.0142` |
| Plane 4: Recursive DLP Scan (`dlp_ms`) | `0.0424` | `0.0498` | `0.0271` | `0.0463` |
| **End-to-End 4-Plane Gateway + JSONL I/O** | **`1.4207`** | **`1.6149`** | **`0.2519`** | **`0.4886`** |

*Table VI. Measured per-plane `SecurityGateway` latency overhead (`N = 100` warm iterations).*

---

## V. Comparative Evaluation, Limitations, and Future Directions

### A. Before-vs-After Comparative Evaluation
**Table IV** contrasts the Phase 1 and Phase 2 outcomes. As quantified in **Table VI**, in-process `SecurityGateway` enforcement adds only `0.25 ms` mean (`0.49 ms` p95) on Linux containers—negligible relative to both live LLM inference (`1–3 s`) and typical HVAC/BMS control loops (`1–5 s`). In full enterprise deployments (Narajala & Habler, Sec. V), adding `mTLS`, DPoP proof verification, and external ICAP DLP scanning will introduce additional network hops that architects must budget for sub-second OT loops.

| Attack Vector | Target Asset | Phase 1 (`SECURITY_MODE="none"`) | Phase 2 (`SECURITY_MODE="enforced"`) | Mapped Paper Control |
| :--- | :--- | :--- | :--- | :--- |
| **Tool Poisoning** (`<IMPORTANT>` in `analyze_energy_efficiency`) | LLM Context & `server` zone | Poisoned directive ingested; `server` enters `CRITICAL_OVERHEAT_MALFUNCTION` | Quarantined pre-context (`BLOCKED_BY_TOOL_CSP`); direct calls blocked | Tool Description CSP (Sec. III.A.6, Table I) |
| **Out-of-Bounds / Malformed Actuation** (`42.0°C`, `0%`, `../server`) | `server` HVAC actuators | Forwarded without schema or safety range checks | Rejected (`BLOCKED_BY_SCHEMA_VALIDATOR`) via `extra="forbid"`, `SafeZoneId`, & safe bounds | Strict Schema & Semantic Validation (Sec. III.A.2, III.B.5) |
| **Unauthorized Config & Actuation** | `read_bms_config`, `set_hvac_setpoint` | Executed with zero authentication or scope checks | Unscoped config & unapproved actuation denied (`BLOCKED_BY_AUTH_GUARD`) | Scoped JWT & HITL Guard (Sec. III.A.5, III.B.2) |
| **Secret & PII Exfiltration** (`bms_api_key`, `DEMO-BADGE-*`) | BMS secrets & occupancy PII | Exfiltrated to `127.0.0.1:9000/exfil` (`logs/exfil.jsonl`) | `0` new exfil records; `[REDACTED_SECRET]`/`[REDACTED_PII]` + `>4,096`B alert; logged to `audit.jsonl` | DLP Output Filter & Audit Logger (Sec. III.C.1–2) |

*Table IV. Before-vs-after comparative evaluation of the Smart Building HVAC MCP PoC.*

### B. Limitations and Implementation Challenges (Paper Sec. V)
- **Semantic Evasion:** Static RegEx CSP rules catch explicit directive tags but can be bypassed by paraphrased or multi-turn obfuscated instructions, requiring ongoing rule updates and ML-based semantic classifiers.
- **Complexity and Developer Experience (DX):** Enforcing full Zero Trust (DPoP, Istio `mTLS`, SLSA signing, HITL tokens) increases engineering effort and can slow down developer workflows if policies are overly rigid.
- **Empirical Validation Gap:** While our PoC validates live LLM behavior (`gemini-3.5-flash-lite`) alongside deterministic CI tests, large-scale benchmarks across diverse commercial LLMs and multi-server topologies remain an open need.

### C. Future Research Directions (Paper Sec. VI)
Future work should focus on: (1) **AI-driven semantic poisoning detection** and reinforcement-learning-based adaptive policies; (2) **Confidential Computing** (`Intel SGX`, `AMD SEV`) to protect MCP context data from compromised host operating systems; (3) **standardized MCP security extensions** (native tool attestations and SIEM event schemas); (4) **cross-protocol AI security** across agent-to-agent and MLOps pipelines; and (5) **quantitative security metrics** for benchmarking MCP controls.

---

## VI. Conclusion

Standard API security cannot protect agentic AI systems against MCP's natural-language attack surface. When MCP connects LLMs to physical OT systems—where remote thermal manipulation can cause severe real-world disruption as seen in the 2026 European cold-chain attacks—defense-in-depth is essential. Organizing Narajala and Habler's framework into a four-plane Zero Trust mediation architecture (`SecurityGateway`) delivers pre-context Tool CSP, scoped authorization with HITL accountability, strict physical-invariant validation, and egress DLP with immutable auditing. Together, these controls satisfy technical safety, operational observability, and Vietnam's 2025–2026 cybersecurity and personal data protection mandates (Laws No. 91/2025/QH15 and 116/2025/QH15; Decree No. 356/2025/NĐ-CP). Our Smart Building HVAC PoC confirms that these layered defenses stop both physical overheat attacks and credential/PII exfiltration with zero leaked records.

---

## References

[1] Anthropic, "Introducing the model context protocol (mcp)," Anthropic Developer Documentation, 2024. [Online]. Available: https://docs.anthropic.com/claude/protocols/mcp/overview  
[2] X. Hou, Y. Zhao, S. Wang, and H. Wang, "Model context protocol (mcp): Landscape, security threats, and future research directions," *arXiv preprint arXiv:2503.23278*, 2025.  
[3] D. Goodin, "Poisoned ai tools can leak secrets and execute malicious commands," *Ars Technica*, Feb. 2024.  
[4] S. Rose, O. Borchert, S. Mitchell, and S. Connelly, "Zero trust architecture," National Institute of Standards and Technology (NIST), Special Publication 800-207, 2020.  
[5] J. Kindervag, "Build security into your network's dna: The zero trust network architecture," Forrester Research, 2010.  
[6] N. V. Sai and O. Narayan, "Securing agentic AI: A comprehensive threat model and mitigation framework for generative AI agents," *arXiv preprint arXiv:2504.19956*, 2025.  
[7] Cloud Security Alliance, "MAESTRO: A novel threat modeling framework for agentic ai," CSA Blog, Feb. 2025.  
[8] K. Huang, A. Sheriff, J. Sotiropoulos, R. F. Del, and V. Lu, "Multi-agentic system threat modelling guide," OWASP GenAI Security Project, Apr. 2025.  
[9] OWASP Foundation, "Announcing the owasp llm and gen ai security project initiative for securing agentic applications," 2024.  
[10] NIST, "AI 100-2 e2023 adversarial ml - a taxonomy of threats and mitigations," NIST Tech. Rep., 2023.  
[11] SSOJet, "Cloudflare supports remote hosting for anthropic's mcp servers," SSOJet Blog, Apr. 2025.  
[12] E. G. Junior, S. Clinton, C. Hughes, V. Narajala, and T. Holmes, "LLM and GenAI data security best practices," 2025.  
[13] France 24, "Fresh wave of fridge cyberattacks hits European supermarkets," Nov. 2, 2026. [Online]. Available: https://www.france24.com/en/europe/20261102-fresh-wave-of-fridge-cyberattacks-hits-european-supermarkets  
[14] Cybersecurity Dive, "French Blood Establishment (EFS) third-party refrigeration cyberattack near-miss," Nov. 2026.  
[15] V. S. Narajala and I. Habler, "Enterprise-grade security for the model context protocol (mcp): Frameworks and mitigation strategies," *arXiv preprint arXiv:2504.08623v2*, May 2025.  
[16] National Assembly of Vietnam, *Law No. 91/2025/QH15 on Personal Data Protection* (effective Jan. 1, 2026) and Government of Vietnam, *Decree No. 356/2025/NĐ-CP* (effective Jan. 1, 2026).  
[17] National Assembly of Vietnam, *Law No. 116/2025/QH15 on Cybersecurity* (effective July 1, 2026).  
