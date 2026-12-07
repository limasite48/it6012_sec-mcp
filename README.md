# Enterprise-Grade Security for the Model Context Protocol (MCP) — Smart Building HVAC PoC

**Course:** IT6012 – Cybersecurity Solutions for Enterprises  
**Reference Paper:** Narajala, V. S., & Habler, I. (2025). *Enterprise-Grade Security for the Model Context Protocol (MCP): Frameworks and Mitigation Strategies* (`arXiv:2504.08623v2`).

---

## 1. Current Repository Status (SDD Remaster — Starting `v0.0.4`)

- **`master` (Active Branch):** Cleaned of the `v0.0.2` `poc/` source tree (`5a52629`) and prepared for a clean-slate remaster (`v0.0.4+`) using **Specification-Driven Development (SDD)** via `<spec-kit>` (`.specify/`).
- **`archive/v0.0.2` / `v0.0.2-baseline` (Archived PoC):** The initial prompt-built `v0.0.2` PoC (`poc/` at `9143c89`) has been archived without creating a separate repository (local `.env` backed up to gitignored `.env.v0.0.2.bak`). To inspect or run the `v0.0.2` implementation:
  ```powershell
  git checkout archive/v0.0.2
  # or: git checkout v0.0.2-baseline
  ```

---

## 2. Retained Essay & Reference Artifacts

| Path | Purpose | Status |
|---|---|---|
| `topic-paper/` | Primary research paper (`enterprise-security-MCP.PDF`, `.html`, `paper-outline.md`, `images/`) | Retained for essay & SDD grounding |
| `essay-outlines.md` | Chapter-by-chapter academic essay blueprint (English draft → PoC results → Vietnamese translation) | Retained; Chapter 4 will be populated after the rebuilt PoC is verified |
| `demo-develope-plan.md` | Smart Building HVAC domain baseline & `v0.0.2` technical plan | Retained as `v0.0.2` historical baseline & Chapter 4 domain reference |
| `041226_progress-report.html` | Vietnamese progress report (Dec 4, 2026) | Retained as milestone record |

---

## 3. Next Steps

1. Initialize `<spec-kit>` on `master`:
   ```powershell
   specify init --here --script ps
   ```
2. Author the project `constitution` and execute the SDD pipeline (`specify → clarify → plan → checklist → tasks → analyze → implement → converge`) in vertical slices for the rebuilt PoC.
3. Populate Chapter 4 of `essay-outlines.md` with verified outputs from the rebuilt PoC and complete the final Vietnamese essay translation.
