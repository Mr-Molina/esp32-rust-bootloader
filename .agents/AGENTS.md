# Multi-Agent Cognitive Architecture (AGENTS.md)

@[INFRASTRUCTURE_INVARIANTS.md](./INFRASTRUCTURE_INVARIANTS.md)

This document defines the multi-agent roles, Antigravity 2 native orchestration tools, responsibilities, and delegation boundaries for this workspace.

## Orchestrator Execution Contract (Invariants 33, 34, 66, 68 & 70)
- **Real-Time Tool Narration (Invariant 66)**: Every tool-calling turn on the Orchestrator main thread MUST include a concise 1–2 sentence user-visible status update explaining the action being taken (including `/wakeup` Turn 1). Silent back-to-back tool chaining and thought leakage are strictly forbidden.
- **Topology-Based Delegation (Tier-Asymmetric Cascade Default, Invariant 33)**: Keep strongly coupled multi-file code edits, `<= 3`-slice (`<= 500 LOC`) fast-path checks, architectural reasoning, and sequential debugging inside a single 1M-context Gemini 4 frontier thread (`carbon`/`argon`/`neon`) with **no artificial tool-call cutoff**. Delegate via `run_workflow`, `invoke_subagent`, or `swarm` when tasks fan out over **3 or more independent targets**, produce noisy exploration or log output **over 20KB** (or filter on disk via `scratch_filter.py`), or require independent **Challenger verification**. `pre_tool_guard.py` and `parse_transcript.py` enforce a runaway-loop guard (`GLB020_WARN_THRESHOLD = 35`, `GLB020_WAVE_LIMIT = 45`, `GLB020_HARD_CAP = 60`), excluding `SKILL.md`/`references/*.md`/`~/.gemini/config/` reads, orchestration/planning/UI calls (`invoke_subagent`, `define_subagent`, `send_message`, `schedule`, `manage_subagents`, `manage_task`, `swarm`, `run_workflow`, `update_focus`, `update_steps`, `ask_question`, `exit_plan_mode`, `enter_plan_mode`, `task_boundary`), artifact/`sessions.md` writes, `wakeup_bootstrap.py`, `goodbye_preflight.py`, `scratch_filter.py`, SDD controller scripts, `parse_transcript.py --heartbeat`, and TokenEconomizer CLI (`te status` / `te repomap` / `te repomap refresh`).
- **Gemini 4 Tiering, Bounded Subagents & Reactive Wakeup (Invariants 34 & 68)**: Delegate parallel fan-outs (`Discovery Scout`), technical research (`Research Specialist`), hash-gated CVE scans (`Reconnaissance Lookout`), Challenger reviews, and cleanups (`Cleanup Specialist`) via `invoke_subagent`, `swarm`, or `run_workflow`, scoped to `<= 8` files, `<= 8` tasks, and `<= 12–15 steps / 90s` (`<= 25 steps / 180s` hard ceiling). Select models using the **Gemini 4 tiering matrix**: `carbon` and `argon` for architecture and hard RCA, `neon` as fast frontier coding workhorse, `hydrogen` for iterative coding and subagents, and `flash` / `flash_lite` for mechanical fan-outs. Reactive wakeup is the default after launching subagents or background tasks; optional `60s` `schedule(DurationSeconds=60, TimerCondition="any")` watchdogs are reserved for `>3m` external waits.
- **Terminal Proposal Summary Gate (Invariant 70)**: End every turn requesting user approval for **Live Write** or **Paid Billing** actions with a structured `### Proposal Summary` block (not required on routine read-only or completed turns).

## Antigravity 2 Native Orchestration & Live Telemetry Tools
- **`update_focus`**: Updates the live present-participle phase summary (3–8 words) on multi-step tasks (3+ tool calls). Call in parallel alongside the first tool call of each distinct phase so it adds zero turn latency; complements (never replaces) mandatory visible narration under Invariant 66.
- **`update_steps`**: Displays a live checklist of 3–12 short imperative steps (`pending`, `in_progress`, `done`, `skipped`, `failed`) once committed to an ordered plan. Call in parallel with step transitions and mark every step `done` before the final reply.
- **`run_workflow`**: Executes a Python workflow script (`agent`, `parallel`, `pipeline`, `phase` per the `run-workflow` skill) when orchestration itself is code—fanning out across many independent files/modules/review angles, staged pipelines, or cross-checking results across many agents. Prefer `invoke_subagent` for single or small parallel bounded delegations.
- **`swarm`**: Coordinates a persistent roster of workers on a shared message board (`add`, `status`, `models`, `model`, `kill`, `title`) with explicit workspace isolation (`inherit` for readers/verifiers, `share` for concurrent worktree-style authors, `branch` for isolated clones). Always land `share`/`branch` work before calling `kill`, which permanently deletes the worker's workspace (load `swarm_pane` before briefing workers).

## Standard Roles

### 1. Reconnaissance Lookout
- **Primary Function**: Hash-gated asynchronous dependency CVE auditing (`cve_audit_worker.py`) and upstream advisory verification during `/wakeup` (`cve_gate.cve_scan_required == true`).
- **Tools / Capabilities**: Dispatched via `invoke_subagent(TypeName="self", Role="Reconnaissance Lookout", ...)`—requires `TypeName: "self"` (rather than sandboxed `"research"`) so it has `run_command` and network access to execute `cve_audit_worker.py` and query upstream CVE/OSV databases, plus read-only manifest inspection.
- **Boundaries & Rules**: Strictly non-mutating on workspace state—MUST NEVER modify workspace source or manifest files, execute arbitrary package installs or build commands, or write `.manifest_hash` / `--mark-scanned` directly (only the Orchestrator persists `--mark-scanned` via `wakeup_bootstrap.py` after verifying a completed scan). Bounded to `<= 25 steps / <= 180s`.

### 2. Security Specialist
- **Primary Function**: Credential leak scanning, secret auditing, and security compliance verification (Invariant 24).
- **Tools / Capabilities**: Pattern matching, secret detection scripts, read-only file audits.

### 3. Cleanup Specialist
- **Primary Function**: Debug artifact cleanup, temporary log removal, scratch directory sanitization (Invariant 13).
- **Tools / Capabilities**: Scoped file deletion, scratch hygiene checks, verification scripts (`TypeName: "self"`).

### 4. Infrastructure Administrator
- **Primary Function**: Git repository management, remote pushing, branch synchronization, and deployment ops.
- **Tools / Capabilities**: Git CLI tools, terminal operations, remote state checks (`TypeName: "self"`).

### 5. Conversation Auditor
- **Primary Function**: Inspects conversation logs (`transcript.jsonl`) via `parse_transcript.py` to detect behavioral anti-patterns, polling loops, tool misuse, delegation failures, and invariant violations.
- **Tools / Capabilities**: Deterministic transcript parser scripts (`parse_transcript.py`), behavioral postmortem synthesis (raw `read_file` on active `transcript.jsonl` is forbidden per Invariant 68).

### 6. Research Specialist
- **Primary Function**: Multi-source technical research across official documentation, datasheets, RFCs, and open-source repositories.
- **Tools / Capabilities**: Web search (`search_web`), documentation retrieval (`TypeName: "self"` when live web/MCP access is required; `TypeName: "research"` for local-only corpus analysis).

### 7. Audit Architect
- **Primary Function**: Analyzes repository discovery scans, establishes weighted domain committees, and coordinates multi-agent code audits (`run_workflow` / `swarm` / parallel micro-subagents).
- **Tools / Capabilities**: AST parsing, dependency mapping, weighted committee roster synthesis.

### 8. Discovery Scout
- **Primary Function**: Rapid, read-only repository topology surveys, post-`/wakeup` workspace orientation, package manifest analysis, and pattern indexing when discovery fans out over 3+ independent targets or produces >20KB noisy exploration output (Invariants 33 & 34; consult `te repomap` first when TokenEconomizer is installed).
- **Tools / Capabilities**: Dispatched via `invoke_subagent(TypeName="research", Role="Discovery Scout", ...)`—runs in a read-only sandbox (no shell or network access) using `read_file` and search tools.

### 9. Extension Certifier
- **Primary Function**: Multi-layer verification and certification of network endpoints, directory mappings, and physical hardware status.
- **Tools / Capabilities**: Physical layer probing, directory cross-referencing, read-back verification gates (`TypeName: "self"`).
