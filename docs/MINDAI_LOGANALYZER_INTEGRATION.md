# MindAI × LogAnalyzer Integration Deep Dive

> **Scope:** How MindAI (the AI orchestration service) uses LogAnalyzer as a
> subordinate agent — including both automation paths, the precise API calls
> made, the data that flows in each direction, and the conditions under which
> each path fires.

---

## Table of Contents

1. [Architecture Overview](#1-architecture-overview)
2. [How MindAI Discovers LogAnalyzer](#2-how-mindai-discovers-loganalyzer)
3. [Path A — Proactive Task Orchestration](#3-path-a--proactive-task-orchestration)
4. [Path B — Reactive Alert Enrichment](#4-path-b--reactive-alert-enrichment)
5. [Operations MindAI Calls on LogAnalyzer](#5-operations-mindai-calls-on-loganalyzer)
6. [Parameter Building Rules](#6-parameter-building-rules)
7. [Execution Modes and Local Bridge Routing](#7-execution-modes-and-local-bridge-routing)
8. [Result Flow Back to MindAI](#8-result-flow-back-to-mindai)
9. [Deduplication and Retry Logic](#9-deduplication-and-retry-logic)
10. [Full End-to-End Sequence Diagrams](#10-full-end-to-end-sequence-diagrams)
11. [Concrete Enrichment Scenarios](#11-concrete-enrichment-scenarios)
12. [Key Constraints and Boundaries](#12-key-constraints-and-boundaries)

---

## 1. Architecture Overview

```
User / Desktop App
       │
       │  POST /tasks/parse          POST /alerts/enrich
       ▼                                      ▼
┌──────────────────────────────────────────────────────┐
│                      MindAI                          │
│                                                      │
│  task_parser ──► capability_matcher ──► workflow_    │
│                                         engine       │
│                                           │          │
│  alert_enrichment_planner ──────────────► │          │
│                                           │ send_task│
└───────────────────────────────────────────┼──────────┘
                                            │  POST /task
                                            │  GET  /tasks/info
                                            │  GET  /info
                                            ▼
                              ┌─────────────────────────┐
                              │     LogAnalyzer Server   │
                              │        port :8020        │
                              └──────────┬──────────────┘
                                         │  local bridge jobs
                                         ▼
                              ┌─────────────────────────┐
                              │  LogAnalyzer Local Bridge│
                              │  port :8727 (127.0.0.1) │
                              │  Windows Event Log       │
                              │  File tailing            │
                              └─────────────────────────┘
```

There are **two directions** of data flow:

| Direction | Trigger | Purpose |
|-----------|---------|---------|
| LogAnalyzer → MindAI | Alert fired (risk ≥ 70 or ≥5 auth bursts) | Alert enrichment request |
| MindAI → LogAnalyzer | User task or enrichment dispatch | Log analysis / pattern search |

---

## 2. How MindAI Discovers LogAnalyzer

### 2.1 Registration via ARCP

When the LogAnalyzer server starts it calls ARCP's registration endpoint using
DPoP/TPR credentials and submits:

```json
{
  "agent_id": "loganalyzer",
  "capabilities": ["log_analysis", "pattern_search", "log_file_discovery"],
  "ai_context": "LogAnalyzer Agent — analyzes local and remote log payloads ...",
  "endpoint": "http://<host>:8020"
}
```

ARCP stores this in the `user_agents` table in the Desktop database alongside
the user's other owned agents.

### 2.2 MindAI Capability Matching

`capability_matcher.match_agents()` calls `desktop_connector.get_user_agents(user_id)`
which reads directly from the Desktop DB. Each agent row carries:

- `agent_id` — `"loganalyzer"` (or however it registered)
- `agent_name` — display name
- `ai_context` — the 600-char summary MindAI reads to understand what the agent does
- `endpoint` — the HTTP base URL MindAI will POST tasks to

MindAI never hard-codes the LogAnalyzer. It is discovered dynamically from the
user's owned-agent list. If the user hasn't connected LogAnalyzer, MindAI simply
can't use it.

### 2.3 ai_context (LogAnalyzer's Self-Description)

The full `AGENT_AI_CONTEXT` string (defined in `config.py`) is sent to ARCP at
registration and stored in the Desktop DB. When MindAI builds its GPT prompt for
capability matching it truncates each agent's `ai_context` to 600 characters.
The relevant excerpt that MindAI reads is:

```
LogAnalyzer Agent - AI Context

Purpose:
- Analyze local and remote log payloads and return structured summaries.

Core Endpoints:
- POST /task
  operation: analyze_logs | search_patterns | list_log_files | health_check

Execution Semantics:
- execution_mode defaults to "remote_only".
- Use "local_preferred" to route work through the local bridge when available.
```

This is how GPT knows to assign `log_analysis` capabilities to LogAnalyzer and
not to, say, the NetScanner agent.

---

## 3. Path A — Proactive Task Orchestration

**Trigger:** The user types a natural-language request such as:

> *"Check my Windows logs for any failed login attempts in the last 24 hours"*

### 3.1 Phase 1 — Task Parsing (`POST /tasks/parse`)

`task_parser.parse_task()` calls GPT with the user's description and extracts:

```json
{
  "required_capabilities": ["log_analysis", "pattern_search"],
  "subtasks": [
    {
      "id": "st1",
      "capability_type": "log_analysis",
      "description": "Analyze Windows Security event log for failed logins",
      "required_entities": { "source": "windows-event-security" },
      "depends_on": []
    }
  ],
  "extracted_entities": {
    "time_range": "24h",
    "keywords": ["failed login"]
  }
}
```

### 3.2 Phase 2 — Capability Matching

`capability_matcher.match_agents()` sends a GPT prompt that contains:

- All owned agents with their `ai_context` summaries
- The required capabilities list
- The subtask context (what each capability is actually for)

GPT returns an assignment like:

```json
{
  "assignments": [
    {
      "capability": "log_analysis",
      "primary_agent_id": "loganalyzer",
      "collaborator_agent_ids": []
    }
  ]
}
```

`can_execute = True` because LogAnalyzer covers the capability.

### 3.3 Phase 3 — Plan Building (`workflow_engine.build_plan()`)

Since subtasks are present, `_build_plan_from_subtasks()` runs a topological
sort and creates a `WorkflowStep`:

```python
WorkflowStep(
    step_number=1,
    agent_id="loganalyzer",
    agent_name="LogAnalyzer",
    action="log_analysis",
    parameters={
        "capability": "log_analysis",
        "description": "Check my Windows logs for failed login attempts...",
        "subtask_objective": "Analyze Windows Security event log for failed logins",
        "source": "windows-event-security",
    },
    depends_on=[],
    subtask_id="st1",
)
```

The plan is persisted to `mindai_workflows` with `status="planned"`.

### 3.4 Phase 4 — Execution (`POST /workflows/execute`)

`execute_workflow()` processes wave-by-wave (steps with no unmet deps run in
parallel via `asyncio.gather`).

For each step assigned to LogAnalyzer:

1. **Fetch task catalog** — `agent_connector.get_agent_tasks(endpoint)` calls
   `GET /tasks/info` and receives the full `TASK_CATALOG` + `RECOMMENDED_TASK_TEMPLATES`.

2. **GPT picks operation + builds parameters** —
   `_send_task_with_validation()` calls GPT with:
   - The full task catalog (operation names, descriptions, parameter schemas)
   - The user request + subtask objective
   - Extracted entities

   GPT selects `"search_patterns"` (more specific than `analyze_logs` for a
   pattern hunt) and builds:

   ```json
   {
     "operation": "search_patterns",
     "parameters": {
       "pattern": "(failed password|authentication failed|invalid user|login failed)",
       "pattern_mode": "regex",
       "case_sensitive": false,
       "source": "windows-event-security"
     }
   }
   ```

3. **Parameter finalization** — `finalize_task_parameters()` fills any
   missing required fields from extracted entities without fabricating values.

4. **Dispatch** — `agent_connector.send_task()` POSTs to
   `http://<loganalyzer-endpoint>/task`:

   ```json
   {
     "task_id": "mindai-wf42-st1-abc123",
     "operation": "search_patterns",
     "parameters": {
       "pattern": "(failed password|authentication failed|...)",
       "pattern_mode": "regex",
       "source": "windows-event-security"
     },
     "execution_mode": "local_preferred"
   }
   ```

5. **Response validation** — `response_validator.py` structurally checks the
   response (checks `evidence.had_input`, `evidence.operation`, etc.) and decides
   whether the result counts as genuine work or a fake success to retry.

---

## 4. Path B — Reactive Alert Enrichment

**Trigger:** LogAnalyzer's local bridge fires an alert.

### 4.1 Alert Origin — Local Bridge

The local bridge's `alerts.py` fires when:

- `risk_score >= 70` — computed as `min(100, C×12 + E×5 + W×1.5 + S×6 + error_rate×35)`
- OR `auth_failures >= 5` — security override, fires even below threshold

A typical Windows Security log alert payload (sent to Desktop's
`POST /agent/alerts`):

```json
{
  "alert_type": "security",
  "title": "High Risk Log Activity Detected",
  "severity": "high",
  "source_agent": "loganalyzer",
  "message": "Risk score 82 from windows-event-security",
  "details": {
    "risk_score": 82,
    "risk_level": "high",
    "source": "windows-event-security",
    "auth_failures": 7,
    "suspicious_events": [
      { "event": "Event ID 4625 — failed logon", "count": 7 }
    ],
    "top_signatures": ["Event ID {ID} failed logon attempt"],
    "severity_counts": { "critical": 0, "error": 2, "warning": 5 }
  }
}
```

The Desktop stores this in `user_alerts` and forwards it to MindAI via
`POST /alerts/enrich`.

### 4.2 MindAI Enrichment Pipeline

```
POST /alerts/enrich
       │
       ├─► correlation_engine.correlate_alerts()   ← compare with last 50 alerts
       │
       ├─► priority_scoring.compute_priority()     ← CVSS, asset criticality, etc.
       │
       └─► _dispatch_enrichment_tasks()
               │
               ├─► alert_enrichment_planner.plan_enrichment()
               │       │
               │       ├─► _extract_entities_regex()  ← regex: IPs, CVEs, ports
               │       │
               │       └─► GPT prompt → enrichment questions + agent-question mappings
               │
               └─► _enrich_from_agent_planned()     ← one coroutine per planned task
                       │
                       ├─► agent_connector.get_agent_tasks()   GET /tasks/info
                       │
                       ├─► workflow_engine._send_task_with_validation()
                       │       └─► agent_connector.send_task()  POST /task
                       │
                       └─► alert_enrichment_planner.validate_enrichment_relevance()
```

### 4.3 Enrichment Planning — What Questions MindAI Derives

Given the alert above (auth_failures=7, Event ID 4625, source=windows-event-security),
the GPT enrichment planner extracts:

```json
{
  "extracted_entities": {
    "services": ["windows-event-security"],
    "signatures": ["Event ID 4625"]
  },
  "enrichment_questions": [
    {
      "id": "eq1",
      "question": "Are there additional failed logon events beyond those already in the alert?",
      "category": "log_evidence",
      "priority": "high"
    },
    {
      "id": "eq2",
      "question": "Are there privilege escalation or access-denied events correlated with these failures?",
      "category": "log_evidence",
      "priority": "medium"
    }
  ],
  "agent_tasks": [
    {
      "agent_id": "netscanner",
      "question_id": "eq1",
      "task_description": "Scan for any open RDP/SMB ports that may be targeted...",
      "justification": "NetScanner can verify if attack-surface ports are exposed"
    }
  ],
  "automation_justified": true
}
```

> **Note:** LogAnalyzer is automatically **excluded** as a dispatch target for
> its own alerts (the planner filters out `source_agent`). The enrichment tasks
> are dispatched to *other* owned agents (e.g., NetScanner, VulnIntel). However,
> when MindAI enriches alerts from a *different* source agent (e.g., a VulnIntel
> CVE alert), LogAnalyzer **is** dispatched.

### 4.4 Cross-Agent Enrichment — When LogAnalyzer IS Dispatched

**Scenario:** VulnIntel fires an alert for `CVE-2024-XXXXX` affecting Apache on
the user's host. MindAI's enrichment planner sees LogAnalyzer in the owned-agent
list and derives:

```
Question: "Are there log entries indicating active exploitation of this Apache
           vulnerability or suspicious HTTP requests to the affected service?"
Category: log_evidence
→ assigned to: loganalyzer
Justification: "LogAnalyzer can search HTTP/access logs for indicators of
                exploitation attempts against the affected service."
```

MindAI then calls LogAnalyzer with:

```json
{
  "task_id": "mindai-enrich-<uuid>",
  "operation": "search_patterns",
  "parameters": {
    "pattern": "(CVE-2024-XXXXX|../|%2e%2e%2f|union.*select|<script)",
    "pattern_mode": "regex",
    "source": "apache-access",
    "content": "ENRICHMENT OBJECTIVE: Are there log entries indicating active exploitation...\n..."
  },
  "execution_mode": "local_preferred"
}
```

---

## 5. Operations MindAI Calls on LogAnalyzer

LogAnalyzer exposes four operations through its task catalog. MindAI uses three
of them:

| Operation | When MindAI Uses It | Key Parameters |
|-----------|---------------------|----------------|
| `analyze_logs` | General log analysis; bulk summary of a source | `content` or `log_path`, `source`, `severity_threshold` |
| `search_patterns` | Targeted pattern hunt from alert indicators or NL keywords | `pattern` / `patterns`, `pattern_mode`, `content` or `log_path` |
| `list_log_files` | Discovery step before chaining an analyze/search step (prevents path fabrication) | `path`, `recursive`, `extensions` |
| `health_check` | *Only* when user explicitly asks about agent health | `check_type` |

### Operation Selection Principles (from MindAI's GPT prompt)

1. Prefer operations that **analyse / query / return results** over background
   maintenance operations.
2. Choose the **most specific** operation — `search_patterns` over `analyze_logs`
   when a concrete pattern is available.
3. Never pick `health_check` unless the user explicitly asks for a health check
   (MindAI's `_PARAM_BUILDER_PROMPT` enforces this).
4. `list_log_files` is used as the **first step** in multi-step workflows to
   discover real paths before chaining analysis — avoids fabricating `/var/log/...`
   paths that don't exist on the user's machine.

---

## 6. Parameter Building Rules

MindAI's `workflow_engine.py` has strict rules for building LogAnalyzer task
parameters:

### 6.1 No Path Fabrication

`_fill_missing_required_parameters()` explicitly **skips** path-like parameters
if no real path is available from context:

```python
elif _is_path_like_param_key(pname):
    pass  # Never fabricate file paths
```

If a task needs a `log_path` and none was provided by the user or discovered via
`list_log_files`, MindAI will either populate `content` with the description
instead, or select a different operation that doesn't require a path.

### 6.2 Pattern Population

When the user's NL request contains keywords (e.g., "failed login", "access
denied"), MindAI populates `pattern` or `patterns` directly from extracted
entities. If multiple keywords were extracted, it populates the `patterns` array
(a regex alternation is built automatically by LogAnalyzer).

### 6.3 inline-text fallback

If the catalog exposes both `content` (inline text) and `log_path` but neither
can be populated from context, `_ensure_inline_or_path_inputs()` fills `content`
with a concise restatement of the user's request — so the agent always receives
something to process.

### 6.4 Prior Step Result Injection

In multi-step workflows, `_PARAM_BUILDER_PROMPT` tells GPT:

> *"If the user request includes a block titled 'Results from prior workflow steps',
>  treat it as authoritative structured output from earlier agents."*

So if NetScanner ran first and found open port 22 with service banner "OpenSSH
8.4", the next LogAnalyzer step receives that in its `content` or as an entity
(`services: ["openssh"]`) for targeted pattern matching.

---

## 7. Execution Modes and Local Bridge Routing

MindAI sends an `execution_mode` field with every task:

| Mode | Meaning | When Used |
|------|---------|-----------|
| `remote_only` | LogAnalyzer processes the payload inline on the server | For `content`-based tasks where data was already provided |
| `local_preferred` | Routes to local bridge; falls back to remote if bridge unavailable | When the task needs to read Windows Event Logs or user's files |

For enrichment tasks, MindAI defaults to `local_preferred` when the source is
`windows-event-*` or a file path was discovered. This tells the LogAnalyzer
server to queue the job in the bridge job table and wait for the local bridge
(running on the user's Windows machine) to pick it up and execute it using
`wevtutil.exe` or PowerShell `Get-WinEvent`.

If the local bridge is offline and `bridge_required=false` (the default MindAI
uses), the server falls back to processing whatever `content` is in the payload
directly.

---

## 8. Result Flow Back to MindAI

### 8.1 Task Response Schema

A successful `search_patterns` response looks like:

```json
{
  "processed": true,
  "source": "windows-event-security",
  "pattern": "(failed password|Event ID 4625)",
  "searched_lines": 843,
  "matched_lines": 17,
  "matches": [
    { "line": "Event ID 4625 An account failed to log on...", "line_number": 14 },
    "..."
  ],
  "summary": "Found 17 failed logon events across 843 log lines.",
  "evidence": {
    "operation": "search_patterns",
    "pattern": "(failed password|Event ID 4625)",
    "searched_lines": 843,
    "matched_lines": 17,
    "had_input": true
  }
}
```

### 8.2 Response Validation

Before marking a step complete, MindAI's `response_validator.py` structurally
checks the `evidence` block:

- `evidence.had_input == true` → agent actually processed something
- `evidence.operation` echoes the requested operation
- For `search_patterns`: `evidence.pattern` echoes the request pattern
- For `analyze_logs`: `evidence.analyzed_lines > 0` (with content provided)

If validation fails (e.g., `had_input=false` means LogAnalyzer got an empty
request), MindAI retries with a corrected parameter set, up to
`AGENT_TASK_RETRIES` times.

### 8.3 Enrichment Relevance Validation

For alert enrichment results, after receiving LogAnalyzer's response MindAI
additionally calls:

```python
alert_enrichment_planner.validate_enrichment_relevance(
    agent_response=result["response"],
    enrichment_question="Are there log entries indicating active exploitation...",
)
```

This is a GPT call that returns:
```json
{
  "relevant": true,
  "confidence": 0.87,
  "summary": "LogAnalyzer found 3 HTTP requests matching CVE exploitation patterns in apache-access logs."
}
```

Only findings with `relevant=true` are included in the final `AlertEnrichResponse`.

### 8.4 Result Aggregation

`result_aggregator.aggregate()` collects all step results and feeds them to a
final GPT call that synthesises a human-readable `ai_response` — the natural
language summary the Desktop app displays to the user. LogAnalyzer's structured
`matches`, `severity_counts`, `risk_score`, and `suspicious_events` are all
included in this synthesis prompt.

---

## 9. Deduplication and Retry Logic

### 9.1 Step Deduplication (Plan Level)

`_suppress_redundant_planned_steps()` computes a SHA-256 signature over
`(agent_id, action, normalized_parameters)` for each planned step. If two steps
are identical, the second is suppressed and marked `reused_from=step_N`.

This matters for LogAnalyzer when MindAI builds multi-capability plans where
the same log pattern search would otherwise be dispatched twice.

### 9.2 Invocation Deduplication (Execution Level)

During execution, `_build_invocation_signature()` computes an SHA-256 over
`(agent_id, operation, normalized_parameters)` for every actual dispatch. If
an identical call already completed successfully in the same workflow run, the
step is marked `suppressed` rather than re-dispatching.

### 9.3 HTTP Retry Policy

`agent_connector.send_task()` retries on:
- Network errors
- Request timeouts
- HTTP 5xx
- HTTP 408 / 429

It does **not** retry on other 4xx (e.g., `INVALID_PARAMETER`) — those are
permanent client errors that require GPT to build a different request.

---

## 10. Full End-to-End Sequence Diagrams

### 10.1 Proactive NL Task (Path A)

```
User          Desktop         MindAI              LogAnalyzer Server   Local Bridge
 │                │               │                       │                  │
 │─ NL request ──►│               │                       │                  │
 │                │─POST /tasks/parse ──────────────────►│                  │
 │                │               │ task_parser(GPT)       │                  │
 │                │               │ capability_matcher(GPT)│                  │
 │                │               │ workflow_engine.build_plan()              │
 │                │◄──────────── plan (workflow_id) ────────                  │
 │                │─POST /workflows/execute ────────────►│                   │
 │                │               │  GET /tasks/info ──►  │                  │
 │                │               │◄── TASK_CATALOG ─────  │                  │
 │                │               │  GPT picks operation    │                  │
 │                │               │  + fills params         │                  │
 │                │               │  POST /task ──────────►│                  │
 │                │               │  (execution_mode:       │─ queue job ─────►│
 │                │               │   local_preferred)      │                  │ wevtutil
 │                │               │                         │◄── job result ───│
 │                │               │◄──── task response ─────│                  │
 │                │               │  response_validator      │                  │
 │                │               │  result_aggregator(GPT)  │                  │
 │                │◄── ai_response + structured_results ────│                  │
 │◄── display ───│               │                          │                  │
```

### 10.2 Reactive Alert Enrichment (Path B)

```
Local Bridge    LogAnalyzer Srv   Desktop DB       MindAI           Other Agent
     │                │               │               │                   │
     │ risk≥70 fires  │               │               │                   │
     │─POST /agent/alerts ──────────►│               │                   │
     │                │               │─ store alert  │                   │
     │                │               │─POST /alerts/enrich ────────────►│
     │                │               │               │ correlation_engine│
     │                │               │               │ priority_scoring  │
     │                │               │               │ plan_enrichment   │
     │                │               │               │  (GPT derives     │
     │                │               │               │   questions +     │
     │                │               │               │   agent mapping)  │
     │                │               │               │─GET /tasks/info ──────────►│
     │                │               │               │◄─ catalog ────────────────│
     │                │               │               │─POST /task ───────────────►│
     │                │               │               │◄─ findings ───────────────│
     │                │               │               │ validate_enrichment_      │
     │                │               │               │ relevance (GPT)           │
     │                │               │               │ generate_enrichment_      │
     │                │               │               │ ai_response (GPT)         │
     │                │               │◄── AlertEnrichResponse ──────────│
     │                │               │─ update user_alerts              │
```

---

## 11. Concrete Enrichment Scenarios

### Scenario 1: Windows Brute-Force Detection

LogAnalyzer (source) fires `auth_failures=7` alert.
→ MindAI enriches with **NetScanner**: "Are SMB/RDP ports exposed on this host?"
→ LogAnalyzer is **excluded** (it's the source agent).

### Scenario 2: VulnIntel CVE Alert

VulnIntel (source) fires a critical CVE alert for Apache.
→ MindAI enriches with **LogAnalyzer**: "Are there log entries indicating
  exploitation attempts for Apache (CVE-2024-XXXXX)?"
→ MindAI dispatches `search_patterns` to LogAnalyzer with a regex built from the CVE.

### Scenario 3: User NL Task — "Analyze my logs"

User types: *"Check my Windows logs for any suspicious PowerShell commands"*
→ `task_parser` extracts: `capability=log_analysis`, entity `"powershell"`.
→ `capability_matcher` assigns LogAnalyzer.
→ `workflow_engine` picks `search_patterns` operation.
→ LogAnalyzer receives pattern `(powershell -enc|powershell -nop|cmd.exe /c)`.
→ Local bridge executes `wevtutil` against Windows Application/Security logs.
→ MindAI aggregates findings into a human-readable response.

### Scenario 4: Multi-Agent Workflow — Scan Then Analyze

User: *"Scan my network for open ports, then check if my logs show traffic to unusual ports"*
→ Step 1: NetScanner `port_scan` (no deps)
→ Step 2: LogAnalyzer `search_patterns` (depends_on=[1])
→ MindAI injects NetScanner's discovered ports into LogAnalyzer's pattern:
  `(traffic.*port 31337|connection.*31337)`

### Scenario 5: Discovery + Analysis Chain

MindAI needs to analyze logs but has no path.
→ Step 1: LogAnalyzer `list_log_files` → discovers `C:\Users\user\logs\app.log`
→ Step 2: LogAnalyzer `analyze_logs` with `log_path=C:\Users\user\logs\app.log`
→ No path fabrication, guaranteed real file.

---

## 12. Key Constraints and Boundaries

| Constraint | Detail |
|------------|--------|
| **No source-agent self-enrichment** | `plan_enrichment()` filters out the alert's `source_agent` from enrichment candidates. LogAnalyzer can't enrich its own alerts. |
| **No path fabrication** | `_fill_missing_required_parameters()` never invents `log_path` values. MindAI uses `list_log_files` first or falls back to `content`. |
| **ai_context is the matching oracle** | MindAI uses GPT + `ai_context` to decide which agent handles which capability. Agents must keep their `ai_context` accurate or they won't be selected. |
| **`local_preferred` requires bridge online** | If the local bridge is down and `bridge_required=false`, the server falls back to remote-only (processes `content` field, no Windows Event Log access). |
| **Rate limits** | `alert_enrichment_planner` fires one enrichment per alert. MindAI's 12/min agent-dispatch limit and LogAnalyzer's own alert rate limit (12/min) both apply. |
| **Workflow max steps** | `WORKFLOW_MAX_STEPS` caps plan length; plans with many LogAnalyzer steps are truncated. |
| **Token dedup key** | Each MindAI → LogAnalyzer dispatch gets a unique `task_id` prefixed `mindai-wf<id>-` or `mindai-enrich-<uuid>`. LogAnalyzer uses this for idempotency. |
| **allowed_roots enforcement** | All file operations by MindAI-dispatched tasks are still bounded by the user's registered `allowed_roots` in their connection state. MindAI cannot escalate the path scope. |
