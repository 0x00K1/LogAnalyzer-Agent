# LogAnalyzer — Design & Integration Overview (Code-Verified)

> Audience: developers/reviewers who need the **actual implemented behavior** of LogAnalyzer.
> This document is derived from source in `agents/loganalyzer/server` and `agents/loganalyzer/client`.

---

## 1) What LogAnalyzer Is

LogAnalyzer is a hybrid log-security analysis subsystem in AegisMesh with two components:

- **Server Agent** (`loganalyzer_agent`) — task API, connection lifecycle, ARCP registration, bridge job orchestration, persistence, and alert forwarding to desktop.
- **Local Bridge** (`loganalyzer_local_bridge`) — local file/event-log collection, local pattern search/scheduled scans, plugin handling, and optional remote job execution.

Both are FastAPI services.

---

## 2) Why It Uses a Hybrid Model

Server-side analysis is good for payload-based workflows, but local logs and OS-native event streams often require host-level access. The architecture therefore supports:

- **`remote_only`**: server executes analysis directly.
- **`local_preferred`**: server queues jobs to local bridge when available.

In addition, the local bridge has its own local APIs for ad-hoc search and scheduling, protected by a local API token.

---

## 3) High-Level Architecture

### Figure 1 — Components and Communication

```mermaid
flowchart LR
    D[Desktop App] -->|/connection/*, /task| S[LogAnalyzer Server :8020]
    S -->|TPR register + heartbeat| A[ARCP]
    S -->|SQLite logs table| SDB[(/data/logs_db.sqlite)]
    S -->|/local-agent/jobs/*| B[Local Bridge :8727]
    B -->|job result + heartbeat| S
    B -->|local SQLite| BDB[(~/.aegismesh/loganalyzer_bridge.sqlite)]
    S -->|/agent/alerts & /agent/connection/response| D
    B -->|/agent/notifications, /agent/alerts| D
    S -->|Prometheus| M[Metrics :8025]
```

---

## 4) Server Agent — Runtime Design

### 4.1 Startup / Shutdown

On startup (`main.py`):

1. Initialize SQLite schema (`database._init_database`).
2. Start Prometheus HTTP server on `METRICS_PORT` (default `8025`, once).
3. Register with ARCP (TPR + DPoP flow).
4. Start background heartbeat loop (`registration.heartbeat_task`).

On shutdown:

- Cancel heartbeat task.
- Close ARCP HTTP client.

### 4.2 Server API Surface (Implemented)

**Health/System**

- `GET /`
- `GET /ping`
- `GET /health`
- `GET /health/detailed`
- `GET /metrics`

**Agent/Discovery**

- `GET /info` (Bearer token required)
- `GET /search/agents` (stub: empty results)
- `POST /agents/{agent_id}/heartbeat`
- `POST /agents/{agent_id}/metrics`
- `POST /agents/report-metrics/{agent_id}`

**Task APIs**

- `GET /tasks/info`
- `POST /task`
- `GET /task/status/{task_id}`
- `POST /task/cancel`

**Connection APIs**

- `POST /connection/request`
- `POST /connection/configure`
- `GET /connection/status/{user_id}`
- `POST /connection/disconnect`
- `POST /connection/notify`

**Local Bridge Protocol**

- `GET /local-agent/plugin/manifest`
- `GET /local-agent/plugin/artifact`
- `POST /local-agent/register`
- `POST /local-agent/jobs/next`
- `POST /local-agent/jobs/{job_id}/heartbeat`
- `POST /local-agent/jobs/{job_id}/result`

### 4.3 Connection Flow and Session State

`POST /connection/request`:

- Validates `user_id`, `user_endpoint`, `os/platform`, `arch`.
- Stores pending connection in memory.
- Returns requirements and plugin requirements.

`POST /connection/configure`:

- Requires `registration` object.
- Validates and normalizes:
  - `log_directory` (required)
  - `analysis_interval` (positive int)
  - `log_patterns`
  - `alert_threshold` (non-negative int)
  - `local_allowed_roots` (list/csv)
- Resolves `execution_mode` (`local_preferred` or `remote_only`; invalid values fallback to `remote_only` with warning in response).
- Stores registration config and local-bridge config under user connection.
- Generates `agent_token` (`agt-{user_id}-{timestamp}`).
- If local mode and local-agent enabled, issues `bridge_session_token` with TTL and embeds allowed roots/capabilities.
- Sends desktop connection event via `/agent/connection/response`.

`POST /connection/disconnect`:

- Removes user connection and associated bridge session/access tokens.

### 4.4 Task Execution Logic

Supported operations (server):

- `analyze_logs`
- `search_patterns`
- `health_check`

### Figure 2 — `/task` Routing Logic

```mermaid
flowchart TD
    A[POST /task] --> B[Normalize request]
    B --> C[Resolve user from Bearer agt token]
    C --> D[Inject allowed_roots from connection state]
    D --> E{local_preferred + bridge ready + local enabled?}

    E -- Yes --> F[Queue local bridge job]
    F --> G{async?}
    G -- Yes --> H[202 queued]
    G -- No --> I[Wait up to LOCAL_BRIDGE_SYNC_WAIT_SECONDS]
    I --> J{finished?}
    J -- Yes --> K[return local result]
    J -- No --> L[BRIDGE_TIMEOUT]

    E -- No --> M{local_preferred + bridge_required?}
    M -- Yes --> N[BRIDGE_UNAVAILABLE]
    M -- No --> O{async?}
    O -- Yes --> P[spawn async runner]
    O -- No --> Q[execute sync on server]
```

Important implementation details:

- Acting user is **server-resolved** from bearer token (`agt-*`) or fallback strategy (single connected user, else `desktop_user`).
- Client-provided `allowed_roots` are stripped and replaced from trusted connection state.
- For local bridge queued tasks, server can inject `log_directory` as `allowed_roots` and auto-resolve `log_path` from relative `source`.

### 4.5 Operation Semantics

`analyze_logs`:

- Accepts inline `content` or file-based `log_path`.
- Supports `encoding`, `max_lines`, `severity_threshold`, optional `allowed_roots` path gating.
- Computes: severity counts, suspicious categories, signature frequencies, timeline, `error_rate`, `risk_score`, `risk_level`.
- Persists result into `logs` table.

`search_patterns`:

- Requires `pattern`; supports `pattern_mode` (`text|regex`), `case_sensitive`, and same file/content input modes.
- Filters matching lines first, then runs full analyzer on matched subset.
- Persists analysis summary.

`health_check`:

- `check_type`: `quick|full`.
- `full` includes diagnostics (`python_version`, queue depth, local bridge pending jobs, disk free MB).

### 4.6 Alert Dispatch (Server)

After successful `analyze_logs` / `search_patterns` (remote and local-result paths), server evaluates alert delivery:

- Uses user connection `alert_threshold` (risk score scale 0–100).
- If threshold met and connection still active, sends `/agent/connection/response` event with `status=security_alert`.
- Includes risk fields (`risk_level`, `risk_score`, `error_rate`, suspicious event counts, severity distribution).

### 4.7 Server Persistence

`database.py` stores analysis rows in `logs`:

- `source`, `severity_threshold`, `analyzed_lines`, `matched_lines`, `log_path`, `data`, `created_at`.

Metrics tracked in memory:

- `total_tasks`, `successful_tasks`, `failed_tasks`, `log_records_processed`, `total_exec_time_seconds`.

---

## 5) Server Local-Bridge Protocol Details

### 5.1 Plugin Manifest / Artifact

- Manifest is HMAC-SHA256 signed.
- Artifact endpoint returns deterministic **dev-placeholder** payload, not a native executable bundle.

### 5.2 Bridge Registration

`POST /local-agent/register`:

- Requires local-agent mode enabled, `user_id`, session token, valid endpoint.
- Supports recovery mode when session token is absent but active connected local_preferred session exists with matching endpoint.
- Issues `bridge_access_token` with TTL.
- Stores bridge identity (`capabilities`, `allowed_roots`, version/os/arch metadata).
- Sends desktop `plugin_ready` event.

### 5.3 Job Polling Contract

`POST /local-agent/jobs/next`:

- Requires valid bridge bearer token and `job_execution` capability.
- Assigns queued user-owned job, marks task `processing`.

`POST /local-agent/jobs/{job_id}/heartbeat`:

- Updates heartbeat; optional progress/message are propagated to task state.

`POST /local-agent/jobs/{job_id}/result`:

- Converts local payload to canonical result.
- Updates task status and optionally dispatches alert.
- Removes job from in-memory queue.

---

## 6) Local Bridge — Runtime Design

Unlike NetScanner bridge, LogAnalyzer bridge is richer: it can operate as local utility service even beyond remote job polling.

### 6.1 Bridge API Surface (Implemented)

- `GET /health`
- `POST /connection/request`
- `POST /plugins/install`
- `GET /plugins/status/{plugin_id}`
- `POST /bridge/session/apply`
- `POST /search` (local token required)
- `POST /scans/schedules` (local token required)
- `GET /scans/schedules` (local token required)
- `DELETE /scans/schedules/{schedule_id}` (local token required)
- `POST /scans/schedules/{schedule_id}/run` (local token required)
- `POST /alerts/test` (local token required)
- `GET /alerts/channels` (local token required)
- `PUT /alerts/channels` (local token required)
- `POST /connection/disconnect`

### 6.2 Startup / Shutdown

On startup (`main.py`):

1. Initialize local SQLite schema.
2. Ensure local API token exists (`LOGANALYZER_LOCAL_API_TOKEN` or generated persistent token).
3. Seed alert channels and collector sources.
4. Load persisted bridge session.
5. Validate stored bridge token via server `/local-agent/jobs/next`; clear stale session if rejected.
6. Start background tasks:
   - remote poller (`_poll_jobs_forever`) when remote enabled,
   - collector loop (`_collector_forever`),
   - schedule loop (`_schedule_forever`).

On shutdown:

- Cancel tasks and stop watchdog observer.

### 6.3 Remote Modes

Bridge supports two runtime modes:

- **Remote-enabled** (`LOGANALYZER_LOCAL_REMOTE_ENABLED=true`, default): can register with server and poll jobs.
- **Local-only** (`...=false`): accepts local session apply without remote registration; remote polling disabled.

### 6.4 Local Security Controls

- Token-gated endpoints (`/search`, `/scans/*`, `/alerts/*`) use local API token via `Authorization: Bearer` or `X-Local-Token`.
- Allowed root enforcement for file reads (`_allowed_path_check`) rejects empty allowlist and out-of-root paths.
- Manifest signature verification and artifact SHA256 checks during plugin install.

### 6.5 Collector Subsystem

Collector sources are persisted and include OS-specific defaults:

- **Windows**: Event channels (`Application`, `System`, `Security`) + optional files.
- **Linux**: journald + common `/var/log/*` files.
- **macOS**: unified log + system files.

Capabilities:

- Offset-based file tailing.
- Optional watchdog mode for file-change driven collection.
- Runtime status reporting (`ready/blocked/disabled`, reasons).

### 6.6 Scheduler Subsystem

- CRUD stored in `scan_schedules`.
- Enforces minimum interval (`LOGANALYZER_LOCAL_SCHEDULE_MIN_INTERVAL_SECONDS`, default min 60).
- Runs pattern search scans periodically; persists run history in `scan_runs`.
- Manual run endpoint executes schedule immediately.

### 6.7 Local Alerts Subsystem

Alert behavior (`alerts.py`):

- Triggers on `risk_score >= RISK_SCORE_ALERT` (default 70) or auth-failure burst fallback.
- Category-priority grouping and suppression window (`LOGANALYZER_LOCAL_ALERT_GROUP_WINDOW_SECONDS`, default 120s).
- Rate limiting (`LOGANALYZER_LOCAL_ALERT_RATE_LIMIT_PER_MINUTE`, default 12).
- Optional desktop alive check via `/agent/user/status`.
- Sends notifications to `/agent/notifications` and alerts to `/agent/alerts` when auth context exists.
- Persists alert history with delivery metadata.

---

## 7) End-to-End Sequence

### Figure 3 — Main Integration Sequence

```mermaid
sequenceDiagram
    autonumber
    participant Desktop
    participant Server
    participant Bridge
    participant ARCP

    Server->>ARCP: Register + heartbeat loop
    Desktop->>Server: POST /connection/request
    Server-->>Desktop: requirements + plugin_requirements
    Desktop->>Server: POST /connection/configure
    Server-->>Desktop: connected + agent_token (+bridge_session_token)

    opt local_preferred
        Desktop->>Bridge: POST /bridge/session/apply
        Bridge->>Server: POST /local-agent/register
        Server-->>Bridge: bridge_access_token
    end

    Desktop->>Server: POST /task
    alt local bridge path
        Bridge->>Server: POST /local-agent/jobs/next
        Server-->>Bridge: job
        Bridge->>Server: POST /local-agent/jobs/{id}/heartbeat
        Bridge->>Server: POST /local-agent/jobs/{id}/result
    else remote path
        Server->>Server: execute analyze/search operation
    end

    Server->>Desktop: connection/alert event when threshold exceeded
```

---

## 8) Key Configuration Defaults

### 8.1 Server

| Variable | Default |
|---|---|
| `PORT` | `8020` |
| `METRICS_PORT` | `8025` |
| `DB_PATH` | `/data/logs_db.sqlite` |
| `LOGANALYZER_LOCAL_AGENT_ENABLED` | `false` |
| `LOGANALYZER_LOCAL_BRIDGE_ENDPOINT` | `http://127.0.0.1:8727` |
| `LOGANALYZER_LOCAL_BRIDGE_MIN_VERSION` | `0.1.0` |
| `LOGANALYZER_BRIDGE_SESSION_TTL_SECONDS` | `600` |
| `LOGANALYZER_BRIDGE_ACCESS_TTL_SECONDS` | `1800` |
| `LOGANALYZER_LOCAL_SYNC_WAIT_SECONDS` | `30` |

### 8.2 Local Bridge

| Variable | Default |
|---|---|
| `LOGANALYZER_LOCAL_BRIDGE_PORT` | `8727` |
| `LOGANALYZER_LOCAL_BRIDGE_HOST` | `127.0.0.1` |
| `LOGANALYZER_LOCAL_BRIDGE_DB` | `~/.aegismesh/loganalyzer_bridge.sqlite` |
| `LOGANALYZER_LOCAL_PLUGIN_DIR` | `~/.aegismesh/plugins/loganalyzer` |
| `LOGANALYZER_LOCAL_POLL_INTERVAL_SECONDS` | `2` |
| `LOGANALYZER_LOCAL_REMOTE_ENABLED` | `true` |
| `LOGANALYZER_LOCAL_COLLECTION_AUTO_START` | `true` |
| `RISK_SCORE_ALERT` | `70` |

---

## 9) Important Reviewer Notes

1. `/info` is bearer-protected; most other server APIs are open by design.
2. Server `/search/agents` is currently a stub.
3. Server local bridge registration does **not** enforce strict semver validation at registration time.
4. Local bridge provides significantly more functionality than pure job polling (collector, schedule, local alerts).
5. Server and bridge both emit alerts, but through different paths/payload structures.
6. Plugin artifact endpoints currently serve deterministic placeholder content.

---

## 10) One-Line Summary

LogAnalyzer is a hybrid log-analysis platform where the server handles task orchestration and ARCP integration, while a security-aware local bridge performs host-level collection/search/scheduled analysis and can execute remote-assigned jobs with strict local token and path controls.

---

## 11) Source Scope Used For Verification

- `agents/loganalyzer/server/loganalyzer_agent/main.py`
- `agents/loganalyzer/server/loganalyzer_agent/config.py`
- `agents/loganalyzer/server/loganalyzer_agent/database.py`
- `agents/loganalyzer/server/loganalyzer_agent/registration.py`
- `agents/loganalyzer/server/loganalyzer_agent/analyzer.py`
- `agents/loganalyzer/server/loganalyzer_agent/tasks.py`
- `agents/loganalyzer/server/loganalyzer_agent/local_bridge_protocol.py`
- `agents/loganalyzer/server/loganalyzer_agent/local_bridge_plugin.py`
- `agents/loganalyzer/client/loganalyzer_local_bridge/main.py`
- `agents/loganalyzer/client/loganalyzer_local_bridge/config.py`
- `agents/loganalyzer/client/loganalyzer_local_bridge/jobs.py`
- `agents/loganalyzer/client/loganalyzer_local_bridge/collector.py`
- `agents/loganalyzer/client/loganalyzer_local_bridge/scheduler.py`
- `agents/loganalyzer/client/loganalyzer_local_bridge/alerts.py`
- `agents/loganalyzer/client/loganalyzer_local_bridge/plugin_install.py`
