# LogAnalyzer — Windows User Connection: Full Deep-Dive Analysis

> **Audience:** Developers and reviewers who need to understand **exactly** what happens,
> step-by-step, when a Windows user connects to LogAnalyzer.
> All findings are derived directly from source code in
> `agents/loganalyzer/server/loganalyzer_agent` and
> `agents/loganalyzer/client/loganalyzer_local_bridge`.

---

## Architecture at a Glance

There are always **two running processes**:

| Process | Location | Port | Purpose |
|---|---|---|---|
| **LogAnalyzer Server** (`loganalyzer_agent`) | Cloud / Docker container | `:8020` (metrics `:8025`) | Session management, task routing, ARCP registration, alert dispatch |
| **Local Bridge** (`loganalyzer_local_bridge`) | Windows machine (user's PC) | `:8727` | Windows Event Log reading, file tailing, job execution, local scheduling |

They communicate with each other and with the **Desktop App** (JavaFX) acting as the glue.

```
┌──────────────────────┐       HTTP        ┌───────────────────────────┐
│   Desktop App        │ ◄────────────────► │  LogAnalyzer Server :8020 │
│   (JavaFX)           │                   │  (Docker / Cloud)         │
└──────────┬───────────┘                   └─────────────┬─────────────┘
           │  HTTP (localhost)                            │  HTTP
           ▼                                             ▼
┌──────────────────────┐                   ┌───────────────────────────┐
│  Local Bridge :8727  │ ◄────────────────► │  ARCP (Trust Service)     │
│  (Windows machine)   │                   └───────────────────────────┘
└──────────────────────┘
```

---

## Phase 1 — Server Startup (before user connects)

**Source:** `loganalyzer_agent/main.py` → `startup_event()`

When the server container starts:

1. **SQLite schema** is initialized at `/data/logs_db.sqlite` — a `logs` table for
   persisting analysis results.
2. **Prometheus** HTTP metrics server starts on port `8025` (guarded by
   `_metrics_server_started` flag so it only starts once even across test restarts).
3. **ARCP registration** — the server executes a DPoP/TPR flow (`registration.py`)
   to register itself with the ARCP trust service, obtaining a verifiable identity.
4. A **heartbeat coroutine** (`heartbeat_task`) is spawned as a persistent asyncio
   task to keep the ARCP registration alive indefinitely.

```python
# main.py — startup_event
_init_database()
start_http_server(METRICS_PORT)       # Prometheus :8025
await _register_with_arcp()
_st._heartbeat_task = asyncio.create_task(heartbeat_task())
```

---

## Phase 2 — Local Bridge Startup (on Windows machine)

**Source:** `loganalyzer_local_bridge/main.py` → `startup_event()`

When the bridge process starts on the Windows machine:

1. **SQLite** is initialized at `~/.aegismesh/loganalyzer_bridge.sqlite` — tables
   for file offsets, collector sources, schedules, scan runs, alert history, settings.
2. **Local API token** is ensured — reads `LOGANALYZER_LOCAL_API_TOKEN` env var,
   or generates and persists a random token. This token gates all sensitive local
   endpoints (`/search`, `/scans/*`, `/alerts/*`).
3. **Alert channels** are seeded to their defaults
   (`notifications_enabled: true`, `alerts_enabled: true`).
4. **Collector sources** are seeded based on OS detection
   (`_current_os()` → `"windows"`).

### Windows Collector Sources Seeded at Startup

**Source:** `loganalyzer_local_bridge/collector.py` → `_default_collector_sources()`

| Source ID | Type | Enabled by Default | Details |
|---|---|---|---|
| `windows-event-application` | `windows_event_log` | ✅ Yes | Application Event channel, up to 200 events |
| `windows-event-system` | `windows_event_log` | ✅ Yes | System Event channel, up to 200 events |
| `windows-event-security` | `windows_event_log` | ✅ Yes | Security Event channel, up to 200 events |
| `windows-file-security-export` | `file` | ✅ Yes | `~/logs/security.log` — full scan on every change |
| `windows-event-defender` | `windows_event_log` | ✅ Yes | `Microsoft-Windows-Windows Defender/Operational` |
| `windows-event-powershell` | `windows_event_log` | ✅ Yes | `Microsoft-Windows-PowerShell/Operational` |
| `windows-event-sysmon` | `windows_event_log` | ✅ Yes | `Microsoft-Windows-Sysmon/Operational` |
| `windows-firewall-log` | `file` | ✅ Yes | `%SystemRoot%\System32\LogFiles\Firewall\pfirewall.log` |
| `windows-defender-mplog` | `file` | ✅ Yes | `%ProgramData%\Microsoft\Windows Defender\Support\MPLog.log` |

5. **Persisted bridge session** is loaded from SQLite (from a previous run, if any).
6. Any saved `bridge_access_token` is **validated** against the server by calling
   `POST /local-agent/jobs/next` — if the server rejects it (expired / unknown), the
   session is cleared from SQLite.
7. **Three background asyncio tasks** are started:
   - `_poll_jobs_forever` — polls server for new jobs every 2 seconds
     (`LOGANALYZER_LOCAL_POLL_INTERVAL_SECONDS`, default `2`).
   - `_collector_forever` — continuously reads Windows event logs and files, runs
     analysis, and dispatches alerts.
   - `_schedule_forever` — fires user-configured scan schedules on their cron-like
     intervals.

---

## Phase 3 — Connection Request (Desktop App → Server)

**Source:** `loganalyzer_agent/routes/connection.py` → `connection_request()`

The Desktop App sends:

```http
POST http://<server>:8020/connection/request
Content-Type: application/json

{
  "user_id": "alice",
  "user_endpoint": "http://127.0.0.1:<desktop_port>",
  "os": "windows",
  "arch": "amd64"
}
```

**Server validation rules:**

| Field | Requirement |
|---|---|
| `user_id` | Required; missing → `rejected` |
| `user_endpoint` | Optional; if provided, must be a valid `http/https` URL |
| `os` / `platform` | Must be `windows`, `linux`, or `macos`; any other value → `rejected` |
| `arch` | Must be `amd64` or `arm64`; any other value → `rejected` |

**Server stores** a `"pending"` entry in `user_connections[user_id]` in memory with
`execution_mode: "remote_only"` and `local_bridge.healthy: false` as initial defaults.

**Server responds:**

```json
{
  "status": "requirements_needed",
  "message": "Client requirements are provided",
  "agent_id": "loganalyzer-agent",
  "requirements": { "..." },
  "communication_mode": "hybrid",
  "execution_modes_supported": ["local_preferred", "remote_only"],
  "local_bridge": {
    "required": false,
    "default_endpoint": "http://127.0.0.1:8727",
    "plugin_manifest_url": "http://<server>:8020/local-agent/plugin/manifest",
    "min_bridge_version": "0.1.0"
  },
  "plugin_requirements": { "..." }
}
```

> **Note:** `local_bridge.required` is only `true` when the server env var
> `LOGANALYZER_LOCAL_AGENT_ENABLED=true` is set.

---

## Phase 4 — Connection Configure (Desktop App → Server)

**Source:** `loganalyzer_agent/routes/connection.py` → `connection_configure()`

```http
POST /connection/configure
Content-Type: application/json

{
  "user_id": "alice",
  "execution_mode": "local_preferred",
  "local_bridge_endpoint": "http://127.0.0.1:8727",
  "registration": {
    "log_directory": "C:\\Users\\alice\\logs",
    "analysis_interval": 300,
    "log_patterns": ".*\\.log$",
    "alert_threshold": 60,
    "local_allowed_roots": ["C:\\Users\\alice\\logs"],
    "local_bridge_capabilities": ["job_execution", "log_analysis"],
    "os": "windows",
    "arch": "amd64"
  }
}
```

**Server validates the `registration` object:**

| Field | Requirement |
|---|---|
| `log_directory` | Required, non-empty string |
| `analysis_interval` | Must be a positive integer |
| `alert_threshold` | Non-negative integer (0–100 risk-score scale); default `5` |
| `local_allowed_roots` | List or CSV of allowed file roots (max 64 items) |
| `execution_mode` | `local_preferred` or `remote_only`; invalid → silently defaults to `remote_only` with warning in response |
| `os` / `arch` | Same rules as connection/request |

**If `execution_mode == local_preferred` and `LOCAL_AGENT_ENABLED=true`:**

A `bridge_session_token` is minted:

```python
bridge_session_token = f"brs-{secrets.token_urlsafe(24)}"
bridge_sessions[bridge_session_token] = {
    "user_id": user_id,
    "issued_at": utc_epoch(),
    "expires_at": expires_in(600),        # 600-second TTL
    "bridge_endpoint": bridge_endpoint,
    "capabilities": local_bridge_capabilities,
    "allowed_roots": normalized_registration_config["local_allowed_roots"],
}
```

**Server stores** the connection as `"connected"` in `user_connections[user_id]` with
all normalized config and generates:

```
agent_token = "agt-alice-<unix_timestamp>"
```

**Server responds:**

```json
{
  "status": "connected",
  "agent_token": "agt-alice-1746661234",
  "bridge_session_token": "brs-abc...",
  "execution_mode_active": "local_preferred",
  "monitoring_config": {
    "log_directory": "C:\\Users\\alice\\logs",
    "analysis_interval_seconds": 300,
    "alert_threshold": 60,
    "alert_threshold_description": "Alerts fire when risk_score >= alert_threshold. risk_score is on a 0-100 scale."
  },
  "capabilities_enabled": ["..."],
  "communication_mode": "hybrid",
  "timestamp": "2026-05-07T..."
}
```

> **Desktop restart recovery:** If a `"connected"` state already exists for this
> `user_id`, the server merges the new registration into the existing one, so the
> bridge can re-authenticate without the Desktop resending all fields.

---

## Phase 5 — Bridge Session Apply (Desktop App → Local Bridge)

**Source:** `loganalyzer_local_bridge/main.py` → `bridge_session_apply()`

The Desktop sends the `bridge_session_token` to the local bridge:

```http
POST http://127.0.0.1:8727/bridge/session/apply
Content-Type: application/json

{
  "server_base_url": "http://<server>:8020",
  "bridge_session_token": "brs-abc...",
  "user_id": "alice",
  "user_endpoint": "http://127.0.0.1:<desktop_port>",
  "auth_key": "<desktop_auth_key>",
  "allowed_roots": ["C:\\Users\\alice\\logs"]
}
```

The bridge immediately registers with the server:

```http
POST http://<server>:8020/local-agent/register
Content-Type: application/json

{
  "user_id": "alice",
  "bridge_session_token": "brs-abc...",
  "bridge_endpoint": "http://127.0.0.1:8727",
  "bridge_version": "0.x.x",
  "capabilities": ["plugin_install", "job_execution", "log_analysis"],
  "os": "windows",
  "arch": "amd64",
  "allowed_roots": ["C:\\Users\\alice\\logs"]
}
```

**Server validates:**
- Session token is present, not expired, and matches the `user_id`.
- Recovery mode: if the session token is absent but a connected `local_preferred`
  session exists with the same `bridge_endpoint`, the bridge is re-accepted.

**Server issues** `bridge_access_token = "bat-<random>"` with TTL 1800s, stores it
in `bridge_access_tokens`, marks `user_connections[user_id]["local_bridge"]["healthy"] = true`,
and fires a `plugin_ready` event to the Desktop via `POST /agent/connection/response`.

**Bridge stores** `bridge_access_token` and `server_base_url` in SQLite so they
survive process restarts.

---

## Phase 6 — Continuous Windows Log Collection

**Source:** `loganalyzer_local_bridge/collector.py` → `_collector_forever()`

Once `collection_enabled = true`, the collector loop runs indefinitely.

### Reading Windows Event Logs

**Source:** `collector.py` → `_read_windows_event_log(channel, max_events=200)`

**Step 1 — Build time filter:**
Uses `state["last_collection_at"]` as a lower-bound so only *new* events since the
previous cycle are fetched. The timestamp is formatted as UTC ISO-8601 with `Z`.

**Step 2 — Primary: `wevtutil.exe`:**

```powershell
wevtutil qe <channel> /c:200 /rd:true /f:text /q:"*[System[TimeCreated[@SystemTime>='<since>Z']]]"
```

Multi-line event blocks are joined into a single line using ` | ` as separator.

**Step 3 — Fallback: PowerShell** (if `wevtutil` not found on PATH):

```powershell
Get-WinEvent -LogName '<channel>' -MaxEvents 200 |
  Where-Object { $_.TimeCreated -gt [datetime]::Parse('<since>') } |
  ForEach-Object {
    "$($_.TimeCreated.ToString('yyyy-MM-ddTHH:mm:ss')) $($_.LevelDisplayName) [$($_.Id)] $($_.Message -replace '\r?\n',' ')"
  }
```

### Reading Log Files (offset-based tailing)

**Source:** `collector.py` → `_collect_file_lines(source)`

1. Path is validated against `allowed_roots` via `_allowed_path_check`.
2. The previous read offset (byte position) is loaded from SQLite.
3. **Exception:** `windows-file-security-export` has `full_scan_on_change: true`,
   which forces `start_offset = 0` — the entire file is re-read every cycle.
4. The file is opened at the saved offset, new lines are read.
5. The new file position is written back to SQLite.

---

## Phase 7 — Analysis Engine

**Source:** `loganalyzer_local_bridge/analyzer.py` → `_analyze_lines(lines, severity_threshold)`

Every batch of collected log lines goes through this pipeline:

### Per-line Processing

| Step | What happens |
|---|---|
| **Severity detection** | Keywords scan: `critical/fatal` → critical, `error/exception/traceback` → error, `warning/warn` → warning, `info` → info, `debug` → debug |
| **Signature normalization** | Timestamps, IPs, UUIDs, hex numbers, and raw integers are replaced with placeholders (`<timestamp>`, `<ip>`, `<uuid>`, `<hex>`, `<num>`). Enables grouping identical events with different values. Truncated to 200 chars. |
| **Security pattern matching** | Line is tested against 5 compiled regex groups (see table below) |
| **Timeline parsing** | ISO-8601 and syslog-format timestamps are extracted to build the analysis time window |
| **Suspicious event recording** | Lines that matched at least one security category are stored (up to 25 samples) |

### Security Pattern Groups (Windows-relevant patterns highlighted)

**Source:** `loganalyzer_local_bridge/patterns.py`

| Category | Key Windows patterns |
|---|---|
| `auth_failures` | `logon failure`, `Event ID: 4625` (failed logon), `audit failure`, `credential.*invalid`, `pre-authentication.*failed` |
| `access_violations` | `access denied`, `privilege.*not held`, `Event ID: 4673` (sensitive privilege use), `object access.*denied` |
| `malicious_input` | `powershell.*-enc` (encoded payload), `cmd.exe.*/c` (command execution), path traversal `../`, `<script>`, SQL injection patterns |
| `runtime_failures` | `blue screen` / `BSOD`, `application.*stopped responding`, `Event ID: 1000` (application crash), `unhandled exception` |
| `service_disruption` | `service.*stopped/failed/terminated`, `Event ID: 7034/7031` (service crash/restart), `firewall.*blocked/dropped`, `connection.*refused/reset/timed out` |

### Risk Score Formula

$$\text{risk\_score} = \min\left(100,\ (C \times 12) + (E \times 5) + (W \times 1.5) + (S \times 6) + \left(\frac{C+E}{\text{total}} \times 35\right)\right)$$

where:
- $C$ = critical line count
- $E$ = error line count
- $W$ = warning line count
- $S$ = total security pattern hits across all categories
- $\text{total}$ = total analyzed lines

| Risk Score | Risk Level |
|---|---|
| `< 35` | **low** |
| `35 – 69` | **medium** |
| `≥ 70` | **high** |

---

## Phase 8 — Task Execution

**Source:** `loganalyzer_agent/routes/task.py` → `run_task()`

When the Desktop submits a task:

```http
POST /task
Authorization: Bearer agt-alice-1746661234
Content-Type: application/json

{
  "operation": "analyze_logs",
  "parameters": {
    "log_path": "app.log",
    "max_lines": 5000
  }
}
```

### User Identity Resolution

The server **never trusts the payload** for user identity. Resolution order:

1. Parse `agt-{user_id}-{timestamp}` from the `Authorization: Bearer` header.
2. If absent/malformed, use the single connected user (common single-desktop case).
3. Fall back to `"desktop_user"`.

### Allowed-Roots Injection

The server **strips any `allowed_roots`** from the task parameters and re-injects
from the trusted connection state:

```python
req_params.pop("allowed_roots", None)
conn_allowed_roots = user_connections[user_id]["local_bridge"]["allowed_roots"]
if conn_allowed_roots:
    req_params["allowed_roots"] = conn_allowed_roots
```

This prevents the caller from bypassing path restrictions configured at connect time.

### Task Routing Decision

```
local_preferred + bridge healthy + LOCAL_AGENT_ENABLED?
├── YES → queue job in local_bridge_jobs[task_id]
│         Bridge polls at POST /local-agent/jobs/next (every 2s)
│         Bridge executes on Windows machine with full local file access
│         Bridge sends heartbeats: POST /local-agent/jobs/{id}/heartbeat
│         Bridge posts result: POST /local-agent/jobs/{id}/result
│         ├── sync mode: server waits up to 30s, returns result directly
│         └── async mode: server returns 202, Desktop polls /task/status/{id}
│
├── NO + bridge_required → BRIDGE_UNAVAILABLE error
│
└── NO → server executes operation in-process (remote path)
         ├── analyze_logs: reads content or file, runs _analyze_lines
         ├── search_patterns: filters matching lines, runs analysis on subset
         └── health_check: returns diagnostics
```

### Supported Operations

| Operation | Description |
|---|---|
| `analyze_logs` | Accepts inline `content` or file `log_path`; computes severity counts, risk score, timeline, suspicious events |
| `search_patterns` | Requires `pattern`; supports `text` or `regex` mode, case sensitivity; filters matching lines first, then analyzes the subset |
| `health_check` | `quick` or `full`; `full` includes Python version, queue depth, local bridge pending jobs, disk free MB |

---

## Phase 9 — Alert Dispatch

### Local Bridge Alert Dispatch

**Source:** `loganalyzer_local_bridge/alerts.py` → `_dispatch_alert_from_analysis()`

After every collection cycle or job result, alert evaluation is triggered.

**Trigger conditions:**

| Condition | Behavior |
|---|---|
| `risk_score >= RISK_SCORE_ALERT` (default `70`) | Normal alert path |
| `auth_failures pattern count >= 5` | Security override: fires even if `risk_score < 70`; overrides `risk_score` to `70` |

**Suppression mechanisms:**

| Mechanism | Detail |
|---|---|
| **Group window** (120s) | If the same `(source \| primary_category \| top_signature \| severity)` combination already fired within 120s, it is suppressed (count incremented, no new dispatch) |
| **Rate limit** (12/min) | Hard cap of 12 alerts per minute across all groups |

**Alert severity mapping:**

| Risk Score | Alert Severity |
|---|---|
| `≥ 85` | `HIGH` |
| `60 – 84` | `MEDIUM` |
| `< 60` | `LOW` |

**Delivery (if desktop is alive):**

1. `POST /agent/notifications` → notification with: `risk_score`, `risk_level`,
   `categories`, redacted sample lines (IPs masked as `<ip>`, long hex tokens as `<token>`).
2. `POST /agent/alerts` → full structured alert with: `alert_id` (UUID),
   `dedup_key` (SHA-256 of `agent|type|severity|subject|user_endpoint`),
   severity, `pattern_counts`, `severity_counts`, `sample_lines`.

Result is also persisted to SQLite `alert_history` with full delivery metadata.

### Server-side Alert Dispatch

**Source:** `loganalyzer_agent/tasks.py`

After completing a remote-path task (or receiving a local bridge result), the server
checks the user's configured `alert_threshold`. If `risk_score >= alert_threshold`,
it fires:

```http
POST <user_endpoint>/agent/connection/response
{
  "status": "security_alert",
  "risk_level": "high",
  "risk_score": 82.5,
  "error_rate": 0.14,
  ...
}
```

---

## Complete End-to-End Sequence (Windows, `local_preferred` mode)

```
Desktop (JavaFX)              Server (:8020)              Local Bridge (:8727)      ARCP
     │                            │── startup: register ──────────────────────────→│
     │                            │← heartbeat loop (every N seconds) ──────────────│
     │                            │                         │── startup: seed Windows sources
     │                            │                         │── _collector_forever starts
     │                            │                         │── _poll_jobs_forever starts
     │                            │                         │── _schedule_forever starts
     │
     │── POST /connection/request →│
     │← requirements_needed ───────│
     │
     │── POST /connection/configure→│  (os=windows, execution_mode=local_preferred)
     │← connected                  │
     │   + agent_token             │
     │   + bridge_session_token ───│
     │
     │── POST /bridge/session/apply──────────────────────────→│
     │                            │←── POST /local-agent/register ──────────────────│
     │                            │──→ bridge_access_token ──────────────────────────│
     │← plugin_ready event ────────│←── POST /agent/connection/response ─────────────│
     │
     │  [COLLECTOR LOOP — every poll interval]
     │                            │                         │── wevtutil Application
     │                            │                         │── wevtutil System
     │                            │                         │── wevtutil Security
     │                            │                         │── tail ~/logs/security.log
     │                            │                         │── _analyze_lines(...)
     │                            │                         │   risk_score ≥ 70?
     │← POST /agent/notifications ─│←── POST /agent/notifications ───────────────────│
     │← POST /agent/alerts ────────│←── POST /agent/alerts ──────────────────────────│
     │
     │  [TASK EXECUTION — local path]
     │── POST /task ───────────────│  Bearer: agt-alice-...
     │                            │── enqueue job in local_bridge_jobs
     │                            │←── POST /local-agent/jobs/next ─────────────────│
     │                            │──→ job payload ─────────────────────────────────│
     │                            │                         │── _process_job()
     │                            │                         │   read file / wevtutil
     │                            │                         │   _analyze_lines(...)
     │                            │←── POST /local-agent/jobs/{id}/result ──────────│
     │                            │── persist to SQLite
     │                            │── risk_score ≥ alert_threshold?
     │← security_alert event ──────│  POST /agent/connection/response
     │← task result ───────────────│
```

---

## Key Configuration Defaults

### Server

| Variable | Default | Description |
|---|---|---|
| `PORT` | `8020` | Server listen port |
| `METRICS_PORT` | `8025` | Prometheus metrics port |
| `DB_PATH` | `/data/logs_db.sqlite` | Analysis results database |
| `LOGANALYZER_LOCAL_AGENT_ENABLED` | `false` | Enable local bridge protocol |
| `LOGANALYZER_LOCAL_BRIDGE_ENDPOINT` | `http://127.0.0.1:8727` | Default bridge URL |
| `LOGANALYZER_LOCAL_BRIDGE_MIN_VERSION` | `0.1.0` | Minimum accepted bridge version |
| `LOGANALYZER_BRIDGE_SESSION_TTL_SECONDS` | `600` | `brs-*` token lifetime |
| `LOGANALYZER_BRIDGE_ACCESS_TTL_SECONDS` | `1800` | `bat-*` token lifetime |
| `LOGANALYZER_LOCAL_SYNC_WAIT_SECONDS` | `30` | Max wait for synchronous local job |

### Local Bridge

| Variable | Default | Description |
|---|---|---|
| `LOGANALYZER_LOCAL_BRIDGE_PORT` | `8727` | Bridge listen port |
| `LOGANALYZER_LOCAL_BRIDGE_HOST` | `127.0.0.1` | Bridge bind address |
| `LOGANALYZER_LOCAL_BRIDGE_DB` | `~/.aegismesh/loganalyzer_bridge.sqlite` | Local state database |
| `LOGANALYZER_LOCAL_PLUGIN_DIR` | `~/.aegismesh/plugins/loganalyzer` | Plugin install directory |
| `LOGANALYZER_LOCAL_POLL_INTERVAL_SECONDS` | `2` | Job poll interval |
| `LOGANALYZER_LOCAL_REMOTE_ENABLED` | `true` | Enable remote job polling |
| `LOGANALYZER_LOCAL_COLLECTION_AUTO_START` | `true` | Auto-enable collection on connection |
| `RISK_SCORE_ALERT` | `70` | Risk score threshold for local alerts |
| `LOGANALYZER_LOCAL_ALERT_GROUP_WINDOW_SECONDS` | `120` | Alert suppression window |
| `LOGANALYZER_LOCAL_ALERT_RATE_LIMIT_PER_MINUTE` | `12` | Max alerts per minute |

---

## Security Properties Summary

| Concern | Implementation |
|---|---|
| **File path safety** | Every file read goes through `_allowed_path_check` — path is resolved to absolute and validated with `Path.relative_to()` against each allowed root. An empty allowlist blocks all file access. |
| **Client cannot escalate paths** | Server strips `allowed_roots` from task payloads and re-injects from the trusted connection state. |
| **Bridge token expiry** | `bridge_access_token` TTL 1800s; `bridge_session_token` TTL 600s. |
| **Local API token** | All local-only endpoints require `Authorization: Bearer <local_token>` or `X-Local-Token` header. |
| **Plugin integrity** | Manifest is HMAC-SHA256 signed; artifact SHA-256 is verified before installation. |
| **Alert deduplication** | Dedup key = SHA-256 of `agent|type|severity|subject|user_endpoint`. Suppression window prevents alert storms. |
| **Sensitive data redaction** | Alert sample lines have IPs replaced with `<ip>` and long hex tokens replaced with `<token>` before transmission. |
| **User identity** | Server resolves `user_id` from the bearer token structure, never from the request payload body. |
