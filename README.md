# LogAnalyzer Agent

LogAnalyzer is a hybrid log security analysis agent, purpose-built for the **AegisMesh** platform and tightly integrated with the **ARCP (Agent Registry & Control Protocol)**. It delivers automated, contract-compliant log intelligence across both server-side and host-local log sources through a two-process architecture.

**Key Features & Role in AegisMesh:**

- **ARCP Integration:** LogAnalyzer automatically registers with ARCP using TPR + DPoP, maintains heartbeats, and reports operational metrics, ensuring it is always discoverable and manageable within the AegisMesh ecosystem.
- **Server Agent (`loganalyzer_agent`):** Handles task API, connection lifecycle, bridge job orchestration, SQLite persistence, and alert forwarding to desktop endpoints. Supports `analyze_logs`, `search_patterns`, and `health_check` operations.
- **Local Bridge (`loganalyzer_local_bridge`):** An optional companion process deployed on the user's machine that collects and analyzes OS-native event logs and local files (Windows Security/System/Application logs, arbitrary log directories) where server-side access is not feasible.
- **Hybrid Execution Model:** Per-task `execution_mode` selects `remote_only` (server executes analysis directly) or `local_preferred` (server queues jobs to local bridge), supporting both payload-based and host-level log workflows.
- **Alert Dispatch:** After log analysis, if risk score meets the configured `alert_threshold`, the server forwards a security alert to the desktop endpoint with full risk breakdown (`risk_level`, `risk_score`, `error_rate`, severity distribution).
- **Windows Scripts:** PowerShell helper scripts for exporting Windows Security/System/Application event logs for ingestion by the local bridge.
- **Prometheus Metrics:** Dedicated metrics server (default `:8025`) for platform-wide observability.

## Repository Structure

```
server/          # LogAnalyzer Server Agent (FastAPI :8020)
  loganalyzer_agent/
  tests/
  Dockerfile
  pyproject.toml
  requirements.txt

client/          # LogAnalyzer Local Bridge (FastAPI :8727)
  loganalyzer_local_bridge/
  tests/
  pyproject.toml
  requirements.txt

scripts/         # Platform helper scripts
  windows/
    refresh-security-log.ps1   # Export Windows event logs for bridge ingestion

docs/            # Design & integration documentation
  LOGANALYZER_OVERVIEW.md
  LOGANALYZER_WINDOWS_CONNECTION_DEEP_DIVE.md
  MINDAI_LOGANALYZER_INTEGRATION.md
```

For a full breakdown of the architecture, API surface, and integration details, read [`docs/LOGANALYZER_OVERVIEW.md`](docs/LOGANALYZER_OVERVIEW.md).
