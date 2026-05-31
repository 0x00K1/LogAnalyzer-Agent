FROM python:3.11-slim

WORKDIR /app

# Install system dependencies
RUN apt-get update && apt-get install -y \
    gcc \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Improve pip resilience to flaky networks
ENV PIP_DEFAULT_TIMEOUT=100 \
    PIP_RETRIES=10

# Install Poetry with extended timeout / retries to prevent incomplete downloads in low-bandwidth environments
RUN pip install --upgrade pip \
    && pip install --no-cache-dir --timeout=${PIP_DEFAULT_TIMEOUT} poetry \
    && poetry config virtualenvs.create false

# Install agent dependencies
COPY agents/loganalyzer/server/pyproject.toml /app/
RUN poetry install --no-root --without dev

# Copy agent code
COPY agents/loganalyzer/server/loganalyzer_agent/ /app/loganalyzer_agent/

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s \
    CMD curl -f http://localhost:8020/health || exit 1

EXPOSE 8020 8025

ENV ARCP_URL=http://arcp:8001
ENV AGENT_ID=loganalyzer-001
ENV AGENT_TYPE=security
ENV AGENT_KEY=test-agent-003
ENV HOST=localhost
ENV PORT=8020
ENV DB_PATH=/data/logs_db.sqlite

CMD ["uvicorn", "loganalyzer_agent.main:app", "--host", "0.0.0.0", "--port", "8020"]
