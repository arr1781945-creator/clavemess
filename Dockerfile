# ── Stage 1: Python deps ────────────────────────────────────────────────────
FROM python:3.12-slim AS python-deps

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    libpq-dev \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --upgrade pip && \
    pip install --no-cache-dir -r requirements.txt

# ── Stage 2: Production image ───────────────────────────────────────────────
FROM python:3.12-slim

LABEL maintainer="clavemess@example.com"
LABEL description="Clavemess privacy-first messaging backend"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app \
    PORT=8000

WORKDIR /app

# Runtime deps
RUN apt-get update && apt-get install -y --no-install-recommends \
    libpq5 \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Non-root user
RUN groupadd -r clavemess && useradd -r -g clavemess -d /app clavemess

# Copy installed packages from builder
COPY --from=python-deps /usr/local/lib/python3.12 /usr/local/lib/python3.12
COPY --from=python-deps /usr/local/bin /usr/local/bin

# Copy source
COPY --chown=clavemess:clavemess . .

# Create required directories
RUN mkdir -p /app/staticfiles /app/media /app/logs && \
    chown -R clavemess:clavemess /app

USER clavemess

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=10s --start-period=30s --retries=3 \
    CMD curl -f http://localhost:8000/api/health/ || exit 1
