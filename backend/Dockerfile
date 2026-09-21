# ---- Stage 1: builder ----
FROM python:3.11-slim AS builder

WORKDIR /build

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        build-essential \
        libpq-dev \
        && \
    rm -rf /var/lib/apt/lists/*

COPY backend/requirements.txt .
RUN pip install --no-cache-dir --prefix=/install -r requirements.txt

# ---- Stage 2: runtime ----
FROM python:3.11-slim AS runtime

LABEL maintainer="Aditya Shirsatrao <adityashirsatrao007>"
LABEL description="SentinelX Forensics — AI Email Threat Detection"

RUN groupadd -r sentinelx && useradd -r -g sentinelx -d /app sentinelx

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        libpq5 \
        libglib2.0-0 \
        libpango-1.0-0 \
        libpangocairo-1.0-0 \
        libgdk-pixbuf2.0-0 \
        libffi-dev \
        && \
    rm -rf /var/lib/apt/lists/*

COPY --from=builder /install /usr/local

WORKDIR /app

COPY backend/app ./app
COPY backend/app/tasks.py ./app/tasks.py

RUN mkdir -p uploads reports models && \
    chown -R sentinelx:sentinelx /app

USER sentinelx

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
    CMD python -c "import httpx; httpx.get('http://localhost:8000/health').raise_for_status()"

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "4"]
