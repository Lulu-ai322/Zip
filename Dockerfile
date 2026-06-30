# syntax=docker/dockerfile:1
# Auto Java Compiler — Railway / Docker-ready image
# Slim Debian + Python 3.11 + OpenJDK 17 JRE/JDK + Flask app served by gunicorn.

FROM python:3.11-slim AS base

# System deps:
#   - default-jdk-headless: javac + java (no GUI bits, smaller image)
#   - ca-certificates: TLS for HTTPS outbound (downloading Python wheels)
ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        default-jdk-headless \
        ca-certificates \
        curl \
    && rm -rf /var/lib/apt/lists/*

# Verify the toolchain is actually present so we fail fast at build time
# instead of at first user request.
RUN javac -version \
    && java -version \
    && python3 --version

# Pin Python deps in their own layer for better Docker cache hits.
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir -r requirements.txt

# App source
COPY . .

# Railway/Render set PORT automatically; default to 5000 for local use.
ENV PORT=5000 \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    # Reduce noise from Flask's startup banner; gunicorn handles workers.
    FLASK_DEBUG=0

EXPOSE 5000

# Container healthcheck — hits the index page so Railway knows when we're up.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -fsS http://127.0.0.1:${PORT}/ >/dev/null || exit 1

# Production server: 2 workers × 4 threads = 8 concurrent compile slots.
# Each compile holds the GIL only briefly (subprocess I/O dominates), so
# threads per worker give us good concurrency without huge memory cost.
CMD ["gunicorn", \
     "--bind", "0.0.0.0:5000", \
     "--workers", "2", \
     "--threads", "4", \
     "--worker-class", "gthread", \
     "--timeout", "120", \
     "--access-logfile", "-", \
     "--error-logfile", "-", \
     "app:app"]
