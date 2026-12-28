# ===========================================================================
# AI-IDS End-to-End : 5-layer AI Security System (Layer 3 inference service)
# ===========================================================================
FROM python:3.12-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

# --- system deps (curl only for healthcheck) ------------------------------
RUN apt-get update \
 && apt-get install -y --no-install-recommends curl \
 && rm -rf /var/lib/apt/lists/*

# --- python deps ----------------------------------------------------------
COPY requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt

# --- application ----------------------------------------------------------
COPY src/ ./src/
COPY scripts/ ./scripts/
COPY simulation/ ./simulation/
COPY artifacts/ ./artifacts/
COPY results/ ./results/

ENV PYTHONPATH=/app \
    AI_MODEL_PATH=/app/artifacts/model.pkl

EXPOSE 8000

HEALTHCHECK --interval=15s --timeout=5s --start-period=20s --retries=5 \
  CMD curl -fsS http://localhost:8000/health || exit 1

# Layer 3 - AI Inference Engine (FastAPI)
CMD ["uvicorn", "src.layer3_ai.app:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1"]
