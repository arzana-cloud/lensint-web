# ==========================================
# STAGE 1: Build Frontend (React + Vite)
# ==========================================
FROM node:20-slim AS frontend-builder
WORKDIR /app/frontend

COPY frontend/package*.json ./
RUN npm install

COPY frontend/ ./
RUN npm run build

# ==========================================
# STAGE 2: Production Backend (FastAPI)
# ==========================================
FROM python:3.12-slim
WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=7860

COPY backend/requirements.txt ./
RUN pip install --no-cache-dir --extra-index-url https://download.pytorch.org/whl/cpu -r requirements.txt

# --- Pengguna non-root (baru) ---
ENV HOME=/home/app \
    HF_HOME=/home/app/.cache/huggingface
RUN useradd --create-home --uid 10001 app && chown app:app /app

COPY --chown=app:app backend/ ./
COPY --chown=app:app models/ ./models/
COPY --from=frontend-builder --chown=app:app /app/frontend/dist ./static

RUN mkdir -p evidence_vault kms_keys \
    && chmod 700 kms_keys \
    && chown app:app evidence_vault kms_keys

USER app

EXPOSE 7860
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "7860"]