FROM python:3.14-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app
COPY requirements.txt ./
RUN pip install -r requirements.txt
COPY pyproject.toml ./
COPY src ./src
RUN pip install --no-deps . && useradd --system --uid 1000 smdai \
    && mkdir -p /data/storage /data/backups && chown smdai /data/storage /data/backups

USER smdai
ENV SMDAI_STORAGE_DIR=/data/storage \
    SMDAI_BACKUP_DIR=/data/backups
EXPOSE 8443
HEALTHCHECK --interval=15s --timeout=5s --start-period=10s CMD ["python", "-m", "smdai.cli", "health"]
# HTTPS включается, если заданы SMDAI_TLS_CERT и SMDAI_TLS_KEY (см. docker-compose.yml)
CMD ["python", "-m", "smdai.cli", "serve"]
