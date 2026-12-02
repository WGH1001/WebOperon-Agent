FROM python:3.12.0-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    TZ=Asia/Shanghai

WORKDIR /app

RUN apt-get update \
    && apt-get install -y --no-install-recommends tzdata libatomic1 \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY core /app/core
COPY backend /app/backend
COPY config /app/config
COPY range /app/range
COPY scripts /app/scripts

RUN groupadd --gid 10001 weboperon \
    && useradd --uid 10001 --gid 10001 --create-home --shell /bin/bash weboperon \
    && mkdir -p /app/data/audit_frames /app/data/uploads /app/data/distilled_scripts \
    && chown -R 10001:10001 /app

USER 10001

EXPOSE 8000

CMD ["uvicorn", "backend.app:create_backend_app", "--factory", "--host", "0.0.0.0", "--port", "8000", "--workers", "1"]
