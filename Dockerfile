# 行者 · WebOperon 统一多阶段 Dockerfile（frontend-builder / browser-farm / app / nginx）
FROM node:24.15.0-alpine AS frontend-builder

WORKDIR /build
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

FROM python:3.12.0-slim-bookworm AS browser-farm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PLAYWRIGHT_BROWSERS_PATH=/ms-playwright \
    TZ=Asia/Shanghai

RUN apt-get update \
    && apt-get install -y --no-install-recommends tzdata fonts-noto-cjk libatomic1 \
    && rm -rf /var/lib/apt/lists/*

RUN pip install --no-cache-dir playwright==1.65.2 \
    && playwright install --with-deps chromium \
    && chmod -R o+rx /ms-playwright

RUN groupadd --gid 10001 weboperon \
    && useradd --uid 10001 --gid 10001 --create-home --shell /bin/bash weboperon

USER 10001

EXPOSE 3000

CMD ["python", "-c", "import os; from playwright._impl._driver import compute_driver_executable; node, cli = compute_driver_executable(); os.execv(node, [node, cli, 'run-server', '--host', '0.0.0.0', '--port', '3000'])"]

FROM python:3.12.0-slim-bookworm AS app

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

FROM nginx:1.27.5-alpine AS nginx

ENV TZ=Asia/Shanghai

RUN apk add --no-cache tzdata

COPY --from=frontend-builder /build/dist /usr/share/nginx/html
COPY deploy/nginx/nginx.conf /etc/nginx/templates/default.conf.template

EXPOSE 80
