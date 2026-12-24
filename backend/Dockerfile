FROM python:3.12-slim AS base
RUN groupadd -r app && useradd -r -g app -d /app -s /usr/sbin/nologin app
WORKDIR /app
COPY pyproject.toml .
COPY backend /app/backend
COPY agent /app/agent
# Install and validate dependencies at build time. The runtime needs no package installer.
RUN python -m pip install --no-cache-dir --upgrade pip==26.3.1 && \
    python -m pip install --no-cache-dir . && \
    python -m pip check && \
    python -m pip uninstall -y pip && \
    python -c "import alembic, fastapi, sklearn, uvicorn" && \
    alembic --version && uvicorn --version
COPY scripts /app/scripts
COPY rules /app/rules
RUN chown -R app:app /app
USER app
EXPOSE 8000
CMD ["sh", "-c", "alembic -c backend/alembic.ini upgrade head && uvicorn backend.app.main:app --host 0.0.0.0 --port 8000 --timeout-graceful-shutdown 15 --proxy-headers --forwarded-allow-ips='*'"]
