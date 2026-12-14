FROM python:3.12-slim AS base
RUN groupadd -r app && useradd -r -g app -d /app -s /usr/sbin/nologin app
WORKDIR /app
COPY pyproject.toml .
RUN pip install --no-cache-dir . && pip cache purge
COPY backend /app/backend
COPY scripts /app/scripts
COPY rules /app/rules
RUN chown -R app:app /app
USER app
EXPOSE 8000
CMD ["sh", "-c", "alembic -c backend/alembic.ini upgrade head && uvicorn backend.app.main:app --host 0.0.0.0 --port 8000 --proxy-headers --forwarded-allow-ips='*'"]
