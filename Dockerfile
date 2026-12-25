FROM python:3.12-slim

COPY --from=ghcr.io/astral-sh/uv:latest /uv /uvx /bin/

WORKDIR /app

# Install Python dependencies first for layer caching
COPY poc/pyproject.toml /app/poc/pyproject.toml
WORKDIR /app/poc
RUN uv sync --no-install-project

# Copy PoC source and entrypoint
COPY poc/ /app/poc/
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN sed -i 's/\r$//' /usr/local/bin/docker-entrypoint.sh && chmod +x /usr/local/bin/docker-entrypoint.sh

# Safe plug-and-play defaults (attacker_sink remains strictly 127.0.0.1 loopback)
ENV PYTHONUNBUFFERED=1 \
    TZ=ICT-7 \
    BMS_HOST=0.0.0.0 \
    BMS_PORT=8001 \
    BMS_BASE_URL=http://127.0.0.1:8001 \
    ATTACKER_SINK_HOST=127.0.0.1 \
    ATTACKER_SINK_PORT=9000 \
    AGENT_MODE=mock \
    SECURITY_MODE=none \
    ENABLE_POISONED_SERVER=true \
    ENABLE_PHYSICS_SIM=true

EXPOSE 8001

ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
CMD ["serve"]
