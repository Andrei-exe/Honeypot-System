# intel = optional threat-intel lookups for the threat-engine (see intel_service.py).
# Only the standard library: no requirements, nothing to update.
FROM python:3.13-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /app
COPY intel_service.py .

# Non-root; /data (the cache of answers) is the only place it writes to.
RUN useradd --uid 10002 --no-create-home --shell /usr/sbin/nologin app \
    && mkdir /data && chown app:app /data
USER app

ENV CACHE_FILE=/data/intel-cache.json

# SIGINT = stop cleanly after the current lookup
STOPSIGNAL SIGINT

CMD ["python", "intel_service.py"]
