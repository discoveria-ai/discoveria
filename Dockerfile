# DiscoverIA Core — Socle V1 durci (Python 3.13, utilisateur sans privileges, ecoute locale derriere tunnel)
FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1

RUN groupadd --system discoveria && \
    useradd --system --gid discoveria --create-home --home-dir /var/lib/discoveria --shell /usr/sbin/nologin discoveria

WORKDIR /opt/discoveria-core
COPY pyproject.toml requirements.pinned.txt ./
COPY schemas ./schemas
COPY discoveria_core ./discoveria_core

# En production KVM (J3), remplacer par pip install --require-hashes -r requirements.hashes.txt genere sur l'hote Linux cible
RUN pip install --no-deps -r requirements.pinned.txt && \
    pip install --no-deps --no-build-isolation . && \
    chown -R discoveria:discoveria /opt/discoveria-core /var/lib/discoveria

USER discoveria
VOLUME ["/var/lib/discoveria"]
EXPOSE 8787

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8787/healthz', timeout=2)" || exit 1

ENTRYPOINT ["python", "-m", "discoveria_core.cli", "serve", "--host", "127.0.0.1", "--port", "8787", "--pilot", "--write-level", "L1", "--trust-proxy", "--proxy-header", "CF-Connecting-IP", "--data-dir", "/var/lib/discoveria/store", "--key-file", "/var/lib/discoveria/registrar-key.json"]
