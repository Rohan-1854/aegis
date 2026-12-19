# syntax=docker/dockerfile:1
FROM python:3.13-slim@sha256:608ead88b4be5e5f73e861b3fc7cc07076c9565a907051140a252e4d7be36534 AS build
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir --require-hashes --prefix=/install -r requirements.txt

FROM python:3.13-slim@sha256:608ead88b4be5e5f73e861b3fc7cc07076c9565a907051140a252e4d7be36534
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN useradd --create-home --uid 10001 aegis \
    # The running services never install packages, so pip (and the copies of urllib3, msgpack and
    # setuptools it carries) is removed: less to patch, and nothing to install with if compromised.
    && python -m pip uninstall --yes pip \
    && rm -rf /usr/local/lib/python3.13/ensurepip \
    # Encrypted Vault file chunks (AEGIS_STORAGE_DIR). Created here so a named volume mounted on
    # it starts owned by the non-root user; the rest of the filesystem stays read-only.
    && install -d -o aegis -g aegis -m 700 /var/lib/aegis/vault
COPY --from=build /install /usr/local
WORKDIR /app
COPY --chown=aegis:aegis app ./app
COPY --chown=aegis:aegis alembic.ini ./
COPY --chown=aegis:aegis migrations ./migrations
COPY --chown=aegis:aegis tools/__init__.py tools/alert_deadletters.py ./tools/
COPY --chown=aegis:aegis scanner ./scanner
COPY --chown=aegis:aegis notifier ./notifier
USER aegis
EXPOSE 8000 8200
HEALTHCHECK CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8000/api/health')" || exit 1
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-proxy-headers"]
