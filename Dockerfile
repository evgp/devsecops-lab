# INTENTIONALLY OUTDATED BASE IMAGE.
# python:3.10.13-slim-bullseye is a 2023 snapshot: Python 3.10 is end-of-life
# (Oct 2026) and the Debian 11 packages in it have fixable CRITICAL CVEs
# (expat, krb5, gnutls...). Trivy will fail the build on them. That is the point.
# Fix: FROM python:3.13-slim (better: pin by digest, python:3.13-slim@sha256:...).
# Bump requests in the same PR: the old urllib3 it pulls in does not import on
# Python 3.12+, so a base-image-only fix breaks the app. Upgrades come in pairs.

# --- Stage 1 (build-time only, not shipped): license review + license bundle ---
# Runs the same scripts/license-bundle.sh as CI: fails the build on a FORBIDDEN
# dependency license, and produces the notices, license texts, NOTICE files and
# source links those licenses require. The final stage copies the result, so the
# image always carries notices for exactly the packages pinned in requirements.txt.
# Both images pinned by digest (tag kept for Dependabot / humans).
FROM ghcr.io/aquasecurity/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36 AS trivy
FROM python:3.13-slim@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f AS licenses
COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy
WORKDIR /src
COPY app/requirements.txt app/requirements.txt
COPY scripts/ scripts/
COPY license-exceptions.toml .
RUN bash scripts/license-bundle.sh python /license-bundle

# --- Stage 2: the actual image ---
FROM python:3.10.13-slim-bullseye

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

COPY app/requirements.txt .
RUN pip install -r requirements.txt

COPY app/ .

# License compliance: our LICENSE and NOTICE plus the generated bundle
# (THIRD_PARTY_NOTICES.md, third-party-licenses/, THIRD_PARTY_NOTICE_FILES.txt,
# SOURCES.md, license-manifest.json) travel with the image. Permissive licenses
# require exactly this: copyright and license text go wherever the binaries go.
COPY LICENSE NOTICE /usr/share/doc/devsecops-lab/
COPY --from=licenses /license-bundle/ /usr/share/doc/devsecops-lab/

# Run as an unprivileged user. Kyverno and Checkov both care about this.
RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin appuser
USER 10001

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=3s --retries=3 \
  CMD python -c "import urllib.request,sys; urllib.request.urlopen('http://127.0.0.1:8080/healthz'); sys.exit(0)"

CMD ["gunicorn", "--bind", "0.0.0.0:8080", "--workers", "2", "app:app"]
