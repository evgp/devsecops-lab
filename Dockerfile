# INTENTIONALLY OUTDATED BASE IMAGE.
# python:3.10.13-slim-bullseye is a 2023 snapshot: Python 3.10 is end-of-life
# (Oct 2026) and the Debian 11 packages in it have fixable CRITICAL CVEs
# (expat, krb5, gnutls...). Trivy will fail the build on them. That is the point.
# Fix: FROM python:3.13-slim (better: pin by digest, python:3.13-slim@sha256:...).
# Bump requests in the same PR: the old urllib3 it pulls in does not import on
# Python 3.12+, so a base-image-only fix breaks the app. Upgrades come in pairs.
FROM python:3.10.13-slim-bullseye

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

COPY app/requirements.txt .
RUN pip install -r requirements.txt

COPY app/ .

# License compliance: our license, NOTICE and the third-party notices travel
# with the image. Permissive licenses (MIT/BSD/Apache) require exactly this:
# the copyright and license text go wherever the binaries go.
COPY LICENSE NOTICE THIRD_PARTY_NOTICES.md /usr/share/doc/devsecops-lab/

# Run as an unprivileged user. Kyverno and Checkov both care about this.
RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin appuser
USER 10001

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=3s --retries=3 \
  CMD python -c "import urllib.request,sys; urllib.request.urlopen('http://127.0.0.1:8080/healthz'); sys.exit(0)"

CMD ["gunicorn", "--bind", "0.0.0.0:8080", "--workers", "2", "app:app"]
