# TrustData MetaStudio — processing service (Python/FastAPI + native engines)
FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
        libimage-exiftool-perl qpdf ghostscript poppler-utils mediainfo ffmpeg \
        tesseract-ocr tesseract-ocr-eng tesseract-ocr-fra tesseract-ocr-spa tesseract-ocr-por tesseract-ocr-deu \
        libreoffice-writer-nogui libreoffice-calc-nogui libreoffice-impress-nogui \
        fonts-dejavu fonts-liberation fonts-noto-core openssl ca-certificates tini \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /srv/processing
COPY processing/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt anthropic pyhanko pyhanko-certvalidator
COPY processing/app ./app

# Unprivileged runtime user; uploaded files are never executed.
RUN useradd --system --uid 10001 --home /tmp processing
USER 10001
EXPOSE 8100
HEALTHCHECK --interval=30s --timeout=5s --retries=3 CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8100/health',timeout=4)"
ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8100", "--workers", "4", "--timeout-keep-alive", "30"]
