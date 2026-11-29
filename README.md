# TrustData MetaStudio

**One Platform. Every File Operation. Complete Document Intelligence.**

TrustData MetaStudio is an enterprise-grade SaaS for file intelligence: metadata extraction, editing and removal;
PDF organisation, editing, conversion, optimisation, security and signatures; Office, image, audio and video
processing; grounded AI document intelligence; file forensics; batch processing; a public developer API; and
subscription billing with administration.

| Component | Stack | Path |
|---|---|---|
| Web app (SPA) | React 19, TypeScript, Vite, Tailwind, TanStack Query, Zustand, pdf.js | `frontend/` |
| Application API | Laravel 13, PHP 8.3, MySQL 8, Redis, Horizon, Sanctum | `backend/` |
| Processing service | Python 3.12, FastAPI, ExifTool, pikepdf/qpdf, PyMuPDF, Ghostscript, LibreOffice, FFmpeg, Tesseract, Pillow, mutagen, pyHanko | `processing/` |
| Deployment | Docker, Docker Compose, Nginx | `docker/`, `docker-compose.yml` |

**102 tools** across 11 categories, backed by **102 processing operations** — every one exercised by tests on real files.

## Quick start (local development)

Prerequisites: PHP 8.3 + Composer, Node 22, Python 3.12, Redis, MySQL 8 (or SQLite for dev), and the engines:
`exiftool qpdf ghostscript poppler-utils tesseract-ocr libreoffice ffmpeg mediainfo`.

```bash
# 1. Processing service (internal)
cd processing && pip install -r requirements.txt anthropic pyhanko pyhanko-certvalidator
MS_STORAGE_ROOT=$PWD/../storage-data MS_INTERNAL_TOKEN=dev-token uvicorn app.main:app --port 8100

# 2. Laravel API (new terminal)
cd backend && cp .env.example .env && composer install && php artisan key:generate
# set in .env: APP_ENV=local, DB_CONNECTION=sqlite, QUEUE_CONNECTION=database, SESSION_DRIVER=database,
#   PROCESSING_URL=http://127.0.0.1:8100, PROCESSING_TOKEN=dev-token, PROCESSING_STORAGE_ROOT=<repo>/storage-data,
#   SESSION_SECURE_COOKIE=false, SANCTUM_STATEFUL_DOMAINS=localhost:5173, FRONTEND_URL=http://localhost:5173
php artisan migrate --seed          # set ADMIN_EMAIL / ADMIN_PASSWORD to create the first super admin
php artisan serve --port 8000
php artisan queue:work --queue=high,default,low   # or: php artisan horizon (Redis)

# 3. Frontend (new terminal)
cd frontend && npm install && npm run dev          # http://localhost:5173 (proxies /api to :8000)
```

Docker (single host): `cp .env.docker.example .env`, fill the secrets, then `docker compose up --build`
→ http://localhost:8080. See [docs/DEPLOYMENT_GUIDE.md](docs/DEPLOYMENT_GUIDE.md).

## Tests
```bash
cd processing && python3 -m pytest -q          # real-file engine tests
cd backend && php artisan test                  # feature + integration (integration needs processing on :8199)
cd frontend && npm run build && npm test
```

## Documentation
[CLAUDE.md](CLAUDE.md) (project rules) ·
[System architecture](docs/SYSTEM_ARCHITECTURE.md) · [Database design](docs/DATABASE_DESIGN.md) ·
[API](docs/API_DOCUMENTATION.md) · [Security](docs/SECURITY_ARCHITECTURE.md) ·
[Processing engine](docs/PROCESSING_ENGINE.md) · [UI/UX guidelines](docs/UI_UX_GUIDELINES.md) ·
[Roadmap](docs/DEVELOPMENT_ROADMAP.md) · [Deployment](docs/DEPLOYMENT_GUIDE.md) ·
[Testing](docs/TESTING_STRATEGY.md) · [Progress](docs/DEVELOPMENT_PROGRESS.md) ·
[Changelog](docs/CHANGELOG.md) · [Known limitations](docs/KNOWN_LIMITATIONS.md)

## Licensing note
Several engines carry copyleft or commercial-licence obligations (notably **PyMuPDF and Ghostscript: AGPL-3.0 or
Artifex commercial licence**). Review [docs/KNOWN_LIMITATIONS.md](docs/KNOWN_LIMITATIONS.md#licensing) before
commercial launch.

© TrustData. All rights reserved.
