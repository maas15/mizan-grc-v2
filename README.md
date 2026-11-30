# Mizan GRC — AI-Powered Governance, Risk & Compliance Platform

A bilingual (English / Arabic, RTL-compliant) enterprise GRC platform that generates Big4-grade strategy documents, policies, audit reports, and risk analyses using multiple AI providers.

---

## Features

| Capability | Detail |
|---|---|
| **6 GRC Domains** | Cyber Security, Data Management, Artificial Intelligence, Digital Transformation, Global Standards, IT Governance |
| **4 Document Types** | Technical Strategy, Policy/Procedure, Audit Report, Risk Analysis |
| **Bilingual** | Full English and Arabic generation with RTL rendering |
| **Multi-AI** | Anthropic Claude (primary), OpenAI GPT-4, Google Gemini, Groq/Llama — auto-selected |
| **Async Generation** | All document types use non-blocking async generation with live progress and polling |
| **Export** | DOCX and PDF export for all document types |
| **Advisory Modes** | Drafting, Consulting, Assurance — controls review depth and traceability |
| **Quality Gates** | Document-type-aware structural validation, publishability scoring (0–100), state machine (draft → reviewed → publishable → final) |
| **Org Memory** | Per-domain organisation context (risk appetite, governance model, approved roles) reused across generation |
| **Traceability** | Per-artifact evidence chain, framework mapping, assumption logs |
| **Review Engine** | AI-powered quality review with section-level findings and recommendation |
| **Handoff Packs** | Structured consultant handoff documents including evidence gaps and assumptions |
| **Risk Register** | Persistent risk register with auto-population from risk analyses |
| **Admin Panel** | Usage analytics, user management, audit logs |

---

## Quick Start (Local)

```bash
git clone <repo>
cd mizan-grc-v2
python -m pip install -r requirements.txt
cp .env.example .env
# Fill in the private settings below before starting the server.
python -X utf8 -m flask --app app run --host 127.0.0.1 --port 5000 --no-reload
```

Use Python 3.12.10 for the verified configuration. In PowerShell, use `Copy-Item .env.example .env`.
Set a private, nonempty `ADMIN_PASSWORD` and a stable random `SECRET_KEY` in the process environment or the local `.env`. SQLite needs write access to the database and its parent directory. For a local acceptance run, set `DATABASE_PATH` to a new file in an existing disposable directory. Open `http://127.0.0.1:5000/login`.

## Environment Variables

| Variable | Required | Description |
|---|---|---|
| `ADMIN_PASSWORD` | Every startup | Bootstrap password for the admin account. Initialization inserts the account only if absent. Keep the existing service setting on restart. |
| `SECRET_KEY` | Set for repeatable sessions | Stable Flask session secret. Render generates it on initial creation. Local development otherwise uses the app's key-file mechanism. |
| `DATABASE_PATH` | Writable SQLite location | Defaults to `./mizan.db`. Select disposable state for testing. |
| `ANTHROPIC_API_KEY` | For Claude generation | Primary provider |
| `OPENAI_API_KEY`, `GOOGLE_API_KEY`, `GROQ_API_KEY` | Provider-specific | Alternative AI providers |
| `AI_PROVIDER` | Optional | Provider selection, default `auto` |
| `FLASK_ENV` | Optional | Set to `production` in the Render blueprints. |

Startup and the public login checks below work without AI credentials. Configure a supported provider for live AI generation.

## Deployment on Render

For a new Blueprint, use `render.yaml` and supply `ADMIN_PASSWORD` privately when prompted. The blueprint generates the session secret. If an existing service is missing `ADMIN_PASSWORD`, its operator must add it in **Environment** before a separately authorized restart. Keep existing credential values and account data. Configure the provider keys needed by the service. The build installs requirements and runs `scripts/ensure_render_fonts.py`. [Render Blueprint secret settings](https://render.com/docs/blueprint-spec#prompting-for-secret-values)

`render.staging.yaml` describes the historical release-hardening branch. The legacy REL33 staging campaign retains its original pre-merge assumptions and optional deploy hook.

## Verify an already running release

Start a clean checkout as above, or select an authorized test service that already runs the release. Obtain the **full 40-character SHA** independently from the reviewed release. From the repository root run:

```powershell
python scripts/verify_post_merge.py --url http://127.0.0.1:5000 --expected-sha (git rev-parse HEAD)
```

For external verification, supply the selected HTTPS origin and the reviewed release SHA explicitly. Only the English and Arabic public login pages are requested (GET). Each response must identify the expected backend, return HTTP 200 HTML, and contain the localized login form with its username and password fields. The command needs no test account, AI key or deployment hook. It makes no deployment requests and does not follow redirects.

Each worker captures its identity at startup from Render's built-in `RENDER_GIT_COMMIT` or, outside Render, from its own clean Git checkout. A missing identity or a different commit blocks verification. Local verification should start from a clean checkout and write its database and reports outside that checkout. The check covers the workers serving these requests. [Render runtime metadata](https://render.com/docs/environment-variables#render_git_commit)

Standard output contains JSON. Standard error summarizes each check, including `NOT_RUN` for checks skipped after a blocker. Exit codes are 0 for `PASS`, 1 for `FAILED_APPLICATION`, 2 for `BLOCKED_PREREQUISITE`, and 3 for `FAILED_TOOLING`. To keep the JSON, redirect standard output to an external file.

---

## Architecture

```
app.py                    Flask application (~27k lines)
  ├── Async task layer    ThreadPoolExecutor (5 workers) + SQLite background_tasks table
  ├── Generation routes   /api/generate-*-async  →  worker thread  →  DB save  →  /api/*-status/<id>
  ├── Recovery routes     /api/*/latest?domain=  (fallback when task record is gone)
  ├── Export routes       /api/generate-docx-async, /api/generate-pdf-async
  ├── Review routes       /api/review-*, /api/validate-document
  ├── Traceability        /api/traceability/*, /api/evidence-gaps/*
  └── Admin / Analytics   /admin/*, /analytics

templates/
  ├── domain.html         Main generation UI (strategy, policy, audit, risk tabs)
  ├── history.html        Saved documents browser
  ├── dashboard.html      User dashboard
  └── base.html           Shared layout

static/js/
  ├── strategy-renderer.js   Section-aware strategy preview renderer
  ├── grc-markdown.js        GRC-specific markdown → HTML converter
  └── main.js                Shared UI helpers

static/css/main.css       Platform styles (RTL-aware, schema-scoped table widths)
```

### Async Generation Contract

All long-running document types follow the same contract:

```
POST /api/generate-{type}-async   →  { task_id }
GET  /api/{type}-status/<task_id> →  { status: pending|done|error, result: {...} }
GET  /api/{type}/latest?domain=   →  recovery: most recent saved artifact for domain
```

On completion, `result` always includes:
- `{type}_id` — the persisted DB artifact ID
- `content` / `analysis` — the generated text
- `artifact_status` — `reviewed` or `draft`
- `publishability_score` — 0–100

---

## Document State Machine

```
draft  →  reviewed  →  publishable  →  final
  ↑           ↓              ↓
rejected / requires_consultant / requires_evidence
```

- **reviewed**: structural validation passed
- **publishable**: review score ≥ 60%
- **final**: review score ≥ 70% (export-gated)

---

## System Requirements

- Python 3.12.10 (verified release runtime)
- SQLite (bundled)
- `reportlab`, `arabic-reshaper`, `python-bidi` — Arabic PDF
- `python-docx` — DOCX export
- `PyMuPDF` or `PyPDF2` — PDF evidence upload parsing
- Font packages: `fonts-noto-core`, `fonts-noto-extra` (Linux/Render)

---

## Created By

**Eng. Mohammad Abbas Alsaadon**  
Lead Full-Stack Engineer & GRC Architect, Mizan Platform
