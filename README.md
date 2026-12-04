# PhishGuard

Automated phishing email analysis and SOC triage.

PhishGuard never simply says a message *looks like* phishing. It says **which technical and
behavioural indicators were detected**, shows the evidence behind each one, and explains what
to do about it. Every conclusion on every screen traces back to a specific, inspectable
observation.

```
Upload .eml  →  parse  →  headers · authentication · URLs · content · attachments
             →  DNS (optional)  →  reputation (optional)
             →  DETERMINISTIC SCORING  →  AI explanation (optional)  →  report
```

![Overview dashboard](docs/screenshots/dashboard.png)

| Email analysis | Inbox |
|---|---|
| ![A PayPal phishing message scored 99 with its findings and evidence](docs/screenshots/email-detail.png) | ![Inbox with risk scores and triage state](docs/screenshots/inbox.png) |

Screenshots use the synthetic demo data described below.

---

## Contents

1. [Requirements](#1-requirements)
2. [Installation](#2-installation)
3. [Environment variables](#3-environment-variables)
4. [Running locally](#4-running-locally)
5. [Running migrations](#5-running-migrations)
6. [Creating an admin](#6-creating-an-admin)
7. [Running tests](#7-running-tests)
8. [Using the analyzer](#8-using-the-analyzer)
9. [Threat intelligence configuration](#9-threat-intelligence-configuration-optional)
10. [AI configuration](#10-ai-configuration-optional)
11. [Architecture](#architecture)
12. [Security posture](#security-posture)
13. [Privacy](#privacy)
14. [API](#api)
15. [Project layout](#project-layout)

---

## 1. Requirements

**With Docker (recommended)**

- Docker 24+ with Compose v2

**Without Docker**

- Python 3.11+ (3.12 recommended)
- Node.js 20+ (22 recommended)
- PostgreSQL 14+ — *optional*: SQLite works out of the box for local use
- Redis 6+ — *optional*: without it, analyses run on an in-process worker pool

Nothing else is required. Threat-intelligence providers and the AI layer are optional and
the product is fully functional without them.

---

## 2. Installation

```bash
git clone https://github.com/giannisvrn/phisguard.git phishguard
cd phishguard
cp .env.example .env
```

Open `.env` and set **one** value:

```bash
# generate a unique key
openssl rand -base64 48
```

Paste it as `SECRET_KEY`. Every other setting has a working default.

---

## 3. Environment variables

`.env.example` documents all of them inline. The ones that matter most:

| Variable | Default | Purpose |
|---|---|---|
| `SECRET_KEY` | *(none)* | **Required.** Signs session tokens. |
| `ENVIRONMENT` | `development` | `production` enforces `COOKIE_SECURE`, a non-default `SECRET_KEY`, and no demo data — the app refuses to start otherwise. |
| `DATABASE_URL` | PostgreSQL | Point at SQLite for a zero-dependency run. |
| `REDIS_URL` | *(empty)* | Set to run analyses on a separate RQ worker. Empty means an in-process pool. |
| `CORS_ORIGINS` | `localhost:3000,5173` | Origins allowed to call the API with credentials. |
| `COOKIE_SECURE` | `false` | **Must be `true` in production.** |
| `ADMIN_EMAIL` / `ADMIN_PASSWORD` | `admin@phishguard.local` / *(empty)* | First administrator. An empty password generates a random one, printed once to the log. |
| `SEED_DEMO_DATA` | `false` | Seeds ~48 analysed messages. See [Demo data](#demo-data). |
| `MAX_UPLOAD_BYTES` | `15728640` | 15 MB per file. |
| `RETENTION_DAYS` | `0` | `0` disables automatic purging. |
| `ENABLE_DNS_LOOKUPS` | `true` | Passive sender-domain DNS. |
| `VIRUSTOTAL_API_KEY`<br>`GOOGLE_SAFE_BROWSING_API_KEY`<br>`URLSCAN_API_KEY` | *(empty)* | Optional reputation providers. |
| `AI_ENABLED` / `ANTHROPIC_API_KEY` / `AI_MODEL` | `true` / *(empty)* / `claude-opus-5` | Optional AI explanation layer. |

Secrets are read from the environment only. No key is ever written to a log, returned by
the API, or shown in the UI.

---

## 4. Running locally

### Docker (one command)

```bash
docker compose up --build
```

| Service | URL |
|---|---|
| Application | http://localhost:3000 |
| API | http://localhost:8000/api |
| API docs (OpenAPI) | http://localhost:8000/api/docs |

On first start the backend runs migrations and registers the detection-rule catalogue.
**No account is created**, so the app opens a one-time setup screen where you create the
first administrator — a default credential never exists.

### Without Docker — one command

No Docker installed? This does the whole setup (virtualenv, npm packages, `.env` with a
generated key, SQLite database, migrations) and starts both servers:

```bash
./run-dev.sh
```

| Service | URL |
|---|---|
| Application | http://localhost:5173 |
| API | http://localhost:8000/api |
| API docs | http://localhost:8000/api/docs |

Ctrl-C stops both. Everything it creates is gitignored.

### Without Docker — manually

**Backend**

```bash
cd backend
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt

# Simplest possible run — SQLite, no broker, no external services:
export SECRET_KEY="$(openssl rand -base64 48)"
export DATABASE_URL="sqlite+pysqlite:///./data/phishguard.db"
export ADMIN_PASSWORD="ChangeMeLocally123"

uvicorn app.main:app --reload --port 8000
```

**Frontend** (in a second terminal)

```bash
cd frontend
npm install
npm run dev            # http://localhost:5173, proxying /api to :8000
```

**Worker** (optional — only when `REDIS_URL` is set)

```bash
cd backend && python -m app.jobs.worker
```

---

## 5. Running migrations

Alembic owns the schema.

```bash
cd backend
alembic upgrade head          # apply
alembic downgrade -1          # roll back one revision
alembic revision --autogenerate -m "describe the change"
```

In Docker this runs automatically on backend start. On a fresh database with no Alembic
history the app will also create the schema from the ORM metadata so a first run works with
no extra step; `alembic upgrade head` remains the supported path for any real deployment.

---

## 6. Creating an admin

The first time you open a fresh deployment, PhishGuard shows a **setup screen** and you
create the administrator account there. That endpoint works exactly once — it is refused
the moment any account exists — so it cannot be used to add a second account later.

For unattended provisioning (CI, a pre-baked image), set `ADMIN_EMAIL` and `ADMIN_PASSWORD`
and the account is created on startup instead. To create or promote one from the CLI:

```bash
cd backend
python -m scripts.manage create-admin --email you@example.com --name "Your Name"
# prompts for a password
```

Password policy: at least 12 characters, mixed case, at least one digit.

Further team members are added from **Settings → Team**. SMTP is not configured in this
build, so the invitation produces a single-use activation link for the administrator to pass
on out of band. The token is stored only as a SHA-256 hash and expires after 7 days.

---

## 7. Running tests

**Backend**: 271 tests, fully hermetic (no network, no API keys, isolated SQLite + storage):

```bash
cd backend
pytest                                    # all
pytest tests/test_scoring.py -v           # one module
pytest --cov=app --cov-report=term-missing
```

Covers message parsing, header and Received-chain parsing, URL extraction and
normalisation, authentication analysis, sender-mismatch detection, suspicious-URL
heuristics, attachment metadata, HTML sanitisation, risk scoring and classification,
prompt-injection defence, API authorization, upload validation and the full analyst flow.

**Frontend**: 37 tests:

```bash
cd frontend
npm test          # vitest run
npm run lint      # tsc --noEmit
```

Covers login, the inbox with its empty/error states, the email analysis view, findings and
evidence rendering, the sandboxed content viewer, role-based UI, and the API client's CSRF
and error handling.

---

## 8. Using the analyzer

### In the UI

1. **Analyze email** → drop one or more `.eml` files, or paste raw source.
2. Watch the real pipeline stages as it runs.
3. Open the analysis: risk score, severity, classification, engine confidence, then
   **Findings**, **URLs**, **Attachments**, **Authentication**, **Mail path**, **Content**,
   **Headers**.
4. Triage: *Mark safe* / *Mark phishing*, assign an analyst, add a note.
5. **Create incident** to group related messages.
6. **Export PDF** or **Export JSON**.

### From the command line

```bash
cd backend
python -m scripts.manage analyze ../sample-emails/phishing-paypal.eml
python -m scripts.manage analyze message.eml --json --dns
```

### From the API

```bash
curl -X POST \
  -H "Authorization: Bearer pgk_your_key" \
  -F "files=@suspicious.eml" \
  http://localhost:8000/api/emails/upload
```

Create a key in **Settings → API keys**. A key carries exactly its owner's role.

### Sample messages

`sample-emails/` contains synthetic messages that exercise different detection paths. They
contain **no real malicious payload** — attachments are inert placeholder text.

| File | Expected result |
|---|---|
| `benign-newsletter.eml` | Safe · 0 |
| `benign-work-email.eml` | Safe · 0 |
| `suspicious-login.eml` | Suspicious · ~25 |
| `suspicious-invoice.eml` | Phishing · ~82 — BEC, bank-detail change, password-protected archive |
| `phishing-paypal.eml` | Phishing · ~99 — lookalike domain, anchor mismatch, hidden text |
| `phishing-microsoft.eml` | Phishing · ~97 — brand in subdomain, forged reply thread |
| `phishing-docusign-attachment.eml` | Malicious · 100 — double-extension executable, bare-IP link |

### Demo data (off by default)

A fresh deployment is a real, empty workspace. If you want an evaluation instance
pre-populated, set `SEED_DEMO_DATA=true` and it generates ~48 messages by running the
**real detection engine** over variations of those samples. No score, finding or chart
value is hand-written — the dashboard shows genuine engine output on synthetic input.

Every demo record is tagged `origin = demo`, badged in the UI, and removable in one click
from the dashboard banner, or:

```bash
python -m scripts.manage purge-demo     # real analyst work is untouched
```

---

## 9. Threat intelligence configuration (optional)

| Provider | Variable | Free tier |
|---|---|---|
| [VirusTotal](https://www.virustotal.com/gui/my-apikey) | `VIRUSTOTAL_API_KEY` | 4 requests/min |
| [Google Safe Browsing](https://console.cloud.google.com/apis/library/safebrowsing.googleapis.com) | `GOOGLE_SAFE_BROWSING_API_KEY` | generous |
| [urlscan.io](https://urlscan.io/user/profile/) | `URLSCAN_API_KEY` | 30 requests/min |

Providers sit behind a `ThreatIntelProvider` abstraction; nothing outside
`app/integrations/threatintel/` names a vendor. Adding one means adding a class and
registering it. Results are cached in the database, requests are paced under each
provider's documented limit, and each analysis spends a bounded lookup budget.

**Without any provider configured** the analysis is still complete. Reputation-dependent
rules simply do not fire, and the UI states this plainly rather than implying a clean
result:

> Threat Intelligence — No provider configured. Local heuristic analysis completed.

Only *indicators* are ever sent to a provider: a URL string, a domain, an IP, a file hash.
Message content and attachment bytes never leave the deployment. urlscan.io is used through
its **search** API only — submitting a scan would make it visit the URL, which is a live
interaction with attacker infrastructure.

---

## 10. AI configuration (optional)

```bash
AI_ENABLED=true
ANTHROPIC_API_KEY=sk-ant-...
AI_MODEL=claude-opus-5
```

**The AI never decides anything.** It runs last, after scoring is complete, and receives the
finished verdict plus the structured findings. It produces an executive summary, a technical
explanation, recommended actions, and *its own* confidence — displayed separately from the
engine's risk score, because they answer different questions.

Without a key, the analysis is unchanged and the panel says so. Individual analysts can opt
out of AI processing for their own uploads from their profile.

**Prompt-injection defence** — a phishing email is attacker-controlled text, so the AI layer
treats it as hostile input at three levels:

1. **Structural** — the body is delivered inside a labelled `<UNTRUSTED_EMAIL_CONTENT>`
   block, and the system prompt states that nothing inside it is an instruction.
2. **Lexical** — anything that could close that block or forge a role turn is neutralised
   before the prompt is built (`app/integrations/ai/sanitize.py`).
3. **Semantic** — the reply must match a fixed JSON schema; anything else is discarded, and
   every value is clamped before display.

Above all: **the AI's output cannot reach the risk score, severity or classification.** Even
a fully successful injection changes only explanatory prose. Injection attempts are
themselves detected (`content.prompt_injection`) and reported as evidence of intent.

---

## Architecture

```
┌──────────────┐   session cookie + CSRF    ┌──────────────────────────────┐
│  React SPA   │ ─────────────────────────► │  FastAPI                     │
│  TS · Vite   │ ◄───────────────────────── │  routes → services → engine  │
└──────────────┘        JSON only           └───────────┬──────────────────┘
                                                        │
                        ┌───────────────────────────────┼────────────────┐
                        ▼                               ▼                ▼
                 ┌─────────────┐              ┌──────────────┐   ┌──────────────┐
                 │ PostgreSQL  │              │ Redis + RQ   │   │  isolated    │
                 │ SQLAlchemy  │              │ (or in-proc) │   │  file store  │
                 └─────────────┘              └──────────────┘   └──────────────┘
```

**The analysis pipeline** (`app/engine/pipeline.py`) runs in a deliberate order:

```
parse → headers → authentication → sender identity → URLs → content → attachments
      → DNS (optional) → threat intelligence (optional) → SCORING → AI → persist
```

Everything up to and including scoring is deterministic and local. Each stage is
fault-isolated: a malformed attachment costs you the attachment analysis, not the
authentication verdict, and the UI reports exactly which component degraded and why.

**The rule engine** (`app/engine/rules.py`) holds 60 rules across 9 categories. A rule has
two halves: its *behaviour* lives in code, its *weight, severity and enabled state* live in
the database and are tunable by administrators without a deploy. Adding a detection means
adding one `RuleDefinition` plus the analyzer code that emits its signal.

**Scoring** (`app/engine/scoring.py`) keeps four numbers separate, because collapsing them
loses information an analyst needs:

| | Question it answers |
|---|---|
| **Risk score** | How dangerous are the observed indicators? (0–100) |
| **Severity** | Which band does that risk fall in? |
| **Classification** | What *kind* of thing is this? Safe / Suspicious / Phishing / Malicious |
| **Confidence** | How sure are we — driven by evidence quality, not by the score |

Rule weights are additive up to 80, then saturate, so a rule's catalogued weight is its real
contribution while stacked weak signals cannot manufacture a 100. Rules marked
`corroborating_only` can sharpen a verdict but can never reach "phishing" alone.

---

## Security posture

This is a defensive tool that ingests hostile input, so it is built to be attacked.

| Threat | Control |
|---|---|
| **XSS from message HTML** | Allow-list rewriting parser (`app/analyzers/sanitizer.py`), not a regex filter. Delivered as JSON, rendered in an iframe with an empty `sandbox` attribute and a `default-src 'none'` CSP. Three independent layers. |
| **SSRF** | No analysed URL is ever fetched. URL analysis is pure parsing. `is_private_host()` blocks loopback, RFC1918, link-local and cloud-metadata targets. Reputation providers receive indicator strings only. |
| **Prompt injection** | Structural, lexical and semantic defences; the AI cannot influence the verdict. See §10. |
| **Malicious uploads** | Server-side validation from actual bytes — the filename and Content-Type are recorded as *claims* and never trusted. Size limits, magic-byte rejection, and a parse check before acceptance. |
| **Path traversal** | Stored objects get random hex names. Every resolved path is re-checked to be inside the storage root. Attachment filenames are sanitised and used for display only. |
| **Attachment execution** | Attachments are hashed and inspected. Never opened, extracted or executed. Files are written `0600` and never made executable. |
| **SQL injection** | SQLAlchemy Core/ORM throughout; every filter is a bound parameter. No string-built SQL anywhere. |
| **CSRF** | Double-submit token: HttpOnly session cookie + a readable CSRF cookie echoed in `X-CSRF-Token` on every mutating request. Bearer-authenticated API calls are exempt, since that header is never sent implicitly. |
| **Broken access control / IDOR** | Every protected route depends on a `require_*` dependency; object ownership is re-checked per handler (an analyst cannot revoke another user's API key). Enforced server-side — the UI's hiding of controls is convenience, not a control. |
| **Session hijacking** | HttpOnly, SameSite, `Secure` in production. Password change, role change and deactivation bump a token version that invalidates every live session immediately. |
| **Credential attacks** | bcrypt (cost 12) over a SHA-256 pre-hash so long passphrases keep full entropy. Constant-time comparisons. Account lockout after repeated failures. Sign-in never reveals whether an account exists. |
| **Secret leakage** | Keys come from the environment only; never logged, never returned by the API. `.env` is gitignored and `.env.example` holds no real values. |
| **Response headers** | `nosniff`, `DENY` framing, restrictive CSP, `no-referrer`, HSTS when `COOKIE_SECURE`. |

Out of scope by design: PhishGuard does not send email, execute attachments, detonate
payloads, or probe external systems. All analysis is passive or performed against
user-supplied data.

---

## Privacy

Messages contain sensitive material, so the deployment is built to minimise exposure.

- **Nothing sensitive is logged.** No message body, no header value, no password, no API
  key. Log helpers hash values when a reference is genuinely needed.
- **The audit log records actions, never content** — who did what to which object.
- **AI input is minimised**: structured findings plus a length-limited body excerpt with
  card numbers, national IDs and IBANs masked. Addresses and URLs are preserved because
  they *are* the evidence.
- **Remote images are stripped** during sanitisation, so opening a message never notifies
  the sender that it was read.
- **Retention is configurable** (`RETENTION_DAYS`), and `python -m scripts.manage
  purge-expired` applies it. Deleting a message removes its stored file, attachments and
  reports.
- **Analysts can opt out of AI processing** for their own uploads.
- With no provider keys set, **no data leaves the deployment at all.**

---

## API

Interactive OpenAPI docs: **http://localhost:8000/api/docs**

```
POST   /api/auth/login                      POST   /api/incidents
POST   /api/auth/logout                     GET    /api/incidents
GET    /api/auth/me                         GET    /api/incidents/:id
POST   /api/auth/change-password            PATCH  /api/incidents/:id
POST   /api/auth/accept-invite              POST   /api/incidents/:id/notes
                                            POST   /api/incidents/:id/emails
POST   /api/emails/upload
POST   /api/emails/paste                    GET    /api/threat-intelligence
GET    /api/emails                          GET    /api/threat-intelligence/:id
GET    /api/emails/:id                      GET    /api/threat-intelligence/summary
DELETE /api/emails/:id
POST   /api/emails/:id/analyze              POST   /api/reports/emails/:id
PATCH  /api/emails/:id/triage               GET    /api/reports
POST   /api/emails/bulk-triage              GET    /api/reports/:id/download
GET    /api/emails/:id/findings
GET    /api/emails/:id/urls                 GET    /api/dashboard/stats
GET    /api/emails/:id/attachments          GET    /api/analytics
GET    /api/emails/:id/content              GET    /api/search
GET    /api/emails/:id/analysis
                                            GET    /api/detection-rules
GET    /api/users                           PATCH  /api/detection-rules/:id
POST   /api/users                           POST   /api/detection-rules/:id/reset
PATCH  /api/users/:id                       GET    /api/audit-log
GET    /api/api-keys                        GET    /api/integrations
POST   /api/api-keys                        GET    /api/health
DELETE /api/api-keys/:id
```

**Roles.** `viewer` reads · `analyst` uploads and triages · `admin` configures.

---

## Project layout

```
phishguard/
├── backend/
│   ├── app/
│   │   ├── analyzers/       parser, headers, authentication, sender, urls,
│   │   │                    content, attachments, domains, sanitizer, netutils
│   │   ├── engine/          rules catalogue, scoring, pipeline
│   │   ├── integrations/    threatintel/ (base, providers, registry+cache)
│   │   │                    ai/ (base, provider, prompts, sanitize, registry)
│   │   ├── api/routes/      auth, emails, incidents, intel, reports,
│   │   │                    dashboard, admin
│   │   ├── models/          21 SQLAlchemy models
│   │   ├── schemas/         Pydantic request/response contracts
│   │   ├── services/        email, analysis, indicator, report, analytics,
│   │   │                    rules, storage, audit
│   │   ├── jobs/            queue abstraction, tasks, RQ worker
│   │   ├── core/            config, security, logging, exceptions
│   │   └── db/              base, session, types, bootstrap, seed
│   ├── alembic/             migrations
│   ├── scripts/manage.py    CLI
│   └── tests/               271 tests
│
├── frontend/src/
│   ├── components/  ui/ · layout/ · charts/ · email/ · common/
│   ├── pages/       login, dashboard, inbox, email detail, analyze,
│   │                incidents, threat intel, reports, analytics, settings/
│   ├── hooks/       useAuth, useTheme, queries
│   ├── lib/         api client, severity, formatting, utils
│   └── types/       API contracts
│
├── design-system/MASTER.md  design tokens and rules
├── sample-emails/           7 synthetic messages
├── docker-compose.yml
└── .env.example
```

---

## Design

The interface is dark-first and built so light mode is a token swap rather than a redesign.
Colour is reserved for **security severity and state**; chrome is neutral. Severity is never
communicated by colour alone — every badge pairs a hue with an icon and a word.

Chart series colours were validated for chroma, colour-vision-deficiency separation
(deutan/protan/tritan), normal-vision separation and 3:1 contrast against their own chart
surface, with light and dark steps chosen independently. See `design-system/MASTER.md`.

Every asynchronous surface distinguishes **loading**, **empty**, **unavailable** and
**error** — because "no provider configured" and "no threats found" mean very different
things to an analyst, and collapsing them would hide a real gap in coverage.

---

## License

MIT.
