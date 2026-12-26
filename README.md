# Digi Bot

Multi-tenant lead routing and follow-up platform for real estate, hostels, hospitality, and service businesses.

## Pilot capabilities

- Platform-admin tenant and configurable subscription management
- Tenant admin and read-only staff accounts with TOTP MFA
- Lead intake from manual entry, CSV uploads, Meta webhooks, and Google Ads / YouTube lead-form webhooks
- Tenant-specific working hours, configurable follow-up sequences, language preferences, and asset library
- WhatsApp Cloud API and Exotel adapters, with sandbox mode when credentials are not configured
- Human transfer with lead context, opt-out controls, and consent-gated recording
- Deterministic qualification, asset matching, follow-up, and meeting agents (`/api/voice/script` and `/api/voice/turn`)
- Google Calendar OAuth connection and meeting creation
- Manual UPI payment tracking, dashboard/WhatsApp renewal reminders, 30-day expiry recovery, CSV + ZIP exports
- Tenant-scoped audit events and lead consent/opt-out history

## Run locally

Python 3.9+ is sufficient for local sandbox development. Install `requirements.txt` before saving integration credentials; it provides Fernet encryption for tenant secrets.

```sh
python3 app.py
```

Open http://127.0.0.1:8000. On first run, create the platform admin. MFA enrollment is required before the admin session is opened.

The local SQLite database is created at `data/digi_bot.sqlite3`. This is for development only. Production deployment must use managed PostgreSQL, private object storage, a managed queue, TLS, and India-region infrastructure.

## Environment configuration

| Variable | Purpose |
| --- | --- |
| `DIGIBOT_SECRET` | Session signing key (required in production) |
| `DIGIBOT_DB` | SQLite path for local use |
| `APP_BASE_URL` | Public HTTPS URL used by OAuth and webhook setup |
| `EXOTEL_API_KEY`, `EXOTEL_API_TOKEN`, `EXOTEL_SID`, `EXOTEL_CALLER_ID`, `EXOTEL_SUBDOMAIN` | Optional Exotel provider defaults (India host: `api.in.exotel.com`) |
| `VOICE_AGENT_STREAM_URL` | Optional enabled `wss://` conversational voice agent endpoint for automated calls |
| `META_APP_SECRET`, `META_VERIFY_TOKEN`, `META_GRAPH_VERSION` | Meta webhook verification and API version |
| `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `GOOGLE_REDIRECT_URI` | Google Calendar OAuth |
| `RAZORPAY_KEY_ID`, `RAZORPAY_KEY_SECRET` | Optional payment-link creation; pilot also supports manual UPI marking |

Tenant-specific credentials are stored encrypted in SQLite using the application secret. For production, replace this local encryption/key arrangement with AWS KMS and Secrets Manager, and store media in S3 with tenant-scoped authorization.

## Key API routes

- `POST /api/setup` — first platform-admin account and MFA enrollment
- `POST /api/login`, `POST /api/mfa/verify`, `POST /api/logout`
- `GET/POST /api/tenants`, `GET/PUT /api/tenants/{id}`
- `GET/POST /api/leads`, `POST /api/leads/import`, `POST /api/leads/{id}/call`, `POST /api/leads/{id}/message`, `POST /api/leads/{id}/handoff`, `POST /api/leads/{id}/outcome`
- `GET/POST /api/assets`, `GET/PUT /api/settings`, `GET/POST /api/subscriptions`
- `GET /api/exports/leads.csv`, `GET /api/exports/tenant.zip`
- `GET /api/voice/script?lead_id=...`, `POST /api/voice/turn`
- `GET/POST /webhooks/meta`, `POST /webhooks/google-ads`
- `GET /oauth/google/start`, `GET /oauth/google/callback`

## Important production setup

1. Register Meta app permissions, configure the callback URL, verify webhooks, and onboard each tenant’s WhatsApp Business account/number.
2. Provision Exotel accounts/approved caller IDs and configure call-transfer flows for tenant staff and fallback numbers. To speak to leads automatically, connect a tenant `wss://` voice agent endpoint that supports Exotel AgentStream; the deterministic conversation router is available through the voice API routes, but this repository does not include a streaming speech/LLM runtime.
3. Verify the Google OAuth app and connect each tenant’s calendar.
4. Configure a tenant-specific Google Ads lead-form webhook and Meta lead webhook.
5. Complete required telecom, messaging, privacy, and recording-consent configuration for each tenant. Recording stays disabled unless the human explicitly obtains consent and records that consent.
6. Set production storage, PostgreSQL, queue workers, scheduled expiry deletion, backups, logs, alerting, rate limits, and a tested restore procedure.

The platform intentionally does not infer phone numbers from ad clicks. A lead must submit a form or start a messaging conversation and provide contact details.

## Evaluation and demo readiness

See [TEST_MATRIX.md](TEST_MATRIX.md) for the function-by-function evaluation matrix, boundary cases, Mermaid implementation flow, pilot release gates, and known test gaps. Run the current automated suite with:

```sh
python3 -m unittest discover -s tests -v
node --check static/app.js
```

The automated suite is a baseline for a **10-tenant demo**, not a load or production certification. The demo can exercise the UI, tenant setup, lead workflows, and sandbox integrations. Do not connect live calling or messaging until each provider sandbox and consent path has passed the matrix checks. The current deployment uses a local SQLite database and an in-process scheduler; production needs managed PostgreSQL, durable queue workers, secret management, backup/restore, monitoring, and a multi-worker deployment.
