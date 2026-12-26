# Digi Bot evaluation matrix

This matrix is the pilot acceptance checklist for **10 tenant groups**. It covers the implemented behavior in the repository and marks externally dependent functions separately. “Automated” means exercised by `python3 -m unittest discover -s tests -v`; provider live calls are not made by the test suite.

## Function matrix

| Area / function | Normal case | Boundaries and failure cases | Expected result | Coverage |
|---|---|---|---|---|
| Bootstrap and platform setup (`/api/bootstrap`, `/api/setup`) | First admin can be created | Setup repeated; missing email; password 11 vs 12 chars; invalid MFA code; concurrent first setup | One initial admin only; invalid setup rejected; MFA required before session | Automated setup + MFA; password boundary |
| Authentication (`/api/login`, `/api/me`, logout) | Password + current TOTP opens session | Invalid password; absent/invalid MFA; TOTP one time step outside accepted window; 10 failures and 11th; expired/tampered signed session; inactive user | Reject without leaking account existence; rate limit from attempt 11; invalid cookie unauthorized | Password, TOTP, tamper and expiry automated; rate-limit HTTP edge needs an additional route test |
| Tenant provisioning (`POST /api/tenants`) | Configure tenant, plan, admin and webhook URL | Empty name/email; short password; duplicate admin email; invalid billing cycle; 0, 1, 10 and 11 tenants; malformed integration secret | Reject invalid inputs; 10 tenants supported; tenant scoped credentials remain secret | Automated 10-tenant provisioning check; 11th capacity and load are not asserted |
| Tenant configuration (`GET/PUT /api/tenants/{id}`) | Admin updates profile, language, sequence and integrations | Cross-tenant ID; unknown timezone; malformed hours/sequence; unknown fields; oversized strings; empty and invalid secrets | Tenant boundary enforced; invalid timezone rejected | Unknown timezone automated; deeper schema validation and cross-tenant matrix remain |
| Lead creation (`_create_lead`, manual API/import/webhooks) | Valid international number and consent values | 8 digit minimum; 15 digit maximum; 7 and 16 digits; leading zero; multiple pluses; letters; punctuation; duplicate provider ref; empty and invalid consent | Store only valid normalized phone; preserve channel-level consent; dedupe provider retry | Phone boundaries + Google retry automated; Meta retry not directly asserted |
| CSV import | Valid CSV and UTF-8 BOM import | Empty file; missing phone column; malformed quoting; 0, 1, 500, 501 rows; mixed valid/invalid rows; duplicate rows; formula-like cells | Import valid rows only; report row-level errors; cap batches safely | Not yet automated; add before external pilot import |
| Assets (`POST /api/assets`, content, matching) | Upload file and match by service/location | Empty file; invalid base64; exact 12 MiB; 12 MiB + 1 byte; filename traversal; same-tenant vs cross-tenant; inactive asset | Reject malformed/oversized uploads; content only visible to same tenant; ZIP names must be safe | Invalid base64 and empty file automated; exact size, traversal, scope need route tests |
| Orchestration (`choose_assets`, `next_action`, `mark_outcome`, sequence) | Relevant asset ranking and configured actions | No assets; >10 assets; tied score; all opt-outs; one channel opt-out; human handoff; each supported/unsupported outcome; negative/missing sequence delay; more than 3 follow-ups | Stable top 10 ranking; handoff wins; unsupported outcome rejected; automatic retries stop at configured cap | Agent handoff + sequence invalid/sort automated; rest are candidate unit cases |
| Call initiation (`POST /api/leads/{id}/call`) | User-started call with consent and business-hours checks | No consent; opt-out; expired tenant; malformed number; before/after hours; no Exotel config; provider 4xx/5xx/timeout; human transfer | No call without consent; provider errors surfaced safely; human receives lead summary | No real provider test; deterministic provider adapter tests required for deployment |
| Voice script/turn (`/api/voice/script`, `/api/voice/turn`) | Qualification and response routing | Empty turn; long turn; “stop” vs “yes”; human request; appointment request; ambiguous input | Stop suppresses; human routes to staff; meeting requires human confirmation | Handoff unit test only; live speech transport is not implemented in this repository |
| Meta lead webhook | Valid signed form event creates one lead | Bad/missing HMAC; malformed JSON; unknown page; missing phone; duplicate leadgen ID; retry/out-of-order event | Verify HMAC before processing; dedupe by leadgen ID; skip invalid/unknown events | Code path exists; route signature and dedupe tests required before Meta pilot |
| Google Ads / YouTube lead webhook | Authenticated form creates lead | Missing/wrong key; unknown tenant; missing phone; 8/15/16 digits; duplicate `lead_id`; retry | Secret required; tenant active; repeat delivery returns the same lead | Auth and retry idempotency automated |
| WhatsApp sending and inbound | Template/document response and human handoff | No consent outside 24-hour window; exactly 24 hours; opt-out; provider failure; unknown sender; duplicate message ID; attachment limits | No unsolicited send; 24-hour policy and opt-outs enforced; provider status logged | Not covered by automated provider stub tests; live WhatsApp integration is tenant configuration dependent |
| Meeting and calendar (`/api/leads/{id}/schedule`) | Agreed lead schedules a future meeting | Not agreed; start in past; start == end; end < start; meeting > 8h; >2 years ahead; invalid timezone; calendar unavailable; WhatsApp opted out | Human approval required; start future; end later; duration at most 8h; within 2 years; reminder set 30 min ahead | Agreed gate, equal/reversed time, >8h, and >2-year boundaries automated; successful calendar path remains provider dependent |
| Subscription, renewal, expiry lifecycle | Monthly/quarterly/annual renewal extends tenant | Invalid cycle; 0 amount; expiry at exact now; renewal during 30-day recovery; day 30 vs day 31; repeated worker run | Expired tenant blocked; renewal restores; deletion once after recovery; notifications deduplicated | Worker boundaries need fake-clock integration tests |
| Staff roles and tenant isolation | Staff can read assigned tenant leads | Cross-tenant reads; write attempts; export attempt; inactive tenant; guessed asset ID | Read-only staff; no cross-tenant data | Role denial and missing tenant automated; isolation suite should expand |
| Exports and audit | CSV and ZIP generated | Empty tenant; CSV formulas; Unicode; broken asset base64; path traversal asset names; sensitive provider tokens | Export tenant data only; escape spreadsheet formulas; never export secrets; safe archive paths | Not yet automated; release gate |
| Data retention | Data is retained in 30-day recovery period and deleted after | Clock exactly expiry; exactly recovery deadline; worker restarts; multiple app processes; DB backup restore | Retention/deletion once at the boundary | Current local worker logic only; no durable managed backup/deletion process |
| 10-tenant demo scale | 10 isolated groups with test data | 0 and 1 tenants; 10 active; 11th; burst intake 100 leads per tenant/day; worker backlog; concurrent webhook retries | No cross-tenant access, stable UI, bounded latency and no lost leads | Needs a separate 10-tenant seeded load run; automated unit suite does not prove performance |

## Release thresholds

1. All automated unit and route tests pass with a clean database.
2. Cross-tenant read/write/export tests pass for admin, tenant admin, and staff roles.
3. Provider sandbox tests pass for Exotel, WhatsApp, Google Calendar, Meta, and Google Ads before enabling each channel.
4. Run a seeded pilot with 10 tenants and 100 incoming leads per tenant/day; inspect queue delay, 5xx rate, duplicate rate, and tenant isolation.
5. No release claim of production readiness until persistent queueing, managed PostgreSQL, secure secret management, backup/restore, operational alerting, and multi-worker deployment are in place.

## Implementation flow

```mermaid
flowchart TD
    A[Admin creates tenant and plan] --> B[Configure business profile, consent, assets, channels]
    B --> C{Lead entry point}
    C -->|Manual form or CSV| D[Validate phone, consent and tenant quota]
    C -->|Meta / Google Ads webhook| E[Verify signature or tenant webhook key]
    C -->|Inbound WhatsApp| F[Resolve sender and record inbound timestamp]
    D --> G[Persist lead and audit event]
    E --> G
    F --> H[Classify intent]
    H -->|STOP| I[Set channel opt-out]
    H -->|Human / meeting request| J[Notify tenant staff with lead summary]
    H -->|Interest / unclear| K[Select relevant documents]
    G --> L{Consent permits outreach?}
    L -->|No| M[Queue for staff review]
    L -->|Yes| N[Run tenant-configured sequence]
    K --> O[Send approved WhatsApp template / assets]
    N --> P[Call via configured provider]
    O --> Q[Capture outcome and next action]
    P --> Q
    J --> R[Human confirms meeting]
    Q -->|Agreed| R
    R --> S[Create calendar event and send details]
    S --> T[Schedule reminder call at meeting start minus 30 minutes]
    U[Subscription worker] -->|Expiry / renewal / retention| V[Notify admin, pause or restore tenant, enforce deletion deadline]
```

## ASCII implementation flow

```text
                         +-----------------------------+
                         | Admin provisions tenant and |
                         | plan; configures assets,     |
                         | consent, hours and channels  |
                         +--------------+--------------+
                                        |
                                        v
                      +-----------------+------------------+
                      |             Lead arrives           |
                      +---+---------------+-------------+--+
                          |               |             |
                    Manual / CSV     Meta / Google    WhatsApp inbound
                          |               |             |
                          v               v             v
                    Validate phone   Verify signature  Resolve sender
                    and consent       / tenant key     + timestamp
                          |               |             |
                          +-------+-------+             v
                                  |                  Classify intent
                                  v                      |
                           Save lead + event             +---- STOP
                                  |                      |      |
                                  v                      |      v
                        Consent allows outreach?         |  Opt out channel
                           /            \               |
                         no              yes             +---- Human / meeting
                         |                |              |       |
                         v                v              |       v
                    Staff review    Tenant follow-up     |   Notify staff with
                                    sequence starts      |   lead summary
                                      /       \          |
                                     v         v         |
                              Match/send docs  Call       |
                                     \         /         |
                                      v       v          |
                                  Record outcome <-------+
                                      |
                                 Outcome agreed?
                                      |
                                      v
                           Human confirms appointment
                                      |
                                      v
                          Create Google Calendar event
                          + send meeting details by WA
                                      |
                                      v
                         Schedule reminder call for T-30m

      Subscription worker: renewal reminder -> pause at expiry ->
      restore on renewal, or delete after the 30-day recovery window.
```
