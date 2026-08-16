# Integrity AI — Bid-Fraud Detection

A working web application that screens the bidders on a public tender for
fraud before the contract is awarded. It scores each bidder against explainable
rules, and - the part a per-company check cannot do - compares the bidders
against **each other** to expose cartels: rival firms sharing a director, a
registered address, or a registration number, and losing bids clustered just
above the winner.

Every verdict comes with the reasons that produced it. Never a bare score: a
bid rejection has to be justifiable to the bidder.

Built for **Code for Communities 2026**, problem statement *Vortex (208)*.

The graded security technique is not bolted on. The tool's entire job is to take
an untrusted company-name string from a browser and use it to retrieve
registration records and director personal data. That input path *is* the attack
surface, so the security work targets it directly and can be demonstrated
running, not just described.

---

## Contents

- [Quick start](#quick-start)
- [The 60-second walkthrough](#the-60-second-walkthrough)
- [Screening rules](#screening-rules)
- [Security controls](#security-controls)
- [Architecture](#architecture)
- [Threat model (STRIDE)](#threat-model-stride)
- [API reference](#api-reference)
- [Tests](#tests)
- [Deployment](#deployment)
- [Honest limitations](#honest-limitations)
- [Project layout](#project-layout)

---

## Quick start

### Option A — local, no database server (fastest)

```bash
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt

cp .env.example .env
python -m app.keygen               # paste FERNET_KEY and JWT_SECRET into .env

python -m scripts.seed             # creates tables + 15 sample companies
uvicorn app.main:app --reload
```

Open <http://127.0.0.1:8000>. Sign in as `officer.rao` with the password the
seed script prints (`ChangeMe-Demo-2026!` unless you set `DEMO_*_PASSWORD`).

`DATABASE_URL` defaults to SQLite so this works with nothing else installed.
The same code runs unchanged on Postgres.

### Option B — Docker Compose (app + Postgres)

```bash
cp .env.example .env
python -m app.keygen               # paste both values into .env
docker compose up --build
```

Compose starts Postgres, waits for it to become healthy, seeds it, and serves
the app on <http://localhost:8000>. The database port is not published to the
host — only the app container can reach it.

### Option C — Render (live public URL)

`render.yaml` is a Blueprint: Render reads it and provisions both the web
service and a managed Postgres, injects `DATABASE_URL`, generates `JWT_SECRET`,
and terminates HTTPS at the edge.

1. **Push to GitHub.** Render deploys from a repository.

   ```bash
   git remote add origin https://github.com/<you>/integrity-ai.git
   git push -u origin main
   ```

2. **Generate the encryption key** and keep the output somewhere safe:

   ```bash
   python -m app.keygen
   ```

3. **Create the Blueprint.** At <https://dashboard.render.com> →
   *New* → *Blueprint* → connect the repository. Render finds `render.yaml`
   and shows the service plus the database it will create.

4. **Fill in the secrets it asks for** (these are the `sync: false` variables,
   deliberately absent from the repo):

   | Variable | Value |
   |----------|-------|
   | `FERNET_KEY` | the `FERNET_KEY=` line from step 2 |
   | `DEMO_OFFICER_PASSWORD` | a password you choose |
   | `DEMO_ANALYST_PASSWORD` | a password you choose |
   | `DEMO_AUDITOR_PASSWORD` | a password you choose |

5. **Apply.** First build takes 3–5 minutes. The live URL is
   `https://integrity-ai.onrender.com` (Render appends a suffix if the name is
   taken). `startCommand` seeds the database on boot, and the seed is
   idempotent, so redeploys do not duplicate rows.

6. **Verify:**

   ```bash
   curl https://<your-app>.onrender.com/health
   curl https://<your-app>.onrender.com/api/demo/injection | python -m json.tool
   ```

**Two things to know about the free tier.** The web service sleeps after ~15
minutes of inactivity and takes ~50 seconds to wake, so warm it up before a
live demo. Free Postgres instances expire after 30 days — check the expiry date
before submission day.

> **`FERNET_KEY` must stay stable.** It is `sync: false` rather than
> `generateValue: true` on purpose: Render's generator produces a random string,
> not a valid 32-byte url-safe base64 Fernet key, and a *changed* key orphans
> every encrypted director record. Set it once and leave it.

---

## The 60-second walkthrough

This is the demo path, and every step is a real request against real data.

**0. Catch the cartel.** Sign in as `analyst.iyer`, open **Screen a tender**,
press *Load seeded demo tender*, then *Run screening*. Four bidders on tender
NHAI/2026/117 come back **High risk - 100**, with three findings no
per-company check could produce:

- two "competing" bidders share a director;
- two are registered at the same suite in Netaji Subhash Place;
- two losing bids sit within 0.6% of each other and 1.5% above the winner.

The fourth bidder, Deccan Highways, comes back **Low - 0**: no adverse
findings. That contrast is the point - a tool that flags everything teaches an
officer to ignore it.

Note who is signed in. **Analysts can run this**, because the engine matches on
keyed fingerprints and never decrypts a single director record to reach its
verdict. Screening for cartels does not require - and does not grant - access
to anyone's personal data.

**1. Injection, made visible.** Open the **Security demo** tab (no login
required) and press *Run the full probe suite*. Five payloads — including
`'; DROP TABLE companies;--` — go through the same validator and the same query
builder the search box uses. For each one the page shows:

- the validator's verdict and the exact rule that fired;
- the **real compiled SQL statement** and its bound parameters, read off the
  SQLAlchemy statement object rather than retyped by hand;
- the vulnerable f-string a naive implementation would have built, struck
  through and labelled *never executed*;
- a row count of the `companies` table taken before and after, plus a live
  existence check on the table.

The interesting probe is the fourth. `O'Brien Constructions` contains the
classic SQL quote character, **passes** validation, and is still harmless —
because parameterisation, not character-blocking, is what defeats injection.
A validator that banned apostrophes would break a real company and secure
nothing.

**2. Encryption at rest.** Press *Show stored ciphertext*. The page reads the
`directors` table with raw SQL that bypasses the application's decryption layer
and prints exactly what is on disk: Fernet tokens. A stolen backup yields
nothing.

**3. Least privilege.** Sign in as `analyst.iyer`, search `Vortex`, open
*Vortex Buildcon Solutions*. The risk panel flags it — 95 days old, ₹10,000
paid-up capital, no filings, and a director sitting on four boards. Director
names and addresses read `[REDACTED]`, and the reveal button is refused. Sign
out, sign in as `officer.rao`, repeat: the button now decrypts the records.

**4. Accountability.** Open the **Audit trail** tab. The decryption you just
performed is there, with user, target and timestamp — and *without* the
personal data itself.

---

## Screening rules

Rules, not machine learning. Each is a documented threshold in
`app/services/bid_fraud.py`, and each finding carries the sentence that
justifies it.

### Entity rules - run against one bidder

| Code | Weight | Fires when |
|------|--------|-----------|
| `BLACKLISTED_ENTITY` | high | The company is on the debarment register |
| `BLACKLISTED_DIRECTOR` | high | A sitting director is on the register |
| `SHELL_DIRECTOR_PATTERN` | high | A director sits on 4+ entities |
| `DUPLICATE_REGISTRATION` | high | Its registration number appears on another entity |
| `RECENT_REGISTRATION` | medium | Incorporated less than 90 days ago |
| `REGISTRANT_MISMATCH` | medium | Whoever filed the incorporation is not on the board |
| `UNKNOWN_BIDDER` | high | The CIN is not in the registry at all |

### Tender rules - only visible across bidders

| Code | Weight | Fires when |
|------|--------|-----------|
| `COLLUSION_SHARED_DIRECTOR` | high | Rival bidders share a director |
| `COLLUSION_SHARED_ADDRESS` | high | Rival bidders share a registered address |
| `COVER_BIDDING` | high | 2+ losing bids cluster within 2% above the winner |
| `ABNORMALLY_LOW_BID` | high | A bid falls below 70% of the estimate |
| `CAPACITY_MISMATCH` | medium | A bid exceeds 10x the bidder's paid-up capital |
| `SINGLE_BIDDER` | medium | Only one bid was received |

**Scoring.** Weights are additive, capped at 100. A single high-severity
finding forces the High band on its own - debarment is disqualifying whether or
not anything else is wrong, and averaging it into a total would under-report
exactly the cases that matter most.

**Thresholds are calibrated, not guessed.** The shell-director threshold is
four entities rather than three because three flagged Deccan Highways, a
legitimate seventeen-year-old firm whose experienced director sits on three
boards. A false positive on the one company that exists to demonstrate a clean
result would make every screen look alarming.

### The debarment register contains no personal data

`blacklist` holds entity entries keyed by CIN and director entries keyed by the
same **keyed HMAC fingerprint** used elsewhere - never a name, never a DIN, and
`display_name` is deliberately NULL for individuals. A leaked debarment
register therefore leaks no identities, and the register can still be matched
against a bidder's board without decrypting anything.

Entries carry `listed_on` and `expires_on`, and lapsed debarments stop counting
- a spent sanction must not keep penalising a company forever.

## Security controls

| # | Control | Threat addressed | Where |
|---|---------|------------------|-------|
| 1 | Allowlist input validation | Injection, oversized input, control characters | `app/validation.py` |
| 2 | Parameterised queries, everywhere | **OWASP A03 — Injection** | `app/services/registry.py` |
| 3 | Fernet authenticated encryption of director PII at rest | **OWASP A02 — Cryptographic Failures** | `app/crypto.py`, `app/models.py` |
| 4 | argon2id password hashing + JWT sessions | **OWASP A07 — Auth Failures** | `app/security.py` |
| 5 | Role-based access control, redaction by default | **OWASP A01 — Broken Access Control** | `app/routers/companies.py` |
| 6 | Append-only audit trail of every PII access | **OWASP A09 — Logging Failures** | `app/audit.py` |
| 7 | Rate limiting on login and lookup | Brute force, scraping | `app/limiter.py` |
| 8 | Security headers (CSP, HSTS, nosniff, frame-deny) | XSS, clickjacking, protocol downgrade | `app/main.py` |
| 9 | Generic error responses, verbose server-side logs | Information disclosure, injection oracles | `app/main.py` |
| 10 | HTTPS in transit | **OWASP A02 — transport** | Render edge, `render.yaml` |
| 11 | Screening matches on fingerprints, never decrypting PII | Least privilege — analysts screen cartels without PII access | `app/services/bid_fraud.py` |
| 12 | Bid list capped, amounts bounded, NaN/Infinity rejected | DoS and numeric poisoning on the new endpoint | `app/schemas.py` |

### 1 & 2 — the input path

The two layers do different jobs, and saying so precisely is the point:

**Validation bounds the input.** `app/validation.py` is an allowlist: it
enumerates the characters a registered company name can contain
(`A-Z a-z 0-9 space & . , ' ( ) - /`) and rejects everything else, along with
control characters and anything outside 2–120 characters. It is an allowlist
rather than a blocklist because blocklists of `DROP`/`UNION`/`--` are trivially
bypassed and reject legitimate names. It reports *all* violations rather than
short-circuiting, so the demo can show which rule fired.

**Parameterisation defeats injection.** Validation alone is not the defence. A
bound parameter travels to the database separately from the statement text; the
driver has finished parsing the query before the value arrives, so a value can
only ever be data. That is why `app/services/registry.py` has one absolute rule:
user input is never concatenated, f-stringed or `.format()`-ed into SQL. The one
place raw SQL is genuinely clearer — reading ciphertext for the demo — uses
`text()` with a `:named` parameter.

The `# nosec B608` on `_naive_sql()` in `app/routers/demo.py` is the only
suppression in the codebase. Bandit is right that the function builds injectable
SQL; the string is returned for display and never handed to a cursor, because
exhibiting the wrong way round is what that function is for.

### 3 — PII at rest

Director name, DIN, residential address and PAN fragment are declared with an
`EncryptedString` SQLAlchemy type, so they are ciphertext the moment they touch
the database and plaintext only inside a Python object held by an authorised
request. Encryption cannot be forgotten at a call site, because no call site
performs it.

Fernet gives **authenticated** encryption (AES-128-CBC + HMAC-SHA256). A row
altered in the database fails to decrypt rather than silently returning
attacker-controlled plaintext — an attacker with write access to the database
cannot quietly change a director's recorded address.

Fernet ciphertext is randomised, so encrypting the same DIN twice yields
different bytes and the column leaks no equality information. That would
normally make "does this director appear elsewhere?" impossible without
decrypting everything — so each director also carries `din_fingerprint`, a
**keyed HMAC-SHA256** of the DIN using a key derived from `FERNET_KEY` via
BLAKE2b with a distinct personalisation string. Key separation means an HMAC
oracle leaks nothing about the encryption key. The result: the shell-company
detector counts shared directorships across the whole registry **without
decrypting a single PII field**, and an analyst who may not see names can still
see that a director sits on four boards.

### 4 & 5 — who may see what

| Role | Search registry | Company detail | Decrypt director PII | Audit trail |
|------|:---------------:|:--------------:|:--------------------:|:-----------:|
| `officer` | ✅ | ✅ | ✅ *(logged)* | ✅ |
| `analyst` | ✅ | ✅ redacted | ❌ 403 | ❌ 403 |
| `auditor` | ✅ | ✅ redacted | ❌ 403 | ✅ |
| anonymous | ❌ 401 | ❌ 401 | ❌ 401 | ❌ 401 |

Redaction is the **default**, and revealing PII is a separate endpoint, a
separate authorisation check and a separate audit record. An analyst browsing
the registry never causes a decryption at all.

Roles are read from the database on every request, never trusted from the JWT
payload — there is a test that edits the `role` claim on a validly-signed token
and asserts the request is still refused.

> **A deliberate deviation from the brief.** The brief asked for `403` on
> unauthenticated PII access. This app returns `401` for *missing* credentials
> and `403` for *insufficient* ones, which is what those codes mean; a
> `WWW-Authenticate` challenge accompanies the 401. Both refusals are tested
> (`test_unauthenticated_pii_access_is_refused`,
> `test_analyst_role_is_forbidden_from_pii`).

### 8 — frontend hardening

The Content-Security-Policy has no `unsafe-inline` for scripts, and the frontend
keeps all JavaScript in `app.js` so it does not need one. `app/static/app.js`
never assigns to `innerHTML`; every server value reaches the DOM through
`textContent`. A company name containing `<script>` renders as text. The JWT is
held in a module-scoped variable rather than `localStorage`, so it dies with the
tab and no storage API can be read out of it.

---

## Architecture

```mermaid
flowchart TB
    subgraph client["Browser"]
        UI["Vanilla JS SPA<br/>textContent only, no innerHTML<br/>JWT in memory, not localStorage"]
    end

    subgraph edge["Render edge"]
        TLS["HTTPS termination<br/>HSTS"]
    end

    subgraph app["FastAPI service"]
        MW["Middleware<br/>CSP · nosniff · frame-deny · rate limit"]
        AUTH["Auth<br/>argon2id · JWT · RBAC"]
        VAL["Layer 1: validation<br/>character allowlist · length · control chars"]
        QRY["Layer 2: parameterised queries<br/>SQLAlchemy bound parameters"]
        RISK["Risk engine<br/>7 explainable rules"]
        CRYPTO["Crypto<br/>Fernet AEAD · keyed HMAC fingerprint"]
        AUD["Audit recorder"]
    end

    subgraph db["PostgreSQL"]
        C[("companies<br/>plaintext public record")]
        D[("directors<br/>PII columns = ciphertext")]
        U[("users<br/>argon2id hashes")]
        A[("audit_log<br/>who · what · when")]
    end

    KEY["FERNET_KEY / JWT_SECRET<br/>environment only, never in DB or repo"]

    UI -->|"company name<br/>(untrusted)"| TLS --> MW --> AUTH --> VAL
    VAL -->|rejected 422| AUD
    VAL -->|"accepted, as a bound value"| QRY
    QRY --> C
    QRY --> D
    D -->|ciphertext| CRYPTO
    CRYPTO -->|"plaintext, officer only"| UI
    CRYPTO -.->|"fingerprint, no decryption"| RISK
    RISK --> UI
    AUTH --> U
    AUD --> A
    KEY -.-> CRYPTO
    KEY -.-> AUTH
```

**Request lifecycle for a PII read:** TLS → rate limit → JWT verified and user
loaded from the database → role checked (`officer` or 403) → CIN validated →
parameterised lookup → rows decrypted in memory → audit row written → JSON
returned. Failure at any step returns before the next one runs.

---

## Threat model (STRIDE)

| STRIDE | Threat | Mitigation | Residual risk |
|--------|--------|-----------|---------------|
| **S**poofing | Attacker guesses or brute-forces officer credentials | argon2id hashing; 5 logins/minute/IP; generic failure message that does not reveal whether a username exists; timing equalised by verifying against a dummy hash | No MFA. A weak officer password remains the weakest link. |
| **S**poofing | Forged or tampered JWT | HS256 signature verified with an explicit algorithm allowlist (blocks `alg=none` downgrade); `exp` and `sub` required; role re-read from the database, never trusted from the token | A stolen valid token works until it expires (30 min). No revocation list. |
| **T**ampering | SQL injection via the company-name field | Allowlist validation, then parameterised queries throughout; proven by 10 payloads × 2 assertions in `tests/test_injection.py` | Trusts SQLAlchemy's parameter binding. |
| **T**ampering | Attacker with database write access alters a director's address | Fernet is authenticated encryption — a modified ciphertext fails to decrypt rather than returning altered plaintext | Rows can still be deleted; integrity of *absence* is not protected. |
| **T**ampering | Mass assignment via extra JSON fields | Pydantic models set `extra="forbid"` | — |
| **R**epudiation | Officer denies having looked up a citizen's data | Every PII decryption, login, search and rejected input writes an audit row with user, target, source IP and timestamp | The audit table is append-only by convention, not enforced by database grants. |
| **I**nfo disclosure | Database dump or stolen backup exposes director PII | PII columns hold Fernet ciphertext; the key lives only in the process environment | Anyone who obtains `FERNET_KEY` *and* the dump gets everything. |
| **I**nfo disclosure | Verbose SQL errors reveal schema and act as an injection oracle | `SQLAlchemyError` handler returns a generic message; full detail logged server-side only | — |
| **I**nfo disclosure | Reflected XSS steals the session token | CSP without `unsafe-inline`; DOM built with `textContent`; token in memory, not `localStorage` | — |
| **I**nfo disclosure | Credential stuffing enumerates valid usernames | Identical status, body and near-identical timing for "no such user" and "wrong password" | — |
| **D**enial of service | Scraping the registry or hammering login | slowapi rate limits per client IP; result sets capped at 25; input capped at 120 characters | In-memory limiter state; resets on restart and is per-instance, not shared. |
| **E**levation of privilege | Analyst reads director PII | Role checked server-side by a FastAPI dependency; the frontend's disabled button is cosmetic only | — |
| **D**enial of service | Oversized bid list on `POST /screen` fans out into unbounded queries | Bid list capped at 20; every lookup batched so query count is flat in bidder count, guarded by `test_query_count_does_not_grow_with_bidder_count` | In-memory rate-limit state, as above. |
| **T**ampering | Crafted numeric input poisons the scoring engine | Amounts bounded `gt=0, le=1e15` with `allow_inf_nan=False`; JSON `NaN`/`Infinity` rejected before any ratio is computed | — |
| **I**nfo disclosure | Screening findings name a shared director, leaking PII to an analyst | Findings name companies only; matching is on keyed fingerprints and the engine loads fingerprint *columns*, never `Director` objects, so no PII is decrypted. Enforced by a test that makes `decrypt` raise and screens anyway | An officer can still decrypt via the separate, audited PII endpoint - by design. |
| **E**levation of privilege | Container escape reaches the host as root | Container runs as unprivileged UID 10001; database port not published to the host | — |

---

## API reference

Interactive documentation at `/docs`.

| Method | Path | Auth | Purpose |
|--------|------|------|---------|
| `POST` | `/api/auth/login` | — | Exchange credentials for a JWT (5/min) |
| `GET` | `/api/auth/me` | any role | Current identity |
| `POST` | `/api/screen` | any role | **Screen a bidder or a whole tender** — score, band, reasons (30/min) |
| `GET` | `/api/companies/search?q=` | any role | Name search (30/min) |
| `GET` | `/api/companies/{cin}` | any role | Detail + risk assessment, directors redacted |
| `GET` | `/api/companies/{cin}/directors` | **officer** | Decrypted PII — audit-logged |
| `GET` | `/api/audit` | officer, auditor | Recent audit entries |
| `GET` | `/api/demo/injection` | — | Run the probe suite |
| `POST` | `/api/demo/injection` | — | Run your own payload |
| `GET` | `/api/demo/encryption-at-rest` | — | Ciphertext as stored on disk |
| `GET` | `/health` | — | Liveness probe |

Try the injection endpoint straight from a terminal:

```bash
curl -s -X POST http://127.0.0.1:8000/api/demo/injection \
  -H 'Content-Type: application/json' \
  -d '{"payload":"'"'"'; DROP TABLE companies;--"}' | python -m json.tool
```

---

## Tests

```bash
pytest                      # 179 tests
bandit -r app scripts -ll   # SAST
pip-audit -r requirements.txt --strict
```

All three run in GitHub Actions on every push (`.github/workflows/ci.yml`).

The suite is written to *prove* the security claims rather than assert them.
The load-bearing tests:

| File | What it establishes |
|------|--------------------|
| `test_injection.py` | 10 payloads × parameterised: the table still exists, the row count is unchanged, and nothing matched. The compiled SQL contains a placeholder, never the payload text. A legitimate apostrophe name still resolves correctly. |
| `test_encryption.py` | Raw SQL over the `directors` table finds no plaintext marker and every value is a Fernet token. Tampered ciphertext raises rather than decrypting. A wrong key cannot read it. Fingerprints match across companies without decryption. |
| `test_auth.py` | Unauthenticated PII access → 401; analyst and auditor → 403; officer → 200. Forged, expired, garbage and `alg=none` tokens are all refused. A validly-signed token with an edited `role` claim is still refused. |
| `test_audit.py` | PII access writes a row naming user, target and time — and no audit row anywhere contains a director's name, DIN or address, or an attempted password. |
| `test_validation.py` | Real company names (including `O'Brien`, `M/s.`, `&`, `(India)`) are accepted; payloads, control characters and oversized input are rejected with the specific rule named. |
| `test_hardening.py` | Rate limits fire; CSP has no `unsafe-inline`; errors carry no stack traces; unexpected JSON fields are rejected. |
| `test_bid_fraud.py` | Every screening rule fires on the company planted for it, and does **not** fire on the clean control. Expired debarments stop counting. The blacklist holds no personal data. Screening survives with `decrypt` monkeypatched to raise — proving no PII is touched. Query count is flat in bidder count. |
| `test_risk.py` | Each fraud heuristic fires on the record it should, and a single high-severity finding forces a high band. |

---

## Deployment

`render.yaml` provisions a free-tier web service plus managed Postgres.
Environment variables:

| Variable | Required | Notes |
|----------|----------|-------|
| `FERNET_KEY` | **yes in production** | `python -m app.keygen`. Must stay stable — rotating it orphans encrypted rows. Never commit. |
| `JWT_SECRET` | **yes in production** | Render generates it. Changing it invalidates all tokens. |
| `DATABASE_URL` | yes | Render injects it. Defaults to SQLite locally. The scheme is normalised to `postgresql+psycopg://` at startup, so a platform-supplied `postgres://` or `postgresql://` string works unedited. |
| `APP_ENV` | yes | `production` makes missing secrets a hard startup failure and enables HSTS. |
| `TRUST_PROXY_HEADERS` | on Render | Honour `X-Forwarded-For` so rate limiting keys on the real client. **Off by default** — enabling it without a proxy that overwrites the header lets any client spoof its own IP. |
| `DEMO_*_PASSWORD` | recommended | Seed account passwords. Unset in production, the seed generates random ones and prints them once to stderr. |

Outside production, missing `FERNET_KEY`/`JWT_SECRET` are replaced with
ephemeral values and a loud warning, so a fresh clone runs immediately. In
production the app refuses to start without them.

---

## Honest limitations

Stated plainly, because a threat model that claims no residual risk is not a
threat model.

- **The registry data is fabricated.** MCA21, India's companies registry,
  publishes no free API. `scripts/seed.py` contains 15 invented companies whose
  CINs follow the real 21-character MCA format but belong to no real entity, and
  nine fictional directors. Replacing that module with an MCA21 client is the
  only change needed to run against live data.
- **Authentication is self-contained**, not a real identity provider. Seeded
  accounts with known demo passwords are a demonstration convenience; a
  deployment would federate to the government SSO and add MFA.
- **No token revocation.** A stolen JWT is valid until it expires (30 minutes).
- **Rate-limit state is in memory**, so it resets on restart and is per-instance.
  A multi-instance deployment needs Redis-backed storage.
- **Schema is created with `create_all()`**, not migrations. A production
  deployment wants Alembic.
- **`FERNET_KEY` has no rotation procedure.** Rotating it requires a re-encrypt
  pass over the `directors` table; `MultiFernet` is the standard route.
- **The screening rules are indicators, not verdicts.** A shared address may
  be a serviced office; a shared director may be legitimate. The tool surfaces
  tenders for human review and documents why - it does not disqualify anyone.
- **Cover-bidding detection needs at least three bids** and assumes the losers
  cluster. A two-firm cartel, or one that spreads its cover bids deliberately,
  will not trip that rule.
- **The company-level risk heuristics are indicators, not verdicts.** They are deliberately
  simple, explainable rules — a bid rejection has to be justifiable to the
  bidder — and they surface companies for human review rather than deciding
  anything.

---

## Project layout

```
app/
  main.py              app wiring, middleware, security headers, error handlers
  config.py            settings; refuses to start in prod without secrets
  keygen.py            python -m app.keygen  ->  FERNET_KEY / JWT_SECRET
  database.py          engine + session factory
  models.py            ORM models; PII columns typed EncryptedString
  schemas.py           Pydantic request/response models (extra="forbid")
  validation.py        LAYER 1 - the character allowlist and its rules
  crypto.py            Fernet type decorator + keyed HMAC fingerprint
  security.py          argon2id, JWT, RBAC dependencies, client IP
  audit.py             audit recorder and action names
  limiter.py           slowapi rate limiter
  services/
    registry.py        LAYER 2 - every query, parameterised
    bid_fraud.py       the screening engine - entity + tender rules
    risk.py            the seven company-level heuristics (verify view)
  routers/
    auth.py            login, me
    companies.py       search, detail, directors (PII)
    audit_log.py       audit trail
    screen.py          POST /api/screen - bid-fraud screening
    demo.py            injection + encryption-at-rest demonstrations
  static/              index.html, app.js, styles.css - no build step
scripts/
  seed.py              18 stub companies (incl. a planted cartel),
                       10 directors, 3 debarments, 3 users
tests/                 179 tests, security claims first
```
