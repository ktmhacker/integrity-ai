# Integrity AI — Procurement Fraud Verification Tool

## What this is
A web tool for a government procurement officer to verify a company's
registration details and directors before approving a public bid.
Problem statement: "Vortex (208)" from Code for Communities 2026.
Grading requirement: develop ONE idea + incorporate ONE web-security
technique to safeguard user/server data.

## The security thesis (this is the graded core, not a feature)
The tool takes an untrusted company-name string and looks it up in a
database of registrations + director PII. That input path is the whole
attack surface. Security work targets it directly:

1. **Input validation** — Pydantic model rejects malformed/oversized/
   non-whitelisted-character company names BEFORE they reach the DB.
2. **Parameterized queries** — all lookups via SQLAlchemy bound
   parameters. NEVER f-string or `.format()` SQL. This defeats SQLi
   (OWASP A03).
3. **Encryption at rest** — director PII (name, address, ID number)
   stored encrypted with Fernet authenticated encryption
   (AES-128-CBC + HMAC). DB rows show ciphertext; plaintext only
   returned to an authenticated request (OWASP A02).
4. **HTTPS in transit** — handled by Render at deploy (A02 transport).

## Demo requirement (mentor briefing: "make the hard part visible")
Include a `/demo/injection` view that shows a raw SQLi payload
(e.g. `'; DROP TABLE companies;--`) being neutralized: log the raw
input, show it rejected by validation OR safely bound as a literal,
and prove the table still exists. This is the 30-second opener.

## Stack (keep it non-industrial, deployable in a few days)
- FastAPI + Pydantic
- PostgreSQL + SQLAlchemy (async or sync, your call — sync is simpler)
- cryptography (Fernet)
- Plain HTML + vanilla JS served by FastAPI. No build step.
- Deploy: Render (render.yaml + managed Postgres)

## Data
MCA21 (India company registry) has no free API. Seed Postgres with
~15 sample companies + directors via a seed script. Label this a
stub in the README — honest for a hackathon.

## Non-goals
No real auth provider, no microservices, no Docker-in-Docker, no
frontend framework. One repo, one service, one database.

## Env / secrets
- FERNET_KEY (generate once, store in Render env vars, NEVER commit)
- DATABASE_URL (Render provides)
- A hardcoded demo API token is fine for gating PII in the demo;
  note in README it's a stub, not production auth.

## Resume framing (for my own reference)
"Built a procurement fraud-verification web app with server-side input
validation, parameterized queries, and Fernet authenticated encryption
of director PII — mitigating OWASP A02 (Cryptographic Failures) and
A03 (Injection). Deployed on Render with HTTPS."

## Production-grade requirements (resume-level polish)
- **Auth**: JWT login, argon2 password hashing, role-based access.
  Only authenticated officer role can view decrypted director PII.
  (OWASP A07)
- **Audit log**: every PII access writes {user, company, timestamp}
  to an audit table. (OWASP A09)
- **Rate limiting**: slowapi on the lookup + login endpoints.
- **Containerization**: Dockerfile + docker-compose.yml (app + Postgres),
  `docker compose up` runs the whole stack.
- **CI**: GitHub Actions running pytest, bandit (SAST), and pip-audit
  (dependency CVE scan) on every push.
- **Tests**: pytest suite that PROVES controls — a test asserting the
  SQLi payload does not drop the table, a test asserting PII is
  ciphertext at rest, a test asserting unauthenticated PII access is 403.
- **Docs**: README with a STRIDE threat-model table and a Mermaid
  architecture diagram. .env.example committed; real .env gitignored.

## Revised build order (ship a gradeable core first)
1. Models + validation + parameterized lookup
2. Encryption module + PII-at-rest
3. Auth (JWT + argon2 + RBAC)
4. Audit logging + rate limiting
5. Injection demo endpoint + pytest security tests
6. Docker + docker-compose
7. GitHub Actions CI
8. Frontend
9. README (threat model + diagram)
Cut from the end if time runs short. Everything through step 7 is
resume-worthy without any frontend.
