# TrustVault

TrustVault is a security-focused private document-sharing web application built with React, Vite, Node.js, Express, MongoDB Atlas, and private Supabase Storage. All document access, permission checks, file validation, preview rendering, and audit logging are enforced on the server rather than trusted to the client.

---

## Core Features

- **Authentication & Session Security:** Registration, login, session restoration (`GET /api/auth/me`), and logout backed by `bcryptjs` password hashing, `express-session` + `connect-mongo` (`MongoStore` in MongoDB Atlas), `HttpOnly` cookies, session regeneration on authentication, rate limiting, and session-bound synchronizer CSRF protection (`X-CSRF-Token`) for both pre-auth and authenticated state-changing requests.
- **Private Document Uploads:** Multipart uploads (`POST /api/documents`, single field `file`, max `10 MB`) validated server-side by extension, magic-byte/structure signatures (`application/pdf`, `image/png`, `image/jpeg`), and strict non-binary UTF-8 checks (`text/plain`), with SHA-256 integrity hashing and storage in a private Supabase Storage bucket (`trustvault-documents`) under server-generated UUID paths.
- **Owner-Controlled Sharing & Immediate Revocation:** Document owners can share files with registered users by email (`view` or `download`), update permissions, and revoke access immediately. All authorization decisions recheck live database records on every request and return uniform `404 Document not found` responses to unauthorized third parties to prevent IDOR enumeration.
- **Protected View-Only Previews:** `view`-only recipients are blocked (`403`) from downloading original files and never receive public or signed Supabase URLs. PDFs are rasterized server-side (`pdfjs-dist` + `@napi-rs/canvas`) into PNG page images served per page after rechecking live permissions on every page request; plain text is served as UTF-8 JSON rendered safely as React text.
- **Tamper-Evident Audit Logging:** Security-relevant actions (`auth.*`, `document.*`, `share.*`, and access denials) are recorded server-side in an append-only SHA-256 hash chain signed with `HMAC-SHA-256` (`AUDIT_HMAC_SECRET`), serialized with MongoDB multi-document transactions and an atomic `AuditChainHead` record. Owners can inspect paginated audit history and run chain integrity verification per document.
- **React Security Workspace:** Responsive UI for authentication, uploading/deleting owned documents, viewing shared files, protected paginated previews, owner share management, and audit history/integrity verification.

---

## Architecture & Technology Stack

| Layer | Technology |
|---|---|
| Frontend | React `19.3.1`, Vite `4.5.14` (`client/`) |
| Backend | Node.js, Express `5.3.0` (`server/`, CommonJS) |
| Database & Sessions | MongoDB Atlas, Mongoose `9.13.2`, `express-session`, `connect-mongo` `6.0.0` |
| Private File Storage | Supabase Storage (`@supabase/supabase-js`, private bucket `trustvault-documents`) |
| PDF Page Rendering | `pdfjs-dist` `6.5.438`, `@napi-rs/canvas` `1.2.1` |
| Security Middleware | `helmet`, `cors`, `express-rate-limit`, `bcryptjs`, `multer` `2.5.0`, Node `crypto` |
| Testing & Linting | `node --test`, `supertest`, `eslint` |

### Repository Layout

- `client/` — React + Vite SPA (`src/api/`, `src/components/`, `src/context/`, `src/hooks/`, `src/utils/`)
- `server/` — Express API (`src/config/`, `src/models/`, `src/repositories/`, `src/services/`, `src/controllers/`, `src/middleware/`, `src/routes/`, `src/utils/`, `scripts/`, `tests/`)
- `THREATS.md` — Threat model (`T1–T10`), implemented controls, verification status, and known limitations
- `PROMPTS.md` — Dated AI development prompt, decision, mistake/correction, and commit log

---

## Local Setup Instructions

### Prerequisites

- Node.js `>= 20.19` (tested locally on `v26.14.0`)
- A MongoDB Atlas cluster with a Database Access user and IP Access List configured
- A Supabase project with a **private** Storage bucket named `trustvault-documents`

### 1. Install Dependencies

On Windows PowerShell (if `.ps1` scripts are restricted, use `npm.cmd`):

```powershell
cd server
npm.cmd install

cd ..\client
npm.cmd install
```

### 2. Configure Environment Variables

Create `server/.env` from `server/.env.example` (never commit `.env` files or expose secret values):

```powershell
Copy-Item server\.env.example server\.env
```

Optional client override (`client/.env.example` defaults to the `/api` Vite proxy):

```powershell
Copy-Item client\.env.example client\.env
```

Generate strong random 96-character hex secrets for `SESSION_SECRET` and `AUDIT_HMAC_SECRET` (they **must** be distinct values):

```powershell
node -e "console.log(require('crypto').randomBytes(48).toString('hex'))"
```

#### Server Environment Variables (`server/.env`)

| Variable | Required | Description |
|---|---|---|
| `PORT` | No | Backend port (defaults to `5000`) |
| `NODE_ENV` | No | `development`, `test`, or `production` (defaults to `development`) |
| `CLIENT_URL` | Yes | Allowed frontend origin(s), e.g. `http://localhost:5173` (comma-separated for multiple) |
| `MONGODB_URI` | Yes | MongoDB Atlas connection string (`mongodb+srv://...` with URL-encoded password) |
| `SESSION_SECRET` | Yes | Strong secret (`>= 32` chars, non-placeholder) used to sign session cookies |
| `COOKIE_SAME_SITE` | No | `lax` (default), `strict`, or `none` (`none` requires `NODE_ENV=production`) |
| `SUPABASE_URL` | Yes | Supabase project URL (`https://<project-ref>.supabase.co`) |
| `SUPABASE_SECRET_KEY` | Yes | Backend-only Supabase secret/service key |
| `SUPABASE_BUCKET` | No | Private Supabase bucket name (defaults to `trustvault-documents`) |
| `AUDIT_HMAC_SECRET` | Yes | Strong secret (`>= 32` chars) dedicated to audit HMAC signing; must differ from `SESSION_SECRET` |

#### Client Environment Variables (`client/.env`)

| Variable | Required | Description |
|---|---|---|
| `VITE_API_BASE_URL` | No | API base URL override (defaults to `/api` via Vite dev proxy) |

### 3. Run Locally

Start the backend (`server/`) and frontend (`client/`) in separate terminals:

```powershell
# Terminal 1 (Backend API on http://localhost:5000)
cd server
npm.cmd run dev

# Terminal 2 (Frontend SPA on http://localhost:5173 with /api proxy)
cd client
npm.cmd run dev
```

---

## Testing & Verification Commands

### Backend Automated Suite (Offline / Isolated Stores)

Runs `65` tests across `12` suites using `node --test`, `supertest`, in-memory repositories, and a fake Supabase client (does not require live Atlas or Supabase credentials):

```powershell
cd server
npm.cmd test
```

### Live MongoDB Session Store Verification

Verifies live Atlas connectivity, `MongoStore` usage (`MemoryStore` disabled), target `trustvault.sessions` collection, native `{ expires: 1 }` TTL index (`86400`s), session persistence on registration, and session removal on logout without logging secrets or session IDs:

```powershell
cd server
npm.cmd run verify:sessions
```

### Frontend Lint & Production Build

```powershell
cd client
npm.cmd run lint
npm.cmd run build
```

---

## API Overview

All endpoints under `/api/documents` and `/api/audit` require an authenticated session (`401` otherwise). State-changing requests (`POST`, `PATCH`, `DELETE`) require a valid session-bound `X-CSRF-Token` header (`403` otherwise).

### Health & Authentication

- `GET /api/health` — Service health check
- `GET /api/auth/csrf-token` — Obtain/refresh session-bound pre-auth CSRF token
- `POST /api/auth/register` — Register user (`name`, `email`, `password`), regenerate session, rotate CSRF token
- `POST /api/auth/login` — Authenticate user (`email`, `password`), regenerate session, rotate CSRF token
- `POST /api/auth/logout` — Destroy session and clear `tv.sid` cookie
- `GET /api/auth/me` — Return authenticated user and active CSRF token

### Documents & Protected Previews

- `GET /api/documents` — List documents owned by the signed-in user
- `GET /api/documents/shared-with-me` — List documents shared with the signed-in user and their effective permissions
- `POST /api/documents` — Upload single file (`multipart/form-data`, field `file`, max `10 MB`)
- `GET /api/documents/:id` — Get accessible document metadata and caller access descriptor (`404` if unauthorized)
- `GET /api/documents/:id/preview` — Get preview descriptor (`mode: 'images'` + `pageCount` for PDF/PNG/JPEG; `mode: 'text'` + `content` for TXT)
- `GET /api/documents/:id/preview/pages/:pageNumber` — Stream server-rendered PNG page image (PDF) or verified image stream (`no-store`, `nosniff`), rechecking permissions on every page
- `GET /api/documents/:id/download` — Download original file (`owner` or `download` share only; `403` for `view`-only; `404` if unauthorized)
- `DELETE /api/documents/:id` — Owner-only deletion of private storage object, document metadata, and shares

### Sharing & Audit History (Owner-Only)

- `GET /api/documents/:id/shares` — List active shares for an owned document
- `POST /api/documents/:id/shares` — Share owned document by recipient `email` with `permission` (`view` | `download`)
- `PATCH /api/documents/:id/shares/:shareId` — Update share `permission` (`view` | `download`)
- `DELETE /api/documents/:id/shares/:shareId` — Immediately revoke share access
- `GET /api/audit/documents/:id` — Paginated chronological audit events (`limit`, `cursor`) for an owned document
- `GET /api/audit/documents/:id/verify` — Verify SHA-256 + HMAC-SHA-256 audit chain integrity

---

## Security Controls & Honest Limitations

Detailed threat-by-threat documentation is maintained in [THREATS.md](file:///C:/Users/Sailu/Documents/trustvault/THREATS.md). Key architectural limitations to understand before production use:

1. **Single-instance rate limiting:** `express-rate-limit` currently uses an in-memory store. Limits reset on server restart and are not shared across multiple backend replicas; horizontal scaling requires a shared store (such as Redis).
2. **View-only preview boundary:** Protected PNG page rendering and text preview prevent direct original-file download and storage URL exposure, but cannot prevent screenshots, screen recording, saving rendered preview images from the browser, or copying displayed text.
3. **Audit hash-chain trust boundary:** Audit logs use `AUDIT_HMAC_SECRET` and MongoDB transactions for tamper detection and fail-closed mutation policies, not absolute immutability. A privileged database administrator with raw DB access can still alter records (which `verifyChain()` detects unless `AUDIT_HMAC_SECRET` is also compromised).
4. **Live integration coverage:** Offline backend tests use isolated in-memory repositories and a fake Supabase client; live Atlas session persistence (`verify:sessions`) was verified locally, while live Supabase Storage round-trips, live MongoDB Atlas multi-document audit transactions, and live browser E2E flows should be verified in your target environment.

---

## Deployment Guidance

1. **Backend Web Service (e.g., Render):**
   - Root directory: `server` (build: `npm install`, start: `npm start`).
   - Set `NODE_ENV=production` (`app.set('trust proxy', 1)` and `Secure` cookies are enabled automatically behind TLS proxies).
   - Set `CLIENT_URL` to your exact production frontend `https://...` origin.
   - If the frontend and backend are hosted on different HTTPS domains/subdomains (for example `*.onrender.com`), set `COOKIE_SAME_SITE=none` so session cookies are sent on credentialed CORS requests.
   - Configure `MONGODB_URI`, `SESSION_SECRET`, `AUDIT_HMAC_SECRET` (distinct), `SUPABASE_URL`, `SUPABASE_SECRET_KEY`, and `SUPABASE_BUCKET=trustvault-documents`.
2. **Frontend Static Site:**
   - Root directory: `client` (build: `npm run build`, publish directory: `dist`).
   - Set `VITE_API_BASE_URL` to `https://<your-api-host>/api` when served from a separate origin, or `/api` when reverse-proxied under the same origin.
   - Ensure your production reverse proxy serves the SPA over HTTPS.
