# AI Prompt and Development Log

Project: TrustVault
Date started: 08 December 2026

This document records actual AI assistance used during development,
including prompts, outcomes, mistakes, corrections, and related commits.

## Entry 1 - 08 December 2026
**Area:** Project architecture and initial setup

**Prompt summary:** Help plan and build TrustVault using React, Node.js,
Express, MongoDB Atlas, and secure document storage.

**Outcome:** Established the project architecture, technology stack,
folder structure, and implementation plan.

**AI mistakes/corrections:** No specific correction recorded for this entry.

**Related commit:** `dc9118c` - Initial project setup for TrustVault.

## Entry 2 - 08 December 2026
**Area:** Backend configuration and database connection

**Prompt summary:** Help configure the Express backend, environment
variables, MongoDB connection, and server startup.

**Outcome:** Created the database connection module and Express server.

**AI mistake/correction:** The initial diagnosis of the server startup
issue was incomplete. Running the server directly exposed the actual
error: `connectDB is not a function`. The database module export was
then corrected.

**Related commit:** Pending.

## Entry 3 - 08 December 2026
**Area:** MongoDB authentication debugging

**Prompt summary:** Troubleshoot the MongoDB Atlas
`bad auth: Authentication failed` error.

**Outcome:** Identified database credentials and connection-string
format as possible causes. Password reset and fresh connection-string
verification were suggested.

**AI mistakes/corrections:** No confirmed resolution yet. Database
authentication remains pending verification.

**Related commit:** Pending.

## Entry 4 - 08 December 2026
**Area:** Git configuration and repository security

**Prompt summary:** Help configure Git identity, create the initial
commit, and prevent environment files and credentials from being
tracked.

**Outcome:** Configured Git identity, created the root `.gitignore`,
verified that `server/.env` is ignored, and created the initial commit.

**AI mistakes/corrections:** The initial Git identity configuration was
missing. It was corrected by configuring the global Git username and
email before committing.

**Related commit:** `dc9118c` - Initial project setup for TrustVault.

## Entry 5 - 08 December 2026
**Area:** GitHub repository setup

**Prompt summary:** Help create a private GitHub repository and push
the local TrustVault project.

**Outcome:** Connected the local repository to GitHub and successfully
pushed the `main` branch to the private repository.

**AI mistakes/corrections:** The initial remote URL used an incorrect
GitHub account name. The remote URL was corrected to the actual
repository owner and the push succeeded.

**Related commit:** `dc9118c` - Initial project setup for TrustVault.

## Entry 6 - 12 December 2026
**Area:** Project audit and Phase 0 foundation hardening

**Prompt summary:** Inspect the repository structure, dependencies, configuration, and security gaps against TrustVault requirements; refactor backend startup, environment loading/validation, database error handling, `.env.example` templates, and Vite `/api` proxy without touching `.env` secrets.

**Outcome:** Split Express app creation (`server/src/app.js`) from server startup (`server/src/server.js`), fixed `server/.env` path resolution regardless of working directory, added secret-safe environment and MongoDB error classification (`server/src/config/env.js`, `server/src/config/db.js`), restored Vite `.gitignore` rules, configured the `/api` dev proxy, and added baseline `node --test` + Supertest suites.

**AI mistakes/corrections:** Initial Supertest CORS assertion failed because `cors` with a string `origin` still emits the configured `Access-Control-Allow-Origin` header on disallowed origins. Replaced the string option with an explicit origin allowlist callback so disallowed origins receive no CORS allow-origin header.

**Related commit:** Pending.

## Entry 7 - 12 December 2026
**Area:** Authentication architecture, password hashing, and session fixation defense

**Prompt summary:** Implement Phase 1 authentication (`POST /api/auth/register`, `POST /api/auth/login`, `POST /api/auth/logout`, `GET /api/auth/me`) with Mongoose `User`, bcrypt hashing, MongoDB-backed `express-session` (`connect-mongo` v6), session regeneration on login, and isolated tests.

**Outcome:** Created `User` schema storing only `passwordHash` (`select: false` and stripped in `toJSON`/`toObject`), normalized unique lowercase emails, server-side input validators enforcing bcrypt's 72-byte ceiling, generic `401` login failure messages with dummy-hash timing equalization, `req.session.regenerate` on login/register, and `req.session.destroy` + cookie clearing on logout. Configured `connect-mongo` v6 (`MongoStore.create`) with `httpOnly`, configurable `sameSite`, `secure` in production, and `trust proxy` support, refusing `MemoryStore` fallback.

**AI mistakes/corrections:** Initial Mongoose test helper used `Document.prototype.validateSync()`, which emitted Mongoose 9 deprecation warnings. Switched validation checks to async `doc.validate()`.

**Related commit:** Pending.

## Entry 8 - 12 December 2026
**Area:** Access security — CSRF protection, auth rate limiting, and session secret validation

**Prompt summary:** Enforce rate limiting on login/registration, implement non-`csurf` CSRF protection for state-changing authenticated requests, validate strong `SESSION_SECRET` configuration, and verify all controls with automated Supertest tests.

**Outcome:** Installed `express-rate-limit` on `/api/auth/login` and `/api/auth/register`, added a session-bound synchronizer CSRF token (`GET /api/auth/csrf-token` and `X-CSRF-Token` validation using `crypto.timingSafeEqual` on state-changing routes such as `/api/auth/logout`), enforced `SESSION_SECRET` minimum length/entropy checks in `validateEnv` without logging secrets, and verified all 22 backend tests (`node --test` + Supertest), client ESLint, and client production build.

**AI mistakes/corrections:** No code defects during this step; verified that `npm install` required running outside the offline sandbox to reach the npm registry.

**Related commit:** Pending.

## Entry 9 - 12 December 2026
**Area:** Pre-authentication CSRF hardening, rate-limit architecture assessment, and MongoStore verification

**Prompt summary:** Implement Phase 1.1 security hardening: enforce pre-authentication session-bound CSRF tokens on `POST /api/auth/register` and `POST /api/auth/login` with token expiration and rotation, assess rate-limiting store architecture, and add a safe MongoDB-backed session verification procedure without exposing secrets.

**Outcome:** Enforced `requireCsrf` (after rate limiters) on `POST /api/auth/register` and `POST /api/auth/login` using session-bound tokens from `GET /api/auth/csrf-token` (rate-limited at 60/15 min to prevent session-table flooding), added `csrfTokenExpiresAt` expiry enforcement, rotated tokens on register/login while destroying sessions and tokens on logout, bound `MongoStore` explicitly to `mongoose.connection.name`, added `server/scripts/verify-mongo-sessions.js` (`npm run verify:sessions`) for safe local Atlas verification, and retained single-instance `express-rate-limit` in-memory store with its horizontal-scaling limitation documented.

**AI mistakes/corrections:** Checked `connect-mongo` v6 internals and noticed `con.db(options.dbName)` falls back to the URI default or `test` if `dbName` is omitted when passing `client`. Passed `resolvedDbName` explicitly from `mongoose.connection.name` and verified it against a mocked `MongoClient` in `config.test.js`.

**Related commit:** Pending.

## Entry 10 - 12 December 2026
**Area:** Phase 1.1 verification script fix, lifecycle test, and live MongoDB Atlas session verification

**Prompt summary:** Fix `Cannot destructure property 'port' of 'server.address(...)' as it is null.` in `server/scripts/verify-mongo-sessions.js`, ensure reliable ephemeral HTTP server startup/shutdown, add automated lifecycle tests, and record completed Phase 1.1 security hardening and live Atlas verification results.

**Outcome:** Completed Phase 1.1 authentication security hardening and verification:
- **Hardening summary:** Pre-authentication session-bound CSRF protection enforced on `POST /api/auth/register` and `POST /api/auth/login` (plus authenticated `POST /api/auth/logout`) using `X-CSRF-Token`, `csrfTokenExpiresAt` expiry checks, post-authentication token rotation, session destruction on logout, and constant-time validation via `crypto.timingSafeEqual`; `express-rate-limit` applied to `/api/auth/login`, `/api/auth/register`, and `/api/auth/csrf-token`; `MongoStore` explicitly configured with `dbName: 'trustvault'` and `collectionName: 'sessions'`.
- **Verification script fix & test:** Replaced synchronous `server.address()` after `app.listen(0, '127.0.0.1')` with `startEphemeralServer` awaiting `'listening'` / `'error'` events and `closeServer` in `finally`, and added `server/tests/verifyScript.test.js` covering ephemeral server startup and cleanup.
- **Automated test suite (offline/isolated stores & mocked `MongoClient`):** `26` passed, `0` failed, `0` skipped across `5` suites (`node --test` + Supertest).
- **Live MongoDB Atlas verification (`npm run verify:sessions`, executed locally against Atlas):** Confirmed `MongoStore` active (`MemoryStore` disabled), target database `trustvault` and collection `sessions`, native TTL index (`expires=1`, `expireAfterSeconds=0`), configured TTL of `86400` seconds, session record persisted on synthetic registration, and session record removed and invalidated on logout.

**AI mistakes/corrections:** `server/scripts/verify-mongo-sessions.js` initially called `server.address()` synchronously immediately after `app.listen(0, '127.0.0.1')` before socket binding completed, returning `null`. Corrected by awaiting the `http.Server` `'listening'` event via a Promise (`startEphemeralServer`) with `error` handling and guaranteed `finally` cleanup (`closeServer`).

**Related commit:** Pending.

## Entry 11 - 13 December 2026
**Area:** Phase 2 — Private document uploads, Supabase Storage integration, and owner-only authorization

**Prompt summary:** Implement Phase 2 of TrustVault: private document uploads (`POST /api/documents`) backed by Supabase Storage (`trustvault-documents`) and Mongoose `Document` metadata, strict owner-only listing, metadata retrieval, backend-proxied download (`GET /api/documents/:id/download`), and deletion (`DELETE /api/documents/:id`), plus automated tests with fake Supabase/repository doubles and updated documentation.

**Outcome:** Installed `@supabase/supabase-js` (`^2.120.0`) and `multer` (`^2.5.0`); updated `server/src/config/env.js` and `server/.env.example` for `SUPABASE_URL`, `SUPABASE_SECRET_KEY`, and `SUPABASE_BUCKET=trustvault-documents`; created `Document` model (`storagePath` `select: false` and stripped in `toJSON`/`toObject`), `fileValidation.js` (10 MB limit, filename sanitization, extension allowlist, magic-byte/structure verification for PDF/PNG/JPEG and strict non-binary UTF-8 verification for TXT, SHA-256 hashing), `storageService.js` (auth persistence/refresh disabled, private bucket check, `ownerId/uuid.ext` paths, `upsert: false`, no public or signed URLs), `documentRepository.js`, `documentService.js` (compensating storage cleanup on metadata failure, SHA-256 check on download, storage-first safe deletion), `upload.js`, `documentController.js`, and `documentRoutes.js` (`requireAuth`, `requireCsrf` before `multer` upload buffering, safe attachment/nosniff/no-store headers, consistent `404` for unauthorized IDs). Verified `45` passing backend tests across `8` suites using fake/in-memory stores (live Supabase connectivity was not executed in the offline sandbox), client ESLint, and client production build.

**AI mistakes/corrections:** Kept `requireSupabase` optional by default in `validateEnv` (and enabled it explicitly in `server/src/server.js`) so standalone session verification (`scripts/verify-mongo-sessions.js`) and isolated unit tests continue working without requiring Supabase variables when testing non-storage components.

**Related commit:** `1b0f943` - Implement private document uploads and ownership enforcement.

## Entry 12 - 13 December 2026
**Area:** Phase 3 — Secure document sharing, permission enforcement, protected previews, and immediate revocation

**Prompt summary:** Implement Phase 3 of TrustVault: owner-controlled sharing by email (`view` and `download`), permission updates, immediate revocation, recipient shared-document listing, protected view-only previews without exposing original PDFs or Supabase URLs, automated tests (`node:test` + Supertest + in-memory stores), and documentation updates.

**Outcome:** Installed `pdfjs-dist` (`^6.5.438`) and `@napi-rs/canvas` (`^1.2.1`) for server-side PDF-to-PNG page rasterization; created `Share` model (unique `(documentId, recipientId)` index, `['view', 'download']` enum), `shareRepository.js`, `shareService.js`, and `previewService.js`; added `findByEmail` on `userRepository.js` and shared lookup methods on `documentRepository.js`; updated `documentService.js`, `documentController.js`, and `documentRoutes.js` with `GET /api/documents/shared-with-me`, `GET/POST /api/documents/:id/shares`, `PATCH/DELETE /api/documents/:id/shares/:shareId`, `GET /api/documents/:id/preview`, and `GET /api/documents/:id/preview/pages/:pageNumber`, rechecking live database authorization on every metadata, preview, page-image, download, and share-management request. Updated `shareModel.test.js` and `sharing.test.js` covering auth/CSRF gates, non-owner denial, invalid/missing/self/duplicate shares, view-vs-download enforcement, server-rendered PDF PNG pages, permission updates, immediate revocation, IDOR non-disclosure, and storage download failures.

**AI mistakes/corrections:** Smoke-testing `pdfjs-dist@6.5.438` revealed `doc.destroy is not a function` (fixed via `loadingTask.destroy()`), and initial Phase 3 integration runs hit `this.canvasFactory.getNoAlphaContext is not a function` in `pdfjs-dist` v6 and a disconnected `Share` query in `documents.test.js`. Added `getNoAlphaContext` and `_createCanvas` to `NodeCanvasFactory` and injected `InMemoryShareRepository` in `documents.test.js`.

**Related commit:** `c403593` - Implement secure document sharing and revocation.

## Entry 13 - 13 December 2026
**Area:** Phase 4 — Tamper-evident audit logging, hash-chain verification, and owner audit history API

**Prompt summary:** Implement Phase 4 of TrustVault: cryptographic SHA-256 + HMAC-SHA-256 audit hash chaining using a dedicated `AUDIT_HMAC_SECRET`, concurrency-safe atomic appends with `AuditChainHead`, fail-closed server-side audit integration across auth/document/sharing/denial flows, owner-only `/api/audit` history and verification endpoints, comprehensive tests, and `PROMPTS.md` / `THREATS.md` updates.

**Outcome:** Added `AUDIT_HMAC_SECRET` validation in `server/src/config/env.js` (distinct from `SESSION_SECRET`) and placeholder in `server/.env.example`; created `AuditEvent.js` (append-only Mongoose pre-hooks), `AuditChainHead.js` (`GENESIS_HASH`), `auditCrypto.js` (canonical deterministic serialization, sensitive metadata scrubbing, SHA-256 + HMAC-SHA-256), `auditRepository.js` (in-process mutex + MongoDB transactions with retry on `TransientTransactionError`/`WriteConflict`/`11000`), `auditService.js` (chain append, full integrity verification detecting altered payloads, invalid HMACs, sequence gaps, altered `prevHash`, duplicate `seq`, and mismatched chain heads, plus paginated owner history), `auditController.js`, and `auditRoutes.js` (`GET /api/audit/documents/:id` and `GET /api/audit/documents/:id/verify`). Integrated fail-closed audit recording and rollback into `authController.js`, `auth.js`, `csrf.js`, `documentService.js`, and `shareService.js`. Added `auditModel.test.js` and `audit.test.js` covering chain creation, concurrency, all tamper scenarios, secret scrubbing, pagination, access denials, and fail-closed rollback behavior (offline/isolated test stores; live MongoDB Atlas transaction execution remains pending local verification).

**AI mistakes/corrections:** A test edit in `server/tests/config.test.js` misplaced the Supabase `assert.throws` block outside its `it(...)` callback, causing a syntax error caught on test execution and corrected immediately.

**Related commit:** `9a1a89f` - Implement tamper-evident audit logging.

## Entry 14 - 13 December 2026
**Area:** Phase 5 (5.1–5.5) — React frontend for authentication, document dashboard, protected previews, sharing management, and audit verification

**Prompt summary:** Implement the complete TrustVault React + Vite frontend across Phases 5.1–5.5: login/registration UI with session restoration (`GET /api/auth/me`) and in-memory CSRF token handling (`GET /api/auth/csrf-token`, `X-CSRF-Token`), document dashboard (`My Documents` and `Shared With Me`, multipart upload up to 10 MB, and confirmed deletion), protected document preview modal (PDF page images, PNG/JPEG images, plain text rendered as React text, and server-gated download), owner-only sharing management modal (grant `view`/`download` by email, permission updates, and confirmed revocation), and owner-only audit history & chain integrity verification modal.

**Outcome:** Built modular client API helpers (`http.js` with `credentials: 'include'`, `FormData`, `AbortController`, and `apiBlobRequest`; `authApi.js`, `documentsApi.js`, `auditApi.js`), `AuthContext` + `useAuth` keeping CSRF tokens strictly in React state (no `localStorage`/`sessionStorage`/`document.cookie`), `AuthPage.jsx`, `AuthenticatedShell.jsx`, `UploadDocumentCard.jsx`, `DocumentDashboard.jsx`, `DocumentPreviewModal.jsx` (with `URL.revokeObjectURL` cleanup on page change and close), `ShareDocumentModal.jsx`, and `AuditHistoryModal.jsx` (explicitly distinguishing unverified, verified, failed, and unavailable states). Verified with `npm.cmd run lint` (0 errors, 0 warnings) and `npm.cmd run build` (50 modules built cleanly with 0 warnings); live browser E2E testing against running backend/frontend servers remains to be run locally.

**AI mistakes/corrections:** Initial `AuthContext.jsx` implementation triggered `eslint-plugin-react-hooks` (`react-hooks/set-state-in-effect`) by calling a synchronous `setState` wrapper inside `useEffect`. Refactored startup session bootstrap to compute async state before updating React state with an unmount cancellation guard.

**Related commit:** `9458253` - Implement complete secure document management frontend.

---

## Future entries

For every significant AI-assisted task, record:
- The actual prompt or a faithful summary.
- The development outcome.
- Any AI-generated mistakes and how they were corrected.
- The related Git commit or commit URL.

Do not invent prompts, mistakes, corrections, or commit references.
