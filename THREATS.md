# TrustVault - Security Threat Model

## 1. Project Overview

TrustVault is a secure document-sharing application that allows users
to upload private documents, grant specific users view or download
permissions, revoke access, and review document activity through audit logs.

Security is a core requirement. All document access decisions must be
enforced by the backend, not trusted to the frontend.

## 2. Assets to Protect

- User credentials and account information.
- Authentication sessions and session secrets.
- Uploaded documents and their contents.
- Document ownership and sharing permissions.
- Audit logs and audit-chain integrity.
- Database credentials and storage service credentials.
- Private configuration and environment variables.

## 3. Trust Boundaries

1. Browser to backend API.
2. Backend API to MongoDB Atlas.
3. Backend API to private file storage.
4. Authenticated user to documents owned by other users.
5. Application services to audit logging infrastructure.

All requests crossing these boundaries must be validated.

## 4. Threats and Mitigations

### T1 - Unauthorized Account Access

**Threat:** An attacker may attempt to access another user's account
using stolen credentials or password-guessing attacks.

**Potential impact:** Exposure or modification of private documents.

**Planned mitigations:**
- Hash passwords using bcrypt.
- Never store plaintext passwords.
- Use secure, HTTP-only session cookies.
- Apply login rate limiting.
- Invalidate sessions during logout.
- Avoid exposing sensitive authentication errors.

**Verification:** Test invalid credentials, session handling, and
unauthorized API requests.

### T2 - Insecure Direct Object Reference (IDOR)

**Threat:** A user may modify a document ID in an API request to access
another user's document.

**Potential impact:** Unauthorized viewing, downloading, or modification.

**Planned mitigations:**
- Authenticate every protected request.
- Verify document ownership or explicit sharing permission on the server.
- Never rely on frontend visibility controls.
- Check authorization for every document operation.
- Return appropriate denial responses.

**Verification:** Attempt to access another user's document using
modified document IDs.

### T3 - Unauthorized Document Sharing

**Threat:** A non-owner may attempt to grant access to a document or
modify another user's sharing permissions.

**Potential impact:** Unauthorized disclosure of confidential documents.

**Planned mitigations:**
- Only the document owner or an explicitly authorized administrator
  may manage sharing.
- Validate recipient accounts.
- Accept only supported permission values: `view` and `download`.
- Validate ownership on every sharing and revocation request.

**Verification:** Test sharing and revocation attempts by unauthorized users.

### T4 - View Permission Escalation

**Threat:** A user with view-only permission may attempt to download
the original document through a direct API request or storage URL.

**Potential impact:** Unauthorized possession of the original document.

**Planned mitigations:**
- Enforce view and download permissions separately.
- Keep storage private.
- Serve document previews through protected backend endpoints.
- Recheck permissions before serving every preview page.
- Never expose unrestricted storage URLs.

**Verification:** Confirm that a view-only user cannot retrieve the
original document through direct API or storage requests.

### T5 - Continued Access After Revocation

**Threat:** A user may reuse an old document link or identifier after
the owner revokes their permission.

**Potential impact:** Continued unauthorized access to documents.

**Planned mitigations:**
- Store current permissions in the database.
- Check current authorization on every document request.
- Do not rely solely on previously issued links or cached permissions.
- Revoke access immediately for subsequent requests.

**Verification:** Share a document, access it, revoke permission,
and attempt to access it again using the same document identifier.

**Limitation:** Revocation cannot recover document contents already
downloaded, copied, photographed, or otherwise obtained by a recipient.

### T6 - Malicious File Upload

**Threat:** An attacker may upload executable, malformed, oversized,
or otherwise dangerous files.

**Potential impact:** Storage abuse, malicious content delivery,
or attacks against users and the application.

**Planned mitigations:**
- Enforce file size limits.
- Validate file extensions and actual file types.
- Generate server-side storage names.
- Reject unsupported file formats.
- Keep uploaded files outside public web directories.
- Avoid trusting filenames and MIME types supplied by clients.

**Verification:** Test unsupported file types, oversized uploads,
and misleading file extensions.

### T7 - Audit Log Tampering

**Threat:** An attacker or compromised application component may
attempt to modify or delete historical audit records.

**Potential impact:** Loss of accountability and unreliable activity history.

**Planned mitigations:**
- Record security-relevant events on the backend.
- Include actor, action, document, and timestamp.
- Use a cryptographic hash chain with a server-held secret.
- Prevent ordinary application users from modifying audit records.
- Verify chain integrity when retrieving or auditing records.

**Verification:** Modify an audit record and confirm that integrity
verification detects the change.

**Limitation:** A hash chain alone cannot guarantee integrity if an
attacker compromises both the database and the server-held signing
secret. Stronger protection requires independently protected backups
or external audit storage.

### T8 - Session Theft and Cross-Site Request Forgery

**Threat:** An attacker may attempt to steal session credentials or
trick an authenticated user into performing an unwanted action.

**Potential impact:** Unauthorized account actions and document sharing changes.

**Planned mitigations:**
- Use HTTP-only session cookies.
- Enable Secure cookies in production.
- Configure appropriate SameSite cookie settings.
- Validate request origins where appropriate.
- Implement CSRF protection for state-changing requests.
- Use HTTPS in deployment.

**Verification:** Test cookie attributes and unauthorized
cross-origin state-changing requests.

### T9 - Exposure of Secrets and Configuration

**Threat:** Database passwords, session secrets, or storage credentials
may accidentally be committed to Git or exposed through logs.

**Potential impact:** Unauthorized access to application infrastructure.

**Planned mitigations:**
- Store secrets in environment variables.
- Exclude `.env` files from Git.
- Maintain an `.env.example` containing placeholders only.
- Never return secrets in API responses.
- Configure production secrets through deployment environment settings.
- Rotate credentials if exposed.

**Verification:** Inspect tracked files and deployment configuration
for accidental secret exposure.

### T10 - Cross-Site Scripting (XSS)

**Threat:** Malicious content or filenames may be used to execute
untrusted scripts in another user's browser.

**Potential impact:** Session abuse, data exposure, or unauthorized actions.

**Planned mitigations:**
- Render user-controlled content safely.
- Avoid unsafe HTML rendering.
- Apply appropriate security headers.
- Validate and sanitize displayed metadata.
- Use a restrictive Content Security Policy where practical.

**Verification:** Test malicious filenames and untrusted metadata.

## 5. Security Principles

TrustVault follows these principles:

- Deny access by default.
- Enforce authorization on the server.
- Apply least-privilege permissions.
- Keep uploaded documents private.
- Revalidate access for every protected request.
- Record security-relevant activity.
- Keep secrets outside source control.
- Use HTTPS and secure session settings in production.

## 6. Security Testing Plan

The following tests will be performed during development:

1. Unauthenticated users cannot access protected endpoints (`GET /api/auth/me` and `/api/documents*` including sharing and previews tested through Phase 3).
2. Users cannot access documents owned by others without permission (tested across owner-only and shared-recipient authorization paths in Phase 2–3).
3. View-only users cannot download original documents (tested in Phase 3; `GET /api/documents/:id/download` returns `403` for `view`-only recipients while PDFs serve server-rendered PNG page images per request).
4. Only owners or authorized administrators can manage sharing (tested in Phase 3; recipients and third parties receive `404` on share list/create/update/revoke endpoints).
5. Revoked users cannot access documents through old identifiers (tested in Phase 3; revoked recipients immediately receive `404` on metadata, preview, page-image, and download endpoints).
6. Audit events are recorded for relevant operations (tested in Phase 4 across auth, upload, preview, page view, download, delete, share grant/update/revoke, and access denials).
7. Audit-chain tampering is detectable (tested in Phase 4 for altered payloads, invalid HMACs, missing/gapped events, altered `prevHash`, duplicate sequence numbers, and mismatched chain heads).
8. Invalid and oversized file uploads are rejected (tested in Phase 2 for empty, oversized, unsupported MIME/extension, spoofed signature, malformed PDF/PNG/JPEG, and binary/invalid-UTF-8 text files).
9. Session cookies use appropriate security attributes (`HttpOnly`, `SameSite`, `Secure` in production, session regeneration on login/registration, session invalidation on logout, and pre-auth + authenticated CSRF token validation, expiration, and rotation tested in Phase 1 / 1.1; live `MongoStore` persistence, `86400`s TTL index, and logout removal verified locally against Atlas).
10. Application secrets are not committed to Git (verified for `server/.env` and `.env.example` placeholders).

## 7. Implementation Status

This document describes the intended threat model and security controls.
A planned mitigation must not be considered implemented until its
corresponding code and tests have been completed.

### Implemented & Verified Controls (through Phase 5)
- **T1 (Unauthorized Account Access):**
  - *Automated tests (passing offline via `node --test` + Supertest with isolated test stores):* Password hashing using `bcryptjs` (cost `12` in runtime, `72`-byte input limit, `passwordHash` marked `select: false` and stripped in `toJSON`/`toObject`), normalized unique lowercase emails, generic `401` login failure messages with dummy-hash timing equalization, `req.session.regenerate()` during registration and login, `req.session.destroy()` and `tv.sid` cookie clearing during logout, and `express-rate-limit` on `/api/auth/login`, `/api/auth/register`, and `/api/auth/csrf-token`.
  - *Limitation:* Rate limiting currently uses `express-rate-limit`'s single-instance in-memory store (resets on restart/redeploy and is **not** distributed across multiple backend instances; a shared store such as Redis is required before horizontal scaling).
- **T2 (Insecure Direct Object Reference):**
  - *Automated tests (fake storage & in-memory Mongoose-validated repositories):* All `/api/documents*` endpoints require an authenticated session (`requireAuth`) and validate `ObjectId` format (`400` on invalid IDs). Authorization (`resolveDocumentAccess`) checks live ownership or active `Share` records on every request and returns a uniform `404 Document not found` to unauthorized users so nonexistent IDs and private documents owned by others are indistinguishable.
- **T3 (Unauthorized Document Sharing):**
  - *Automated tests:* Only the verified document owner can list, create, update, or revoke shares (`GET/POST /api/documents/:id/shares`, `PATCH/DELETE /api/documents/:id/shares/:shareId`); recipients and unrelated users receive `404 Document not found`. Server-side validation enforces registered recipient lookup by normalized email, blocks self-sharing (`400`), restricts permissions strictly to `['view', 'download']`, ignores client-supplied owner/recipient IDs, and prevents duplicate shares (`409`).
- **T4 (View Permission Escalation):**
  - *Automated tests:* `view` and `download` permissions are enforced separately on the server. `GET /api/documents/:id/download` rejects `view`-only recipients with `403`, never returns public or signed Supabase URLs, and never serves raw PDFs to `view`-only users. Instead, `GET /api/documents/:id/preview` and `GET /api/documents/:id/preview/pages/:pageNumber` recheck live database permissions on every request, returning server-rasterized PNG page images (`pdfjs-dist` + `@napi-rs/canvas`) for PDFs, safe UTF-8 JSON text for `.txt` documents, and `no-store`/`nosniff` image streams for PNG/JPEG.
  - *Limitation:* View-only previews display content in the recipient's browser and cannot prevent screenshots, screen recording, copying displayed text, or saving rendered preview images.
- **T5 (Continued Access After Revocation):**
  - *Automated tests:* Every metadata, preview, preview-page, and download request re-queries live `Share` records in the repository. Revoking a share (`DELETE /api/documents/:id/shares/:shareId`) or changing permissions (`PATCH`) takes effect immediately on the next request—including subsequent preview page requests using previously known document IDs.
  - *Limitation:* Revocation stops future server access but cannot recall files or displayed information already downloaded, copied, or captured prior to revocation.
- **T6 (Malicious File Upload & Private Storage):**
  - *Automated tests (fake Supabase client & in-memory repositories):* `POST /api/documents` enforces `requireAuth` and `requireCsrf` before `multer` memory buffering (single field `file`, `10 MB` limit), validates extensions and client MIME headers, verifies server-side binary signatures/structure (PDF header + `%%EOF`, PNG signature + `IHDR`, JPEG SOI/EOI, and strict non-binary UTF-8 for TXT), rejects empty/malformed/spoofed files, sanitizes display filenames, computes `sha256` before upload and verifies `sha256` on download, stores files in private Supabase Storage under server-generated `ownerId/uuid.ext` paths with `upsert: false`, verifies the bucket is private before storage operations, cleans up storage objects if metadata creation fails, never exposes `storagePath` or storage URLs, and serves downloads exclusively through backend proxying with `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, and `Content-Security-Policy: default-src 'none'; sandbox`.
  - *Limitation:* Live Supabase bucket verification and end-to-end storage round-trips against the remote `trustvault-documents` bucket require running the server locally with live network access and were not executed inside the offline test environment.
- **T7 (Audit Log Tampering):**
  - *Automated tests (isolated Mongoose-validated audit repository & Supertest):* Security-relevant events (`auth.*`, `document.*`, `share.*`, and `access.denied` / `document.access_denied` / `share.access_denied`) are appended server-side using canonical deterministic serialization, `GENESIS_HASH` (`'0'.repeat(64)`), SHA-256 `entryHash` linking `prevHash`, and HMAC-SHA-256 signed with dedicated `AUDIT_HMAC_SECRET` (validated separate from `SESSION_SECRET`, never stored in MongoDB or exposed in API responses). Sensitive keys (passwords, cookies, CSRF tokens, storage paths, secrets) are scrubbed from metadata.
  - *Concurrency & atomicity:* Runtime appends serialize locally and execute inside MongoDB multi-document ACID transactions (`AuditEvent` insert + optimistic `AuditChainHead` advance with unique `seq` index and retry on `TransientTransactionError`/`WriteConflict`/`11000`).
  - *Fail-closed audit failure policy:* Security-sensitive mutations (upload, share create/update/revoke, delete) roll back or fail before finalizing, and previews/views/downloads refuse to return content if audit persistence fails; unauthorized requests remain denied (`401`/`403`/`404`) even if denial audit persistence fails.
  - *Audit history & integrity verification:* `GET /api/audit/documents/:id` (paginated, chronological) and `GET /api/audit/documents/:id/verify` are strictly owner-only (`404` for recipients/strangers) with no public/application edit or delete endpoints and Mongoose pre-hooks blocking application-level mutations. `verifyChain()` checks `seq` continuity, duplicate `seq`, `prevHash` links, recomputed SHA-256, `crypto.timingSafeEqual` HMACs, and `AuditChainHead` consistency.
  - *Limitations:* A cryptographic hash chain is **not** absolutely immutable—a privileged database administrator can still modify or delete raw MongoDB records (detectable via `verifyChain()` as long as `AUDIT_HMAC_SECRET` remains uncompromised; if both database and `AUDIT_HMAC_SECRET` are compromised, independent external log shipping/backups are required). Additionally, live MongoDB Atlas multi-document transaction execution has not yet been tested from this offline environment.
- **T8 (Session Theft & CSRF):**
  - *Automated tests & live Atlas verification:* `express-session` configured with `connect-mongo` v6 `MongoStore` (`MemoryStore` explicitly disabled) targeting database `trustvault`, collection `sessions`, `ttl: 86400` seconds, and native MongoDB TTL index (`expires=1`, `expireAfterSeconds=0`). Cookies configured with `httpOnly: true`, `sameSite: 'lax'` default (`sameSite: 'none'` restricted to `production`), and `secure: true` + `trust proxy: 1` behind TLS reverse proxies. Strict CORS allowlist (`credentials: true`, `X-CSRF-Token` allowed header) and session-bound synchronizer CSRF protection (`GET /api/auth/csrf-token`, `csrfTokenExpiresAt` 24h expiration, post-auth rotation, post-logout invalidation, and `crypto.timingSafeEqual` validation) enforced on `POST /api/auth/register`, `POST /api/auth/login`, `POST /api/auth/logout`, `POST /api/documents`, `DELETE /api/documents/:id`, `POST /api/documents/:id/shares`, `PATCH /api/documents/:id/shares/:shareId`, and `DELETE /api/documents/:id/shares/:shareId`.
  - *Live MongoDB Atlas verification (`npm run verify:sessions`):* Confirmed `MongoStore` active (`MemoryStore` disabled), database `trustvault`, collection `sessions`, native TTL index (`expires=1`, `expireAfterSeconds=0`), `86400`s configured TTL, session persistence on registration, and session deletion + `401` invalidation on logout.
- **T9 (Secrets & Configuration):**
  - *Automated tests:* `.env` excluded in `.gitignore`, `.env.example` placeholders maintained, and `validateEnv` enforces strong `SESSION_SECRET` (minimum `32` chars, entropy and placeholder checks), valid `MONGODB_URI`, and (when `requireSupabase: true`) valid `SUPABASE_URL`, `SUPABASE_SECRET_KEY`, and `SUPABASE_BUCKET` without printing secret values. Supabase client disables session persistence and token auto-refresh.

- **T10 (Cross-Site Scripting & Client-Side Security):**
  - *Frontend static checks & build verification (`eslint .` and `vite build` cleanly passing with 0 errors/warnings; no live browser E2E run executed yet in this environment):* All user-controlled fields (account names, emails, sanitized filenames, plain-text document previews rendered inside `<pre>`, sharing records, and audit metadata) are rendered as ordinary React JSX text with zero `dangerouslySetInnerHTML`. Sensitive state (`csrfToken`) is stored strictly in React state (verified zero `localStorage`, `sessionStorage`, `document.cookie`, or Supabase client usage in `client/src/`). Protected preview page images and authorized downloads are fetched via `credentials: 'include'` (`apiBlobRequest`) and managed with `URL.createObjectURL` + `URL.revokeObjectURL` cleanup on page transitions, modal close, and unmount.
  - *Backend security headers (automated Supertest verification):* API responses apply `helmet()` security headers; file previews and downloads additionally set `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, and restrictive `Content-Security-Policy` (`default-src 'none'` on preview pages; `default-src 'none'; sandbox` with `Content-Disposition: attachment` on downloads).
  - *Limitations:* Client-side UI hiding (such as hiding the Download button when `canDownload === false`) is a UX convenience only and never a security boundary—authorization is always enforced by the server. Live browser integration tests against running backend/frontend servers remain pending local execution.

### Verification Summary & Pending Live Integration
- **Automated offline suites (`node --test`, 65 passing across 12 suites):** Verified Phases 0–4 using isolated in-memory repositories, `TestSessionStore`, mocked `MongoClient` checks, and `FakeSupabaseClient`.
- **Frontend build & lint (`eslint .`, `vite build`):** Verified Phase 5.1–5.5 React client builds and lints cleanly with 0 errors/warnings.
- **Live integration verified:** MongoDB Atlas `MongoStore` persistence, `trustvault.sessions`, native TTL index (`expires=1`, `expireAfterSeconds=0`), `86400`s TTL, and logout removal (`npm run verify:sessions`).
- **Pending live integration:** End-to-end live Supabase Storage (`trustvault-documents`) round-trips, live MongoDB Atlas multi-document audit transactions, and live browser testing of the React client against the running Express server.

