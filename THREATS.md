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

1. Unauthenticated users cannot access protected endpoints.
2. Users cannot access documents owned by others without permission.
3. View-only users cannot download original documents.
4. Only owners or authorized administrators can manage sharing.
5. Revoked users cannot access documents through old identifiers.
6. Audit events are recorded for relevant operations.
7. Audit-chain tampering is detectable.
8. Invalid and oversized file uploads are rejected.
9. Session cookies use appropriate security attributes.
10. Application secrets are not committed to Git.

## 7. Implementation Status

This document describes the intended threat model and security controls.
A planned mitigation must not be considered implemented until its
corresponding code and tests have been completed.

Security controls and verification results will be updated as
TrustVault development progresses.

