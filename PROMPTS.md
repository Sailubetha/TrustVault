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

---

## Future entries

For every significant AI-assisted task, record:
- The actual prompt or a faithful summary.
- The development outcome.
- Any AI-generated mistakes and how they were corrected.
- The related Git commit or commit URL.

Do not invent prompts, mistakes, corrections, or commit references.
