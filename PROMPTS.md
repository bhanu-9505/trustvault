# PROMPTS.md

A running log of where the AI was wrong or generic, and what I did about it.

## 2026-12-04: Stack and auth choice
- **What I asked:** Which stack to use and how to build login for TrustVault.
- **What the AI first suggested:** FastAPI/Python and, in general, JWT-style tokens.
- **Problem:** My strongest background is Node/Express (my FITNOVA project). Also, stateless JWTs stay valid until they expire, which conflicts with G2 (revoke must work immediately).
- **What I did:** Chose Node + Express + PostgreSQL with server-side sessions, and decided every document request will re-check permissions in the database.
