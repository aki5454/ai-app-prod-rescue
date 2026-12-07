# 72-Hour AI-Built App Production Hardening Checklist

1. **Secrets & Environment Hygiene**: Rotate exposed keys, purge `.env` from git history, move runtime secrets to AWS Secrets Manager / Doppler / platform vaults.
2. **Auth & Tenant Isolation**: Enforce server-side session checks and row-level tenant filtering on every API handler (never trust client-supplied `orgId` or `userId`).
3. **Billing & Webhook Idempotency**: Verify Stripe webhook signatures (`constructEvent`), store processed event IDs idempotently, and add retry/DLQ handling for async jobs.
4. **Database & `pgvector` Performance**: Eliminate N+1 ORM loops, add composite tenant indexes and HNSW/IVFFlat vector indexes with explicit `LIMIT`.
5. **LLM & RAG Guardrails**: Enforce structured output schemas, source-span citations, token caps, and a CI golden-dataset evaluation gate.
6. **Automated Regression Safety Net**: Add backend integration tests on auth/billing plus Playwright E2E smoke tests running in GitHub Actions.
