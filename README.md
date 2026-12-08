# ai-app-prod-rescue

Zero-dependency Rust static security & production-readiness scanner plus a 72-hour hardening checklist for AI-built SaaS repositories (Cursor, Claude Code, Lovable, Bolt, Replit).

## What It Catches Locally in Milliseconds
- **P0 Hardcoded Credentials**: OpenAI, Anthropic, Stripe live keys, Google API keys, GitHub tokens, Slack tokens, AWS access keys, webhook secrets.
- **P0 Unverified Stripe Webhooks**: Webhook handlers missing `constructEvent` / `construct_event` / `stripe-signature` verification.
- **P0 SQL Injection Sinks**: Template-interpolated SQL statements (`SELECT ... ${...}`).
- **P0 Committed `.env` Files & Dynamic `eval`**.
- **P1 XSS & Wildcard CORS Sinks**.

## Quick Start (Rust 1.75+, Zero External Crates)
```bash
# Run unit & integration tests
cargo test

# Scan any local repository (exits 1 if P0 blockers found)
cargo run -- /path/to/your-repo

# Emit machine-readable JSON output
cargo run -- /path/to/your-repo --json
```

See [`CHECKLIST.md`](CHECKLIST.md) for the complete 6-part hardening protocol.

## Author
Maintained by **Akimitsu Koshikawa** ([torcheees Inc.](https://torcheees.com/en/global), Tokyo).  
Need hands-on 72-hour production hardening PRs directly in your repository? See [torcheees.com/en/global](https://torcheees.com/en/global).
