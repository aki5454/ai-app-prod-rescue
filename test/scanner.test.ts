import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { formatMarkdownReport, scanRepository } from "../src/scanner.ts";

test("passes cleanly on safe parameterized code", () => {
  const dir = mkdtempSync(join(tmpdir(), "rescue-safe-"));
  try {
    writeFileSync(join(dir, "app.ts"), "export const query = db.prepare('SELECT id FROM users WHERE id = ?').bind(userId);\n");
    const report = scanRepository(dir);
    assert.equal(report.p0Count, 0);
    assert.equal(report.p1Count, 0);
    assert.match(formatMarkdownReport(report), /PASS/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("flags P0 hardcoded secret, SQL interpolation, and unverified Stripe webhook", () => {
  const dir = mkdtempSync(join(tmpdir(), "rescue-unsafe-"));
  try {
    const fakeKey = "sk_live_" + "1234567890abcdef1234";
    writeFileSync(
      join(dir, "webhook.ts"),
      `const key = "${fakeKey}";\n` +
        "const q = `SELECT * FROM invoices WHERE org = ${orgId}`;\n" +
        "// handle stripe webhook payload directly\nexport function onStripeWebhook(req: any) { return req.body; }\n",
    );
    const report = scanRepository(dir);
    const rules = new Set(report.findings.map((f) => f.ruleId));
    assert.equal(rules.has("HARDCODED_PROVIDER_KEY"), true);
    assert.equal(rules.has("SQL_TEMPLATE_INTERPOLATION"), true);
    assert.equal(rules.has("UNVERIFIED_STRIPE_WEBHOOK"), true);
    assert.equal(report.p0Count >= 3, true);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
