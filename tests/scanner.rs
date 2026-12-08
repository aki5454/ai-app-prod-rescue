use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use ai_app_prod_rescue::{format_json_report, format_markdown_report, scan_repository};

fn make_temp_dir(prefix: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("{prefix}-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn passes_cleanly_on_safe_parameterized_code() {
    let dir = make_temp_dir("rescue-safe");
    fs::write(
        dir.join("app.ts"),
        "export const query = db.prepare('SELECT id FROM users WHERE id = ?').bind(userId);\n",
    )
    .unwrap();
    fs::write(
        dir.join("stripe_safe.ts"),
        "export function onStripeWebhook(req: any) {\n  const sig = req.headers['stripe-signature'];\n  return stripe.webhooks.constructEvent(req.rawBody, sig, secret);\n}\n",
    )
    .unwrap();

    let report = scan_repository(&dir).unwrap();
    fs::remove_dir_all(&dir).unwrap();

    assert_eq!(report.p0_count, 0);
    assert_eq!(report.p1_count, 0);
    assert!(format_markdown_report(&report).contains("PASS"));
}

#[test]
fn flags_p0_hardcoded_secret_sql_interpolation_and_unverified_stripe_webhook() {
    let dir = make_temp_dir("rescue-unsafe");
    let fake_key = format!("{}_{}", "sk_live", "1234567890abcdef1234");
    let source = format!(
        "const key = \"{fake_key}\";\n\
         const q = `SELECT * FROM invoices WHERE org = ${{orgId}}`;\n\
         // handle stripe webhook payload directly\n\
         export function onStripeWebhook(req: any) {{ return req.body; }}\n\
         const html = el.innerHTML = userInput;\n\
         headers['Access-Control-Allow-Origin'] = '*';\n"
    );
    fs::write(dir.join("webhook.ts"), source).unwrap();
    fs::write(dir.join(".env"), "DATABASE_URL=postgres://localhost/app\n").unwrap();

    let report = scan_repository(&dir).unwrap();
    fs::remove_dir_all(&dir).unwrap();

    let rules: HashSet<&str> = report.findings.iter().map(|f| f.rule_id).collect();
    assert!(rules.contains("COMMITTED_ENV_FILE"));
    assert!(rules.contains("HARDCODED_PROVIDER_KEY"));
    assert!(rules.contains("SQL_TEMPLATE_INTERPOLATION"));
    assert!(rules.contains("UNVERIFIED_STRIPE_WEBHOOK"));
    assert!(rules.contains("UNSAFE_HTML_INJECTION"));
    assert!(rules.contains("WILDCARD_CORS_WITH_CREDENTIALS"));
    assert!(report.p0_count >= 4);
    assert!(report.p1_count >= 2);

    let json = format_json_report(&report);
    assert!(json.contains("\"HARDCODED_PROVIDER_KEY\""));
}

#[test]
fn handles_multibyte_utf8_long_sql_non_utf8_and_cors_get_without_false_positives() {
    let dir = make_temp_dir("rescue-edge-cases");

    // Multibyte UTF-8 line where byte 86 is mid-character.
    let jp_sql = format!("SELECT {}", "あ".repeat(27));
    assert!(!jp_sql.is_char_boundary(86));
    fs::write(dir.join("jp_safe.ts"), format!("{jp_sql}\n")).unwrap();

    // Closing `}` past 80 bytes while `${` starts within 80 UTF-16 units must still be flagged.
    let long_sql = "const q = `SELECT invoice_id, customer_id, created_at FROM invoices WHERE customer_id = ${customerId}`;\n";
    fs::write(dir.join("long_sql.ts"), long_sql).unwrap();

    // Unrelated stripe checkout + separate service webhook on different lines must NOT false-positive.
    fs::write(
        dir.join("routes.ts"),
        "app.post('/billing', handleStripeCheckout);\napp.post('/github', handleGithubWebhook);\n",
    )
    .unwrap();

    // Reading CORS header with default fallback must NOT trigger wildcard CORS P1.
    fs::write(
        dir.join("read_cors.py"),
        "origin = headers.get(\"Access-Control-Allow-Origin\", \"*\")\n",
    )
    .unwrap();

    // Setter calls with wildcard CORS (Node/Python stdlib) MUST trigger P1.
    fs::write(
        dir.join("set_cors.ts"),
        "res.setHeader('Access-Control-Allow-Origin', '*');\n",
    )
    .unwrap();
    fs::write(
        dir.join("send_cors.py"),
        "self.send_header(\"Access-Control-Allow-Origin\", \"*\")\n",
    )
    .unwrap();

    // Non-UTF-8 (e.g. Shift-JIS/CP932) comment alongside an ASCII P0 secret must still be scanned.
    let mut cp932 = b"# \x93\xfa\x96\x7b\x8c\xea\nAPI_KEY = \"".to_vec();
    cp932.extend_from_slice(b"sk_live_");
    cp932.extend_from_slice(b"abcdef1234567890abcd\"\n");
    fs::write(dir.join("legacy_cp932.py"), cp932).unwrap();

    let report = scan_repository(&dir).unwrap();
    fs::remove_dir_all(&dir).unwrap();

    let by_file_rule: HashSet<(&str, &str)> = report
        .findings
        .iter()
        .map(|f| (f.file.as_str(), f.rule_id))
        .collect();

    assert!(by_file_rule.contains(&("long_sql.ts", "SQL_TEMPLATE_INTERPOLATION")));
    assert!(by_file_rule.contains(&("legacy_cp932.py", "HARDCODED_PROVIDER_KEY")));
    assert!(by_file_rule.contains(&("set_cors.ts", "WILDCARD_CORS_WITH_CREDENTIALS")));
    assert!(by_file_rule.contains(&("send_cors.py", "WILDCARD_CORS_WITH_CREDENTIALS")));
    assert!(!by_file_rule.contains(&("routes.ts", "UNVERIFIED_STRIPE_WEBHOOK")));
    assert!(!by_file_rule.contains(&("read_cors.py", "WILDCARD_CORS_WITH_CREDENTIALS")));
    assert!(!by_file_rule.contains(&("jp_safe.ts", "SQL_TEMPLATE_INTERPOLATION")));
}
