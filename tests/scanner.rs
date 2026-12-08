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
fn handles_multibyte_utf8_near_sql_window_without_panicking() {
    let dir = make_temp_dir("rescue-utf8");
    let jp_comment = "SELECT * FROM docs WHERE note = '日本語の長いテスト文字列を使って80バイト境界を確実に跨ぐ検証ケースです'";
    fs::write(dir.join("jp.ts"), format!("{jp_comment}\n")).unwrap();

    let report = scan_repository(&dir).unwrap();
    fs::remove_dir_all(&dir).unwrap();
    assert_eq!(report.p0_count, 0);
}
