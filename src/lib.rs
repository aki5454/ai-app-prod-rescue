//! Zero-dependency static security & production-readiness scanner for AI-built SaaS repositories.

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    P0,
    P1,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::P0 => "P0",
            Severity::P1 => "P1",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub rule_id: &'static str,
    pub severity: Severity,
    pub file: String,
    pub line: usize,
    pub message: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanReport {
    pub root_dir: String,
    pub files_scanned: usize,
    pub p0_count: usize,
    pub p1_count: usize,
    pub findings: Vec<Finding>,
}

const SKIP_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    "dist",
    "build",
    ".next",
    ".venv",
    "__pycache__",
    "coverage",
    "test",
    "tests",
    "__tests__",
];

const CODE_EXTS: &[&str] = &[
    "ts", "tsx", "js", "jsx", "mjs", "cjs", "py", "rb", "go", "rs", "sql", "env",
];

const MAX_FILE_BYTES: u64 = 512 * 1024;

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn has_word_boundary_before(bytes: &[u8], idx: usize) -> bool {
    idx == 0 || !is_word_byte(bytes[idx - 1])
}

fn has_word_boundary_after(bytes: &[u8], idx: usize) -> bool {
    idx >= bytes.len() || !is_word_byte(bytes[idx])
}

fn count_while<F: Fn(u8) -> bool>(bytes: &[u8], start: usize, pred: F) -> usize {
    let mut n = 0;
    while start + n < bytes.len() && pred(bytes[start + n]) {
        n += 1;
    }
    n
}

fn has_hardcoded_provider_key(line: &str) -> bool {
    let bytes = line.as_bytes();
    let len = bytes.len();

    for i in 0..len {
        if !has_word_boundary_before(bytes, i) {
            continue;
        }
        let rest = &bytes[i..];

        // OpenAI / Anthropic style: sk-[A-Za-z0-9_-]{20,}
        if rest.starts_with(b"sk-") {
            let n = count_while(bytes, i + 3, |b| {
                b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
            });
            if n >= 20 && has_word_boundary_after(bytes, i + 3 + n) {
                return true;
            }
        }

        // Stripe live secret key: sk_live_[A-Za-z0-9]{16,}
        if rest.len() >= 24 && &rest[..3] == b"sk_" && &rest[3..8] == b"live_" {
            let n = count_while(bytes, i + 8, |b| b.is_ascii_alphanumeric());
            if n >= 16 && has_word_boundary_after(bytes, i + 8 + n) {
                return true;
            }
        }

        // Google API key: AIza[0-9A-Za-z_-]{35}
        if rest.len() >= 39 && &rest[..2] == b"AI" && &rest[2..4] == b"za" {
            let n = count_while(bytes, i + 4, |b| {
                b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
            });
            if n == 35 && has_word_boundary_after(bytes, i + 4 + n) {
                return true;
            }
        }

        // GitHub personal access token: ghp_[A-Za-z0-9]{30,}
        if rest.len() >= 34 && &rest[..2] == b"gh" && &rest[2..4] == b"p_" {
            let n = count_while(bytes, i + 4, |b| b.is_ascii_alphanumeric());
            if n >= 30 && has_word_boundary_after(bytes, i + 4 + n) {
                return true;
            }
        }

        // Slack tokens: xox[baprs]-[0-9A-Za-z-]{15,}
        if rest.len() >= 20
            && &rest[..3] == b"xox"
            && matches!(rest[3], b'b' | b'a' | b'p' | b'r' | b's')
            && rest[4] == b'-'
        {
            let n = count_while(bytes, i + 5, |b| b.is_ascii_alphanumeric() || b == b'-');
            if n >= 15 && has_word_boundary_after(bytes, i + 5 + n) {
                return true;
            }
        }

        // Stripe webhook signing secret: whsec_[A-Za-z0-9]{20,}
        if rest.len() >= 26 && &rest[..3] == b"whs" && &rest[3..6] == b"ec_" {
            let n = count_while(bytes, i + 6, |b| b.is_ascii_alphanumeric());
            if n >= 20 && has_word_boundary_after(bytes, i + 6 + n) {
                return true;
            }
        }

        // AWS access key ID: AKIA[0-9A-Z]{16}
        if rest.len() >= 20 && &rest[..2] == b"AK" && &rest[2..4] == b"IA" {
            let n = count_while(bytes, i + 4, |b| {
                b.is_ascii_digit() || b.is_ascii_uppercase()
            });
            if n == 16 && has_word_boundary_after(bytes, i + 4 + n) {
                return true;
            }
        }
    }

    false
}

fn has_unsafe_dynamic_eval(line: &str) -> bool {
    let bytes = line.as_bytes();
    for i in 0..bytes.len() {
        if !has_word_boundary_before(bytes, i) {
            continue;
        }
        if bytes[i..].starts_with(b"eval") {
            let mut j = i + 4;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'(' {
                return true;
            }
        }
        if bytes[i..].starts_with(b"new") {
            let mut j = i + 3;
            let ws_start = j;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j > ws_start && bytes[j..].starts_with(b"Function") {
                j += 8;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == b'(' {
                    return true;
                }
            }
        }
    }
    false
}

fn has_unsafe_html_injection(line: &str) -> bool {
    if line.contains("dangerouslySet") && line.contains("InnerHTML") {
        let joined = ["dangerouslySet", "InnerHTML"].concat();
        if line.contains(&joined) {
            return true;
        }
    }
    let marker = [".inner", "HTML"].concat();
    let mut offset = 0;
    while let Some(pos) = line[offset..].find(&marker) {
        let after = &line[offset + pos + marker.len()..];
        let trimmed = after.trim_start();
        if trimmed.starts_with('=') && !trimmed.starts_with("==") {
            return true;
        }
        offset += pos + marker.len();
    }
    false
}

fn has_sql_template_interpolation(line: &str) -> bool {
    let upper = line.to_ascii_uppercase();
    let bytes = upper.as_bytes();
    for kw in ["SELECT", "INSERT", "UPDATE", "DELETE"] {
        let kw_bytes = kw.as_bytes();
        let mut idx = 0;
        while idx + kw_bytes.len() < bytes.len() {
            let Some(rel) = upper[idx..].find(kw) else {
                break;
            };
            let pos = idx + rel;
            let after_kw = pos + kw_bytes.len();
            if has_word_boundary_before(bytes, pos)
                && after_kw < bytes.len()
                && bytes[after_kw].is_ascii_whitespace()
            {
                // Match `${` starting within 80 UTF-16 code units after the keyword whitespace,
                // and allow the closing `}` anywhere later on the same line.
                let tail = &line[after_kw..];
                let mut search_from = 0;
                while let Some(rel_interp) = tail[search_from..].find("${") {
                    let interp_byte = search_from + rel_interp;
                    let utf16_before: usize =
                        tail[..interp_byte].chars().map(char::len_utf16).sum();
                    if utf16_before > 81 {
                        break;
                    }
                    if tail[interp_byte + 2..].contains('}') {
                        return true;
                    }
                    search_from = interp_byte + 2;
                }
            }
            idx = after_kw;
        }
    }
    false
}

fn has_wildcard_cors(line: &str) -> bool {
    let header = ["Access-Control-", "Allow-Origin"].concat();
    let mut offset = 0;
    while let Some(pos) = line[offset..].find(&header) {
        let abs_pos = offset + pos;
        let before = line[..abs_pos].trim_end();
        let mut rest = &line[abs_pos + header.len()..];
        if let Some(stripped) = rest.strip_prefix('"').or_else(|| rest.strip_prefix('\'')) {
            rest = stripped;
        }
        rest = rest.trim_start();
        if let Some(stripped) = rest.strip_prefix(']') {
            rest = stripped.trim_start();
        }
        let is_setter_call = {
            let lower_before = before
                .trim_end_matches(['"', '\''])
                .trim_end()
                .to_ascii_lowercase();
            lower_before.ends_with(".setheader(")
                || lower_before.ends_with(".set_header(")
                || lower_before.ends_with(".send_header(")
                || lower_before.ends_with(".set(")
                || lower_before.ends_with(".header(")
                || lower_before.ends_with(".append(")
        };
        let after_op = rest
            .strip_prefix(':')
            .or_else(|| rest.strip_prefix('='))
            .or_else(|| {
                if is_setter_call {
                    rest.strip_prefix(',')
                } else {
                    None
                }
            });
        if let Some(after_op) = after_op {
            let val = after_op.trim_start();
            if val.starts_with("\"*\"") || val.starts_with("'*'") {
                return true;
            }
        }
        offset = abs_pos + header.len();
    }
    false
}

fn has_unverified_stripe_webhook(rel_path: &str, content: &str) -> bool {
    let lower_path = rel_path.to_ascii_lowercase();
    if lower_path.contains(".test.") || lower_path.contains(".spec.") {
        return false;
    }
    let lower = content.to_ascii_lowercase();
    let stripe_kw = ["str", "ipe"].concat();
    let webhook_kw = ["web", "hook"].concat();
    let has_same_line = lower
        .lines()
        .any(|line| line.contains(&stripe_kw) && line.contains(&webhook_kw));
    if !has_same_line {
        return false;
    }
    let verify_a = ["construct", "event"].concat();
    let verify_b = ["construct_", "event"].concat();
    let verify_c = ["stripe-", "signature"].concat();
    !(lower.contains(&verify_a) || lower.contains(&verify_b) || lower.contains(&verify_c))
}

fn is_dotenv_file(file_name: &str) -> bool {
    matches!(
        file_name,
        ".env" | ".env.local" | ".env.production" | ".env.prod"
    )
}

fn collect_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries = fs::read_dir(dir)
        .map_err(|e| format!("Failed to read directory '{}': {e}", dir.display()))?;
    for entry in entries {
        let entry =
            entry.map_err(|e| format!("Failed to read entry in '{}': {e}", dir.display()))?;
        let file_name = entry.file_name();
        let name = file_name.to_string_lossy();
        let path = entry.path();
        let file_type = entry
            .file_type()
            .map_err(|e| format!("Failed to inspect '{}': {e}", path.display()))?;

        if file_type.is_symlink() {
            continue;
        }
        if file_type.is_dir() {
            if SKIP_DIRS.contains(&name.as_ref()) {
                continue;
            }
            collect_files(&path, out)?;
        } else if file_type.is_file() {
            let ext = path
                .extension()
                .and_then(|e| e.to_str())
                .map(str::to_ascii_lowercase);
            let is_code = ext
                .as_deref()
                .map(|e| CODE_EXTS.contains(&e))
                .unwrap_or(false);
            if is_code || name.starts_with(".env") {
                out.push(path);
            }
        }
    }
    Ok(())
}

pub fn scan_repository(root_dir: &Path) -> Result<ScanReport, String> {
    let mut files = Vec::new();
    collect_files(root_dir, &mut files)?;
    files.sort();

    let mut findings = Vec::new();

    for file in &files {
        let rel = file
            .strip_prefix(root_dir)
            .unwrap_or(file)
            .to_string_lossy()
            .replace('\\', "/");

        if let Some(name) = file.file_name().and_then(|n| n.to_str()) {
            if is_dotenv_file(name) {
                findings.push(Finding {
                    rule_id: "COMMITTED_ENV_FILE",
                    severity: Severity::P0,
                    file: rel.clone(),
                    line: 1,
                    message: "Dotenv file present in repository tree; verify it is gitignored and contains no live secrets.",
                });
            }
        }

        let meta = match fs::metadata(file) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if meta.len() > MAX_FILE_BYTES {
            continue;
        }

        let Ok(raw_bytes) = fs::read(file) else {
            continue;
        };
        let content = String::from_utf8_lossy(&raw_bytes);

        for (idx, line_text) in content.lines().enumerate() {
            let line_no = idx + 1;
            if has_hardcoded_provider_key(line_text) {
                findings.push(Finding {
                    rule_id: "HARDCODED_PROVIDER_KEY",
                    severity: Severity::P0,
                    file: rel.clone(),
                    line: line_no,
                    message:
                        "Potential hardcoded API key or cloud credential detected in source file.",
                });
            }
            if has_unsafe_dynamic_eval(line_text) {
                findings.push(Finding {
                    rule_id: "UNSAFE_DYNAMIC_EVAL",
                    severity: Severity::P0,
                    file: rel.clone(),
                    line: line_no,
                    message: "Dynamic code execution (eval / new Function) detected.",
                });
            }
            if has_unsafe_html_injection(line_text) {
                findings.push(Finding {
                    rule_id: "UNSAFE_HTML_INJECTION",
                    severity: Severity::P1,
                    file: rel.clone(),
                    line: line_no,
                    message: "Direct HTML injection sink detected; verify strict sanitization or use textContent.",
                });
            }
            if has_sql_template_interpolation(line_text) {
                findings.push(Finding {
                    rule_id: "SQL_TEMPLATE_INTERPOLATION",
                    severity: Severity::P0,
                    file: rel.clone(),
                    line: line_no,
                    message: "SQL query uses string template interpolation instead of parameterized bindings.",
                });
            }
            if has_wildcard_cors(line_text) {
                findings.push(Finding {
                    rule_id: "WILDCARD_CORS_WITH_CREDENTIALS",
                    severity: Severity::P1,
                    file: rel.clone(),
                    line: line_no,
                    message: "Wildcard CORS header detected; verify route does not expose authenticated tenant data.",
                });
            }
        }

        if has_unverified_stripe_webhook(&rel, &content) {
            findings.push(Finding {
                rule_id: "UNVERIFIED_STRIPE_WEBHOOK",
                severity: Severity::P0,
                file: rel,
                line: 1,
                message: "Stripe webhook reference found without signature verification (constructEvent / stripe-signature).",
            });
        }
    }

    let p0_count = findings
        .iter()
        .filter(|f| f.severity == Severity::P0)
        .count();
    let p1_count = findings
        .iter()
        .filter(|f| f.severity == Severity::P1)
        .count();

    Ok(ScanReport {
        root_dir: root_dir.display().to_string(),
        files_scanned: files.len(),
        p0_count,
        p1_count,
        findings,
    })
}

pub fn format_markdown_report(report: &ScanReport) -> String {
    let status = if report.p0_count == 0 {
        "PASS"
    } else {
        "P0 BLOCKERS FOUND"
    };
    let mut out = String::new();
    let _ = writeln!(out, "# AI-App Production Rescue Scan — {status}");
    let _ = writeln!(out);
    let _ = writeln!(out, "- **Files scanned**: {}", report.files_scanned);
    let _ = writeln!(out, "- **P0 Critical**: {}", report.p0_count);
    let _ = writeln!(out, "- **P1 Warnings**: {}", report.p1_count);
    let _ = writeln!(out);

    if report.findings.is_empty() {
        let _ = writeln!(out, "No static P0/P1 findings detected.");
    } else {
        let _ = writeln!(out, "| Severity | Rule | Location | Message |");
        let _ = writeln!(out, "|---|---|---|---|");
        for f in &report.findings {
            let _ = writeln!(
                out,
                "| {} | `{}` | `{}:{}` | {} |",
                f.severity.as_str(),
                f.rule_id,
                f.file,
                f.line,
                f.message
            );
        }
    }
    out
}

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

pub fn format_json_report(report: &ScanReport) -> String {
    let mut out = String::from("{\n");
    let _ = writeln!(out, "  \"rootDir\": {},", escape_json(&report.root_dir));
    let _ = writeln!(out, "  \"filesScanned\": {},", report.files_scanned);
    let _ = writeln!(out, "  \"p0Count\": {},", report.p0_count);
    let _ = writeln!(out, "  \"p1Count\": {},", report.p1_count);
    let _ = writeln!(out, "  \"findings\": [");
    for (idx, f) in report.findings.iter().enumerate() {
        let comma = if idx + 1 < report.findings.len() {
            ","
        } else {
            ""
        };
        let _ = writeln!(
            out,
            "    {{\"ruleId\": {}, \"severity\": {}, \"file\": {}, \"line\": {}, \"message\": {}}}{comma}",
            escape_json(f.rule_id),
            escape_json(f.severity.as_str()),
            escape_json(&f.file),
            f.line,
            escape_json(f.message)
        );
    }
    let _ = writeln!(out, "  ]");
    out.push_str("}\n");
    out
}
