import { readdirSync, readFileSync, statSync } from "node:fs";
import { extname, join, relative } from "node:path";

export type Severity = "P0" | "P1";

export interface Finding {
  ruleId: string;
  severity: Severity;
  file: string;
  line: number;
  message: string;
}

export interface ScanReport {
  rootDir: string;
  filesScanned: number;
  p0Count: number;
  p1Count: number;
  findings: Finding[];
}

const SKIP_DIRS = new Set([".git", "node_modules", "dist", "build", ".next", ".venv", "__pycache__", "coverage", "test", "tests", "__tests__"]);
const CODE_EXTS = new Set([".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py", ".rb", ".go", ".sql", ".env"]);

interface Rule {
  id: string;
  severity: Severity;
  regex: RegExp;
  message: string;
}

const LINE_RULES: Rule[] = [
  {
    id: "HARDCODED_PROVIDER_KEY",
    severity: "P0",
    regex: /\b(?:sk-[A-Za-z0-9_-]{20,}|sk_live_[A-Za-z0-9]{16,}|AIza[0-9A-Za-z_-]{35}|ghp_[A-Za-z0-9]{30,}|xox[baprs]-[0-9A-Za-z-]{15,}|whsec_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b/,
    message: "Potential hardcoded API key or cloud credential detected in source file.",
  },
  {
    id: "UNSAFE_DYNAMIC_EVAL",
    severity: "P0",
    regex: /\b(?:eval\s*\(|new\s+Function\s*\()/,
    message: "Dynamic code execution (eval / new Function) detected.",
  },
  {
    id: "UNSAFE_HTML_INJECTION",
    severity: "P1",
    regex: /dangerouslySetInnerHTML|\.innerHTML\s*=/,
    message: "Direct HTML injection sink detected; verify strict sanitization or use textContent.",
  },
  {
    id: "SQL_TEMPLATE_INTERPOLATION",
    severity: "P0",
    regex: /(?:SELECT|INSERT|UPDATE|DELETE)\s+[\s\S]{0,80}\$\{[^}]+\}/i,
    message: "SQL query uses string template interpolation instead of parameterized bindings.",
  },
  {
    id: "WILDCARD_CORS_WITH_CREDENTIALS",
    severity: "P1",
    regex: /Access-Control-Allow-Origin["']?\s*[:=]\s*["']\*["']/,
    message: "Wildcard CORS header detected; verify route does not expose authenticated tenant data.",
  },
];

function collectFiles(rootDir: string, dir: string, out: string[]): void {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (SKIP_DIRS.has(entry.name)) continue;
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      collectFiles(rootDir, full, out);
    } else if (entry.isFile()) {
      const ext = extname(entry.name).toLowerCase();
      if (CODE_EXTS.has(ext) || entry.name.startsWith(".env")) {
        out.push(full);
      }
    }
  }
}

export function scanRepository(rootDir: string): ScanReport {
  const files: string[] = [];
  collectFiles(rootDir, rootDir, files);
  const findings: Finding[] = [];

  for (const file of files) {
    const rel = relative(rootDir, file).replace(/\\/g, "/");
    if (/^\.env(?:\.local|\.production|\.prod)?$/.test(rel.split("/").pop() ?? "")) {
      findings.push({
        ruleId: "COMMITTED_ENV_FILE",
        severity: "P0",
        file: rel,
        line: 1,
        message: "Dotenv file present in repository tree; verify it is gitignored and contains no live secrets.",
      });
    }

    if (statSync(file).size > 512 * 1024) continue;
    const content = readFileSync(file, "utf-8");
    const lines = content.split(/\r?\n/);

    for (let i = 0; i < lines.length; i++) {
      const lineText = lines[i];
      if (/^\s*regex:\s*\//.test(lineText)) continue;
      for (const rule of LINE_RULES) {
        if (rule.regex.test(lineText)) {
          findings.push({
            ruleId: rule.id,
            severity: rule.severity,
            file: rel,
            line: i + 1,
            message: rule.message,
          });
        }
      }
    }

    const nonTestCode = !/\.test\.|\.spec\./i.test(rel);
    if (nonTestCode && /stripe.*webhook|webhook.*stripe/i.test(content) && !/constructEvent|stripe-signature/i.test(content)) {
      findings.push({
        ruleId: "UNVERIFIED_STRIPE_WEBHOOK",
        severity: "P0",
        file: rel,
        line: 1,
        message: "Stripe webhook reference found without signature verification (constructEvent / stripe-signature).",
      });
    }
  }

  return {
    rootDir,
    filesScanned: files.length,
    p0Count: findings.filter((f) => f.severity === "P0").length,
    p1Count: findings.filter((f) => f.severity === "P1").length,
    findings,
  };
}

export function formatMarkdownReport(report: ScanReport): string {
  const lines = [
    `# AI-App Production Rescue Scan — ${report.p0Count === 0 ? "PASS" : "P0 BLOCKERS FOUND"}`,
    "",
    `- **Files scanned**: ${report.filesScanned}`,
    `- **P0 Critical**: ${report.p0Count}`,
    `- **P1 Warnings**: ${report.p1Count}`,
    "",
  ];
  if (report.findings.length === 0) {
    lines.push("No static P0/P1 findings detected.");
  } else {
    lines.push("| Severity | Rule | Location | Message |", "|---|---|---|---|");
    for (const f of report.findings) {
      lines.push(`| ${f.severity} | \`${f.ruleId}\` | \`${f.file}:${f.line}\` | ${f.message} |`);
    }
  }
  return lines.join("\n") + "\n";
}
