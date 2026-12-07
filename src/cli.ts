import { resolve } from "node:path";
import { formatMarkdownReport, scanRepository } from "./scanner.ts";

const target = resolve(process.argv[2] ?? ".");
const jsonOut = process.argv.includes("--json");
const report = scanRepository(target);

if (jsonOut) {
  console.log(JSON.stringify(report, null, 2));
} else {
  process.stdout.write(formatMarkdownReport(report));
}

process.exit(report.p0Count > 0 ? 1 : 0);
