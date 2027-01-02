// betterleaks engine adapter — secret / credential detection in the current
// working tree (`betterleaks fs`, current filesystem state only; unlike
// gitleaks' default `detect`, this does not walk git history — that's a
// separate `betterleaks git` command PolyScan does not currently run).
// Downloads the betterleaks binary on demand and parses its JSON report.
//
// Unlike gitleaks, betterleaks' SARIF writer emits no per-result "level" at
// all (see report/sarif.go upstream — no Level field on Results), so there's
// no severity to read from SARIF. Its JSON report does carry a
// ValidationStatus per finding when a rule defines a `validate` block (an
// async check against the credential's own provider API, same idea as
// trufflehog's live verification), so JSON is used here and severity is
// derived from that field instead.
import * as core from "@actions/core";
import { detail } from "../log";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import * as tc from "@actions/tool-cache";
import { Finding, EngineResult, Severity } from "../schema";
import { findPinnedOnPath, run } from "../exec";
import { resolveTarget } from "../target";
import { cachedTool, downloadVerified } from "../tools";
import { githubReleaseUrl, TOOLS } from "../tool-versions";

const BETTERLEAKS = TOOLS.betterleaks;

// A "valid" status means the secret was confirmed live against its own
// provider API — a confirmed active breach, so it maps to critical, the same
// treatment trufflehog gives a verified secret. "invalid"/"revoked" secrets
// are pattern matches known not to work, so they're downgraded to low rather
// than dropped outright. Everything else (no validation performed, or an
// indeterminate/errored validation attempt) defaults to high.
function mapSeverity(validationStatus: string): Severity {
  switch ((validationStatus || "").toLowerCase()) {
    case "valid":
      return "critical";
    case "invalid":
    case "revoked":
      return "low";
    default:
      return "high";
  }
}

interface BetterleaksFinding {
  RuleID?: string;
  Description?: string;
  File?: string;
  StartLine?: number;
  ValidationStatus?: string;
  rule_id?: string;
  description?: string;
  location?: { path?: string; start_line?: number };
  analysis?: { status?: string };
}

interface BetterleaksReport {
  findings?: unknown[];
  scan?: { state?: string };
}

export function parseBetterleaksJson(report: unknown, abs: string): Finding[] {
  const findings: Finding[] = [];
  const prefix = abs.endsWith("/") ? abs : abs + "/";
  const rawFindings = Array.isArray(report)
    ? report
    : typeof report === "object" && report !== null && Array.isArray((report as { findings?: unknown }).findings)
      ? (report as { findings: unknown[] }).findings
      : [];
  for (const raw of rawFindings) {
    const f = raw as BetterleaksFinding;
    const ruleId = f.rule_id ?? f.RuleID ?? "betterleaks";
    const file = f.location?.path ?? f.File ?? "unknown";
    const validationStatus = f.analysis?.status ?? f.ValidationStatus ?? "";
    findings.push({
      engine: "betterleaks",
      ruleId,
      severity: mapSeverity(validationStatus),
      message: f.description ?? f.Description ?? ruleId,
      file: file.startsWith(prefix) ? file.slice(prefix.length) : file,
      line: f.location?.start_line ?? f.StartLine ?? 0,
    });
  }
  return findings;
}

export function getBetterleaksScanState(report: unknown): string | undefined {
  if (typeof report !== "object" || report === null || Array.isArray(report)) return undefined;
  return (report as BetterleaksReport).scan?.state;
}

export async function runBetterleaks(target: string): Promise<EngineResult> {
  const abs = resolveTarget(target);
  const workdir = fs.mkdtempSync(path.join(os.tmpdir(), "polyscan-betterleaks-"));
  try {
    const bin = await ensureBetterleaks();
    if (!bin) {
      return { engine: "betterleaks", findings: [], status: "failed", note: "betterleaks unavailable" };
    }

    const reportOut = path.join(workdir, "betterleaks.json");
    const args = [
      "fs",
      abs,
      "--output",
      reportOut,
      "--no-banner",
      "--redact",
    ];
    const ignoreFile = path.join(abs, ".betterleaksignore");
    if (fs.existsSync(ignoreFile) && fs.statSync(ignoreFile).isFile()) {
      args.push("--ignore-file", ignoreFile);
    }
    const res = await run(
      bin,
      args,
      { cwd: abs },
    );

    if (!fs.existsSync(reportOut)) {
      return {
        engine: "betterleaks",
        findings: [],
        status: "failed",
        note: `betterleaks produced no report (exit ${res.exitCode})`,
      };
    }

    try {
      const report = JSON.parse(fs.readFileSync(reportOut, "utf-8"));
      const findings = parseBetterleaksJson(report, abs);
      if (getBetterleaksScanState(report) === "incomplete") {
        return {
          engine: "betterleaks",
          findings,
          status: "failed",
          note: "betterleaks scan incomplete",
        };
      }
      return { engine: "betterleaks", findings, status: "success" };
    } catch (err) {
      return {
        engine: "betterleaks",
        findings: [],
        status: "failed",
        note: `parse error: ${String(err).slice(0, 200)}`,
      };
    }
  } finally {
    fs.rmSync(workdir, { recursive: true, force: true });
  }
}

async function ensureBetterleaks(): Promise<string | null> {
  const pinned = await findPinnedOnPath("betterleaks", BETTERLEAKS.version, ["version"], core);
  if (pinned) return pinned;
  detail(`betterleaks v${BETTERLEAKS.version} not found on PATH — downloading…`);
  try {
    return await cachedTool("betterleaks", BETTERLEAKS.version, "betterleaks", async (directory) => {
      const archive = await downloadVerified(githubReleaseUrl(BETTERLEAKS), BETTERLEAKS.sha256);
      await tc.extractTar(archive, directory);
      fs.chmodSync(path.join(directory, "betterleaks"), 0o700);
    });
  } catch (err) {
    core.warning(`betterleaks download failed: ${String(err).slice(0, 200)}`);
    return null;
  }
}
