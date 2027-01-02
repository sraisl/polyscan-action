// Semgrep engine adapter — installs via pip if missing, runs with auto config.
import * as core from "@actions/core";
import { detail } from "../log";
import { Finding, EngineResult } from "../schema";
import { run, ensurePythonTool } from "../exec";
import { resolveTarget } from "../target";
import { TOOLS } from "../tool-versions";
import { parseSemgrepCompatibleJson } from "./semgrep-json";

const SEMGREP_VERSION = TOOLS.semgrep.version;

async function ensureInstalled() {
  return ensurePythonTool("semgrep", SEMGREP_VERSION, "semgrep", { info: detail, warning: core.warning });
}

export function parseSemgrepJson(stdout: string): Finding[] {
  return parseSemgrepCompatibleJson(stdout, "semgrep", "semgrep-rule", "Semgrep finding");
}

export function semgrepArgs(target: string, excludedRules: readonly string[] = []): string[] {
  return [
    "--config",
    "auto",
    ...excludedRules.flatMap((rule) => ["--exclude-rule", rule]),
    "--json",
    "--quiet",
    "--no-git-ignore",
    target,
  ];
}

export async function runSemgrep(
  target: string,
  excludedRules: readonly string[] = [],
): Promise<EngineResult> {
  const tool = await ensureInstalled();
  if (!tool) {
    return { engine: "semgrep", findings: [], status: "failed", note: "semgrep not installed" };
  }
  try {
    const abs = resolveTarget(target);

    const res = await run(tool.executable, semgrepArgs(abs, excludedRules));
    if (res.exitCode !== 0) {
      return {
        engine: "semgrep",
        findings: [],
        status: "failed",
        note: res.stderr.slice(0, 300) || `semgrep exited ${res.exitCode}`,
      };
    }

    if (!res.stdout.trim()) {
      return {
        engine: "semgrep",
        findings: [],
        status: "failed",
        note: res.stderr.slice(0, 300) || "semgrep produced no output",
      };
    }

    let findings: Finding[];
    try {
      findings = parseSemgrepJson(res.stdout);
    } catch (err) {
      return {
        engine: "semgrep",
        findings: [],
        status: "failed",
        note: `parse error: ${String(err).slice(0, 200)}`,
      };
    }

    return { engine: "semgrep", findings, status: "success" };
  } finally {
    tool.cleanup();
  }
}
