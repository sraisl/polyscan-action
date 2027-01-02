// PolyScan GitHub Action — entry point.
import * as core from "@actions/core";
import * as path from "node:path";
import { DefaultArtifactClient } from "@actions/artifact";

import { Finding, EngineResult, countBySeverity } from "./schema";
import { runSemgrep } from "./engines/semgrep";
import { runOpengrep } from "./engines/opengrep";
import { runBandit } from "./engines/bandit";
import { runEslint } from "./engines/eslint";
import { runOxlint } from "./engines/oxlint";
import { runSpotbugs } from "./engines/spotbugs";
import { runTrivy } from "./engines/trivy";
import { runDetekt } from "./engines/detekt";
import { runGitleaks } from "./engines/gitleaks";
import { runBetterleaks } from "./engines/betterleaks";
import { runGosec } from "./engines/gosec";
import { runHadolint } from "./engines/hadolint";
import { runZizmor } from "./engines/zizmor";
import { runTrufflehog } from "./engines/trufflehog";
import { evaluateGate } from "./gate";
import { toSarif } from "./sarif";
import { toSbom } from "./sbom";
import { renderSummary } from "./summary";
import { detail, isVerbose } from "./log";
import { sourceBaseUrl } from "./links";
import { runReviewdog } from "./reviewdog";
import { ScanContext, githubContext, toJsonReport } from "./report";
import {
  resolveEngines,
  selectEnginesForRun,
  unknownEngines,
  SkippedEngine,
  SUPPORTED_ENGINES,
} from "./engines";
import { isUntrustedRun, RunTrust } from "./untrusted";
import { normalizeFindingPath, resolveOutputDir, resolveTarget, workspaceRoot, writeReportFile } from "./target";
import { assertSupportedPlatform } from "./tools";
import { mapConcurrentWithBarriers, parseMaxConcurrency } from "./scheduler";
import { parseExcludedRules } from "./rule-exclusions";
import { DEFAULT_ARTIFACT_NAME, uploadWithUniqueName } from "./artifact";

const DEFAULT_MAX_CONCURRENCY = 2;

function boolInput(name: string, def: boolean): boolean {
  const raw = core.getInput(name);
  if (raw === "") return def;
  return raw.toLowerCase() === "true";
}

function intInput(name: string, def: number): number {
  const raw = core.getInput(name);
  if (raw === "") return def;
  const n = Number.parseInt(raw, 10);
  return Number.isNaN(n) ? def : n;
}

interface ActionConfig {
  target: string;
  engines: string[];
  // Engines safe mode withheld because the run is untrusted.
  skippedEngines: SkippedEngine[];
  allowRiskyEngines: boolean;
  trust: RunTrust;
  gateEnforced: boolean;
  failOnEngineError: boolean;
  wantSarif: boolean;
  wantSbom: boolean;
  wantJsonReport: boolean;
  uploadArtifacts: boolean;
  artifactName: string;
  uploadSarif: boolean;
  reviewdog: boolean;
  githubToken: string;
  maxConcurrency: number;
  outputDir: string;
  charts: boolean;
  verbose: boolean;
  trivyImage?: string;
  opengrepConfig: string;
  semgrepExcludeRules: string[];
  opengrepExcludeRules: string[];
  spotbugsReuseBuild: boolean;
  gate: {
    maxCritical: number;
    maxHigh: number;
    maxMedium: number;
  };
}

function readConfig(): ActionConfig {
  const requested = resolveEngines(core.getInput("engines"));
  const unknown = unknownEngines(requested);
  if (unknown.length > 0) {
    throw new Error(
      `Unknown engine(s): ${unknown.join(", ")}. Valid engines: ${SUPPORTED_ENGINES.join(", ")}`,
    );
  }

  const trust = isUntrustedRun();
  const allowRiskyEngines = boolInput("allow-risky-engines", false);
  const selection = selectEnginesForRun(requested, {
    untrusted: trust.untrusted,
    allowRisky: allowRiskyEngines,
  });

  return {
    target: resolveTarget(core.getInput("target") || "."),
    engines: selection.engines,
    skippedEngines: selection.skipped,
    allowRiskyEngines,
    trust,
    gateEnforced: boolInput("gate", true),
    failOnEngineError: boolInput("fail-on-engine-error", true),
    wantSarif: boolInput("sarif", true),
    wantSbom: boolInput("sbom", false),
    wantJsonReport: boolInput("json-report", true),
    uploadArtifacts: boolInput("upload-artifacts", true),
    artifactName: core.getInput("artifact-name") || DEFAULT_ARTIFACT_NAME,
    uploadSarif: boolInput("upload-sarif", false),
    reviewdog: boolInput("reviewdog", false),
    githubToken: core.getInput("github-token"),
    maxConcurrency: parseMaxConcurrency(
      core.getInput("max-concurrency"),
      DEFAULT_MAX_CONCURRENCY,
      SUPPORTED_ENGINES.length,
    ),
    outputDir: resolveOutputDir(core.getInput("output-dir") || "."),
    charts: boolInput("charts", false),
    verbose: isVerbose(),
    trivyImage: core.getInput("trivy-image") || undefined,
    opengrepConfig: core.getInput("opengrep-config") || "auto",
    semgrepExcludeRules: parseExcludedRules(core.getInput("semgrep-exclude-rules")),
    opengrepExcludeRules: parseExcludedRules(core.getInput("opengrep-exclude-rules")),
    spotbugsReuseBuild: boolInput("spotbugs-reuse-build", false),
    gate: {
      maxCritical: intInput("max-critical", 0),
      maxHigh: intInput("max-high", 0),
      maxMedium: intInput("max-medium", 50),
    },
  };
}

async function runEngine(
  name: string,
  target: string,
  spotbugsReuseBuild: boolean,
  trivyImage: string | undefined,
  opengrepConfig: string,
  semgrepExcludeRules: string[],
  opengrepExcludeRules: string[],
): Promise<EngineResult> {
  try {
    switch (name) {
      case "semgrep":
        return await runSemgrep(target, semgrepExcludeRules);
      case "opengrep":
        return await runOpengrep(target, opengrepConfig, opengrepExcludeRules);
      case "bandit":
        return await runBandit(target);
      case "eslint":
        return await runEslint(target);
      case "oxlint":
        return await runOxlint(target);
      case "spotbugs":
        return await runSpotbugs(target, spotbugsReuseBuild);
      case "trivy":
        return await runTrivy(target, trivyImage);
      case "detekt":
        return await runDetekt(target);
      case "gitleaks":
        return await runGitleaks(target);
      case "betterleaks":
        return await runBetterleaks(target);
      case "gosec":
        return await runGosec(target);
      case "hadolint":
        return await runHadolint(target);
      case "zizmor":
        return await runZizmor(target);
      case "trufflehog":
        return await runTrufflehog(target);
      default:
        return { engine: name, findings: [], status: "failed", note: "unknown engine" };
    }
  } catch (err) {
    return {
      engine: name,
      findings: [],
      status: "failed",
      note: `engine crashed: ${String(err).slice(0, 200)}`,
    };
  }
}

function normalizeEngineFindings(result: EngineResult, target: string): void {
  try {
    result.findings = result.findings.map((finding) =>
      finding.source?.startsWith("image:")
        ? finding
        : { ...finding, file: normalizeFindingPath(finding.file, target) },
    );
  } catch (err) {
    result.findings = [];
    result.status = "failed";
    result.note = `invalid finding path: ${String(err).slice(0, 200)}`;
  }
}

async function runEngines(config: ActionConfig): Promise<EngineResult[]> {
  detail(
    `Engine concurrency: ${config.maxConcurrency} (spotbugs runs as a serial barrier)`,
  );
  return mapConcurrentWithBarriers(
    config.engines,
    config.maxConcurrency,
    (engine) => engine === "spotbugs",
    async (engine) => {
      detail(`[${engine}] started`);
      const startedAt = Date.now();
      const result = await runEngine(
        engine,
        config.target,
        config.spotbugsReuseBuild,
        config.trivyImage,
        config.opengrepConfig,
        config.semgrepExcludeRules,
        config.opengrepExcludeRules,
      );
      normalizeEngineFindings(result, config.target);
      result.durationMs = Date.now() - startedAt;
      const elapsedSeconds = (result.durationMs / 1000).toFixed(1);
      core.info(
        `[${engine}] completed in ${elapsedSeconds}s: ${result.findings.length} findings ` +
          `(status=${result.status})`,
      );
      if (result.note) {
        // Failure reasons and coverage gaps of completed scans always stay visible;
        // only why an engine was not applicable is a mere detail.
        const log = result.status === "skipped" ? detail : core.info;
        log(`[${engine}] note: ${result.note}`);
      }
      return result;
    },
  );
}

// Reports safe mode's decision and turns each withheld engine into a "skipped"
// result, so the job summary and the engine outputs account for it instead of
// silently dropping it from the run.
function reportSafeMode(config: ActionConfig): EngineResult[] {
  // Logged on every run, trusted or not: without it a misclassified run looks
  // like a run where safe mode simply had nothing to do.
  core.info(
    `Run trust: ${config.trust.untrusted ? "untrusted" : "trusted"} — ${config.trust.reason}`,
  );
  if (config.trust.advisory) core.warning(config.trust.advisory);

  if (config.skippedEngines.length === 0) {
    if (config.trust.untrusted && config.allowRiskyEngines) {
      core.warning(
        `Untrusted run (${config.trust.reason}), but 'allow-risky-engines: true' is set — ` +
          "engines that execute repository code are not being withheld.",
      );
    } else if (config.trust.untrusted) {
      core.info(`Untrusted run (${config.trust.reason}) — no risky engines were requested.`);
    }
    return [];
  }

  core.warning(
    `Safe mode: skipping ${config.skippedEngines.map((s) => s.engine).join(", ")} because this ` +
      `is an untrusted run (${config.trust.reason}). Set 'allow-risky-engines: true' to run them anyway.`,
  );
  return config.skippedEngines.map((skipped) => {
    core.info(`[${skipped.engine}] skipped by safe mode: ${skipped.reason}`);
    return {
      engine: skipped.engine,
      findings: [],
      status: "skipped" as const,
      note: `skipped by safe mode: ${skipped.reason}`,
    };
  });
}

function sortedFindings(engineResults: EngineResult[]): Finding[] {
  const findings = engineResults.flatMap((result) => result.findings);
  const rank: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  findings.sort((a, b) => rank[a.severity] - rank[b.severity] || a.engine.localeCompare(b.engine));
  return findings;
}

function writeReports(
  config: ActionConfig,
  findings: Finding[],
  engineResults: EngineResult[],
  summary: string,
  jsonReport: string,
): { files: string[]; sarifPath: string } {
  const artifactFiles: string[] = [];
  let sarifPath = "";
  if (config.wantSarif) {
    sarifPath = path.join(config.outputDir, "polyscan.sarif");
    writeReportFile(sarifPath, toSarif(findings, engineResults));
    detail(`Wrote SARIF: ${sarifPath}`);
    artifactFiles.push(sarifPath);
    core.setOutput("sarif-file", sarifPath);
  }

  if (config.wantSbom) {
    const sbomPath = path.join(config.outputDir, "polyscan.sbom.json");
    writeReportFile(sbomPath, toSbom(config.target));
    detail(`Wrote SBOM: ${sbomPath}`);
    artifactFiles.push(sbomPath);
    core.setOutput("sbom-file", sbomPath);
  }

  if (config.wantJsonReport) {
    const jsonPath = path.join(config.outputDir, "polyscan-report.json");
    writeReportFile(jsonPath, jsonReport);
    detail(`Wrote JSON report: ${jsonPath}`);
    artifactFiles.push(jsonPath);
    core.setOutput("json-file", jsonPath);
  }

  const summaryPath = path.join(config.outputDir, "polyscan-summary.md");
  writeReportFile(summaryPath, summary);
  artifactFiles.push(summaryPath);
  return { files: artifactFiles, sarifPath };
}

async function publishSummary(summary: string): Promise<void> {
  try {
    await core.summary.addRaw(summary).write();
  } catch (err) {
    core.warning(`could not write job summary: ${String(err).slice(0, 150)}`);
  }
}

async function uploadReports(files: string[], outputDir: string, artifactName: string): Promise<void> {
  try {
    const client = new DefaultArtifactClient();
    const name = await uploadWithUniqueName(artifactName, async (candidate) => {
      await client.uploadArtifact(candidate, files, outputDir, { retentionDays: 30 });
    });
    if (name !== artifactName) {
      core.info(
        `Requested artifact name "${artifactName}" was adjusted (invalid characters or name already ` +
          `used in this workflow run); uploaded as "${name}".`,
      );
    }
    detail(`Uploaded ${files.length} report file(s) as artifact "${name}".`);
  } catch (err) {
    core.warning(`artifact upload failed: ${String(err).slice(0, 200)}`);
  }
}

function setOutputs(
  config: ActionConfig,
  findings: Finding[],
  engineResults: EngineResult[],
  gatePassed: boolean,
): EngineResult[] {
  const counts = countBySeverity(findings);
  core.setOutput("untrusted-run", String(config.trust.untrusted));
  core.setOutput(
    "skipped-risky-engines",
    config.skippedEngines.map((skipped) => skipped.engine).join(","),
  );
  core.setOutput("total", String(counts.total));
  core.setOutput("critical", String(counts.critical));
  core.setOutput("high", String(counts.high));
  core.setOutput("medium", String(counts.medium));
  core.setOutput("low", String(counts.low));
  core.setOutput("info", String(counts.info));
  core.setOutput("gate-passed", String(gatePassed));
  const failedEngines = engineResults.filter((result) => result.status === "failed");
  core.setOutput("engines-passed", String(failedEngines.length === 0));
  core.setOutput("failed-engines", failedEngines.map((result) => result.engine).join(","));
  core.info(
    `Totals — critical:${counts.critical} high:${counts.high} medium:${counts.medium} low:${counts.low} total:${counts.total}`,
  );
  return failedEngines;
}

function enforceResults(
  failedEngines: EngineResult[],
  failOnEngineError: boolean,
  gateEnforced: boolean,
  gate: ReturnType<typeof evaluateGate>,
): void {
  const failures: string[] = [];
  if (failOnEngineError && failedEngines.length > 0) {
    failures.push(`engines failed: ${failedEngines.map((result) => result.engine).join(", ")}`);
  } else if (failedEngines.length > 0) {
    core.warning(`Engine failures ignored: ${failedEngines.map((result) => result.engine).join(", ")}`);
  }
  if (gateEnforced && !gate.passed) {
    failures.push(`Quality Gate failed: ${gate.reasons.join(", ")}`);
  } else if (!gateEnforced && !gate.passed) {
    core.warning(`Quality Gate would have failed: ${gate.reasons.join(", ")} (not enforced)`);
  }

  if (failures.length > 0) {
    core.setFailed(failures.join("; "));
  } else {
    core.info("Quality Gate passed.");
  }
}

async function main(): Promise<void> {
  assertSupportedPlatform();
  const config = readConfig();
  core.info(`PolyScan scanning "${config.target}" with engines: ${config.engines.join(", ")}`);
  const skippedResults = reportSafeMode(config);

  const startedAt = new Date();
  const engineResults = [...(await runEngines(config)), ...skippedResults];
  const context: ScanContext = {
    target: path.relative(workspaceRoot(), config.target).split(path.sep).join("/") || ".",
    engines: [...config.engines, ...config.skippedEngines.map((skipped) => skipped.engine)],
    maxConcurrency: config.maxConcurrency,
    startedAt: startedAt.toISOString(),
    durationMs: Date.now() - startedAt.getTime(),
    github: githubContext(),
  };
  const findings = sortedFindings(engineResults);
  const counts = countBySeverity(findings);
  const gate = evaluateGate(findings, config.gate);
  const summary = renderSummary(
    findings,
    counts,
    gate,
    config.gateEnforced,
    engineResults,
    context,
    sourceBaseUrl(),
    { charts: config.charts, verbose: config.verbose },
  );
  const jsonReport = config.wantJsonReport
    ? toJsonReport({ findings, counts, gate, gateEnforced: config.gateEnforced, engineResults, context })
    : "";

  await publishSummary(summary);
  const reports = writeReports(config, findings, engineResults, summary, jsonReport);
  if (config.uploadArtifacts && reports.files.length > 0) {
    await uploadReports(reports.files, config.outputDir, config.artifactName);
  }
  if (config.uploadSarif && reports.sarifPath) {
    core.info(
      "upload-sarif=true: use a follow-up 'github/codeql-action/upload-sarif' step " +
        `with sarif_file: ${reports.sarifPath} (needs security-events: write).`,
    );
  }

  if (config.reviewdog) {
    await runReviewdog(findings, engineResults, config.githubToken);
  }

  const failedEngines = setOutputs(config, findings, engineResults, gate.passed);
  enforceResults(failedEngines, config.failOnEngineError, config.gateEnforced, gate);
}

main().catch((err) => {
  core.setFailed(`PolyScan crashed: ${err instanceof Error ? err.stack : String(err)}`);
});
