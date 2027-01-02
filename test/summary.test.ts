import test from "node:test";
import assert from "node:assert/strict";

import { formatDuration, renderSummary, SummaryOptions } from "../src/summary";
import { countBySeverity, EngineResult, Finding } from "../src/schema";
import { evaluateGate } from "../src/gate";
import { parseSemgrepJson } from "../src/engines/semgrep";
import { parseOpengrepJson } from "../src/engines/opengrep";
import { TOOLS } from "../src/tool-versions";

test("renderSummary shows engine states and escapes dynamic table content", () => {
  const findings: Finding[] = [
    {
      engine: "semgrep",
      ruleId: "rule|id",
      severity: "high",
      message: "first line\nsecond | line",
      file: "src/a|b.ts",
      line: 4,
    },
  ];
  const engines: EngineResult[] = [
    { engine: "semgrep", findings, status: "failed", note: "parse\nfailed | hard" },
    { engine: "detekt", findings: [], status: "skipped", note: "no Kotlin" },
  ];
  const counts = countBySeverity(findings);
  const gate = evaluateGate(findings, { maxCritical: 0, maxHigh: 0, maxMedium: 50 });

  const summary = renderSummary(findings, counts, gate, true, engines);
  assert.match(summary, /semgrep.*failed/);
  assert.match(summary, /detekt.*skipped/);
  assert.match(summary, /rule\\\|id/);
  assert.match(summary, /src\/a\\\|b\.ts/);
  assert.doesNotMatch(summary, /parse\nfailed/);
  assert.match(summary, /first line second \\\| line/);
});

function renderFor(finding: Finding): string {
  const engines: EngineResult[] = [{ engine: finding.engine, findings: [finding], status: "success" }];
  const counts = countBySeverity([finding]);
  const gate = evaluateGate([finding], { maxCritical: 0, maxHigh: 0, maxMedium: 50 });
  return renderSummary([finding], counts, gate, true, engines);
}

test("renderSummary shows full Semgrep and OpenGrep rule IDs from scanner output", () => {
  const checkId = "rules.python.lang.security.eval-injection";
  const stdout = JSON.stringify({
    results: [{
      check_id: checkId,
      path: "app.py",
      start: { line: 10 },
      extra: { severity: "ERROR", message: "Use of eval detected" },
    }],
  });

  for (const parse of [parseSemgrepJson, parseOpengrepJson]) {
    const [finding] = parse(stdout);
    const summary = renderFor(finding);
    assert.ok(summary.includes("| `" + checkId + "` |"));
    assert.doesNotMatch(summary, /\| `eval-injection` \|/);
  }
});

test("renderSummary links hadolint DL rules to the hadolint wiki", () => {
  const summary = renderFor({
    engine: "hadolint",
    ruleId: "DL3008",
    severity: "medium",
    message: "Pin versions in apt get install",
    file: "Dockerfile",
    line: 5,
  });
  assert.match(summary, /\[`DL3008`]\(<https:\/\/github\.com\/hadolint\/hadolint\/wiki\/DL3008>\)/);
});

test("renderSummary leaves hadolint's fallback ruleId ('hadolint') unlinked", () => {
  // src/engines/hadolint.ts falls back to the literal engine name when SARIF omits ruleId.
  const summary = renderFor({
    engine: "hadolint",
    ruleId: "hadolint",
    severity: "low",
    message: "Unrecognized Dockerfile issue",
    file: "Dockerfile",
    line: 1,
  });
  assert.match(summary, /`hadolint`/);
  assert.doesNotMatch(summary, /\[`hadolint`]/);
});

test("renderSummary links hadolint SC (ShellCheck) rules to the shellcheck wiki", () => {
  const summary = renderFor({
    engine: "hadolint",
    ruleId: "SC2086",
    severity: "low",
    message: "Double quote to prevent globbing",
    file: "Dockerfile",
    line: 7,
  });
  assert.match(summary, /\[`SC2086`]\(<https:\/\/www\.shellcheck\.net\/wiki\/SC2086>\)/);
});

test("renderSummary links eslint core rules to eslint.org docs", () => {
  const summary = renderFor({
    engine: "eslint",
    ruleId: "no-eval",
    severity: "high",
    message: "eval is dangerous",
    file: "src/a.js",
    line: 1,
  });
  assert.match(summary, /\[`no-eval`]\(<https:\/\/eslint\.org\/docs\/latest\/rules\/no-eval>\)/);
});

test("renderSummary links gosec rules to securego.io docs", () => {
  const summary = renderFor({
    engine: "gosec",
    ruleId: "G101",
    severity: "high",
    message: "Potential hardcoded credentials",
    file: "main.go",
    line: 12,
  });
  assert.match(summary, /\[`G101`]\(<https:\/\/securego\.io\/docs\/rules\/g101\.html>\)/);
});

test("renderSummary leaves gosec's fallback ruleId ('gosec') unlinked", () => {
  // src/engines/gosec.ts falls back to the literal engine name when SARIF omits ruleId.
  const summary = renderFor({
    engine: "gosec",
    ruleId: "gosec",
    severity: "low",
    message: "Unrecognized gosec issue",
    file: "main.go",
    line: 1,
  });
  assert.match(summary, /`gosec`/);
  assert.doesNotMatch(summary, /\[`gosec`]/);
});

test("renderSummary links zizmor rules to the zizmor docs", () => {
  const summary = renderFor({
    engine: "zizmor",
    ruleId: "zizmor/dangerous-triggers",
    severity: "high",
    message: "pull_request_target is almost always used insecurely",
    file: ".github/workflows/ci.yml",
    line: 2,
  });
  assert.match(
    summary,
    /\[`zizmor\/dangerous-triggers`]\(<https:\/\/docs\.zizmor\.sh\/audits\/#dangerous-triggers>\)/,
  );
});

test("renderSummary leaves zizmor's fallback ruleId ('zizmor') unlinked", () => {
  // src/engines/zizmor.ts falls back to the literal engine name when SARIF omits ruleId.
  const summary = renderFor({
    engine: "zizmor",
    ruleId: "zizmor",
    severity: "low",
    message: "Unrecognized zizmor issue",
    file: ".github/workflows/ci.yml",
    line: 1,
  });
  assert.match(summary, /`zizmor`/);
  assert.doesNotMatch(summary, /\[`zizmor`]/);
});

test("renderSummary shows gitleaks and trufflehog findings together in one Secrets section", () => {
  const findings: Finding[] = [
    {
      engine: "gitleaks",
      ruleId: "aws-access-token",
      severity: "critical",
      message: "AWS access token detected",
      file: "config.py",
      line: 3,
    },
    {
      engine: "trufflehog",
      ruleId: "AWS",
      severity: "critical",
      message: "Found verified result for detector AWS.",
      file: "config.py",
      line: 3,
    },
  ];
  const engines: EngineResult[] = [
    { engine: "gitleaks", findings: [findings[0]], status: "success" },
    { engine: "trufflehog", findings: [findings[1]], status: "success" },
  ];
  const counts = countBySeverity(findings);
  const gate = evaluateGate(findings, { maxCritical: 0, maxHigh: 0, maxMedium: 50 });
  const summary = renderSummary(findings, counts, gate, true, engines);

  assert.match(summary, /### 🔑 Secrets Detected/);
  assert.doesNotMatch(summary, /Secrets Detected \(gitleaks\)/);
  assert.match(summary, /gitleaks.*aws-access-token/);
  assert.match(summary, /trufflehog.*`AWS`/);
});

test("renderSummary falls back to a CWE link when no engine-specific link applies", () => {
  const summary = renderFor({
    engine: "bandit",
    ruleId: "B608",
    severity: "high",
    message: "Possible SQL injection",
    file: "app.py",
    line: 3,
    cwe: "CWE-89",
  });
  assert.match(summary, /\[`B608`]\(<https:\/\/cwe\.mitre\.org\/data\/definitions\/89\.html>\)/);
});

test("renderSummary leaves the rule as plain text with no link source", () => {
  const summary = renderFor({
    engine: "detekt",
    ruleId: "SomeCustomRule",
    severity: "low",
    message: "Custom detekt finding",
    file: "src/A.kt",
    line: 9,
  });
  assert.match(summary, /`SomeCustomRule`/);
  assert.doesNotMatch(summary, /\[`SomeCustomRule`]/);
});

test("renderSummary rejects a non-http(s) finding.url and falls back to CWE", () => {
  const summary = renderFor({
    engine: "trivy",
    ruleId: "CVE-9999-0001",
    severity: "high",
    message: "some vuln",
    file: "go.sum",
    line: 0,
    url: "javascript:alert(1)",
    cwe: "CWE-79",
  });
  assert.doesNotMatch(summary, /javascript:alert/);
  assert.match(summary, /\[`CVE-9999-0001`]\(<https:\/\/cwe\.mitre\.org\/data\/definitions\/79\.html>\)/);
});

test("renderSummary rejects a malformed finding.url with no fallback available", () => {
  const summary = renderFor({
    engine: "trivy",
    ruleId: "CVE-9999-0002",
    severity: "medium",
    message: "some other vuln",
    file: "go.sum",
    line: 0,
    url: "not a valid url",
  });
  assert.doesNotMatch(summary, /not a valid url/);
  assert.match(summary, /`CVE-9999-0002`/);
  assert.doesNotMatch(summary, /\[`CVE-9999-0002`]/);
});

test("renderSummary shows the finding message in the Details column", () => {
  const summary = renderFor({
    engine: "trivy",
    ruleId: "CVE-2021-1234",
    severity: "high",
    message: "lodash@4.17.20: Prototype pollution (fixed in 4.17.21)",
    file: "package-lock.json",
    line: 0,
    url: "https://avd.aquasec.com/nvd/cve-2021-1234",
  });
  assert.match(summary, /lodash@4\.17\.20: Prototype pollution \(fixed in 4\.17\.21\)/);
  assert.match(summary, /\[`CVE-2021-1234`]\(<https:\/\/avd\.aquasec\.com\/nvd\/cve-2021-1234>\)/);
});

test("renderSummary neutralizes markdown link/image syntax embedded in a finding message", () => {
  // A custom Semgrep rule's interpolated message could echo attacker-controlled
  // source text; this must not render as a live markdown link or image.
  const summary = renderFor({
    engine: "semgrep",
    ruleId: "custom-rule",
    severity: "high",
    message: "matched: ![pixel](https://evil.example/x.png?leak=1)",
    file: "src/a.ts",
    line: 1,
  });
  assert.ok(summary.includes(String.raw`matched: !\[pixel](https://evil.example/x.png?leak=1)`));
});

test("renderSummary shows scan context, per-engine versions, durations and severity counts", () => {
  const findings: Finding[] = [
    { engine: "bandit", ruleId: "B307", severity: "high", message: "eval", file: "a.py", line: 3 },
    { engine: "bandit", ruleId: "B101", severity: "low", message: "assert", file: "a.py", line: 9 },
  ];
  const engines: EngineResult[] = [
    { engine: "bandit", findings, status: "success", durationMs: 83_400 },
    { engine: "detekt", findings: [], status: "skipped", note: "no Kotlin files", durationMs: 12 },
  ];
  const gate = evaluateGate(findings, { maxCritical: 0, maxHigh: 0, maxMedium: 50 });
  const summary = renderSummary(findings, countBySeverity(findings), gate, true, engines, {
    target: "test-fixtures",
    engines: ["bandit", "detekt"],
    maxConcurrency: 2,
    startedAt: "2026-10-24T10:00:00.000Z",
    durationMs: 90_000,
    github: { sha: "0123456789abcdef0123456789abcdef01234567", ref: "refs/heads/main" },
  });

  assert.match(summary, /\*\*Target:\*\* `test-fixtures`/);
  assert.match(summary, /\*\*Commit:\*\* `0123456` on `refs\/heads\/main`/);
  assert.match(summary, /\*\*Duration:\*\* 1m 30s/);
  assert.ok(
    summary.includes(`| **bandit** | ✅ success | \`${TOOLS.bandit.version}\` | 1m 23s | · | 1 | · | 1 | · |  |`),
  );
  assert.ok(summary.includes("| **detekt** | ℹ️ skipped | – | 0.0s | · | · | · | · | · | no Kotlin files |"));
});

test("renderSummary gate table compares found counts with thresholds", () => {
  const findings: Finding[] = [
    { engine: "bandit", ruleId: "B307", severity: "high", message: "eval", file: "a.py", line: 3 },
  ];
  const gate = evaluateGate(findings, { maxCritical: 0, maxHigh: 0, maxMedium: 50 });
  const engines: EngineResult[] = [{ engine: "bandit", findings, status: "success" }];

  const enforced = renderSummary(findings, countBySeverity(findings), gate, true, engines);
  assert.match(enforced, /❌ \*\*Failed\*\* — 1 high \(max 0\)/);
  assert.ok(enforced.includes("| 🔴 high | 1 | 0 | ❌ exceeded |"));
  assert.ok(enforced.includes("| 🟠 medium | 0 | 50 | ✅ ok |"));

  const advisory = renderSummary(findings, countBySeverity(findings), gate, false, engines);
  assert.match(advisory, /not enforced \(`gate: false`\) — would have failed: 1 high \(max 0\)/);
});

test("formatDuration carries rounded seconds into the minutes", () => {
  assert.equal(formatDuration(8_349), "8.3s");
  assert.equal(formatDuration(59_940), "59.9s");
  assert.equal(formatDuration(59_960), "1m 0s");
  assert.equal(formatDuration(83_400), "1m 23s");
  assert.equal(formatDuration(119_600), "2m 0s");
  assert.equal(formatDuration(3_599_700), "60m 0s");
});

function richSummary(findings: Finding[], sourceBaseUrl?: string, options?: SummaryOptions): string {
  const engineNames = [...new Set(findings.map((f) => f.engine))];
  const engines: EngineResult[] = engineNames.map((engine) => ({
    engine,
    findings: findings.filter((f) => f.engine === engine),
    status: "success",
  }));
  const gate = evaluateGate(findings, { maxCritical: 0, maxHigh: 0, maxMedium: 50 });
  return renderSummary(findings, countBySeverity(findings), gate, true, engines, undefined, sourceBaseUrl, options);
}

const RICH: Finding[] = [
  { engine: "semgrep", ruleId: "eval", severity: "high", message: "eval", file: "a.py", line: 1 },
  { engine: "semgrep", ruleId: "eval", severity: "high", message: "eval", file: "a.py", line: 9 },
  { engine: "gosec", ruleId: "G101", severity: "medium", message: "creds", file: "b.go", line: 2 },
  { engine: "hadolint", ruleId: "DL3008", severity: "low", message: "pin", file: "Dockerfile", line: 4 },
];

test("renderSummary draws severity and engine pie charts when enabled", () => {
  const summary = richSummary(RICH, undefined, { charts: true });
  assert.match(summary, /```mermaid\npie showData title Findings by severity\n {4}"high" : 2\n {4}"medium" : 1\n {4}"low" : 1\n```/);
  assert.match(summary, /pie showData title Findings by engine\n {4}"semgrep" : 2\n {4}"gosec" : 1\n {4}"hadolint" : 1\n/);
  assert.doesNotMatch(summary, /"critical"/);
});

test("renderSummary leaves charts out by default", () => {
  assert.doesNotMatch(richSummary(RICH), /mermaid/);
});

test("renderSummary compact mode keeps every finding but drops the extra sections", () => {
  const secret: Finding = { engine: "gitleaks", ruleId: "aws-key", severity: "critical", message: "key", file: "c.env", line: 3 };
  const summary = richSummary([secret, ...RICH], undefined, { verbose: false });
  assert.doesNotMatch(summary, /Hotspots|Top rules|Secrets Detected|### Engines|<details open>|\| Max \|/);
  assert.match(summary, /<summary><b>Engines<\/b> \(4 success\)<\/summary>/);
  for (const location of ["c.env:3", "a.py:1", "a.py:9", "b.go:2", "Dockerfile:4"]) {
    assert.ok(summary.includes(`\`${location}\``), location);
  }
  assert.match(summary, /### Quality Gate\n> ❌ \*\*Failed\*\*/);
});

test("renderSummary compact mode expands the engine table when a completed engine left a note", () => {
  const gate = evaluateGate([], { maxCritical: 0, maxHigh: 0, maxMedium: 50 });
  const compact = (engine: EngineResult): string =>
    renderSummary([], countBySeverity([]), gate, true, [engine], undefined, undefined, { verbose: false });
  assert.match(compact({ engine: "oxlint", findings: [], status: "success", note: "1 file not parsed" }), /<details open>/);
  assert.doesNotMatch(compact({ engine: "gosec", findings: [], status: "skipped", note: "no .go files found" }), /<details open>/);
});

test("renderSummary compact mode never cuts off secrets and explains live credentials", () => {
  const others: Finding[] = Array.from({ length: 205 }, (_, i) => ({ ...RICH[0], line: i + 1 }));
  const secrets: Finding[] = Array.from({ length: 3 }, (_, i) => ({
    engine: "trufflehog", ruleId: "AWS", severity: "high", message: "key", file: "s.env", line: i + 1,
  }));
  const summary = richSummary([...others, ...secrets], undefined, { verbose: false });
  assert.equal(summary.match(/`s\.env:\d+`/g)?.length, 3);
  assert.ok(summary.indexOf("`s.env:1`") < summary.indexOf("`a.py:1`"));
  assert.match(summary, /… and 8 more high findings/);
  assert.match(summary, /\*\*verified live\*\*/);

  const many: Finding[] = Array.from({ length: 205 }, (_, i) => ({ ...secrets[0], line: i + 1 }));
  const allSecrets = richSummary(many, undefined, { verbose: false });
  assert.equal(allSecrets.match(/`s\.env:\d+`/g)?.length, 205);
  assert.doesNotMatch(allSecrets, /more high findings/);
  assert.doesNotMatch(richSummary(RICH, undefined, { verbose: false }), /verified live/);
});

test("renderSummary compact mode names the image of container image findings", () => {
  const finding: Finding = {
    engine: "trivy", ruleId: "CVE-1", severity: "high", message: "vuln", file: "usr/lib/x", line: 0, source: "image:myapp:latest",
  };
  const summary = richSummary([finding], undefined, { verbose: false });
  assert.doesNotMatch(summary, /Container Image Scan/);
  assert.match(summary, /\| 🐳 `myapp:latest` · `usr\/lib\/x` \| trivy \|/);
});

test("renderSummary compact mode expands the engine table when an engine failed", () => {
  const engines: EngineResult[] = [
    { engine: "semgrep", findings: [], status: "success" },
    { engine: "trivy", findings: [], status: "failed", note: "download failed" },
  ];
  const gate = evaluateGate([], { maxCritical: 0, maxHigh: 0, maxMedium: 50 });
  const summary = renderSummary([], countBySeverity([]), gate, true, engines, undefined, undefined, { verbose: false });
  assert.match(summary, /<details open>\n<summary><b>Engines<\/b> \(1 success, 1 failed\)<\/summary>[\s\S]*download failed/);
});

test("renderSummary sanitizes mermaid labels", () => {
  const summary = richSummary([{ ...RICH[0], engine: 'evil"\n```' }], undefined, { charts: true });
  assert.match(summary, / {4}"evil_____" : 1/);
});

test("renderSummary omits charts, hotspots and top rules without findings", () => {
  const summary = richSummary([], undefined, { charts: true });
  assert.doesNotMatch(summary, /mermaid|Hotspots|Top rules|### Findings/);
});

test("renderSummary ranks hotspot files with their worst severity and engines", () => {
  const summary = richSummary(RICH);
  assert.match(summary, /### 🔥 Hotspots\n\n\| File \| Findings \| Worst \| Engines \|\n\|---\|---:\|---\|---\|\n\| `a\.py` \| 2 \| 🔴 high \| semgrep \|/);
});

test("renderSummary lists the most frequent rules with doc links", () => {
  const summary = richSummary(RICH);
  assert.match(summary, /### 📋 Top rules[\s\S]*\| `eval` \| semgrep \| 2 \|/);
  assert.match(summary, /\| \[`DL3008`]\(<https:\/\/github\.com\/hadolint\/hadolint\/wiki\/DL3008>\) \| hadolint \| 1 \|/);
});

test("renderSummary groups findings into collapsible severity sections", () => {
  const summary = richSummary(RICH);
  assert.match(summary, /<details open>\n<summary>🔴 <b>high<\/b> \(2\)<\/summary>/);
  assert.match(summary, /<details>\n<summary>🟠 <b>medium<\/b> \(1\)<\/summary>/);
  assert.match(summary, /<details>\n<summary>🟡 <b>low<\/b> \(1\)<\/summary>/);
});

test("renderSummary links finding locations to source lines when a base URL is given", () => {
  const base = "https://github.com/owner/repo/blob/0123456789abcdef0123456789abcdef01234567";
  assert.match(richSummary(RICH, base), new RegExp(String.raw`\[\`a\.py:9\`\]\(<${base.replaceAll(".", String.raw`\.`)}/a\.py#L9>\)`));
  assert.match(richSummary(RICH), /\| `a\.py:9` \|/);
});

test("renderSummary caps rows per severity and points to the full reports", () => {
  const many: Finding[] = Array.from({ length: 205 }, (_, i) => ({ ...RICH[3], line: i + 1 }));
  const summary = richSummary(many);
  assert.equal((summary.match(/\| `Dockerfile:\d+` \|/g) ?? []).length, 200);
  assert.match(summary, /_… and 5 more low findings \(see the SARIF\/JSON report\)\._/);
});
