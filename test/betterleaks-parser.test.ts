import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import * as execution from "../src/exec";
import { getBetterleaksScanState, parseBetterleaksJson, runBetterleaks } from "../src/engines/betterleaks";

const ABS = "/repo";

function findingWith(opts: {
  ruleId: string;
  description: string;
  file: string;
  line: number;
  validationStatus?: string;
}): unknown {
  return {
    RuleID: opts.ruleId,
    Description: opts.description,
    File: opts.file,
    StartLine: opts.line,
    ValidationStatus: opts.validationStatus,
  };
}

test("parseBetterleaksJson: valid validation status maps to critical", () => {
  const report = [
    findingWith({ ruleId: "github-pat", description: "GitHub PAT found", file: `${ABS}/config.env`, line: 3, validationStatus: "valid" }),
  ];
  const [f] = parseBetterleaksJson(report, ABS);
  assert.equal(f.engine, "betterleaks");
  assert.equal(f.ruleId, "github-pat");
  assert.equal(f.severity, "critical");
  assert.equal(f.message, "GitHub PAT found");
  assert.equal(f.file, "config.env");
  assert.equal(f.line, 3);
});

test("parseBetterleaksJson: invalid validation status maps to low", () => {
  const report = [
    findingWith({ ruleId: "aws-access-token", description: "AWS token", file: `${ABS}/.env`, line: 1, validationStatus: "invalid" }),
  ];
  assert.equal(parseBetterleaksJson(report, ABS)[0].severity, "low");
});

test("parseBetterleaksJson: revoked validation status maps to low", () => {
  const report = [
    findingWith({ ruleId: "aws-access-token", description: "AWS token", file: `${ABS}/.env`, line: 1, validationStatus: "revoked" }),
  ];
  assert.equal(parseBetterleaksJson(report, ABS)[0].severity, "low");
});

test("parseBetterleaksJson: no validation performed maps to high", () => {
  const report = [
    findingWith({ ruleId: "generic-api-key", description: "API key", file: `${ABS}/config.yml`, line: 5 }),
  ];
  assert.equal(parseBetterleaksJson(report, ABS)[0].severity, "high");
});

test("parseBetterleaksJson: needs_validation maps to high", () => {
  const report = [
    findingWith({ ruleId: "generic-api-key", description: "API key", file: `${ABS}/config.yml`, line: 5, validationStatus: "needs_validation" }),
  ];
  assert.equal(parseBetterleaksJson(report, ABS)[0].severity, "high");
});

test("parseBetterleaksJson: unknown/error validation status maps to high", () => {
  const unknownReport = [
    findingWith({ ruleId: "rule-a", description: "a", file: `${ABS}/a.env`, line: 1, validationStatus: "unknown" }),
  ];
  const errorReport = [
    findingWith({ ruleId: "rule-b", description: "b", file: `${ABS}/b.env`, line: 2, validationStatus: "error" }),
  ];
  assert.equal(parseBetterleaksJson(unknownReport, ABS)[0].severity, "high");
  assert.equal(parseBetterleaksJson(errorReport, ABS)[0].severity, "high");
});

test("parseBetterleaksJson: abs path stripped from file", () => {
  const report = [
    findingWith({ ruleId: "generic-api-key", description: "x", file: `${ABS}/secrets/vault.env`, line: 2 }),
  ];
  assert.equal(parseBetterleaksJson(report, ABS)[0].file, "secrets/vault.env");
});

test("parseBetterleaksJson: multiple findings all parsed", () => {
  const report = [
    findingWith({ ruleId: "rule-a", description: "a", file: `${ABS}/a.env`, line: 1, validationStatus: "valid" }),
    findingWith({ ruleId: "rule-b", description: "b", file: `${ABS}/b.env`, line: 2, validationStatus: "invalid" }),
    findingWith({ ruleId: "rule-c", description: "c", file: `${ABS}/c.env`, line: 3 }),
  ];
  assert.equal(parseBetterleaksJson(report, ABS).length, 3);
});

test("parseBetterleaksJson: Betterleaks v2 report envelope is parsed", () => {
  const report = {
    schema_version: "1",
    findings: [
      {
        rule_id: "github-pat",
        description: "GitHub PAT found",
        location: { path: `${ABS}/config.env`, start_line: 3 },
        analysis: { status: "valid" },
      },
    ],
    scan: { state: "complete" },
  };
  assert.deepEqual(parseBetterleaksJson(report, ABS), [
    {
      engine: "betterleaks",
      ruleId: "github-pat",
      severity: "critical",
      message: "GitHub PAT found",
      file: "config.env",
      line: 3,
    },
  ]);
});

test("parseBetterleaksJson: Betterleaks v2 missing optional fields use safe defaults", () => {
  const report = { findings: [{ rule_id: "generic-api-key" }] };
  assert.deepEqual(parseBetterleaksJson(report, ABS), [
    {
      engine: "betterleaks",
      ruleId: "generic-api-key",
      severity: "high",
      message: "generic-api-key",
      file: "unknown",
      line: 0,
    },
  ]);
});

test("getBetterleaksScanState: reads the v2 scan state", () => {
  assert.equal(getBetterleaksScanState({ scan: { state: "complete" } }), "complete");
  assert.equal(getBetterleaksScanState({ scan: { state: "incomplete" } }), "incomplete");
});

test("getBetterleaksScanState: legacy and malformed reports have no state", () => {
  assert.equal(getBetterleaksScanState([]), undefined);
  assert.equal(getBetterleaksScanState({ findings: [] }), undefined);
  assert.equal(getBetterleaksScanState(null), undefined);
});

test("runBetterleaks: incomplete reports fail while preserving partial findings", async (t) => {
  const workspace = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "polyscan-betterleaks-test-")));
  const previousWorkspace = process.env.GITHUB_WORKSPACE;
  process.env.GITHUB_WORKSPACE = workspace;
  t.after(() => {
    if (previousWorkspace === undefined) delete process.env.GITHUB_WORKSPACE;
    else process.env.GITHUB_WORKSPACE = previousWorkspace;
    fs.rmSync(workspace, { recursive: true, force: true });
  });

  const executable = "/test/betterleaks";
  t.mock.method(execution, "findPinnedOnPath", async () => executable);
  t.mock.method(execution, "run", async (_command: string, args: string[]) => {
    const reportPath = args[args.indexOf("--output") + 1];
    fs.writeFileSync(
      reportPath,
      JSON.stringify({
        schema_version: "1",
        findings: [
          {
            rule_id: "generic-api-key",
            description: "API key",
            location: { path: path.join(workspace, "config.env"), start_line: 4 },
          },
        ],
        scan: { state: "incomplete" },
      }),
    );
    return { exitCode: 0, stdout: "", stderr: "" };
  });

  const result = await runBetterleaks(".");
  assert.equal(result.status, "failed");
  assert.equal(result.note, "betterleaks scan incomplete");
  assert.deepEqual(result.findings, [
    {
      engine: "betterleaks",
      ruleId: "generic-api-key",
      severity: "high",
      message: "API key",
      file: "config.env",
      line: 4,
    },
  ]);
});

test("parseBetterleaksJson: empty array returns empty array", () => {
  assert.deepEqual(parseBetterleaksJson([], ABS), []);
});

test("parseBetterleaksJson: null report returns empty array", () => {
  assert.deepEqual(parseBetterleaksJson(null, ABS), []);
});

test("parseBetterleaksJson: non-array report returns empty array instead of throwing", () => {
  assert.deepEqual(parseBetterleaksJson({ unexpected: "object" }, ABS), []);
  assert.deepEqual(parseBetterleaksJson("not json", ABS), []);
  assert.deepEqual(parseBetterleaksJson(42, ABS), []);
});
