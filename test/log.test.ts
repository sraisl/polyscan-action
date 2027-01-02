import { test } from "node:test";
import assert from "node:assert/strict";
import { isVerbose } from "../src/log";

test("isVerbose is only turned off by an explicit false", () => {
  const previous = process.env.INPUT_VERBOSE;
  try {
    for (const [value, expected] of [["", true], ["true", true], ["flase", true], ["false", false], ["False", false]] as const) {
      process.env.INPUT_VERBOSE = value;
      assert.equal(isVerbose(), expected, value);
    }
  } finally {
    if (previous === undefined) delete process.env.INPUT_VERBOSE;
    else process.env.INPUT_VERBOSE = previous;
  }
});
