// Progress logging that the `verbose` input can turn down.
import * as core from "@actions/core";

export function isVerbose(): boolean {
  // Only an explicit "false" turns details off, so a typo never hides output.
  return core.getInput("verbose").trim().toLowerCase() !== "false";
}

// Nice-to-know progress. With `verbose: false` it goes to the debug log, which
// GitHub shows when a run is re-run with debug logging enabled.
export function detail(message: string): void {
  if (isVerbose()) core.info(message);
  else core.debug(message);
}
