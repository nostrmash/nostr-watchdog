import { readFile } from "node:fs/promises";
import { pathToFileURL } from "node:url";

const states = ["foreground", "background", "locked", "post-restart"];

export function scoreObservations(rows) {
  const ids = new Set();
  const projects = new Map();
  const byState = Object.fromEntries(states.map((state) => [state, { sends: 0, observed: 0 }]));
  const latencies = [];
  let unexplainedDuplicates = 0;
  let restartMismatch = false;

  for (const [index, row] of rows.entries()) {
    const fail = (reason) => {
      throw new Error(`Observation ${index + 1}: ${reason}`);
    };
    if (!row || typeof row !== "object") fail("expected an object");
    const { alertId, project, state, sentAtMs, observedAtMs } = row;
    if (typeof alertId !== "string" || !alertId.trim() || ids.has(alertId))
      fail("missing or repeated alertId");
    ids.add(alertId);
    if (typeof project !== "string" || !project.trim() || !states.includes(state))
      fail("invalid project or phone state");
    if (!Number.isSafeInteger(sentAtMs) || sentAtMs <= 0) fail("invalid send time");
    if (observedAtMs !== null && (!Number.isSafeInteger(observedAtMs) || observedAtMs < sentAtMs))
      fail("invalid observation time");
    if (
      !Number.isSafeInteger(row.unexplainedDuplicates) ||
      row.unexplainedDuplicates < 0 ||
      (observedAtMs === null && row.unexplainedDuplicates !== 0)
    )
      fail("invalid unexplained duplicate count");
    unexplainedDuplicates += row.unexplainedDuplicates;

    let projectRestartVerified = projects.get(project) ?? false;
    byState[state].sends++;
    if (observedAtMs !== null) {
      byState[state].observed++;
      latencies.push(observedAtMs - sentAtMs);
      if (state === "post-restart") {
        if (typeof row.decryptedInOriginalConversation !== "boolean")
          fail("record the post-restart decryption check");
        if (row.decryptedInOriginalConversation) projectRestartVerified = true;
        else restartMismatch = true;
      }
    }
    projects.set(project, projectRestartVerified);
  }

  latencies.sort((a, b) => a - b);
  const observed = latencies.length;
  const medianMs = observed
    ? (latencies[Math.floor((observed - 1) / 2)] + latencies[Math.floor(observed / 2)]) / 2
    : null;
  const p95Ms = observed ? latencies[Math.ceil(observed * 0.95) - 1] : null;
  const restartVerified =
    projects.size > 0 && !restartMismatch && [...projects.values()].every(Boolean);
  const missingStates = states.filter((state) => byState[state].sends === 0);
  const unobservedStates = states.filter((state) => byState[state].observed === 0);
  return {
    passed:
      rows.length === 100 &&
      observed >= 99 &&
      medianMs < 5000 &&
      p95Ms < 15000 &&
      unexplainedDuplicates === 0 &&
      unobservedStates.length === 0 &&
      restartVerified,
    projects: [...projects.keys()],
    sends: rows.length,
    observed,
    missed: rows.length - observed,
    medianMs,
    p95Ms,
    unexplainedDuplicates,
    byState,
    missingStates,
    unobservedStates,
    restartVerified,
  };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    if (process.argv.length !== 3)
      throw new Error("Usage: node scripts/score-whitenoise.mjs <observations.jsonl>");
    const input = await readFile(process.argv[2], "utf8");
    const rows = input
      .split(/\r?\n/)
      .filter((line) => line.trim())
      .map((line, index) => {
        try {
          return JSON.parse(line);
        } catch {
          throw new Error(`Invalid JSON at observation ${index + 1}`);
        }
      });
    const report = scoreObservations(rows);
    console.log(JSON.stringify(report, null, 2));
    process.exitCode = report.passed ? 0 : 1;
  } catch (error) {
    console.error(error.message);
    process.exitCode = 2;
  }
}
