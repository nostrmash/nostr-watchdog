import assert from "node:assert/strict";
import test from "node:test";

import { scoreObservations } from "../scripts/score-whitenoise.mjs";

function observations() {
  const states = ["foreground", "background", "locked", "post-restart"];
  return Array.from({ length: 100 }, (_, i) => ({
    alertId: String(i),
    project: "fixture",
    state: states[i % 4],
    sentAtMs: 1000,
    observedAtMs: 2000,
    unexplainedDuplicates: 0,
    decryptedInOriginalConversation: true,
  }));
}

test("scores missing deliveries, nearest-rank p95, and strict latency cutoffs", () => {
  const rows = observations();
  rows[0].observedAtMs = null;
  assert.equal(scoreObservations(rows).passed, true);
  for (const row of rows.slice(-5)) row.observedAtMs = 16000;
  assert.equal(scoreObservations(rows).p95Ms, 15000);
  assert.equal(scoreObservations(rows).passed, false);
  for (const row of rows.slice(1)) row.observedAtMs = 6000;
  assert.equal(scoreObservations(rows).medianMs, 5000);
  assert.equal(scoreObservations(rows).passed, false);
});

test("rejects incomplete runs, unexplained duplicates and missing restart evidence", () => {
  for (const change of [
    (rows) => rows.pop(),
    (rows) => {
      rows[0].unexplainedDuplicates++;
    },
    (rows) => {
      rows[3].decryptedInOriginalConversation = false;
    },
    (rows) => {
      rows[0].project = "second-project";
    },
    (rows) => {
      for (const row of rows) row.state = "locked";
    },
    (rows) => {
      rows[0].observedAtMs = rows[1].observedAtMs = null;
    },
  ]) {
    const rows = observations();
    change(rows);
    assert.equal(scoreObservations(rows).passed, false);
  }
  const rows = observations();
  rows[0].alertId = rows[1].alertId;
  assert.throws(() => scoreObservations(rows), /repeated alertId/);
});

test("a missed sole locked-screen send leaves the run unqualified", () => {
  const rows = observations();
  for (const row of rows) if (row.state === "locked") row.state = "foreground";
  rows[0].state = "locked";
  rows[0].observedAtMs = null;
  const report = scoreObservations(rows);
  assert.equal(report.observed, 99);
  assert.equal(report.passed, false);
  assert.deepEqual(report.missingStates, []);
  assert.deepEqual(report.unobservedStates, ["locked"]);
  assert.deepEqual(report.byState.locked, { sends: 1, observed: 0 });
  rows[0].observedAtMs = 2000;
  assert.equal(scoreObservations(rows).passed, true);
});
