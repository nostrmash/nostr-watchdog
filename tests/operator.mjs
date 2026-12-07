import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import test from "node:test";

test("the operator resolves an explicit origin before requesting credentials", () => {
  for (const origin of [
    "",
    "http://orders.example",
    "https://orders.example/path",
    "https://name@orders.example",
    "https://orders.example?query=true",
    "https://orders.example#fragment",
  ]) {
    const result = spawnSync("bash", ["scripts/watchdog-operator.sh", "overview"], {
      env: { PATH: process.env.PATH, WATCHDOG_URL: origin },
      encoding: "utf8",
    });
    assert.equal(result.status, 2, origin);
    assert.match(result.stderr, /Set WATCHDOG_URL/);
    assert.doesNotMatch(result.stderr, /Operator token|dev\/tty/);
  }
});
