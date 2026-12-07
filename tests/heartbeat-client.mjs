import assert from "node:assert/strict";
import test from "node:test";

import { createHeartbeatRequest } from "../src/integrations/heartbeat-client.ts";
import fixture from "./fixtures/signed-heartbeat.json" with { type: "json" };

const input = {
  url: "https://watchdog.example" + fixture.path,
  secret: fixture.secret,
  now: Number(fixture.timestamp) * 1000,
  nonce: fixture.nonce,
  payload: JSON.parse(fixture.body),
};

test("signs the wire request accepted by the Rust heartbeat endpoint", async () => {
  const request = await createHeartbeatRequest(input);
  assert.deepEqual(request, {
    url: input.url,
    method: "POST",
    headers: {
      "content-type": "application/json",
      "x-watchdog-timestamp": fixture.timestamp,
      "x-watchdog-nonce": fixture.nonce,
      "x-watchdog-signature": fixture.signature,
    },
    body: fixture.body,
  });
});

test("issues a fresh nonce and omits absent payload fields", async () => {
  const send = () =>
    createHeartbeatRequest({ ...input, nonce: undefined, payload: { idle: false } });
  const a = await send();
  const b = await send();
  assert.equal(a.body, '{"idle":false}');
  assert.match(a.headers["x-watchdog-nonce"], /^[0-9a-f]{32}$/);
  assert.notEqual(a.headers["x-watchdog-nonce"], b.headers["x-watchdog-nonce"]);
});

test("rejects insecure URLs, credentials and query strings", async () => {
  for (const url of [
    "http://watchdog.example",
    "https://user:pass@watchdog.example",
    input.url + "?debug=1",
  ]) {
    await assert.rejects(createHeartbeatRequest({ ...input, url }), /heartbeat_url_invalid/);
  }
});
