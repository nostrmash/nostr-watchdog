import { env } from "cloudflare:workers";
import { expect, it } from "vitest";

import { handleFetch } from "../../src/http/app";
import { hmacSha256Hex } from "../../src/security/hmac";
import { bind } from "../helpers";
import { OPERATOR_TOKEN, STATUS_SIGNING_SECRET } from "../secrets";

it("signs a 503 at the age limit and recovers after a critical page settles", async () => {
  const now = 1_730_000_000_000;
  bind({
    ENABLE_SFS_WEB: "true",
    BOOTSTRAP_RELAYS: "wss://relay.example",
    TRANSPORT_HEALTH_PENDING_SECONDS: "60",
  });
  const sql = env.DB;
  await sql.batch([
    sql
      .prepare(
        "INSERT INTO monitor_state (monitor_id, project_id, status, last_check_at, updated_at) VALUES ('sfs-web','smartflowsocial','healthy',?1,?1)",
      )
      .bind(now),
    sql
      .prepare("INSERT INTO scheduler_runs (job_name, last_finished_at) VALUES ('checks',?)")
      .bind(now),
  ]);
  const insert = sql.prepare(`INSERT INTO alert_outbox
    (id, dedupe_key, monitor_id, project_id, severity, alert_class, state, created_at, updated_at,
     next_attempt_at, destination, payload_text)
    VALUES (?1, ?1, ?2, 'smartflowsocial', ?3, ?4, 'queued', ?5, ?5, ?5, 'nostr', 'fixture')`);
  await sql.batch([
    insert.bind("disabled", "sfs-alby-hub", "critical", "outage", 1),
    insert.bind("warning", "sfs-web", "warning", "outage", 1),
    insert.bind("test", "sfs-web", "critical", "test", 1),
    ...Array.from({ length: 100 }, (_, i) =>
      insert.bind(String(i), "sfs-web", "critical", "outage", now - 59_999),
    ),
  ]);
  const read = async (at: number) => {
    const response = await handleFetch(
      new Request("https://watchdog.example/v1/status", {
        headers: { authorization: `Bearer ${OPERATOR_TOKEN}` },
      }),
      env,
      { now: () => at, fetch },
    );
    const text = await response.text();
    expect(response.headers.get("x-watchdog-signature")).toBe(
      await hmacSha256Hex(STATUS_SIGNING_SECRET, text),
    );
    return { status: response.status, body: JSON.parse(text) };
  };
  expect(await read(now)).toMatchObject({
    status: 200,
    body: {
      delivery: {
        oldestCriticalPendingAgeMs: 59_999,
        criticalPendingOverdue: false,
      },
    },
  });
  await sql
    .prepare("UPDATE alert_outbox SET state='retrying', operation_started_at=?1 WHERE id='0'")
    .bind(now)
    .run();
  expect(await read(now + 1)).toMatchObject({
    status: 503,
    body: {
      status: "degraded",
      delivery: {
        oldestCriticalPendingAgeMs: 60_000,
        criticalPendingThresholdMs: 60_000,
        criticalPendingOverdue: true,
      },
    },
  });
  await sql
    .prepare(
      "UPDATE alert_outbox SET state='relay_accepted' WHERE alert_class='outage' AND severity='critical' AND monitor_id='sfs-web'",
    )
    .run();
  expect(await read(now + 2)).toMatchObject({
    status: 200,
    body: { delivery: { oldestCriticalPendingAgeMs: null, criticalPendingOverdue: false } },
  });
});
