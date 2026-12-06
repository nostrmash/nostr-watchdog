import { describe, expect, it } from "vitest";
import {
  formatIncidentMessage,
  formatTelegramFallback,
  formatSecurityMessage,
  formatVersionMessage,
  formatTestMessage,
} from "../../src/alerts/format";
import examples from "../fixtures/alert-messages.json";

const openedAt = Date.UTC(2026, 11, 6, 14, 32);
const outage = {
  projectName: "SmartFlowSocial",
  displayName: "Blossom gateway readiness",
  event: "open",
  severity: "critical",
  kind: "outage",
  checkKind: "http_json",
  incidentId: "inc_fixture",
  openedAt,
  occurredAt: openedAt,
  healthyChecks: 0,
  reason: "Blossom readiness returned HTTP 503 (R2 storage timed out).",
  runbookUrl: "https://runbooks.example/smartflowsocial/blossom",
  observedVersion: null,
} as const;

describe("operator alert copy", () => {
  it("renders the approved outage, recovery, and compact Telegram examples", () => {
    const full = formatIncidentMessage(outage);
    expect(full.split("\n")).toEqual(examples.outage);
    expect(
      formatIncidentMessage({
        ...outage,
        event: "close",
        healthyChecks: 2,
        occurredAt: openedAt + 720_000,
        reason: "Readiness check passed.",
      }).split("\n"),
    ).toEqual(examples.recovery);
    expect(
      formatTelegramFallback(
        outage.projectName,
        outage.displayName,
        "outage",
        "critical",
        outage.incidentId,
        "alt_fixture",
        full,
      ).split("\n"),
    ).toEqual(examples.telegram);
  });
  it("distinguishes resumed monitoring from service recovery", () => {
    const resumed = formatIncidentMessage({
      ...outage,
      kind: "inconclusive",
      severity: "warning",
      event: "close",
      reason: "Monitoring produced a conclusive sample. HTTP 503.",
    });
    expect(resumed.split("\n")[0]).toBe("ℹ️ Monitoring resumed · Blossom gateway readiness");
    expect(resumed).not.toContain("healthy check");
    expect(resumed).toContain("HTTP 503");
    expect(
      formatTelegramFallback(
        outage.projectName,
        outage.displayName,
        "recovery",
        "warning",
        outage.incidentId,
        "alt_fixture",
        resumed,
      ).split("\n")[0],
    ).toBe(resumed.split("\n")[0]);
  });
  it("keeps historical or unrecognized payload text out of Telegram fallback", () => {
    const compact = formatTelegramFallback(
      "Project",
      "Service",
      "recovery",
      "critical",
      "inc_old",
      "alt_old",
      "[Project] CRITICAL recovery\nprivate evidence",
    );
    expect(compact).toBe("ℹ️ Incident closed · Service\nProject\nIncident · inc_old");
  });
  it("distinguishes installed exposure, review, reminders, releases and tests in the headline", () => {
    const advisory = {
      ...outage,
      classification: "affected",
      reminder: false,
      summary: "Vendor advisory.",
      installed: "1.2.0",
      url: null,
    } as const;
    expect(formatSecurityMessage(advisory)).toMatch(/^🔴 Installed version affected/);
    expect(formatSecurityMessage({ ...advisory, reminder: true })).toMatch(
      /^🔴 Version still affected/,
    );
    expect(formatSecurityMessage({ ...advisory, classification: "review_recommended" })).toMatch(
      /^⚠️ Version needs review/,
    );
    expect(
      formatSecurityMessage({
        ...advisory,
        classification: "version_unavailable",
        installed: null,
      }),
    ).toMatch(/^⚠️ Installed version unknown/);
    expect(
      formatVersionMessage({
        ...outage,
        installed: "1.2.0",
        latest: "1.3.0",
        url: "https://example.org/release",
      }),
    ).toContain("1.2.0 → 1.3.0");
    expect(formatTestMessage(outage)).toMatch(/^🧪 Delivery test/);
  });
});
