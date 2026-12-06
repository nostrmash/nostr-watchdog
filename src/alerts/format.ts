import { safeVersion, sanitizeText } from "../security/redact";
import type { AlertClass, CheckKind, IncidentKind, Notice, Severity } from "../types";
import type { SecurityStatus } from "../updates/advisories";

export function alertContext(project: string, ms: number): string {
  const date = new Date(ms);
  const time = Number.isFinite(date.getTime())
    ? date.toISOString().slice(0, 16).replace("T", " ") + " UTC"
    : "time unavailable";
  return `${project} · ${time}`;
}

function incidentLabel(event: Notice["event"], kind: IncidentKind, severity: Severity): string {
  if (event === "close") return kind === "inconclusive" ? "ℹ️ Monitoring resumed" : "✅ Recovered";
  if (event === "escalate") return "🔴 Escalated to critical";
  if (event === "remind") return "🔴 Still failing";
  return {
    inconclusive: "⚠️ Checks inconclusive",
    misconfigured: "⚠️ Monitor misconfigured",
    degraded: "⚠️ Degraded",
    outage: severity === "critical" ? "🔴 Critical outage" : "⚠️ Outage",
  }[kind];
}

function firstCheck(kind: IncidentKind, probe: CheckKind): string {
  if (kind === "misconfigured") return "Check the monitor configuration and credentials.";
  if (kind === "inconclusive") return "Check whether the watchdog can reach the probe target.";
  return {
    signed_heartbeat: "Check the worker loop and its last heartbeat.",
    http_json: "Check the readiness endpoint and the dependencies it reports.",
    alby_hub: "Check Alby Hub status and its node connection.",
    btcpay: "Check BTCPay Server health and node synchronization.",
  }[probe];
}

function incidentAge(openedAt: number, now: number): string {
  const minutes = Math.floor((now - openedAt) / 60_000);
  if (minutes < 1) return "less than a minute";
  if (minutes === 1) return "1 minute";
  if (minutes < 60) return `${minutes} minutes`;
  return `${Math.floor(minutes / 60)}h ${minutes % 60}m`;
}

export function formatIncidentMessage(input: {
  projectName: string;
  displayName: string;
  severity: Severity;
  kind: IncidentKind;
  event: Notice["event"];
  checkKind: CheckKind;
  incidentId: string;
  occurredAt: number;
  openedAt: number;
  healthyChecks: number;
  reason: string;
  observedVersion: string | null;
  runbookUrl: string | null;
}): string {
  const label = incidentLabel(input.event, input.kind, input.severity);
  const lines = [
    `${label} · ${input.displayName}`,
    alertContext(input.projectName, input.occurredAt),
    sanitizeText(input.reason),
  ];
  if (input.event === "close" && input.kind !== "inconclusive") {
    lines.push(
      input.healthyChecks === 1
        ? "1 healthy check."
        : `${input.healthyChecks} consecutive healthy checks.`,
    );
  }
  if (input.event !== "open" && input.openedAt <= input.occurredAt) {
    const age = incidentAge(input.openedAt, input.occurredAt);
    lines.push(
      input.event === "close" ? `Incident was open for ${age}.` : `Incident open for ${age}.`,
    );
  }
  const version = safeVersion(input.observedVersion);
  if (version) lines.push(`Observed version ${version}`);
  if (input.event !== "close") lines.push("", firstCheck(input.kind, input.checkKind));
  if (input.runbookUrl) lines.push(`Runbook · ${input.runbookUrl}`);
  lines.push(`Incident · ${input.incidentId}`);
  return lines.join("\n");
}

export function formatTelegramIncident(project: string, display: string, notice: Notice): string {
  const label = incidentLabel(notice.event, notice.kind, notice.severity);
  return `${label} · ${display}\n${project}\nIncident · ${notice.incidentId}`;
}

export function formatTelegramFallback(
  project: string,
  display: string,
  cls: AlertClass,
  severity: Severity,
  incidentId: string | null,
  alertId: string,
  full: string,
): string {
  const first = full.split("\n", 1)[0];
  let label: string;
  switch (cls) {
    case "recovery":
      label =
        ["✅ Recovered", "ℹ️ Monitoring resumed"].find(
          (candidate) => first === `${candidate} · ${display}`,
        ) ?? "ℹ️ Incident closed";
      break;
    case "escalation":
      label = "🔴 Escalated to critical";
      break;
    case "reminder":
      label = incidentId ? "🔴 Still failing" : "🔴 Version still affected";
      break;
    case "security":
      label = severity === "critical" ? "🔴 Installed version affected" : "⚠️ Version needs review";
      break;
    case "update":
      label = "ℹ️ Update available";
      break;
    case "integrity":
      label = "⚠️ Advisory checks failing";
      break;
    case "test":
      label = "🧪 Delivery test";
      break;
    default: {
      const kinds: IncidentKind[] = ["outage", "degraded", "misconfigured", "inconclusive"];
      label =
        kinds
          .map((kind) => incidentLabel("open", kind, severity))
          .find((candidate) => first === `${candidate} · ${display}`) ??
        (severity === "critical" ? "🔴 Critical alert" : "⚠️ Alert");
    }
  }
  const reference = incidentId ? `Incident · ${incidentId}` : `Alert · ${alertId}`;
  return `${label} · ${display}\n${project}\n${reference}`;
}

export function formatVersionMessage(input: {
  projectName: string;
  displayName: string;
  installed: string;
  latest: string;
  url: string;
  occurredAt: number;
}): string {
  return [
    `ℹ️ Update available · ${input.displayName}`,
    alertContext(input.projectName, input.occurredAt),
    `${input.installed} → ${input.latest}`,
    `Review the release notes · ${input.url}`,
  ].join("\n");
}

export function formatSecurityMessage(input: {
  projectName: string;
  displayName: string;
  installed: string | null;
  summary: string;
  url: string | null;
  occurredAt: number;
  classification: SecurityStatus;
  reminder: boolean;
}): string {
  let label = "⚠️ Version needs review";
  let action = "Compare the installed version with the published advisory.";
  if (input.classification === "affected") {
    label = input.reminder ? "🔴 Version still affected" : "🔴 Installed version affected";
    action = "Review the mitigation in the advisory.";
  } else if (input.classification === "version_unavailable") {
    label = "⚠️ Installed version unknown";
    action = "Confirm the installed version and compare it with the advisory.";
  }
  const lines = [
    `${label} · ${input.displayName}`,
    alertContext(input.projectName, input.occurredAt),
    sanitizeText(input.summary, 300),
  ];
  const version = safeVersion(input.installed);
  if (version) lines.push(`Installed version ${version}`);
  lines.push(action);
  if (input.url) lines.push(input.url);
  return lines.join("\n");
}

export function formatTestMessage(input: { projectName: string; occurredAt: number }): string {
  return `🧪 Delivery test\n${alertContext(input.projectName, input.occurredAt)}\nConfirm that this message appeared on your device. Relay acceptance alone cannot verify phone delivery.`;
}
