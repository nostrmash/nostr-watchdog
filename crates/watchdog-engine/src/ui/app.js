(() => {
  "use strict";

  const DAY = 86400000;
  const TOKEN_KEY = "watchdog.token";
  const view = document.body.dataset.view;
  const app = document.getElementById("app");

  /* Every value from the server reaches the page as a text node or an
     attribute set here. Nothing is parsed as HTML. */
  function el(tag, props, ...children) {
    const node = document.createElement(tag);
    for (const [name, value] of Object.entries(props || {})) {
      if (value === null || value === undefined || value === false) continue;
      if (name === "text") node.textContent = String(value);
      else if (name.startsWith("on")) node.addEventListener(name.slice(2), value);
      else node.setAttribute(name, value === true ? "" : String(value));
    }
    for (const child of children.flat()) {
      if (child === null || child === undefined || child === false) continue;
      node.append(child);
    }
    return node;
  }

  function replace(parent, ...children) {
    parent.replaceChildren(
      ...children.flat().filter((child) => child !== null && child !== undefined),
    );
  }

  function percent(ratio) {
    if (typeof ratio !== "number") return "\u2014";
    return (Math.floor(ratio * 10000 + 1e-6) / 100).toFixed(2) + "%";
  }

  function duration(ms) {
    const seconds = Math.max(0, Math.round(ms / 1000));
    if (seconds < 60) return seconds + " s";
    const minutes = Math.floor(seconds / 60);
    if (minutes < 60) return minutes + " min";
    const hours = Math.floor(minutes / 60);
    if (hours < 48) return hours + " h " + (minutes % 60) + " min";
    return Math.floor(hours / 24) + " d " + (hours % 24) + " h";
  }

  function ago(at, now) {
    if (typeof at !== "number") return "never";
    const age = now - at;
    return age < 5000 ? "just now" : duration(age) + " ago";
  }

  function clock(at) {
    return typeof at === "number" ? new Date(at).toLocaleString() : "\u2014";
  }

  function utcDate(at) {
    return new Date(at).toISOString().slice(0, 10);
  }

  function latency(ms) {
    return typeof ms === "number" ? ms + " ms" : "\u2014";
  }

  /* The SVG namespace is an identifier. The page does not request it. */
  const SVG = "htt" + "p://www.w3.org/2000/svg";
  const TRANSPORT_WORD = {
    published: "published",
    push_trigger_accepted: "push trigger",
    failed: "failed",
    dead_letter: "dead letter",
    queued: "queued",
    retrying: "retrying",
    relay_accepted: "relay accepted",
  };

  function wordLabel(word) {
    return TRANSPORT_WORD[word] || word;
  }

  function svgEl(tag, props, ...children) {
    const node = document.createElementNS(SVG, tag);
    for (const [name, value] of Object.entries(props || {})) {
      if (value === null || value === undefined || value === false) continue;
      node.setAttribute(name, value === true ? "" : String(value));
    }
    for (const child of children.flat()) {
      if (child) node.append(child);
    }
    return node;
  }

  function latencyChart(checks) {
    const points = checks.filter((check) => typeof check.latencyMs === "number").reverse();
    if (points.length < 2) return null;
    const width = 640;
    const height = 72;
    const pad = 4;
    const peak = Math.max.apply(
      null,
      points.map((check) => check.latencyMs),
    );
    const coords = points
      .map((check, index) => {
        const x = pad + (index / (points.length - 1)) * (width - pad * 2);
        const y = height - pad - (check.latencyMs / Math.max(peak, 1)) * (height - pad * 2);
        return x.toFixed(1) + "," + y.toFixed(1);
      })
      .join(" ");
    return svgEl(
      "svg",
      {
        class: "chart",
        viewBox: "0 0 " + width + " " + height,
        role: "img",
        "aria-label":
          "Latency of the last " + points.length + " checks, peak " + peak + " ms",
      },
      svgEl("polyline", {
        points: coords,
        fill: "none",
        stroke: "currentColor",
        "stroke-width": "2",
      }),
    );
  }

  function uptimeChart(days) {
    if (!Array.isArray(days) || days.length === 0) return null;
    const width = 640;
    const height = 72;
    const bar = width / days.length;
    const recorded = days.filter((day) => typeof day.uptime === "number");
    if (recorded.length === 0) return null;
    return svgEl(
      "svg",
      {
        class: "chart",
        viewBox: "0 0 " + width + " " + height,
        role: "img",
        "aria-label": "Daily uptime from the history route",
      },
      days.map((day, index) => {
        const ratio = typeof day.uptime === "number" ? day.uptime : 0;
        const barHeight = ratio * (height - 8);
        const fill = ratio >= 1 ? "var(--ok)" : ratio >= 0.98 ? "var(--warn)" : "var(--bad)";
        return svgEl("rect", {
          x: (index * bar + 1).toFixed(1),
          y: (height - 4 - barHeight).toFixed(1),
          width: Math.max(bar - 2, 1).toFixed(1),
          height: Math.max(barHeight, ratio > 0 ? 1 : 0).toFixed(1),
          fill: fill,
        });
      }),
    );
  }

  function dayClass(ratio) {
    if (typeof ratio !== "number") return "";
    if (ratio >= 1) return "ok";
    return ratio >= 0.98 ? "warn" : "bad";
  }

  function bars(firstDay, daily) {
    const days = Array.isArray(daily) ? daily : [];
    const failed = days.filter((ratio) => typeof ratio === "number" && ratio < 1).length;
    const recorded = days.filter((ratio) => typeof ratio === "number").length;
    return el(
      "div",
      {
        class: "bars",
        role: "img",
        "aria-label":
          "Daily uptime for the last " +
          days.length +
          " days. " +
          recorded +
          " days have data and " +
          failed +
          " of them had failed checks.",
      },
      days.map((ratio, index) =>
        el("span", {
          class: "bar " + dayClass(ratio),
          title:
            utcDate(firstDay + index * DAY) +
            ": " +
            (typeof ratio === "number" ? percent(ratio) : "no data"),
        }),
      ),
    );
  }

  function notice(kind, text) {
    return el("p", { class: "notice " + kind, role: "status", text });
  }

  /* A table whose cells carry the name of their column, so that a narrow
     screen can show each row as a labelled list. `columns` holds
     [label, class] pairs and a cell is text, a node or a list of nodes. */
  function tableRow(columns, cells) {
    return el(
      "tr",
      {},
      cells.map((content, index) => {
        const [label, kind] = columns[index];
        const props = { class: kind, "data-label": label || null };
        return typeof content === "string"
          ? el("td", { ...props, text: content })
          : el("td", props, content);
      }),
    );
  }

  function table(columns, rows) {
    return el(
      "div",
      { class: "scroll" },
      el(
        "table",
        { class: "stack" },
        el(
          "thead",
          {},
          el(
            "tr",
            {},
            columns.map(([label, kind]) => el("th", { class: kind, text: label })),
          ),
        ),
        el("tbody", {}, rows),
      ),
    );
  }

  /* ---------------------------------------------------------------- */
  /* Public status page                                                */
  /* ---------------------------------------------------------------- */

  const PUBLIC_STATUS = {
    operational: ["ok", "Operational"],
    degraded: ["warn", "Degraded"],
    outage: ["bad", "Outage"],
    maintenance: ["info", "Maintenance"],
    unknown: ["", "No data"],
  };

  const PUBLIC_BANNER = {
    operational: "All services are operational",
    degraded: "Some services are degraded",
    outage: "Some services are down",
    maintenance: "Some services are under maintenance",
    unknown: "Current status is not known",
  };

  function publicService(firstDay, monitor) {
    const [kind, label] = PUBLIC_STATUS[monitor.status] || PUBLIC_STATUS.unknown;
    const days = Array.isArray(monitor.dailyUptime) ? monitor.dailyUptime.length : 0;
    return el(
      "div",
      { class: "service" },
      el(
        "div",
        { class: "row" },
        el("strong", { class: "grow", text: monitor.name }),
        el("span", { class: "pill " + kind, text: label }),
      ),
      bars(firstDay, monitor.dailyUptime),
      el(
        "div",
        { class: "legend small muted" },
        el("span", { class: "wide", text: days + " days ago" }),
        el("span", { class: "narrow", text: Math.min(days, 30) + " days ago" }),
        el("span", {
          class: "num",
          text: percent(monitor.uptime && monitor.uptime["90d"]) + " over 90 days",
        }),
        el("span", { text: "Today" }),
      ),
    );
  }

  function renderPublic(data, failure) {
    const title = (data && data.title) || document.title;
    const children = [el("div", { class: "topbar" }, el("h1", { class: "grow", text: title }))];
    if (failure) children.push(notice("warn", failure));
    if (data) {
      const overall = PUBLIC_STATUS[data.status] ? data.status : "unknown";
      children.push(
        el("div", {
          class: "banner " + PUBLIC_STATUS[overall][0],
          role: "status",
          text: PUBLIC_BANNER[overall],
        }),
      );
      const groups = Array.isArray(data.groups) ? data.groups : [];
      if (groups.length === 0) {
        children.push(
          el(
            "section",
            { class: "card" },
            el("p", { class: "empty", text: "No services are published on this page." }),
          ),
        );
      }
      for (const group of groups) {
        children.push(
          el(
            "section",
            { class: "card" },
            el("header", {}, el("h2", { text: group.name })),
            group.monitors.map((monitor) => publicService(data.firstDay, monitor)),
          ),
        );
      }
      children.push(
        el("footer", {
          text:
            "Updated " +
            clock(data.generatedAt) +
            ". Uptime is the share of checks that passed. Each bar is one UTC day.",
        }),
      );
    }
    replace(app, children);
  }

  async function loadPublic(previous) {
    let data = previous;
    let failure = null;
    try {
      const response = await fetch("/v1/public/status", { credentials: "omit" });
      if (response.ok) data = await response.json();
      else if (response.status === 404) {
        data = null;
        failure = "The status page is not enabled on this server.";
      } else failure = "The status could not be loaded. This page retries every minute.";
    } catch {
      failure = "The status could not be loaded. This page retries every minute.";
    }
    renderPublic(data, failure);
    return data;
  }

  async function startPublic() {
    let data = await loadPublic(null);
    setInterval(async () => {
      if (!document.hidden) data = await loadPublic(data);
    }, 60000);
  }

  /* ---------------------------------------------------------------- */
  /* Operator dashboard                                                */
  /* ---------------------------------------------------------------- */

  const STATUS = {
    healthy: ["ok", "Healthy"],
    degraded: ["warn", "Degraded"],
    down: ["bad", "Down"],
    misconfigured: ["warn", "Misconfigured"],
    unknown: ["", "Unknown"],
    disabled: ["plain", "Disabled"],
  };

  const SEVERITY = { critical: "bad", warning: "warn", info: "" };

  const SILENCE_CHOICES = [
    [60, "1 hour"],
    [240, "4 hours"],
    [1440, "24 hours"],
    [10080, "7 days"],
  ];

  const MAINTENANCE_CHOICES = [
    [30, "30 minutes"],
    [60, "1 hour"],
    [240, "4 hours"],
    [1440, "24 hours"],
  ];

  const TRANSPORTS = [
    ["nip17", "Nostr direct message (NIP-17)"],
    ["marmot", "Marmot group"],
    ["telegram", "Telegram"],
    ["webhook", "Webhook"],
    ["email", "Email"],
    ["secondary_webhook", "Secondary webhook"],
  ];

  const MONITOR_COLUMNS = [
    ["Status", "status"],
    ["Monitor", ""],
    ["Last check", "num wide"],
    ["Latency", "num right wide"],
    ["Daily uptime", ""],
    ["30 days", "num right wide"],
    ["90 days", "num right"],
  ];

  const CHECK_COLUMNS = [
    ["Checked", "num"],
    ["Result", ""],
    ["Latency", "num right"],
    ["Error", "mono"],
  ];

  const INCIDENT_COLUMNS = [
    ["Monitor", ""],
    ["Severity", ""],
    ["Opened", "num"],
    ["Lasted", "num right"],
    ["Closed because", "wide"],
  ];

  const FAILED_COLUMNS = [
    ["Alert", "mono"],
    ["Monitor", ""],
    ["Destination", ""],
    ["Last error", "mono wide"],
    ["", "right"],
  ];

  /* How many refreshes pass between reloads of the daily totals. */
  const DAILY_EVERY = 10;

  const state = {
    token: "",
    signInError: "",
    operator: true,
    overview: null,
    daily: {},
    firstDay: 0,
    openIncidents: [],
    closedIncidents: [],
    failed: [],
    deliveries: [],
    expanded: {},
    detail: {},
    silence: {},
    maintenance: {},
    message: null,
    loadError: "",
    busy: false,
    /* One operator action at a time, so a double click cannot start two windows. */
    acting: false,
    refreshes: 0,
    test: { projectId: "", transport: "nip17", result: null },
  };

  function storedToken() {
    try {
      return sessionStorage.getItem(TOKEN_KEY) || "";
    } catch {
      return "";
    }
  }

  function storeToken(token) {
    try {
      if (token) sessionStorage.setItem(TOKEN_KEY, token);
      else sessionStorage.removeItem(TOKEN_KEY);
    } catch {
      /* Storage is unavailable. The token then lasts until the page reloads. */
    }
  }

  async function api(path, options) {
    const request = options || {};
    const headers = { authorization: "Bearer " + state.token };
    let body;
    if (request.body !== undefined) {
      headers["content-type"] = "application/json";
      body = JSON.stringify(request.body);
    }
    const response = await fetch(path, {
      method: request.method || "GET",
      headers,
      body,
      cache: "no-store",
      credentials: "omit",
    });
    /* A refusal from a runtime may be plain text. Its status says enough. */
    const data = await response.json().catch(() => null);
    return { status: response.status, ok: response.ok, data: data || {} };
  }

  function signOut(reason) {
    storeToken("");
    Object.assign(state, {
      token: "",
      signInError: reason || "",
      overview: null,
      daily: {},
      openIncidents: [],
      closedIncidents: [],
      failed: [],
      deliveries: [],
      expanded: {},
      detail: {},
      message: null,
      loadError: "",
      refreshes: 0,
    });
    render();
  }

  async function refresh(withDaily) {
    if (!state.token || state.busy) return;
    state.busy = true;
    try {
      const wantDaily = withDaily || state.refreshes % DAILY_EVERY === 0;
      const overview = await api("/v1/monitors" + (wantDaily ? "?days=90" : ""));
      if (overview.status === 401) {
        signOut("That token was not accepted.");
        return;
      }
      if (overview.status === 503 && overview.data.error === "not_configured") {
        signOut("No operator or read token is configured on this server.");
        return;
      }
      if (!overview.ok) {
        state.loadError = "The server answered " + overview.status + ". Showing the last result.";
        return;
      }
      state.loadError = "";
      state.refreshes += 1;
      state.overview = overview.data;
      if (wantDaily) {
        state.firstDay = overview.data.firstDay;
        state.daily = {};
        for (const monitor of overview.data.monitors) {
          state.daily[monitor.id] = { uptime: monitor.uptime, days: monitor.dailyUptime };
        }
      }
      if (!state.test.projectId && overview.data.projects.length > 0) {
        state.test.projectId = overview.data.projects[0].id;
      }
      /* The read token cannot ask for the rest. */
      state.operator = overview.data.operator === true;
      if (state.operator) {
        const [open, closed, failed, deliveries] = await Promise.all([
          api("/v1/incidents?status=open&limit=100"),
          api("/v1/incidents?status=closed&limit=20"),
          api("/v1/outbox/failed"),
          api("/v1/outbox/evidence"),
        ]);
        state.openIncidents = open.ok ? open.data.incidents : [];
        state.closedIncidents = closed.ok ? closed.data.incidents : [];
        state.failed = failed.ok ? failed.data.alerts : [];
        state.deliveries = deliveries.ok ? deliveries.data.deliveries : [];
      }
      if (withDaily) Object.keys(state.expanded).forEach(loadDetail);
    } catch {
      state.loadError = "The server could not be reached. Showing the last result.";
    } finally {
      state.busy = false;
      render();
    }
  }

  async function loadDetail(id) {
    if (!state.detail[id]) {
      state.detail[id] = { loading: true };
      render();
    }
    try {
      const [uptime, history] = await Promise.all([
        api("/v1/monitors/" + encodeURIComponent(id) + "/uptime"),
        api("/v1/monitors/" + encodeURIComponent(id) + "/history?limit=20"),
      ]);
      state.detail[id] =
        uptime.ok && history.ok
          ? {
              windows: uptime.data.windows,
              checks: history.data.checks,
              days: uptime.data.days,
            }
          : { error: "The history could not be loaded." };
    } catch {
      state.detail[id] = { error: "The history could not be loaded." };
    }
    render();
  }

  function toggle(id) {
    if (state.expanded[id]) delete state.expanded[id];
    else {
      state.expanded[id] = true;
      loadDetail(id);
    }
    render();
  }

  /* A test alert is stored under `test-` and its project id. */
  function monitorName(id) {
    const overview = state.overview || { monitors: [], projects: [] };
    const monitor = overview.monitors.find((item) => item.id === id);
    if (monitor) return monitor.name;
    const project = overview.projects.find((item) => "test-" + item.id === id);
    return project ? "Test alert for " + project.name : id;
  }

  async function act(label, done, path, body) {
    if (state.acting) return;
    state.acting = true;
    state.message = null;
    render();
    try {
      const result = await api(path, { method: "POST", body });
      if (result.status === 401) {
        state.message = ["bad", label + " needs the operator token."];
      } else if (result.ok) {
        state.message = ["ok", done];
      } else {
        state.message = [
          "bad",
          label + " failed: " + (result.data.error || "HTTP " + result.status) + ".",
        ];
      }
    } catch {
      state.message = ["bad", label + " failed: the server could not be reached."];
    }
    const shown = state.message;
    setTimeout(() => {
      if (state.message === shown) {
        state.message = null;
        render();
      }
    }, 8000);
    try {
      await refresh(false);
    } finally {
      state.acting = false;
      render();
    }
  }

  function testOutcome(id, delivery) {
    if (delivery === "relay_accepted") {
      return [
        "ok",
        "Test alert " +
          id +
          " was sent and the receiving relay or service accepted it. That does not prove it reached a phone.",
      ];
    }
    if (delivery === "failed") {
      return [
        "bad",
        "Test alert " +
          id +
          " was stored, but it could not be delivered. Failed alerts shows the reason.",
      ];
    }
    if (delivery === "queued" || delivery === "retrying") {
      return [
        "warn",
        "Test alert " + id + " is waiting to be sent. Its state is " + delivery + ".",
      ];
    }
    return ["warn", "Test alert " + id + " was stored. Its delivery state could not be read."];
  }

  async function sendTest() {
    state.test.result = null;
    render();
    try {
      const result = await api("/v1/diagnostics/test-alert", {
        method: "POST",
        body: { projectId: state.test.projectId, transport: state.test.transport },
      });
      if (result.status === 202) {
        state.test.result = testOutcome(result.data.alertId, result.data.deliveryState);
      } else if (result.status === 429) {
        state.test.result = [
          "bad",
          "Not sent. A project may send three test alerts an hour, and this one has used them.",
        ];
      } else {
        state.test.result = [
          "bad",
          "The test alert was refused: " + (result.data.error || "HTTP " + result.status) + ".",
        ];
      }
    } catch {
      state.test.result = ["bad", "The server could not be reached."];
    }
    await refresh(false);
    render();
  }

  function signInView() {
    const input = el("input", {
      type: "password",
      name: "token",
      autocomplete: "off",
      required: true,
      spellcheck: "false",
    });
    return el(
      "section",
      { class: "card signin" },
      el(
        "header",
        {},
        el("h1", { text: "Watchdog" }),
        el("div", { class: "small muted", text: "by NostrMash" }),
      ),
      el(
        "div",
        { class: "body" },
        state.signInError ? notice("bad", state.signInError) : null,
        el(
          "form",
          {
            onsubmit: (event) => {
              event.preventDefault();
              const token = input.value.trim();
              /* A header value cannot carry anything else. */
              if (!/^[\x21-\x7e]+$/.test(token)) {
                state.signInError = "A token has no spaces and only ASCII characters.";
                render();
                return;
              }
              state.token = token;
              state.signInError = "";
              storeToken(token);
              refresh(true);
            },
          },
          el("label", {}, "Operator or read token", input),
          el("button", { class: "primary", type: "submit", text: "Sign in" }),
          el("p", {
            class: "small muted",
            text: "The token stays in this tab until you sign out or close it, and is sent only to this server.",
          }),
        ),
      ),
    );
  }

  function tile(kind, value, label) {
    return el(
      "div",
      { class: "tile " + (value > 0 ? kind : "") },
      el("div", { class: "value", text: value }),
      el("div", { class: "small muted", text: label }),
    );
  }

  /* A service can be up while its advisory feed is old. That is not a healthy shield. */
  function advisoryGap(monitor) {
    return (
      !monitor.maintenance &&
      monitor.status === "healthy" &&
      Boolean(monitor.security) &&
      monitor.security.coverage !== "complete"
    );
  }

  function advisoryLabel(security) {
    return security.errorCode || "advisories " + security.coverage;
  }

  function summary(monitors) {
    /* A monitor in a window is counted once, under maintenance, whatever its last result was. */
    const running = monitors.filter((monitor) => !monitor.maintenance);
    const count = (status) =>
      running.filter((monitor) => monitor.status === status && !advisoryGap(monitor)).length;
    const paused = monitors.length - running.length;
    const tiles = [
      tile("ok", count("healthy"), "Healthy"),
      tile("warn", count("degraded") + count("misconfigured"), "Degraded or misconfigured"),
      tile("warn", running.filter(advisoryGap).length, "Stale advisories"),
      tile("bad", count("down"), "Down"),
      tile("", count("unknown"), "Unknown"),
      tile("info", paused, "In maintenance"),
    ];
    if (state.operator) {
      tiles.push(tile("bad", state.openIncidents.length, "Open incidents"));
      tiles.push(tile("warn", state.failed.length, "Failed alerts"));
    }
    return el("div", { class: "tiles" }, tiles);
  }

  /* The windows of one monitor, and the control that starts one. */
  function maintenanceView(monitor) {
    const id = encodeURIComponent(monitor.id);
    const windows = (state.overview.maintenanceWindows || []).filter(
      (item) => item.monitorId === monitor.id,
    );
    const lines = windows.map((item) =>
      el(
        "div",
        { class: "row" },
        el("span", {
          class: "grow",
          text:
            (item.active
              ? "In maintenance until " + clock(item.endsAt)
              : "Maintenance planned from " +
                clock(item.startsAt) +
                " until " +
                clock(item.endsAt)) +
            (item.note ? ". " + item.note : "") +
            ". The monitor is not checked during a window.",
        }),
        state.operator
          ? el("button", {
              type: "button",
              "data-key": "maintenance-end:" + item.id,
              text: item.active ? "End now" : "Cancel",
              disabled: state.acting,
              onclick: () =>
                act(
                  "Ending the window",
                  item.active
                    ? "Maintenance ended. The monitor is checked again from the next cycle."
                    : "Planned maintenance cancelled.",
                  "/v1/maintenance/" + encodeURIComponent(item.id) + "/end",
                ),
            })
          : null,
      ),
    );
    const heading = el("h3", { text: "Maintenance" });
    if (!state.operator)
      return lines.length > 0 ? el("div", { class: "maintenance" }, heading, lines) : null;
    const minutes = state.maintenance[monitor.id] || MAINTENANCE_CHOICES[1][0];
    return el(
      "div",
      { class: "maintenance" },
      heading,
      lines,
      el(
        "div",
        { class: "row" },
        el(
          "select",
          {
            "aria-label": "Maintenance for",
            "data-key": "maintenance-for:" + monitor.id,
            onchange: (event) => {
              state.maintenance[monitor.id] = Number(event.target.value);
            },
          },
          MAINTENANCE_CHOICES.map(([value, label]) =>
            el("option", { value, selected: value === minutes, text: label }),
          ),
        ),
        el("button", {
          type: "button",
          "data-key": "maintenance-start:" + monitor.id,
          text: "Start maintenance",
          disabled: state.acting,
          onclick: () =>
            act(
              "Starting maintenance",
              "Maintenance started. The monitor is not checked until it ends.",
              "/v1/monitors/" + id + "/maintenance",
              { minutes: state.maintenance[monitor.id] || MAINTENANCE_CHOICES[1][0] },
            ),
        }),
      ),
    );
  }

  function detailView(monitor) {
    const id = monitor.id;
    return el("div", {}, maintenanceView(monitor), historyView(id));
  }

  function historyView(id) {
    const detail = state.detail[id] || { loading: true };
    if (detail.loading) return el("p", { class: "muted", text: "Loading\u2026" });
    if (detail.error) return el("p", { class: "muted", text: detail.error });
    const windows = ["24h", "7d", "30d", "90d"].map((name) => {
      const totals = detail.windows[name] || {};
      return el(
        "div",
        { class: "window" },
        el("div", { class: "small muted", text: "Last " + name }),
        el("div", { class: "value", text: percent(totals.uptime) }),
        el("div", {
          class: "small muted",
          text:
            (totals.checks || 0) +
            " checks, " +
            (totals.down || 0) +
            " down, average " +
            latency(totals.averageLatencyMs),
        }),
      );
    });
    const rows = detail.checks.map((check) => {
      const [kind, label] = STATUS[check.status] || STATUS.unknown;
      return tableRow(CHECK_COLUMNS, [
        clock(check.at),
        el("span", { class: "pill " + kind, text: label }),
        latency(check.latencyMs),
        check.errorClass || "",
      ]);
    });
    return el(
      "div",
      {},
      el("div", { class: "windows" }, windows),
      el("h3", { text: "Latency" }),
      latencyChart(detail.checks) ||
        el("p", { class: "muted", text: "Not enough latency samples for a chart." }),
      el("h3", { text: "Uptime" }),
      uptimeChart(detail.days) ||
        el("p", { class: "muted", text: "No daily uptime is stored for a chart." }),
      detail.checks.length === 0
        ? el("p", { class: "muted", text: "No checks are recorded for this monitor." })
        : table(CHECK_COLUMNS, rows),
    );
  }

  function monitorRows(monitor, now) {
    const gap = advisoryGap(monitor);
    const [kind, label] = monitor.maintenance
      ? ["info", "Maintenance"]
      : gap
        ? ["warn", advisoryLabel(monitor.security)]
        : STATUS[monitor.status] || STATUS.unknown;
    const daily = state.daily[monitor.id] || {};
    const uptime = daily.uptime || {};
    const open = Boolean(state.expanded[monitor.id]);
    const rows = [
      tableRow(MONITOR_COLUMNS, [
        [
          el("span", { class: "pill " + kind, text: label }),
          gap
            ? el("div", { class: "small muted", text: "service is up" })
            : monitor.security && monitor.security.coverage !== "complete"
              ? el("div", {
                  class: "small muted",
                  text: "advisories " + monitor.security.coverage,
                })
              : null,
          monitor.stale ? el("div", { class: "small muted", text: "stale" }) : null,
          monitor.maintenance
            ? el("div", {
                class: "small muted until",
                text: "until " + clock(monitor.maintenance.endsAt),
              })
            : null,
        ],
        [
          el("button", {
            class: "link",
            type: "button",
            "data-key": "toggle:" + monitor.id,
            "aria-expanded": open ? "true" : "false",
            text: monitor.name,
            onclick: () => toggle(monitor.id),
          }),
          el("div", {
            class: "small muted mono",
            text: monitor.id + " \u00b7 " + monitor.kind + (monitor.public ? " \u00b7 public" : ""),
          }),
        ],
        ago(monitor.lastCheckAt, now),
        latency(monitor.latencyMs),
        bars(state.firstDay, daily.days),
        percent(uptime["30d"]),
        percent(uptime["90d"]),
      ]),
    ];
    if (open) {
      rows.push(
        el(
          "tr",
          { class: "detail" },
          el("td", { colspan: MONITOR_COLUMNS.length }, detailView(monitor)),
        ),
      );
    }
    return rows;
  }

  function monitorsCard(overview) {
    const rows = [];
    for (const project of overview.projects) {
      const monitors = overview.monitors.filter((monitor) => monitor.projectId === project.id);
      if (monitors.length === 0) continue;
      rows.push(
        el(
          "tr",
          { class: "group" },
          el("td", { colspan: MONITOR_COLUMNS.length }, el("h3", { text: project.name })),
        ),
      );
      for (const monitor of monitors) rows.push(...monitorRows(monitor, overview.generatedAt));
    }
    return el(
      "section",
      { class: "card" },
      el(
        "header",
        {},
        el("h2", { class: "grow", text: "Monitors" }),
        overview.recording
          ? null
          : el("span", {
              class: "small muted",
              text: "Check history is off (CHECK_HISTORY=false).",
            }),
      ),
      table(MONITOR_COLUMNS, rows),
    );
  }

  function incidentView(incident, now) {
    const minutes = state.silence[incident.id] || SILENCE_CHOICES[0][0];
    const select = el(
      "select",
      {
        "aria-label": "Silence for",
        "data-key": "silence-for:" + incident.id,
        onchange: (event) => {
          state.silence[incident.id] = Number(event.target.value);
        },
      },
      SILENCE_CHOICES.map(([value, label]) =>
        el("option", { value, selected: value === minutes, text: label }),
      ),
    );
    const silenced = typeof incident.silencedUntil === "number" && incident.silencedUntil > now;
    const id = encodeURIComponent(incident.id);
    return el(
      "div",
      { class: "incident" },
      el(
        "div",
        { class: "row" },
        el("span", {
          class: "pill " + (SEVERITY[incident.severity] || ""),
          text: incident.severity,
        }),
        el("strong", { text: monitorName(incident.monitorId) }),
        el("span", {
          class: "muted small",
          text: incident.kind + ", open for " + duration(now - incident.openedAt),
        }),
      ),
      el("div", { class: "small", text: "Summary: " + incident.openReason }),
      el("div", {
        class: "small",
        text:
          "Error class: " +
          (incident.errorClass || "not stored on the check that opened this incident"),
      }),
      typeof incident.catalogRevision === "number"
        ? el("div", {
            class: "small muted",
            text: "Opened under catalog revision " + incident.catalogRevision + ".",
          })
        : null,
      deliveryLines(incident.id),
      el("div", {
        class: "small muted",
        text:
          "Opened " +
          clock(incident.openedAt) +
          (typeof incident.ackedAt === "number"
            ? ". Acknowledged " + ago(incident.ackedAt, now)
            : ". Not acknowledged") +
          (silenced ? ". Silenced until " + clock(incident.silencedUntil) : "") +
          (typeof incident.secondaryPagedAt === "number"
            ? ". Secondary route paged " + ago(incident.secondaryPagedAt, now)
            : "") +
          ". " +
          incident.reminderCount +
          " reminders sent.",
      }),
      el(
        "div",
        { class: "row" },
        el("button", {
          type: "button",
          "data-key": "ack:" + incident.id,
          text: "Acknowledge",
          disabled: state.acting || typeof incident.ackedAt === "number",
          onclick: () =>
            act(
              "Acknowledge",
              "Incident acknowledged. Its reminders have stopped.",
              "/v1/incidents/" + id + "/ack",
            ),
        }),
        select,
        el("button", {
          type: "button",
          "data-key": "silence:" + incident.id,
          text: "Silence",
          disabled: state.acting,
          onclick: () =>
            act(
              "Silence",
              "Incident silenced. Its reminders are paused until then.",
              "/v1/incidents/" + id + "/silence",
              { minutes: state.silence[incident.id] || SILENCE_CHOICES[0][0] },
            ),
        }),
      ),
    );
  }

  function deliveryLines(incidentId) {
    const rows = state.deliveries.filter((row) => row.incidentId === incidentId);
    if (rows.length === 0) return null;
    return rows.map((row) =>
      el("div", {
        class: "small",
        text:
          row.destination +
          ": " +
          (row.words || []).map(wordLabel).join(", "),
      }),
    );
  }

  function schedulerCard(overview, now) {
    const scheduler = overview.scheduler || {};
    const stateName = scheduler.state || "uninitialized";
    const pill = stateName === "fresh" ? "ok" : stateName === "stale" ? "bad" : "warn";
    const revision =
      typeof scheduler.catalogRevision === "number"
        ? "Catalog revision " + scheduler.catalogRevision + " ran"
        : "No stored catalog revision on the latest check";
    const head =
      typeof scheduler.headRevision === "number"
        ? "Published revision " + scheduler.headRevision
        : "No published catalog revision";
    const error = scheduler.error ? " Last error " + scheduler.error + "." : "";
    return el(
      "section",
      { class: "card" },
      el("header", {}, el("h2", { text: "Scheduler" })),
      el(
        "div",
        { class: "body" },
        el(
          "div",
          { class: "row" },
          el("span", { class: "pill " + pill, text: stateName }),
          el("span", {
            class: "small",
            text:
              "Last success " +
              ago(scheduler.successAt, now) +
              ". " +
              revision +
              ". " +
              head +
              "." +
              error,
          }),
        ),
      ),
    );
  }

  function timelineCard(now) {
    const incidents = state.openIncidents.concat(state.closedIncidents);
    if (incidents.length === 0) return null;
    const start = Math.min.apply(
      null,
      incidents.map((incident) => incident.openedAt),
    );
    const span = Math.max(now - start, 1);
    const width = 640;
    const rowHeight = 18;
    const height = incidents.length * rowHeight + 8;
    const bars = incidents.map((incident, index) => {
      const end = typeof incident.closedAt === "number" ? incident.closedAt : now;
      const x = ((incident.openedAt - start) / span) * width;
      const bar = Math.max(((end - incident.openedAt) / span) * width, 2);
      return svgEl("rect", {
        x: x.toFixed(1),
        y: index * rowHeight + 4,
        width: bar.toFixed(1),
        height: 12,
        rx: 2,
        fill: incident.status === "open" ? "var(--bad)" : "var(--ok)",
      });
    });
    return el(
      "section",
      { class: "card" },
      el("header", {}, el("h2", { text: "Incident timeline" })),
      el(
        "div",
        { class: "body" },
        svgEl(
          "svg",
          {
            class: "chart",
            viewBox: "0 0 " + width + " " + height,
            role: "img",
            "aria-label": incidents.length + " incidents from the stored open and close times",
          },
          bars,
        ),
        incidents.map((incident) =>
          el("div", {
            class: "small",
            text:
              monitorName(incident.monitorId) +
              " " +
              incident.status +
              ", opened " +
              clock(incident.openedAt) +
              (incident.openReason ? ". " + incident.openReason : ""),
          }),
        ),
      ),
    );
  }

  function deliveryCard() {
    return el(
      "section",
      { class: "card" },
      el("header", {}, el("h2", { text: "Delivery" })),
      state.deliveries.length === 0
        ? el("p", { class: "empty", text: "No delivery is stored in the outbox." })
        : state.deliveries.map((row) =>
            el(
              "div",
              { class: "incident" },
              el("div", {
                class: "small",
                text: monitorName(row.monitorId) + " \u00b7 " + row.destination,
              }),
              el("div", {
                text: (row.words || []).map(wordLabel).join(", ") || row.state,
              }),
            ),
          ),
    );
  }

  function openIncidentsCard(now) {
    return el(
      "section",
      { class: "card" },
      el("header", {}, el("h2", { text: "Open incidents" })),
      state.openIncidents.length === 0
        ? el("p", { class: "empty", text: "No incident is open." })
        : state.openIncidents.map((incident) => incidentView(incident, now)),
    );
  }

  function closedIncidentsCard() {
    if (state.closedIncidents.length === 0) return null;
    return el(
      "section",
      { class: "card" },
      el("header", {}, el("h2", { text: "Recent incidents" })),
      table(
        INCIDENT_COLUMNS,
        state.closedIncidents.map((incident) =>
          tableRow(INCIDENT_COLUMNS, [
            monitorName(incident.monitorId),
            el("span", {
              class: "pill " + (SEVERITY[incident.severity] || ""),
              text: incident.severity,
            }),
            clock(incident.openedAt),
            typeof incident.durationMs === "number" ? duration(incident.durationMs) : "\u2014",
            incident.closeReason || "",
          ]),
        ),
      ),
    );
  }

  function failedCard() {
    return el(
      "section",
      { class: "card" },
      el("header", {}, el("h2", { text: "Failed alerts" })),
      state.failed.length === 0
        ? el("p", { class: "empty", text: "No alert has failed permanently." })
        : table(
            FAILED_COLUMNS,
            state.failed.map((alert) =>
              tableRow(FAILED_COLUMNS, [
                alert.id,
                monitorName(alert.monitorId),
                alert.destination,
                typeof alert.lastError === "string" ? alert.lastError : "",
                el("button", {
                  type: "button",
                  "data-key": "retry:" + alert.id,
                  text: "Retry",
                  disabled: state.acting,
                  onclick: () =>
                    act(
                      "Retry",
                      "Alert queued again. It returns to this list if delivery fails again.",
                      "/v1/outbox/" + encodeURIComponent(alert.id) + "/retry",
                    ),
                }),
              ]),
            ),
          ),
    );
  }

  function testCard(overview) {
    const project = el(
      "select",
      {
        "data-key": "test-project",
        onchange: (event) => {
          state.test.projectId = event.target.value;
        },
      },
      overview.projects.map((item) =>
        el("option", {
          value: item.id,
          selected: item.id === state.test.projectId,
          text: item.name,
        }),
      ),
    );
    const transport = el(
      "select",
      {
        "data-key": "test-transport",
        onchange: (event) => {
          state.test.transport = event.target.value;
        },
      },
      TRANSPORTS.map(([value, label]) =>
        el("option", { value, selected: value === state.test.transport, text: label }),
      ),
    );
    return el(
      "section",
      { class: "card" },
      el("header", {}, el("h2", { text: "Send a test alert" })),
      el(
        "div",
        { class: "body" },
        state.test.result ? notice(state.test.result[0], state.test.result[1]) : null,
        el(
          "form",
          {
            class: "form",
            onsubmit: (event) => {
              event.preventDefault();
              sendTest();
            },
          },
          el("label", {}, "Project", project),
          el("label", {}, "Send through", transport),
          el("button", {
            class: "primary",
            type: "submit",
            "data-key": "test-send",
            text: "Send test alert",
          }),
        ),
      ),
    );
  }

  function dashboardView() {
    const overview = state.overview;
    const enabled = overview.monitors.filter((monitor) => monitor.enabled);
    const children = [
      el(
        "div",
        { class: "topbar" },
        el(
          "div",
          { class: "grow" },
          el("h1", { text: "Watchdog" }),
          el("div", {
            class: "small muted",
            text: "by NostrMash · Updated " + clock(overview.generatedAt),
          }),
        ),
        el("span", {
          class: "pill " + (overview.monitoringEnabled ? "ok" : "bad"),
          text: overview.monitoringEnabled ? "Checks on" : "Checks off",
        }),
        el("span", {
          class: "pill " + (overview.alertsEnabled ? "ok" : "warn"),
          text: overview.alertsEnabled ? "Alerts on" : "Alerts off",
        }),
        el("button", {
          type: "button",
          "data-key": "refresh",
          text: "Refresh",
          disabled: state.busy,
          onclick: () => refresh(true),
        }),
        el("button", { type: "button", text: "Sign out", onclick: () => signOut("") }),
      ),
    ];
    if (state.loadError) children.push(notice("warn", state.loadError));
    /* The answer to an action stays in view: the control that caused it may
       be far down the page. */
    if (state.message) {
      children.push(notice(state.message[0] + " pinned", state.message[1]));
    }
    if (!state.operator) {
      children.push(
        notice(
          "warn",
          "Signed in with the read token. Incidents, failed alerts and actions need the operator token.",
        ),
      );
    }
    children.push(summary(enabled));
    children.push(schedulerCard(overview, overview.generatedAt));
    if (state.operator) {
      children.push(openIncidentsCard(overview.generatedAt));
      children.push(timelineCard(overview.generatedAt));
    }
    children.push(monitorsCard(overview));
    if (state.operator) {
      children.push(
        el(
          "p",
          { class: "small" },
          el("a", { href: "/setup", text: "Set up a project" }),
        ),
        closedIncidentsCard(),
        deliveryCard(),
        failedCard(),
        testCard(overview),
      );
    }
    return children;
  }

  /* Redraws the dashboard and gives the focus back to the control that had it. */
  function render() {
    if (view === "public") return;
    const active = document.activeElement;
    const key = active && app.contains(active) ? active.dataset.key : undefined;
    if (!state.token) {
      const form = signInView();
      replace(app, form);
      form.querySelector("input").focus();
    } else if (!state.overview) {
      replace(app, el("p", { class: "muted", role: "status", text: "Loading\u2026" }));
    } else replace(app, dashboardView());
    if (!key) return;
    for (const node of app.querySelectorAll("[data-key]")) {
      if (node.dataset.key === key) {
        node.focus();
        break;
      }
    }
  }

  function startOperator() {
    state.token = storedToken();
    render();
    refresh(true);
    setInterval(() => {
      /* Redrawing would close a list the reader has open. */
      const choosing =
        app.contains(document.activeElement) && document.activeElement.tagName === "SELECT";
      if (!document.hidden && !choosing) refresh(false);
    }, 60000);
  }

  function startSetup() {
    const box = { token: storedToken(), revision: null, note: "", ready: null };
    const field = (key, label, type) =>
      el(
        "label",
        { class: "small" },
        label,
        el("input", { "data-key": key, type: type || "text", autocomplete: "off" }),
      );
    function value(key) {
      const node = app.querySelector("[data-key='" + key + "']");
      return node ? node.value.trim() : "";
    }
    async function call(path, body) {
      state.token = box.token;
      const result = await api(path, { method: "POST", body: Object.assign({ expectedRevision: box.revision }, body) });
      if (result.data && typeof result.data.revision === "number") box.revision = result.data.revision;
      if (!result.ok) box.note = (result.data && result.data.error) || "The change was rejected.";
      else box.note = "";
      return result;
    }
    async function draw() {
      const children = [
        el("h1", { text: "Set up a project" }),
        el("p", {
          class: "small muted",
          text: "Direct conversation is the default. A group is used only when you ask for one. This page does not send a test alert.",
        }),
      ];
      if (!box.token) {
        children.push(
          field("token", "Operator token", "password"),
          el("button", {
            type: "button",
            text: "Continue",
            onclick: () => {
              box.token = value("token");
              storeToken(box.token);
              draw();
            },
          }),
        );
      } else {
        children.push(
          field("project", "Project id"),
          field("name", "Project name"),
          field("monitor", "Monitor id"),
          field("monitorName", "Monitor name"),
          field("url", "HTTPS URL"),
          field("recipient", "Recipient public key"),
          el("label", { class: "small" }, el("input", { "data-key": "group", type: "checkbox" }), " Use a group conversation"),
          field("groupName", "Group name"),
          el("button", {
            type: "button",
            text: "Save",
            onclick: save,
          }),
        );
      }
      if (box.note) children.push(el("p", { class: "notice warn", text: box.note }));
      if (box.ready) {
        children.push(el("pre", { text: JSON.stringify(box.ready, null, 2) }));
      }
      children.push(el("p", { class: "small" }, el("a", { href: "/dashboard", text: "Dashboard" })));
      replace(app, children);
    }
    async function save() {
      const project = value("project");
      const created = await call("/v1/operator/projects", { id: project, name: value("name") });
      if (!created.ok) return draw();
      const monitor = await call("/v1/operator/monitors", {
        id: value("monitor"),
        project,
        name: value("monitorName"),
        url: value("url"),
      });
      if (!monitor.ok) return draw();
      const sender = await call("/v1/operator/credentials/generate", {
        project,
        purpose: "nostr_sender",
        attach: true,
      });
      if (!sender.ok) return draw();
      const route = await call("/v1/operator/routes", {
        project,
        recipient: value("recipient"),
        conversation: app.querySelector("[data-key='group']").checked ? "group" : "direct",
        groupName: value("groupName"),
      });
      if (!route.ok) return draw();
      state.token = box.token;
      const status = await api("/v1/operator/onboarding?project=" + encodeURIComponent(project));
      box.ready = status.data;
      if (box.ready) box.ready.senderPublicKey = sender.data.publicKey || "";
      draw();
    }
    state.token = box.token;
    draw();
  }

  if (view === "public") startPublic();
  else if (view === "setup") startSetup();
  else startOperator();
})();
