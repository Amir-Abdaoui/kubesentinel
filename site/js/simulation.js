import { $, $$, clamp, esc, fmt, hashString, pick, reduced, seededRandom } from "./util.js";

const FEATURES = [
  "n_exec", "n_unique_proc", "n_shell", "n_connect", "n_unique_dst", "n_unique_ports",
  "n_external_conn", "n_sensitive_open", "n_write_sensitive", "n_alerts", "max_priority",
];
const SHELLS = new Set(["sh", "bash", "dash", "zsh", "ash"]);
const PRIORITIES = ["Debug", "Informational", "Notice", "Warning", "Error", "Critical", "Alert", "Emergency"];
const RULE_TEXT = {
  shell_spawned_in_container: "shell spawned in container",
  external_burst: "external connection burst",
  shell_with_external_conn: "shell with external connection",
  sensitive_file_read: "sensitive file read",
  write_to_sensitive_path: "write to sensitive path",
  falco_warning_or_higher: "Falco warning or higher",
};
const SENSITIVE_FILES = ["/var/run/secrets/kubernetes.io/serviceaccount/token", "/etc/shadow", "/etc/passwd"];
const WRITE_TARGETS = ["/etc/ld.so.preload", "/etc/cron.d/x", "/usr/bin/payload"];
const BENIGN_EVENTS = ["exec nginx", "connect 10.96.1.3:5432", "open /var/log/app.log", "connect 10.96.0.2:443", "exec python"];
const BACKGROUND_PODS = ["api-client", "worker", "poller", "victim-web"];
const ATTACK_TARGETS = ["attacker", "apiserver", "host"];
// Visual routing only: credential theft talks to the API server, container escape reaches the node.
const TARGET_BY_SCENARIO = { credential_theft: "apiserver", container_escape: "host" };

const NODES = {
  "victim-web": { x: 300, y: 190, kind: "pod", label: "victim-web", idle: "healthy" },
  "api-client": { x: 110, y: 95, kind: "pod", label: "api-client", idle: "healthy" },
  worker: { x: 110, y: 285, kind: "pod", label: "worker", idle: "healthy" },
  poller: { x: 300, y: 330, kind: "pod", label: "poller", idle: "healthy" },
  apiserver: { x: 480, y: 90, kind: "node", label: "kube-apiserver", idle: "control plane" },
  host: { x: 480, y: 300, kind: "node", label: "node host", idle: "node" },
  attacker: { x: 580, y: 190, kind: "external", label: "attacker", idle: "external" },
};
const BENIGN_LINKS = [["api-client", "victim-web"], ["worker", "victim-web"], ["poller", "worker"]];

const LEAD_IN_S = 2;
const EXPLAIN_DELAY_S = 0.4;
const ISOLATE_DELAY_S = 0.8;
const EVIDENCE_DELAY_S = 0.5;
const HOLD_S = 3.5;
const NEXT_DELAY_S = 1.2;
const DEFAULT_CUT_OFFSET_S = 2.7;
const EVENT_CAP = 220;
const FEED_LIMIT = 10;
const SVG_NS = "http://www.w3.org/2000/svg";

function svgEl(tag, attrs = {}, parent) {
  const node = document.createElementNS(SVG_NS, tag);
  for (const [key, value] of Object.entries(attrs)) node.setAttribute(key, value);
  parent?.append(node);
  return node;
}

function drawLink(parent, fromId, toId, className) {
  const from = NODES[fromId];
  const to = NODES[toId];
  return svgEl("line", { x1: from.x, y1: from.y, x2: to.x, y2: to.y, class: className }, parent);
}

function drawCross(parent, fromId, toId) {
  const from = NODES[fromId];
  const to = NODES[toId];
  const mx = (from.x + to.x) / 2;
  const my = (from.y + to.y) / 2;
  const s = 11;
  const group = svgEl("g", { class: "xmark" }, parent);
  svgEl("line", { x1: mx - s, y1: my - s, x2: mx + s, y2: my + s }, group);
  svgEl("line", { x1: mx - s, y1: my + s, x2: mx + s, y2: my - s }, group);
  return group;
}

function regularPolygonPoints(radius, sides, rotationDeg) {
  return Array.from({ length: sides }, (_, i) => {
    const angle = ((rotationDeg + (360 / sides) * i) * Math.PI) / 180;
    return `${(radius * Math.cos(angle)).toFixed(2)},${(radius * Math.sin(angle)).toFixed(2)}`;
  }).join(" ");
}

function drawBody(group, kind, radius) {
  if (kind === "pod") {
    return svgEl("rect", { class: "body", x: -radius, y: -radius, width: radius * 2, height: radius * 2, rx: 14 }, group);
  }
  if (kind === "external") {
    return svgEl("polygon", { class: "body", points: regularPolygonPoints(radius, 4, 45) }, group);
  }
  return svgEl("polygon", { class: "body", points: regularPolygonPoints(radius, 6, 30) }, group);
}

function drawNode(parent, id, node) {
  const radius = node.kind === "pod" ? 34 : 28;
  const group = svgEl("g", { class: `node ${node.kind}`, transform: `translate(${node.x} ${node.y})`, "data-id": id }, parent);
  svgEl("circle", { class: "halo", r: radius }, group);
  svgEl("circle", { class: "shield", r: radius + 12 }, group);
  drawBody(group, node.kind, radius);
  svgEl("text", { class: "name", y: radius + 24, "text-anchor": "middle" }, group).textContent = node.label;
  const status = svgEl("text", { class: "status", y: radius + 44, "text-anchor": "middle" }, group);
  status.textContent = node.idle;
  return { group, status };
}

function createCluster(svg) {
  svg.querySelectorAll(":scope > :not(title)").forEach((child) => child.remove());
  const linkLayer = svgEl("g", {}, svg);
  const benign = BENIGN_LINKS.map(([from, to]) => ({
    line: drawLink(linkLayer, from, to, "link benign"),
    touchesVictim: from === "victim-web" || to === "victim-web",
  }));
  const attack = {};
  const cuts = {};
  for (const target of ATTACK_TARGETS) {
    attack[target] = drawLink(linkLayer, "victim-web", target, "link attack");
    cuts[target] = drawCross(linkLayer, "victim-web", target);
  }
  const nodes = {};
  for (const [id, node] of Object.entries(NODES)) nodes[id] = drawNode(svg, id, node);
  const packetLayer = svgEl("g", {}, svg);
  return { benign, attack, cuts, nodes, packetLayer };
}

function windowEvents(rep, start, span, rnd) {
  const vector = Object.fromEntries(FEATURES.map((name, i) => [name, rep.vector[i]]));
  const procs = rep.procs.filter((proc) => /^[a-z][\w.-]*$/i.test(proc) && !SHELLS.has(proc));
  const shell = rep.procs.find((proc) => SHELLS.has(proc)) ?? "sh";
  const ports = rep.ports.map(Number).filter(Boolean);
  const externalShare = vector.n_connect ? Math.min(vector.n_external_conn, vector.n_connect) / vector.n_connect : 0;

  const groups = [
    { count: Math.max(vector.n_exec - vector.n_shell, 0), make: () => ({ tone: "info", text: `exec ${procs.length ? pick(procs, rnd) : "python"}` }) },
    { count: vector.n_shell, make: () => ({ tone: "warn", text: `exec ${shell} (interactive shell)` }) },
    {
      count: vector.n_connect,
      make: (i) => {
        const external = rnd() < externalShare;
        const dst = external
          ? `203.0.113.${1 + Math.floor(rnd() * 29)}`
          : `10.96.${Math.floor(rnd() * 3)}.${1 + Math.floor(rnd() * 4)}`;
        const port = ports.length ? ports[i % ports.length] : 443;
        return { tone: external ? "bad" : "ok", text: `connect ${dst}:${port}` };
      },
    },
    { count: vector.n_sensitive_open, make: () => ({ tone: "warn", text: `open ${pick(SENSITIVE_FILES, rnd)}` }) },
    { count: vector.n_write_sensitive, make: () => ({ tone: "bad", text: `write ${pick(WRITE_TARGETS, rnd)}` }) },
    { count: vector.n_alerts, make: () => ({ tone: "warn", text: `falco rule fired (${PRIORITIES[vector.max_priority] ?? "Notice"})` }) },
  ];

  const total = groups.reduce((sum, group) => sum + group.count, 0);
  const scale = total > EVENT_CAP ? EVENT_CAP / total : 1;
  const events = [];
  for (const group of groups) {
    const shown = group.count ? Math.max(1, Math.round(group.count * scale)) : 0;
    for (let i = 0; i < shown; i++) {
      events.push({ ...group.make(i), pod: "victim-web", t: start + rnd() * span * 0.92 });
    }
  }
  return { events, windowCount: total };
}

function ambientEvents(rnd, start, end) {
  const events = [];
  for (let t = 0.4; t < end; t += 0.5 + rnd() * 0.9) {
    const pod = pick(BACKGROUND_PODS, rnd);
    if (pod === "victim-web" && t >= start) continue;
    events.push({ t, pod, tone: "ok", text: pick(BENIGN_EVENTS, rnd) });
  }
  return events;
}

function verdictMarkup(rep, threshold, contained) {
  const flaggedBy = rep.score > threshold
    ? `Isolation Forest score above threshold (${fmt(threshold, 3)})`
    : "z-score guard: a feature sits far outside the training range";
  const rules = rep.rules.length ? rep.rules.map((rule) => RULE_TEXT[rule] ?? rule).join(", ") : "none";
  const response = contained
    ? "Response: pod labelled ks-quarantine=true, NetworkPolicy deny-all applied, evidence saved with a SHA-256 manifest."
    : `No automatic quarantine: ${rep.severity} severity. Only high severity is contained; this alert goes to a human.`;
  return `
    <div class="verdict-head">
      <span class="sev sev-${rep.severity === "high" ? "high" : "medium"}">${esc(rep.severity)}</span>
      <span class="vtech">${esc(rep.technique)}</span>
    </div>
    <h3>${esc(rep.label)}</h3>
    <dl>
      <div><dt>Tactic</dt><dd>${esc(rep.tactic)}</dd></div>
      <div><dt>CWE</dt><dd>${esc(rep.cwe)}</dd></div>
      <div><dt>Anomaly score</dt><dd>${fmt(rep.score, 3)} (threshold ${fmt(threshold, 3)})</dd></div>
      <div><dt>Flagged by</dt><dd>${esc(flaggedBy)}</dd></div>
      <div class="wide"><dt>Rules fired</dt><dd>${esc(rules)}</dd></div>
    </dl>
    <p class="response">${esc(response)}</p>`;
}

function makePlan(scenario, meta, cutOffset) {
  const rep = scenario.representative;
  const rnd = seededRandom(hashString(scenario.key));
  const start = LEAD_IN_S;
  const detect = start + rep.ttd;
  const contained = rep.severity === "high";
  const cut = contained ? detect + cutOffset : null;
  const end = (cut ?? detect) + HOLD_S;
  const window = windowEvents(rep, start, rep.ttd, rnd);
  const events = [...window.events, ...ambientEvents(rnd, start, end)].sort((a, b) => a.t - b.t);
  return {
    scenario,
    rep,
    start,
    detect,
    contained,
    cut,
    end,
    events,
    windowCount: window.windowCount,
    target: TARGET_BY_SCENARIO[scenario.key] ?? "attacker",
    techniques: [...rep.technique.matchAll(/T\d{4}(?:\.\d{3})?/g)].map((match) => match[0]),
    verdict: verdictMarkup(rep, meta.threshold, contained),
    note: noteFor(scenario, rep, contained),
  };
}

function noteFor(scenario, rep, contained) {
  const base = `Replaying recorded run ${rep.run} of ${scenario.runs} for ${scenario.name}. Detected in ${scenario.detected}/${scenario.runs} runs, median ${fmt(scenario.ttd_p50)} s.`;
  const gate = contained ? "" : " Medium severity, so the responder would alert a human instead of quarantining.";
  return `${base}${gate} The event stream is rebuilt from that run's window counts (very large windows are sampled). Score, rules and timings are recorded values; the isolation delay after labelling is the measured median from the containment runs.`;
}

function paintCluster(cluster, plan, t) {
  const started = t >= plan.start;
  const cut = plan.cut !== null && t >= plan.cut;
  const live = started && !cut;
  const isolated = plan.contained && t >= plan.detect + ISOLATE_DELAY_S;

  for (const target of ATTACK_TARGETS) {
    const active = target === plan.target;
    const line = cluster.attack[target];
    line.classList.toggle("live", active && live);
    line.classList.toggle("cut", active && cut);
    line.classList.toggle("idle", !active);
    cluster.cuts[target].classList.toggle("shown", active && cut);
  }

  const targetNode = cluster.nodes[plan.target];
  targetNode.group.classList.toggle("target", live);
  targetNode.status.textContent = cut ? "unreachable" : started ? "contacted" : NODES[plan.target].idle;

  const victim = cluster.nodes["victim-web"];
  victim.group.classList.toggle("hot", started && !isolated);
  victim.group.classList.toggle("isolated", isolated);
  victim.status.textContent = isolated
    ? "quarantined"
    : started
      ? (plan.contained ? "under attack" : "under attack, not quarantined")
      : "healthy";

  for (const link of cluster.benign) link.line.classList.toggle("dimmed", isolated && link.touchesVictim);
}

function updatePackets(cluster, state, plan, t, simDt) {
  const live = t >= plan.start && (plan.cut === null || t < plan.cut);
  if (live && Math.random() < simDt * 2.5) {
    state.packets.push({ el: svgEl("circle", { class: "packet", r: 4 }, cluster.packetLayer), u: 0 });
  }
  const from = NODES["victim-web"];
  const to = NODES[plan.target];
  state.packets = state.packets.filter((packet) => {
    packet.u += simDt * 0.9;
    if (packet.u >= 1) {
      packet.el.remove();
      return false;
    }
    packet.el.setAttribute("cx", from.x + (to.x - from.x) * packet.u);
    packet.el.setAttribute("cy", from.y + (to.y - from.y) * packet.u);
    return true;
  });
}

function clearPackets(state) {
  state.packets.forEach((packet) => packet.el.remove());
  state.packets = [];
}

function paintFeed(state, plan, t, feed) {
  if (t < state.lastT) {
    feed.replaceChildren();
    state.cursor = 0;
  }
  state.lastT = t;
  while (state.cursor < plan.events.length && plan.events[state.cursor].t <= t) {
    const event = plan.events[state.cursor++];
    const item = document.createElement("li");
    item.className = `ev ${event.tone}`;
    item.innerHTML = `<span class="ev-t">${fmt(event.t)} s</span><span class="ev-pod">${esc(event.pod)}</span><code>${esc(event.text)}</code>`;
    feed.prepend(item);
    while (feed.children.length > FEED_LIMIT) feed.lastElementChild.remove();
  }
}

function paintStages(items, plan, t) {
  const times = [
    0,
    plan.start,
    plan.detect,
    plan.detect + EXPLAIN_DELAY_S,
    plan.contained ? plan.detect + ISOLATE_DELAY_S : null,
    plan.contained ? plan.cut + EVIDENCE_DELAY_S : null,
  ];
  let current = -1;
  times.forEach((time, i) => {
    if (time !== null && t >= time) current = i;
  });
  items.forEach((item, i) => {
    const time = times[i];
    const skipped = time === null;
    item.classList.toggle("done", !skipped && i < current);
    item.classList.toggle("now", i === current);
    item.classList.toggle("skipped", skipped);
    item.querySelector(".stage-t").textContent = skipped
      ? "not auto-contained"
      : i === 0
        ? "before attack"
        : `+${fmt(time - plan.start)} s`;
  });
}

function buildTimelineMarks(timeline, plan) {
  const marks = [
    { name: "attack", t: plan.start, tone: "attack" },
    { name: "detected", t: plan.detect, tone: "alert" },
  ];
  if (plan.contained) {
    marks.push({ name: "labelled", t: plan.detect + ISOLATE_DELAY_S, tone: "ok" });
    marks.push({ name: "cut", t: plan.cut, tone: "cut" });
  }
  timeline.items = marks.map((mark, i) => {
    const el = document.createElement("span");
    el.className = `tl-mark ${mark.tone} ${i % 2 ? "down" : "up"}`;
    el.style.setProperty("--x", `${(mark.t / plan.end) * 100}%`);
    el.innerHTML = `<i></i><b>${esc(mark.name)} +${fmt(mark.t - plan.start)} s</b>`;
    return { el, t: mark.t };
  });
  timeline.marks.replaceChildren(...timeline.items.map((item) => item.el));
}

function paintTimeline(timeline, plan, t) {
  timeline.fill.style.width = `${clamp(t / plan.end, 0, 1) * 100}%`;
  for (const item of timeline.items) item.el.classList.toggle("reached", t >= item.t);
}

function paintGauge(gauge, plan, t) {
  const scored = t >= plan.detect;
  const ramp = clamp((t - plan.detect) / 0.6, 0, 1);
  const value = scored ? plan.rep.score * ramp : 0;
  gauge.fill.style.width = `${value * 100}%`;
  gauge.fill.classList.toggle("alert", scored);
  gauge.value.textContent = scored ? `score ${fmt(value, 3)}` : "waiting for a scored window";
}

function paintFeatures(rows, plan, t) {
  const rep = plan.rep;
  const progress = t >= plan.detect ? 1 : clamp((t - plan.start) / (plan.detect - plan.start), 0, 1);
  const scale = Math.log1p(Math.max(1, ...rep.vector));
  rows.forEach((row, i) => {
    const value = t < plan.start ? 0 : Math.round(rep.vector[i] * progress);
    const deviation = t >= plan.detect ? rep.deviations.find((d) => d.feature === FEATURES[i]) : undefined;
    row.value.textContent = String(value);
    row.bar.style.width = `${(Math.log1p(value) / scale) * 100}%`;
    row.bar.parentElement.classList.toggle("flag", Boolean(deviation) && Math.abs(deviation.z) >= 2);
    row.z.textContent = deviation ? `z ${fmt(deviation.z)}` : "";
  });
}

function paintVerdict(els, plan, t) {
  const alerting = t >= plan.detect;
  els.idle.hidden = alerting;
  els.alert.hidden = !alerting;
  els.verdict.dataset.state = alerting ? "alert" : "idle";
  els.idleText.textContent = t < plan.start
    ? "Baseline: the four pods behave normally."
    : "Collecting a 10-second behaviour window for victim-web…";
}

export function initSimulation(data) {
  const scenarios = data.scenarios.filter((s) => s.representative);
  const cutOffset = data.containment?.cut_offset_median_s ?? DEFAULT_CUT_OFFSET_S;
  const section = $("#simulation");
  const chips = $("#scenario-list");
  const feed = $("#feed");
  const stageItems = $$("#stages li");
  const cluster = createCluster($("#cluster"));
  const featureRows = buildFeatureRows($("#features"));
  const verdictEls = {
    verdict: $("#verdict"),
    idle: $("#verdict-idle"),
    idleText: $("#verdict-idle-text"),
    alert: $("#verdict-alert"),
  };
  const gauge = { fill: $("#gauge-fill"), value: $("#gauge-value") };
  const timeline = { fill: $("#timeline-fill"), marks: $("#timeline-marks"), items: [] };
  const playButton = $("#play");

  $("#gauge-threshold").textContent = `threshold ${fmt(data.meta.threshold, 3)}`;
  $("#gauge-mark").style.left = `${data.meta.threshold * 100}%`;

  chips.innerHTML = scenarios
    .map((s, i) => `<button type="button" class="chip" data-index="${i}" aria-pressed="false">
      <span class="chip-name">${esc(s.name)}</span><span class="chip-id">${esc(s.expected[0])}</span><span class="chip-rate">${s.detected}/${s.runs}</span>
    </button>`)
    .join("");

  const state = {
    index: 0,
    plan: null,
    t: 0,
    playing: false,
    userToggled: false,
    speed: 1,
    last: 0,
    cursor: 0,
    lastT: 0,
    detectSent: false,
    packets: [],
  };

  function setPlayLabel() {
    playButton.textContent = state.playing ? "Pause" : "Play";
  }

  function select(index) {
    state.index = index;
    state.plan = makePlan(scenarios[index], data.meta, cutOffset);
    buildTimelineMarks(timeline, state.plan);
    state.t = reduced ? state.plan.end : 0;
    state.cursor = 0;
    state.lastT = 0;
    state.detectSent = false;
    feed.replaceChildren();
    clearPackets(state);
    $("#window-count").textContent = `${state.plan.windowCount} events in the scored window`;
    $("#verdict-alert").innerHTML = state.plan.verdict;
    $("#sim-note").textContent = state.plan.note;
    chips.querySelectorAll(".chip").forEach((chip) => {
      chip.setAttribute("aria-pressed", String(Number(chip.dataset.index) === index));
    });
  }

  function replay() {
    state.t = 0;
    state.cursor = 0;
    state.lastT = 0;
    state.detectSent = false;
    feed.replaceChildren();
    clearPackets(state);
    state.playing = true;
    setPlayLabel();
  }

  function frame(now) {
    const dt = state.last ? Math.min((now - state.last) / 1000, 0.1) : 0;
    state.last = now;
    const simDt = state.playing ? dt * state.speed : 0;
    state.t += simDt;

    if (state.playing && state.t >= state.plan.end + NEXT_DELAY_S) {
      select((state.index + 1) % scenarios.length);
    }

    const plan = state.plan;
    if (!state.detectSent && state.t >= plan.detect) {
      state.detectSent = true;
      document.dispatchEvent(new CustomEvent("ks:detect", { detail: { techniques: plan.techniques } }));
    }

    paintCluster(cluster, plan, state.t);
    updatePackets(cluster, state, plan, state.t, simDt);
    paintFeed(state, plan, state.t, feed);
    paintStages(stageItems, plan, state.t);
    paintTimeline(timeline, plan, state.t);
    paintGauge(gauge, plan, state.t);
    paintFeatures(featureRows, plan, state.t);
    paintVerdict(verdictEls, plan, state.t);
    $("#clock").textContent = state.t < plan.start
      ? `Baseline · ${plan.scenario.name}`
      : `+${fmt(state.t - plan.start)} s after attack start`;
    requestAnimationFrame(frame);
  }

  chips.addEventListener("click", (event) => {
    const chip = event.target.closest("[data-index]");
    if (!chip) return;
    select(Number(chip.dataset.index));
    state.playing = !reduced;
    setPlayLabel();
  });

  playButton.addEventListener("click", () => {
    state.userToggled = true;
    state.playing = !state.playing;
    setPlayLabel();
  });

  $("#replay").addEventListener("click", () => {
    state.userToggled = true;
    replay();
  });

  $("#speed").addEventListener("change", (event) => {
    state.speed = Number(event.target.value);
  });

  document.addEventListener("ks:select", ({ detail }) => {
    const index = scenarios.findIndex((s) => s.key === detail.key);
    if (index < 0) return;
    select(index);
    state.playing = !reduced;
    setPlayLabel();
    section.scrollIntoView({ behavior: reduced ? "auto" : "smooth", block: "start" });
  });

  const autoplay = new IntersectionObserver((entries) => {
    if (!entries.some((entry) => entry.isIntersecting)) return;
    autoplay.disconnect();
    if (reduced || state.userToggled) return;
    state.playing = true;
    setPlayLabel();
  }, { threshold: 0.3 });
  autoplay.observe(section);

  select(0);
  setPlayLabel();
  requestAnimationFrame(frame);
}

function buildFeatureRows(list) {
  list.innerHTML = FEATURES.map((name) => `<li class="feat"><span>${name}</span><span class="trk"><i></i></span><b>0</b><em></em></li>`).join("");
  return $$("li", list).map((row) => ({
    bar: row.querySelector("i"),
    value: row.querySelector("b"),
    z: row.querySelector("em"),
  }));
}
