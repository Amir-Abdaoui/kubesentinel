import { $, esc, fmt, growBars, revealWhenVisible, runGrid } from "./util.js";

function renderDetection(scenarios) {
  $("#detection").innerHTML = scenarios
    .map((s) => `<div class="row">
      <span>${esc(s.name)}</span>
      <div class="runs" role="img" aria-label="${s.detected} of ${s.runs} runs detected, ${s.high_severity} high severity">${runGrid(s.detected, s.high_severity, s.runs)}</div>
      <span>${s.detected}/${s.runs} · p50 ${fmt(s.ttd_p50)} s</span>
    </div>`)
    .join("");
}

function renderContainment(containment) {
  const stats = [
    [`${containment.labelled}/${containment.runs}`, "pods labelled by the responder"],
    [`${containment.cut}/${containment.runs}`, "network cuts measured"],
    [`${containment.evidence_verified}/${containment.runs}`, "evidence snapshots with verified SHA-256"],
    [`${fmt(containment.label_median_s, 2)} s`, "median attack start to label"],
    [`${fmt(containment.cut_median_s, 2)} s`, "median attack start to network cut"],
  ];
  $("#containment").innerHTML = stats
    .map(([value, label]) => `<div class="stat"><b>${esc(value)}</b><span>${esc(label)}</span></div>`)
    .join("");
  $("#containment-note").textContent = `Reverse shell on the cluster in enforce mode, ${containment.runs} runs, measured in data/containment_raw.json.`;
}

function renderBenign(benign) {
  const verdict = benign.high === 0 ? "none would have been quarantined" : `${benign.high} high severity`;
  const labels = Object.entries(benign.labels).map(([label, count]) => `${label} (${count})`).join(", ");
  $("#benign").innerHTML = `<p class="stat-line"><b>${benign.alerts}</b> alerts in ${fmt(benign.minutes)} minutes of benign traffic: <b>${fmt(benign.per_hour)} per hour</b>, ${esc(verdict)}.</p>
    <p class="note">${esc(labels)}</p>`;
}

function renderOfflineFalseAlarms(rows) {
  $("#fp").innerHTML = rows
    .map(([name, rate, count]) => `<div class="row">
      <span>${esc(name)}</span>
      <div class="trk" role="img" aria-label="${esc(count)}"><div class="fill ${rate > 0 ? "bad" : "ok"}" data-w="${Math.max(rate, 1)}"></div></div>
      <span>${esc(count)}</span>
    </div>`)
    .join("");
}

export function renderResults(data) {
  const { meta, scenarios } = data;
  renderDetection(scenarios);

  const notContained = scenarios.filter((s) => s.high_severity < s.runs).map((s) => s.name);
  $("#detection-note").textContent = `Detected: at least one alert in the window. Labelled: the expected ATT&CK technique (${meta.labelled_runs}/${meta.attack_runs}). Time to detect is measured from the attack start.${notContained.length ? ` Medium severity, so no automatic quarantine for: ${notContained.join(", ")}.` : ""}`;

  renderContainment(data.containment);
  renderBenign(data.benign);
  renderOfflineFalseAlarms(data.offline_false_alarms);

  revealWhenVisible($("#results"), () => growBars($("#results")));
}
