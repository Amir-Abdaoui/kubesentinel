import { initHero } from "./hero.js";
import { renderMatrix } from "./matrix.js";
import { renderResults } from "./results.js";
import { initSimulation } from "./simulation.js";
import { $, fmt } from "./util.js";

function renderKpis({ meta, scenarios, benign }) {
  const medians = scenarios.map((s) => s.ttd_p50).filter(Number.isFinite);
  $("#kpi-detected").textContent = `${meta.detected_runs}/${meta.attack_runs}`;
  $("#kpi-ttd").textContent = `${fmt(Math.min(...medians))}–${fmt(Math.max(...medians))} s`;
  $("#kpi-scenarios").textContent = String(scenarios.length);
  $("#kpi-benign").textContent = `${fmt(benign.per_hour)}/h`;
}

initHero();

fetch("data/replay.json")
  .then((response) => {
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    return response.json();
  })
  .then((data) => {
    renderKpis(data);
    renderMatrix(data);
    initSimulation(data);
    renderResults(data);
  })
  .catch((error) => {
    $("#status").textContent = `Could not load the recorded benchmark (${error.message}). Regenerate data/replay.json with site/scripts/export_replay.py.`;
  });
