import { $, $$, esc, fmt, growBars, pct, revealWhenVisible } from "./util.js";

function tileMarkup(technique, data, scenarioNames) {
  const heading = `<span class="tid">${esc(technique.id)}</span><span class="tname">${esc(technique.name)}</span><span class="tcwe">${esc(technique.cwe)}</span>`;

  if (!technique.runs) {
    const benignCount = data.benign.techniques[technique.id] ?? 0;
    return `<article class="tile static" data-tid="${esc(technique.id)}">${heading}
      <p class="tile-note">Seen only on benign traffic: ${benignCount} alert${benignCount === 1 ? "" : "s"} in ${fmt(data.benign.minutes)} min. No attack scenario yet.</p>
    </article>`;
  }

  const primary = data.scenarios.find((s) => s.expected[0] === technique.id);
  return `<button type="button" class="tile" data-tid="${esc(technique.id)}" data-scenario="${esc(primary.key)}">
    ${heading}
    <span class="tstat"><span>Detected</span><b>${technique.detected}/${technique.runs}</b></span>
    <span class="tbar"><i data-w="${pct(technique.detected, technique.runs)}"></i></span>
    <span class="tstat"><span>High severity</span><b>${technique.high_severity}/${technique.runs}</b></span>
    <span class="tbar ok"><i data-w="${pct(technique.high_severity, technique.runs)}"></i></span>
    <span class="tfoot">p50 ${fmt(technique.ttd_p50)} s · Replay ${esc(scenarioNames[primary.key])} →</span>
    <span class="tile-hits" hidden>Detected in replay ×<span></span></span>
  </button>`;
}

export function renderMatrix(data) {
  const root = $("#matrix");
  const scenarioNames = Object.fromEntries(data.scenarios.map((s) => [s.key, s.name]));

  root.innerHTML = data.tactics
    .map((tactic) => {
      const tiles = data.techniques
        .filter((technique) => technique.tactic === tactic)
        .map((technique) => tileMarkup(technique, data, scenarioNames))
        .join("");
      return `<div class="tactic-col"><h3>${esc(tactic)}</h3>${tiles}</div>`;
    })
    .join("");
  $("#uncovered").innerHTML = data.uncovered_tactics.map((tactic) => `<li>${esc(tactic)}</li>`).join("");

  let sessionDetections = 0;

  root.addEventListener("click", (event) => {
    const tile = event.target.closest("[data-scenario]");
    if (tile) document.dispatchEvent(new CustomEvent("ks:select", { detail: { key: tile.dataset.scenario } }));
  });

  document.addEventListener("ks:detect", ({ detail }) => {
    sessionDetections += 1;
    $("#session-count").textContent = `Detections replayed this session: ${sessionDetections}`;
    for (const id of detail.techniques) {
      for (const tile of $$(`[data-tid="${id}"]`, root)) {
        tile.classList.add("hit");
        tile.dataset.hits = String(Number(tile.dataset.hits || 0) + 1);
        const counter = tile.querySelector(".tile-hits");
        if (counter) {
          counter.hidden = false;
          counter.querySelector("span").textContent = tile.dataset.hits;
        }
      }
    }
  });

  revealWhenVisible($("#attack"), () => growBars(root));
}
