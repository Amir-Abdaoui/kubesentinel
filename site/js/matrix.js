import { $, $$, esc, fmt } from "./util.js";

function coverageState(technique) {
  if (technique.detected === 0) return "missed";
  if (technique.high_severity === technique.runs) return "high";
  return "detected";
}

function tileMarkup(technique, data, scenarioNames) {
  const id = esc(technique.id);
  const name = esc(technique.name);

  if (!technique.runs) {
    const benignCount = data.benign.techniques[technique.id] ?? 0;
    const label = `${technique.id} ${technique.name}: no attack scenario yet. ${benignCount} benign alert${benignCount === 1 ? "" : "s"} in ${fmt(data.benign.minutes)} minutes.`;
    return `<article class="tile tile-none" data-tid="${id}" title="${esc(label)}" aria-label="${esc(label)}">
      <span class="tid">${id}</span><span class="tname">${name}</span>
    </article>`;
  }

  const primary = data.scenarios.find((s) => s.expected[0] === technique.id);
  const label = `${technique.id} ${technique.name}: detected in ${technique.detected} of ${technique.runs} runs, high severity in ${technique.high_severity}. Median time to detect ${fmt(technique.ttd_p50)} s. Select to replay ${scenarioNames[primary.key]}.`;
  return `<button type="button" class="tile tile-${coverageState(technique)}" data-tid="${id}" data-scenario="${esc(primary.key)}" title="${esc(label)}" aria-label="${esc(label)}">
    <span class="tbadge">${technique.detected}/${technique.runs}</span>
    <span class="tid">${id}</span>
    <span class="tname">${name}</span>
    <span class="tile-hits" hidden>Replayed ×<span></span></span>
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
}
