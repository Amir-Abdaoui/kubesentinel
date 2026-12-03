import { el } from './util.js';

export function initResults(data) {
  renderDetection(data.scenarios);
  renderContainment(data.containment, data.scenarios);
  renderBenign(data.benign);
  renderOffline(data.offline_false_alarms);
}

function renderDetection(scenarios) {
  const list = document.getElementById('detection-bars');
  list.replaceChildren(
    ...scenarios.map((scenario) => {
      const row = el('div', 'detect-row');
      const track = el('span', 'track');
      const fill = el('span', 'bar-fill');
      fill.style.setProperty('--value', String((scenario.detected / scenario.runs) * 100));
      track.append(fill);
      row.append(
        el('span', 'detect-name', scenario.name),
        track,
        el('span', 'detect-value', `${scenario.detected}/${scenario.runs} · p50 ${scenario.ttd_p50.toFixed(1)} s`),
      );
      return row;
    }),
  );
}

function renderContainment(containment, scenarios) {
  const scenario = scenarios.find((item) => item.key === containment.scenario);
  const runs = containment.runs;
  const cells = [
    [`${containment.labelled}/${runs}`, 'pods labelled'],
    [`${containment.cut}/${runs}`, 'network cuts'],
    [`${containment.evidence_verified}/${runs}`, 'evidence snapshots'],
    [`${containment.label_median_s.toFixed(2)} s`, 'median to label'],
    [`${containment.cut_median_s.toFixed(2)} s`, 'median to network cut'],
    [`+${containment.cut_offset_median_s.toFixed(2)} s`, 'median cut after label'],
  ];

  document.getElementById('containment-grid').replaceChildren(
    ...cells.map(([value, label]) => {
      const cell = el('div', 'stat-cell');
      cell.append(el('span', 'stat-num', value), el('span', 'stat-label', label));
      return cell;
    }),
  );
  document.getElementById('containment-caption').textContent =
    `${scenario.name} on the cluster in enforce mode, ${runs} runs.`;
}

function renderBenign(benign) {
  const types = Object.entries(benign.labels)
    .map(([name, count]) => `${name} (${count})`)
    .join(', ');
  const block = document.getElementById('benign-block');
  const quarantined = benign.high === 0 ? 'none' : String(benign.high);

  block.replaceChildren(
    el('h3', 'subhead', 'Benign traffic'),
    el(
      'p',
      null,
      `${benign.alerts} alerts in ${benign.minutes} minutes of benign traffic: ${benign.per_hour.toFixed(1)} per hour, ${quarantined} would have been quarantined.`,
    ),
    el('p', 'detail', `Types: ${types}.`),
  );
}

function renderOffline(rows) {
  const list = document.getElementById('offline-rows');
  list.replaceChildren(
    ...rows.map(([name, percent, label]) => {
      const row = el('div', 'offline-row');
      const track = el('span', 'track');
      const fill = el('span', 'bar-fill');
      fill.style.setProperty('--value', String(percent));
      track.append(fill);
      row.append(el('span', 'detect-name', name), track, el('span', 'offline-value', label));
      return row;
    }),
  );
}
