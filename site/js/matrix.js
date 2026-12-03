import { el, emit, on } from './util.js';

export function initMatrix(data) {
  const container = document.getElementById('matrix');
  const scenarios = new Map(data.scenarios.map((scenario) => [scenario.key, scenario]));
  const sessionCount = document.getElementById('session-count');
  const liveCards = new Map();
  let session = 0;

  for (const tactic of data.tactics) {
    const techniques = data.techniques.filter((technique) => technique.tactic === tactic);
    if (techniques.length === 0) continue;

    const group = el('section', 'tactic-group');
    group.append(el('h3', 'tactic-title', tactic));

    const grid = el('div', 'technique-grid');
    for (const technique of techniques) {
      grid.append(technique.runs > 0 ? buildCard(technique) : buildBenignCard(technique));
    }
    group.append(grid);
    container.append(group);
  }

  const uncovered = document.getElementById('uncovered');
  uncovered.replaceChildren(...data.uncovered_tactics.map((tactic) => el('li', null, tactic)));

  on('scenario-scored', (key) => {
    session += 1;
    sessionCount.textContent = `Detections replayed this session: ${session}`;
    sessionCount.classList.remove('is-bumped');
    void sessionCount.offsetWidth;
    sessionCount.classList.add('is-bumped');

    for (const { card, live, scenarioKeys, count } of liveCards.values()) {
      if (!scenarioKeys.includes(key)) continue;
      const nextCount = count + 1;
      liveCards.get(card.dataset.technique).count = nextCount;
      live.textContent = `Detected in replay ×${nextCount}`;
      live.classList.add('is-hit');
      card.classList.remove('is-lit');
      void card.offsetWidth;
      card.classList.add('is-lit');
    }
  });

  function buildCard(technique) {
    const card = el('article', 'technique-card');
    card.dataset.technique = technique.id;

    const scenarioKey = technique.scenarios[0];
    const scenario = scenarios.get(scenarioKey);
    const replayButton = el('button', 'replay-link', `Replay ${scenario.name} →`);
    replayButton.type = 'button';
    replayButton.addEventListener('click', () => {
      emit('replay-request', scenarioKey);
      document.getElementById('simulation').scrollIntoView({ block: 'start' });
    });

    const meta = el('p', 'tech-meta', `p50 ${technique.ttd_p50.toFixed(1)} s · `);
    meta.append(replayButton);
    const live = el('p', 'tech-live', 'Detected in replay ×0');

    card.append(
      el('p', 'tech-id', technique.id),
      el('h4', 'tech-name', technique.name),
      el('p', 'tech-cwe', technique.cwe),
      barRow('Detected', technique.detected, technique.runs, 'bar-fill'),
      barRow('High severity', technique.high_severity, technique.runs, 'bar-fill bar-fill--high'),
      meta,
      live,
    );

    liveCards.set(technique.id, { card, live, scenarioKeys: technique.scenarios, count: 0 });
    return card;
  }

  function buildBenignCard(technique) {
    const count = data.benign.techniques[technique.id] ?? 0;
    const card = el('article', 'technique-card technique-card--benign');
    card.append(
      el('p', 'tech-id', technique.id),
      el('h4', 'tech-name', technique.name),
      el('p', 'tech-cwe', technique.cwe),
      el(
        'p',
        'tech-benign',
        `Seen only on benign traffic: ${count} alerts in ${data.benign.minutes} min. No attack scenario yet.`,
      ),
    );
    return card;
  }
}

function barRow(label, count, total, fillClass) {
  const row = el('div', 'bar-row');
  const track = el('span', 'track');
  const fill = el('span', fillClass);
  fill.style.setProperty('--value', String(total ? (count / total) * 100 : 0));
  track.append(fill);
  row.append(el('span', 'bar-label', label), track, el('span', 'bar-count', `${count}/${total}`));
  return row;
}
