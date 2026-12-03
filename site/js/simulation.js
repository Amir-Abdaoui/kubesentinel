import { clamp, el, easeOut, emit, on } from './util.js';

const BASELINE_SECONDS = 2;
const FEATURES = [
  'n_exec',
  'n_unique_proc',
  'n_shell',
  'n_connect',
  'n_unique_dst',
  'n_unique_ports',
  'n_external_conn',
  'n_sensitive_open',
  'n_write_sensitive',
  'n_alerts',
  'max_priority',
];
const HEARTBEATS = [
  ['api-client', -1.6],
  ['worker', -0.9],
  ['poller', -0.3],
];
const ATTACK_PODS_EVENTS_START = 0.4;

export function initSimulation(data) {
  const dom = readDom();
  const scenarios = new Map(data.scenarios.map((scenario) => [scenario.key, scenario]));
  const threshold = data.meta.threshold;
  const featureScale = Math.max(1, ...data.scenarios.flatMap((scenario) => scenario.representative.vector));
  const featureRows = buildFeatureRows(dom.features);
  const state = {
    timeline: null,
    events: [],
    t: -BASELINE_SECONDS,
    speed: 1,
    playing: false,
    frameId: null,
    lastTs: null,
    renderedEvents: -1,
    scoredEmitted: false,
    run: null,
    scenarioKey: null,
  };

  dom.threshold.textContent = threshold.toFixed(3);
  dom.scoreTrack.style.setProperty('--threshold', String(threshold));
  const pillButtons = buildPicker(data.scenarios, dom.picker, (key) => selectScenario(key, true));

  dom.toggle.addEventListener('click', () => (state.playing ? pause() : play()));
  dom.restart.addEventListener('click', () => {
    rewind();
    play();
  });
  dom.speed.addEventListener('change', () => {
    state.speed = Number(dom.speed.value);
  });
  on('replay-request', (key) => selectScenario(key, true));

  selectScenario(data.scenarios[0].key, false);

  function selectScenario(key, autoplay) {
    const scenario = scenarios.get(key);
    if (!scenario) return;

    state.scenarioKey = key;
    state.run = scenario.representative;
    state.timeline = buildTimeline(scenario, data.containment);
    state.events = buildEvents(scenario, state.timeline);
    rewind();

    for (const [pillKey, button] of pillButtons) {
      button.setAttribute('aria-pressed', String(pillKey === key));
    }
    writeStepperTimes(state.timeline);

    if (autoplay) {
      play();
    } else {
      pause();
      renderFrame();
    }
  }

  function rewind() {
    state.t = -BASELINE_SECONDS;
    state.scoredEmitted = false;
    state.renderedEvents = -1;
  }

  function play() {
    if (!state.timeline) return;
    if (state.t >= state.timeline.end) rewind();

    state.playing = true;
    state.lastTs = null;
    if (state.frameId === null) {
      state.frameId = requestAnimationFrame(tick);
    }
    updateToggle();
  }

  function pause() {
    state.playing = false;
    updateToggle();
  }

  function tick(timestamp) {
    if (state.playing && state.lastTs !== null) {
      const elapsed = (timestamp - state.lastTs) / 1000;
      state.t = Math.min(state.timeline.end, state.t + elapsed * state.speed);
    }
    state.lastTs = timestamp;
    renderFrame();

    if (state.playing && state.t < state.timeline.end) {
      state.frameId = requestAnimationFrame(tick);
    } else {
      state.frameId = null;
      state.playing = false;
      updateToggle();
    }
  }

  function updateToggle() {
    const finished = state.t >= state.timeline.end;
    dom.toggle.disabled = finished;
    if (state.playing) {
      dom.toggle.textContent = 'Pause';
    } else {
      dom.toggle.textContent = state.t <= -BASELINE_SECONDS ? 'Play' : 'Resume';
    }
  }

  function renderFrame() {
    const { t, timeline, run } = state;
    const phaseIndex = currentPhaseIndex(timeline, t);
    const progress = t <= 0 ? 0 : clamp(t / timeline.scored, 0, 1);

    if (t >= timeline.scored && !state.scoredEmitted) {
      state.scoredEmitted = true;
      emit('scenario-scored', state.scenarioKey);
    }

    renderStepper(phaseIndex, timeline);
    dom.phaseLabel.textContent =
      t < 0 ? 'before attack' : `${timeline.phases[phaseIndex].label} · +${t.toFixed(1)} s after attack start`;
    renderPods(t, timeline);
    renderEvents(t);
    renderScore(run, progress, threshold);
    renderFeatures(run, progress);
    renderVerdict(t, run, timeline, threshold);
  }

  function renderStepper(phaseIndex, timeline) {
    timeline.phases.forEach((phase, index) => {
      const item = dom.steps.get(phase.key);
      const available = phase.at !== null;
      item.classList.toggle('is-unavailable', !available);
      item.classList.toggle('is-done', available && index < phaseIndex);
      item.classList.toggle('is-active', available && index === phaseIndex);
      if (index === phaseIndex) {
        item.setAttribute('aria-current', 'step');
      } else {
        item.removeAttribute('aria-current');
      }
    });
  }

  function writeStepperTimes(timeline) {
    timeline.phases.forEach((phase) => {
      dom.steps.get(phase.key).querySelector('.stepper-time').textContent = phase.time;
    });
  }

  function renderPods(t, timeline) {
    const attacking = t >= 0;
    const quarantined = timeline.contained !== null && t >= timeline.contained;

    setPod('victim-web', quarantined ? 'quarantined' : attacking ? 'under attack' : 'healthy', {
      'is-attacked': attacking && !quarantined,
      'is-quarantined': quarantined,
    });
    setPod('attacker', quarantined ? 'blocked' : attacking ? 'contacted' : 'external', {
      'is-contacted': attacking && !quarantined,
    });
    dom.attackLink.classList.toggle('is-contact', attacking && !quarantined);
    dom.attackLink.classList.toggle('is-cut', quarantined);
    dom.cutLabel.classList.toggle('is-visible', quarantined);
  }

  function setPod(name, stateText, classes) {
    const node = dom.podNodes.get(name);
    const label = node.querySelector('[data-pod-state]');
    if (label.textContent !== stateText) label.textContent = stateText;
    for (const [className, enabled] of Object.entries(classes)) {
      node.classList.toggle(className, enabled);
    }
  }

  function renderEvents(t) {
    const visible = state.events.filter((event) => event.at <= t);
    if (visible.length === state.renderedEvents) return;

    state.renderedEvents = visible.length;
    dom.eventList.replaceChildren(...visible.map(createEventItem));
    dom.eventCount.textContent = `${visible.length} events`;
    dom.eventList.scrollTop = dom.eventList.scrollHeight;
  }

  function renderScore(run, progress, threshold) {
    const score = progress >= 1 ? run.score : run.score * easeOut(progress);
    dom.scoreValue.textContent = score.toFixed(3);
    dom.scoreFill.style.width = `${score * 100}%`;
  }

  function renderFeatures(run, progress) {
    featureRows.forEach((row, index) => {
      const amount = run.vector[index] * progress;
      row.value.textContent = String(Math.round(amount));
      row.fill.style.width = `${(Math.log1p(amount) / Math.log1p(featureScale)) * 100}%`;
    });
  }

  function renderVerdict(t, run, timeline, threshold) {
    if (t < 0) {
      setVerdict('within normal range', 'normal', 'No alerts in the baseline window before the attack starts.');
    } else if (t < timeline.scored) {
      setVerdict('waiting for scored window', 'pending', 'Collecting a 10-second behaviour window for victim-web.');
    } else {
      const gate =
        run.score >= threshold
          ? 'The ML score crossed the displayed threshold.'
          : 'The ML score is below the displayed threshold; the alert came from the hybrid gate (model flag, two or more rules, or one strong rule).';
      const rules = run.rules.length ? `Rules matched: ${run.rules.join(', ')}.` : 'No rules matched in this run.';
      setVerdict('ANOMALY DETECTED', 'detected', `${gate} ${rules}`);
    }
  }

  function setVerdict(text, tone, detail) {
    if (dom.verdict.textContent !== text) dom.verdict.textContent = text;
    dom.verdict.className = `verdict verdict--${tone}`;
    dom.verdictDetail.textContent = detail;
  }
}

function readDom() {
  const steps = new Map(
    [...document.querySelectorAll('#stepper [data-phase]')].map((item) => [item.dataset.phase, item]),
  );
  const podNodes = new Map(
    [...document.querySelectorAll('#pod-graph [data-pod]')].map((node) => [node.dataset.pod, node]),
  );

  return {
    picker: document.getElementById('scenario-picker'),
    toggle: document.getElementById('sim-toggle'),
    restart: document.getElementById('sim-restart'),
    speed: document.getElementById('sim-speed'),
    phaseLabel: document.getElementById('phase-label'),
    steps,
    podNodes,
    attackLink: document.getElementById('attack-link'),
    cutLabel: document.getElementById('cut-label'),
    eventList: document.getElementById('event-list'),
    eventCount: document.getElementById('event-count'),
    threshold: document.getElementById('threshold-value'),
    scoreTrack: document.getElementById('score-track'),
    scoreValue: document.getElementById('score-value'),
    scoreFill: document.getElementById('score-fill'),
    verdict: document.getElementById('verdict'),
    verdictDetail: document.getElementById('verdict-detail'),
    features: document.getElementById('features'),
  };
}

function buildPicker(scenarios, container, onSelect) {
  const buttons = new Map();
  for (const scenario of scenarios) {
    const button = el('button', 'pill');
    button.type = 'button';
    button.setAttribute('aria-pressed', 'false');
    button.append(
      el('span', 'pill-name', scenario.name),
      el('span', 'pill-meta', `${scenario.expected[0]} ${scenario.detected}/${scenario.runs}`),
    );
    button.addEventListener('click', () => onSelect(scenario.key));
    buttons.set(scenario.key, button);
    container.append(button);
  }
  return buttons;
}

function buildFeatureRows(list) {
  return FEATURES.map((name) => {
    const item = el('li', 'feature');
    const fill = el('span', 'feature-fill');
    const value = el('span', 'feature-value', '0');
    const track = el('span', 'feature-track');
    track.append(fill);
    item.append(el('span', 'feature-name', name), track, value);
    list.append(item);
    return { fill, value };
  });
}

function buildTimeline(scenario, containment) {
  const scored = scenario.representative.ttd;
  const cutRecorded = containment && containment.scenario === scenario.key;
  const contained = cutRecorded ? Math.max(scored, containment.cut_median_s) : null;
  const containedTime = contained === null ? 'not on cluster' : `+${contained.toFixed(1)} s`;

  return {
    scored,
    contained,
    end: (contained ?? scored) + 2,
    phases: [
      { key: 'baseline', label: 'Baseline', at: -BASELINE_SECONDS, time: 'before attack' },
      { key: 'syscalls', label: 'Syscalls', at: 0, time: '+0.0 s' },
      { key: 'scored', label: 'Scored', at: scored, time: `+${scored.toFixed(1)} s` },
      { key: 'explained', label: 'Explained', at: scored, time: `+${scored.toFixed(1)} s` },
      { key: 'contained', label: 'Contained', at: contained, time: containedTime },
      { key: 'evidence', label: 'Evidence', at: contained, time: containedTime },
    ],
  };
}

function currentPhaseIndex(timeline, t) {
  let index = 0;
  timeline.phases.forEach((phase, position) => {
    if (phase.at !== null && t >= phase.at) index = position;
  });
  return index;
}

function buildEvents(scenario, timeline) {
  const run = scenario.representative;
  const events = HEARTBEATS.map(([pod, at]) => ({ at, pod, text: 'window baseline ok', kind: 'healthy' }));

  run.procs
    .filter((proc) => !/^\d+$/.test(proc))
    .forEach((proc, index) => {
      events.push({
        at: ATTACK_PODS_EVENTS_START + index * 0.6,
        pod: 'victim-web',
        text: `exec ${proc}`,
        kind: 'attack',
      });
    });

  run.ports.forEach((port, index) => {
    events.push({ at: 1.4 + index * 0.6, pod: 'victim-web', text: `connect :${port}`, kind: 'attack' });
  });

  run.rules.forEach((rule) => {
    events.push({ at: timeline.scored, pod: 'victim-web', text: `rule ${rule}`, kind: 'alert' });
  });

  if (timeline.contained !== null) {
    events.push({
      at: timeline.contained,
      pod: 'victim-web',
      text: 'NetworkPolicy deny-all applied',
      kind: 'action',
    });
  }

  return events.sort((a, b) => a.at - b.at);
}

function createEventItem(event) {
  const item = el('li', `event event--${event.kind}`);
  const sign = event.at < 0 ? '' : '+';
  item.append(
    el('span', 'event-time', `${sign}${event.at.toFixed(1)} s`),
    el('span', 'event-pod', event.pod),
    el('span', 'event-text', event.text),
  );
  return item;
}
