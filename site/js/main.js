import { loadReplayData } from './util.js';
import { initMatrix } from './matrix.js';
import { initResults } from './results.js';
import { initSimulation } from './simulation.js';

function initNav() {
  const header = document.querySelector('.site-header');
  const toggle = header.querySelector('.nav-toggle');
  const setOpen = (open) => {
    header.dataset.open = String(open);
    toggle.setAttribute('aria-expanded', String(open));
  };

  toggle.addEventListener('click', () => setOpen(header.dataset.open !== 'true'));
  header.querySelectorAll('.nav-links a').forEach((link) => link.addEventListener('click', () => setOpen(false)));
}

function initReveal() {
  const sections = document.querySelectorAll('[data-reveal]');

  if (!('IntersectionObserver' in window)) {
    sections.forEach((section) => section.classList.add('is-visible'));
    return;
  }

  const observer = new IntersectionObserver(
    (entries) => {
      for (const entry of entries) {
        if (!entry.isIntersecting) continue;
        entry.target.classList.add('is-visible');
        observer.unobserve(entry.target);
      }
    },
    { threshold: 0.12 },
  );

  sections.forEach((section) => {
    section.querySelectorAll('[data-reveal-item]').forEach((item, index) => {
      item.style.transitionDelay = `${index * 80}ms`;
    });
    observer.observe(section);
  });
}

function renderHeroStats({ meta, scenarios, benign }) {
  const medians = scenarios.map((scenario) => scenario.ttd_p50);
  const setStat = (name, value) => {
    document.querySelector(`[data-stat="${name}"]`).textContent = value;
  };

  setStat('detected', `${meta.detected_runs}/${meta.attack_runs}`);
  setStat('ttd', `${Math.min(...medians).toFixed(1)}–${Math.max(...medians).toFixed(1)} s`);
  setStat('scenarios', String(scenarios.length));
  setStat('benign', `${benign.per_hour.toFixed(1)}/h`);
}

async function init() {
  initNav();
  initReveal();

  try {
    const data = await loadReplayData();
    renderHeroStats(data);
    initSimulation(data);
    initMatrix(data);
    initResults(data);
  } catch (error) {
    document.getElementById('data-error').hidden = false;
    console.error('KubeSentinel: could not render the replay data', error);
  }
}

init();
