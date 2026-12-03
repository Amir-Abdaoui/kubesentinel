export const $ = (selector, root = document) => root.querySelector(selector);
export const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];
export const reduced = matchMedia("(prefers-reduced-motion: reduce)").matches;

const ESCAPES = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
export const esc = (value) => String(value).replace(/[&<>"']/g, (char) => ESCAPES[char]);
export const fmt = (value, digits = 1) => Number(value).toFixed(digits);
export const clamp = (value, low, high) => Math.min(high, Math.max(low, value));
export const pct = (part, whole) => (whole ? Math.round((part / whole) * 1000) / 10 : 0);
export const pick = (list, rnd) => list[Math.floor(rnd() * list.length)];

export function runGrid(detected, high, runs) {
  return Array.from({ length: runs }, (_, i) => {
    const state = i < high ? "high" : i < detected ? "detected" : "missed";
    return `<i class="run ${state}" style="--i:${i}"></i>`;
  }).join("");
}

export function hashString(text) {
  let hash = 2166136261;
  for (const char of text) hash = Math.imul(hash ^ char.charCodeAt(0), 16777619);
  return hash >>> 0 || 1;
}

export function seededRandom(seed) {
  let state = seed;
  return () => {
    state ^= state << 13;
    state ^= state >>> 17;
    state ^= state << 5;
    return (state >>> 0) / 4294967296;
  };
}

export function revealWhenVisible(element, callback, threshold = 0.25) {
  const observer = new IntersectionObserver((entries) => {
    if (entries.some((entry) => entry.isIntersecting)) {
      observer.disconnect();
      callback();
    }
  }, { threshold });
  observer.observe(element);
}

export function growBars(root) {
  $$("[data-w]", root).forEach((bar) => {
    bar.style.width = `${bar.dataset.w}%`;
  });
}
