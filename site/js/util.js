const REPLAY_DATA_URL = 'data/replay.json';
const bus = new EventTarget();

export async function loadReplayData() {
  const response = await fetch(REPLAY_DATA_URL);
  if (!response.ok) {
    throw new Error(`Replay data request failed with status ${response.status}`);
  }
  return response.json();
}

export function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

export function clamp(value, min, max) {
  return Math.min(max, Math.max(min, value));
}

export function easeOut(progress) {
  return 1 - (1 - progress) ** 2;
}

export function emit(type, detail) {
  bus.dispatchEvent(new CustomEvent(type, { detail }));
}

export function on(type, handler) {
  bus.addEventListener(type, (event) => handler(event.detail));
}
