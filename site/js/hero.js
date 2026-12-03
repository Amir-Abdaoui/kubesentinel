import { reduced } from "./util.js";

export function initHero() {
  const canvas = document.getElementById("bg");
  const ctx = canvas.getContext("2d");
  let width = 0;
  let height = 0;
  let nodes = [];

  function resize() {
    width = canvas.width = innerWidth;
    height = canvas.height = innerHeight;
    const count = Math.min(70, Math.floor(width / 18));
    nodes = Array.from({ length: count }, () => ({
      x: Math.random() * width,
      y: Math.random() * height,
      vx: (Math.random() - 0.5) * 0.25,
      vy: (Math.random() - 0.5) * 0.25,
      flash: 0,
    }));
  }

  function step() {
    for (const node of nodes) {
      node.x += node.vx;
      node.y += node.vy;
      if (node.x < 0 || node.x > width) node.vx *= -1;
      if (node.y < 0 || node.y > height) node.vy *= -1;
      node.flash = Math.max(0, node.flash - 0.012);
    }
  }

  function draw() {
    ctx.clearRect(0, 0, width, height);
    for (let i = 0; i < nodes.length; i++) {
      for (let j = i + 1; j < nodes.length; j++) {
        const a = nodes[i];
        const b = nodes[j];
        const distance = Math.hypot(a.x - b.x, a.y - b.y);
        if (distance < 140) {
          ctx.strokeStyle = `rgba(93,228,255,${(1 - distance / 140) * 0.22})`;
          ctx.beginPath();
          ctx.moveTo(a.x, a.y);
          ctx.lineTo(b.x, b.y);
          ctx.stroke();
        }
      }
    }
    for (const node of nodes) {
      const compromised = node.flash > 0;
      ctx.globalAlpha = compromised ? 1 : 0.7;
      ctx.fillStyle = compromised ? "#ff5470" : "#5de4ff";
      ctx.beginPath();
      ctx.arc(node.x, node.y, compromised ? 3.6 : 2, 0, Math.PI * 2);
      ctx.fill();
      if (compromised) {
        ctx.strokeStyle = `rgba(255,84,112,${node.flash})`;
        ctx.beginPath();
        ctx.arc(node.x, node.y, (1 - node.flash) * 90 + 6, 0, Math.PI * 2);
        ctx.stroke();
      }
    }
    ctx.globalAlpha = 1;
  }

  function frame() {
    step();
    draw();
    requestAnimationFrame(frame);
  }

  resize();
  addEventListener("resize", resize);
  document.addEventListener("ks:detect", () => {
    const node = nodes[Math.floor(Math.random() * nodes.length)];
    if (!node) return;
    node.flash = 1;
    if (reduced) draw();
  });

  if (reduced) draw();
  else requestAnimationFrame(frame);
}
