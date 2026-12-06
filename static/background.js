// 3D background: a rotating dotted globe and a perspective grid, drawn on a canvas.
(() => {
  const canvas = document.getElementById("bg");
  const ctx = canvas.getContext("2d");
  const N = 900;
  // Points spread evenly over a sphere.
  const dots = Array.from({ length: N }, (_, i) => {
    const y = 1 - (2 * (i + 0.5)) / N;
    const r = Math.sqrt(1 - y * y);
    const a = i * 2.39996;
    return [Math.cos(a) * r, y, Math.sin(a) * r];
  });
  let w, h, angle = 0, running = false, frame, rain = false;

  function draw() {
    ctx.clearRect(0, 0, w, h);
    const color = document.documentElement.dataset.theme === "light" ? "4,122,70" : "46,232,138";

    // Optional falling characters.
    if (rain) {
      ctx.font = "14px monospace";
      for (let col = 0; col * 22 < w; col++) {
        const head = ((angle * (900 + (col % 7) * 220) + col * 137) % (h + 300));
        for (let i = 0; i < 12; i++) {
          ctx.fillStyle = `rgba(${color},${0.3 - i * 0.024})`;
          ctx.fillText(String.fromCharCode(48 + ((col * 31 + i * 17) % 42)), col * 22, head - i * 16);
        }
      }
    }

    // Floor grid running towards the horizon.
    const horizon = h * 0.62;
    ctx.strokeStyle = `rgba(${color},0.13)`;
    ctx.beginPath();
    for (let i = -14; i <= 14; i++) {
      ctx.moveTo(w / 2 + i * 12, horizon);
      ctx.lineTo(w / 2 + i * w * 0.14, h);
    }
    for (let i = 0; i < 12; i++) {
      const t = ((i + (angle * 4) % 1) / 12) ** 2;
      ctx.moveTo(0, horizon + t * (h - horizon));
      ctx.lineTo(w, horizon + t * (h - horizon));
    }
    ctx.stroke();

    // Globe: nearer dots are bigger and brighter.
    const radius = Math.min(w, h) * 0.34;
    const cx = w * 0.84, cy = h * 0.24;
    const sin = Math.sin(angle), cos = Math.cos(angle);
    for (const [x, y, z] of dots) {
      const rx = x * cos - z * sin;
      const rz = x * sin + z * cos;
      const scale = 3 / (3 - rz);
      ctx.fillStyle = `rgba(${color},${0.12 + (rz + 1) * 0.28})`;
      ctx.beginPath();
      ctx.arc(cx + rx * radius * scale, cy + y * radius * scale, 0.6 + (rz + 1) * 0.8, 0, 7);
      ctx.fill();
    }
    ctx.strokeStyle = `rgba(${color},0.4)`;
    ctx.beginPath();
    ctx.ellipse(cx, cy, radius * 1.45, radius * 0.38, -0.3, 0, 7);
    ctx.stroke();
  }

  function loop() {
    angle += 0.003;
    draw();
    frame = requestAnimationFrame(loop);
  }

  function resize() {
    w = canvas.width = innerWidth;
    h = canvas.height = innerHeight;
    draw();
  }

  window.background = {
    redraw: draw,
    matrix(on) { rain = on; draw(); },
    animate(on) {
      if (on === running) return;
      running = on;
      if (on) loop(); else cancelAnimationFrame(frame);
    },
  };
  addEventListener("resize", resize);
  resize();
})();
