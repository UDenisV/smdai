// СМДАИ — спокойный пиксельный фон экрана входа без интерактивных эффектов.

(() => {
  const canvas = document.getElementById("px-field");
  if (!canvas) return;
  const out = canvas.getContext("2d");
  const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  const CELL = 12;            // шаг сетки, CSS-пиксели
  const BG = [5, 7, 13];
  const BASE = [30, 34, 58];
  let W = 0, H = 0, cols = 0, rows = 0, dpr = 1;
  let field, img, overlay;
  const lattice = new Float32Array(64 * 64).map(() => Math.random());
  // Плавный шум на решётке 64 × 64 (билинейная интерполяция со сглаживанием).
  function noise(x, y) {
    const xi = Math.floor(x), yi = Math.floor(y);
    const xf = x - xi, yf = y - yi;
    const u = xf * xf * (3 - 2 * xf), v = yf * yf * (3 - 2 * yf);
    const at = (i, j) => lattice[((j & 63) << 6) | (i & 63)];
    const a = at(xi, yi), b = at(xi + 1, yi), c = at(xi, yi + 1), d = at(xi + 1, yi + 1);
    return a + (b - a) * u + (c - a) * v + (a - b - c + d) * u * v;
  }

  // Зазоры между клетками и затемнение к краям — одна заготовка на размер окна.
  function buildOverlay() {
    overlay = document.createElement("canvas");
    overlay.width = canvas.width;
    overlay.height = canvas.height;
    const g = overlay.getContext("2d");
    g.fillStyle = `rgb(${BG})`;
    const step = CELL * dpr, gap = Math.max(1, Math.round(2 * dpr));
    for (let x = 0; x < overlay.width; x += step) g.fillRect(Math.round(x), 0, gap, overlay.height);
    for (let y = 0; y < overlay.height; y += step) g.fillRect(0, Math.round(y), overlay.width, gap);
    const grad = g.createRadialGradient(overlay.width / 2, overlay.height / 2, Math.min(overlay.width, overlay.height) * 0.25,
      overlay.width / 2, overlay.height / 2, Math.max(overlay.width, overlay.height) * 0.75);
    grad.addColorStop(0, "rgba(5,7,13,0)");
    grad.addColorStop(1, "rgba(5,7,13,.85)");
    g.fillStyle = grad;
    g.fillRect(0, 0, overlay.width, overlay.height);
  }

  function resize() {
    dpr = Math.min(window.devicePixelRatio || 1, 2);
    W = window.innerWidth;
    H = window.innerHeight;
    canvas.width = Math.round(W * dpr);
    canvas.height = Math.round(H * dpr);
    cols = Math.ceil(W / CELL) + 1;
    rows = Math.ceil(H / CELL) + 1;
    field = document.createElement("canvas");
    field.width = cols;
    field.height = rows;
    img = field.getContext("2d").createImageData(cols, rows);
    buildOverlay();
  }

  function frame(now) {
    const t = now / 1000;
    const data = img.data;

    let i = 0;
    for (let y = 0; y < rows; y++) {
      for (let x = 0; x < cols; x++, i++) {
        const n = noise(x * 0.09 + t * 0.12, y * 0.09 - t * 0.05);
        let r = BG[0] + (BASE[0] - BG[0]) * n * 1.4;
        let g = BG[1] + (BASE[1] - BG[1]) * n * 1.4;
        let b = BG[2] + (BASE[2] - BG[2]) * n * 1.4;

        const o = i * 4;
        data[o] = r; data[o + 1] = g; data[o + 2] = b; data[o + 3] = 255;
      }
    }

    field.getContext("2d").putImageData(img, 0, 0);
    out.imageSmoothingEnabled = false;
    out.drawImage(field, 0, 0, cols * CELL * dpr, rows * CELL * dpr);
    out.drawImage(overlay, 0, 0);

    if (!reduced) requestAnimationFrame(frame);
  }

  window.addEventListener("resize", () => { resize(); if (reduced) requestAnimationFrame(frame); });
  resize();
  requestAnimationFrame(frame);
})();
