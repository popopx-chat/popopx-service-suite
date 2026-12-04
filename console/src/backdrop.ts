/*
 * The aurora the glass bends. Drawn locally on a same-origin canvas marked with
 * data-glisse-backdrop, so Glisse can sample it in every browser; nothing is fetched.
 */
export function paintAurora(canvas: HTMLCanvasElement): () => void {
  const ctx = canvas.getContext("2d");
  if (!ctx) return () => {};
  const reduced = window.matchMedia("(prefers-reduced-motion: reduce)");
  let width = 0;
  let height = 0;
  let frame = 0;

  const blobs = [
    { x: 0.16, y: 0.1, r: 0.6, c: [24, 116, 102], a: 0.5, sx: 0.00013, sy: 0.00009, p: 0 },
    { x: 0.86, y: 0.16, r: 0.5, c: [36, 66, 138], a: 0.45, sx: -0.00011, sy: 0.00012, p: 1.7 },
    { x: 0.72, y: 0.92, r: 0.62, c: [16, 74, 92], a: 0.4, sx: 0.00009, sy: -0.00012, p: 3.1 },
    { x: 0.2, y: 0.86, r: 0.52, c: [58, 44, 112], a: 0.4, sx: -0.00014, sy: -0.00007, p: 4.6 },
    { x: 0.5, y: 0.5, r: 0.42, c: [20, 44, 58], a: 0.35, sx: 0.00005, sy: 0.00011, p: 2.4 },
  ];

  function resize() {
    const ratio = Math.min(window.devicePixelRatio || 1, 2);
    width = canvas.clientWidth;
    height = canvas.clientHeight;
    canvas.width = Math.max(1, Math.round(width * ratio));
    canvas.height = Math.max(1, Math.round(height * ratio));
    ctx!.setTransform(ratio, 0, 0, ratio, 0, 0);
  }

  function paint(time: number) {
    ctx!.globalCompositeOperation = "source-over";
    ctx!.fillStyle = "#06090d";
    ctx!.fillRect(0, 0, width, height);
    ctx!.globalCompositeOperation = "lighter";
    const span = Math.max(width, height);
    for (const blob of blobs) {
      const wobble = reduced.matches ? 0 : time;
      const cx = (blob.x + Math.sin(wobble * blob.sx + blob.p) * 0.06) * width;
      const cy = (blob.y + Math.cos(wobble * blob.sy + blob.p) * 0.05) * height;
      const radius = blob.r * span;
      const gradient = ctx!.createRadialGradient(cx, cy, 0, cx, cy, radius);
      const [r, g, b] = blob.c;
      gradient.addColorStop(0, `rgb(${r} ${g} ${b} / ${blob.a})`);
      gradient.addColorStop(0.55, `rgb(${r} ${g} ${b} / ${blob.a * 0.32})`);
      gradient.addColorStop(1, `rgb(${r} ${g} ${b} / 0)`);
      ctx!.fillStyle = gradient;
      ctx!.fillRect(cx - radius, cy - radius, radius * 2, radius * 2);
    }
    ctx!.globalCompositeOperation = "source-over";
  }

  function loop(time: number) {
    paint(time);
    if (!reduced.matches) frame = requestAnimationFrame(loop);
  }

  const onResize = () => {
    resize();
    if (reduced.matches) paint(0);
  };

  resize();
  paint(0);
  if (!reduced.matches) frame = requestAnimationFrame(loop);
  window.addEventListener("resize", onResize);
  reduced.addEventListener("change", onResize);

  return () => {
    cancelAnimationFrame(frame);
    window.removeEventListener("resize", onResize);
    reduced.removeEventListener("change", onResize);
  };
}
