export const reduced = matchMedia('(prefers-reduced-motion: reduce)').matches;
export function countUp(el, to, ms = 900) {
  if (reduced || !to) { el.textContent = to; return; }
  const t0 = performance.now();
  const tick = t => {
    const p = Math.min(1, (t - t0) / ms);
    el.textContent = Math.round(to * (1 - Math.pow(1 - p, 3)));
    if (p < 1) requestAnimationFrame(tick);
  };
  requestAnimationFrame(tick);
}