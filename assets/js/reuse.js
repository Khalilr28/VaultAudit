// Exact reuse (same hash) and similar passwords (same base, different ending).
export function findReuse(items) {
  const groups = new Map();
  for (const it of items) (groups.get(it.hash) || groups.set(it.hash, []).get(it.hash)).push(it);
  const reuse = new Map();
  for (const g of groups.values()) if (g.length > 1) g.forEach(it => reuse.set(it.id, g.length));
  return reuse;
}

const base = pw => pw.toLowerCase().replace(/[\d\W_]+$/, '');

export function findSimilar(items) {
  const groups = new Map();
  for (const it of items) {
    const b = base(it.password);
    if (b.length < 5) continue;
    (groups.get(b) || groups.set(b, []).get(b)).push(it);
  }
  const similar = new Map();
  for (const g of groups.values()) {
    if (new Set(g.map(i => i.hash)).size > 1) g.forEach(it => similar.set(it.id, g.length));
  }
  return similar;
}