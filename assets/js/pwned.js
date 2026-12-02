// HIBP range API: only the first 5 hash characters leave the browser.
const cache = new Map();

async function fetchRange(prefix) {
  if (cache.has(prefix)) return cache.get(prefix);
  const res = await fetch('https://api.pwnedpasswords.com/range/' + prefix, { headers: { 'Add-Padding': 'true' } });
  if (!res.ok) throw new Error('HIBP returned ' + res.status);
  const map = new Map();
  for (const line of (await res.text()).split('\n')) {
    const [suffix, count] = line.trim().split(':');
    if (suffix && Number(count) > 0) map.set(suffix, Number(count));
  }
  cache.set(prefix, map);
  return map;
}

// Returns Map(hash -> count, or null when the lookup failed).
export async function checkAll(hashes, onProgress = () => {}) {
  const unique = [...new Set(hashes)];
  const prefixes = [...new Set(unique.map(h => h.slice(0, 5)))];
  const ranges = new Map();
  let done = 0, next = 0;
  async function worker() {
    while (next < prefixes.length) {
      const p = prefixes[next++];
      try { ranges.set(p, await fetchRange(p)); } catch { ranges.set(p, null); }
      onProgress(++done, prefixes.length);
    }
  }
  await Promise.all(Array.from({ length: 6 }, worker));
  const out = new Map();
  for (const h of unique) {
    const r = ranges.get(h.slice(0, 5));
    out.set(h, r ? (r.get(h.slice(5)) || 0) : null);
  }
  return out;
}