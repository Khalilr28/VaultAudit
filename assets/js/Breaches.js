// HIBP list of breached sites (no key needed, as far as we know). Returns null if the browser is blocked.
export async function loadBreaches() {
  try {
    const r = await fetch('https://haveibeenpwned.com/api/v3/breaches');
    if (!r.ok) return null;
    const map = new Map();
    for (const b of await r.json()) {
      if (!b.Domain || b.IsSpamList) continue;
      const d = b.Domain.toLowerCase();
      (map.get(d) || map.set(d, []).get(d)).push({ name: b.Name, date: b.BreachDate });
    }
    return map;
  } catch { return null; }
}

// A breach of this site that happened after the password was set (so the password may have been exposed).
export function breachFor(map, host, pwDate) {
  if (!map || !host || !pwDate) return null;
  const t = new Date(pwDate).getTime(), parts = host.toLowerCase().replace(/^www\./, '').split('.');
  for (let i = 0; i < parts.length - 1; i++) {
    const hits = (map.get(parts.slice(i).join('.')) || []).filter(b => new Date(b.date).getTime() > t);
    if (hits.length) return hits.sort((a, b) => b.date.localeCompare(a.date))[0];
  }
  return null;
}