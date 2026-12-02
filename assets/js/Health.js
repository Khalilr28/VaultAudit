// Password strength estimate, age, URL checks and priority scoring.
const COMMON = ['password','welcome','letmein','admin','qwerty','azerty','iloveyou','monkey','dragon','football','baseball','master','sunshine','princess','login','abc123','summer','winter','spring','autumn','tunisia','tunisie','soccer','shadow','hello','secret','whatever','trustno1'];
const WALKS = ['qwert','azert','asdf','zxcv','1qaz','qazwsx','1234','0123','abcd','9876'];
const LEET = { '@': 'a', '4': 'a', '3': 'e', '1': 'i', '!': 'i', '0': 'o', '$': 's', '5': 's', '7': 't' };

export function estimate(pw) {
  const reasons = [], lower = pw.toLowerCase(), norm = [...lower].map(c => LEET[c] || c).join('');
  const pool = (/[a-z]/.test(pw) ? 26 : 0) + (/[A-Z]/.test(pw) ? 26 : 0) + (/\d/.test(pw) ? 10 : 0) + (/[^A-Za-z0-9]/.test(pw) ? 33 : 0) || 10;
  let bits = pw.length * Math.log2(pool);
  const uniq = new Set(pw).size;
  if (uniq < pw.length * 0.6) { bits *= Math.max(0.3, uniq / pw.length); reasons.push('Many repeated characters'); }
  const hit = COMMON.find(w => lower.includes(w) || norm.includes(w));
  if (hit) { bits -= Math.min(bits * 0.65, hit.length * Math.log2(pool) * 0.9); reasons.push('Contains a very common word'); }
  if (WALKS.some(w => lower.includes(w))) { bits -= 12; reasons.push('Keyboard or number sequence'); }
  if (/(19|20)\d\d/.test(pw)) { bits -= 6; reasons.push('Contains a year'); }
  const m = pw.match(/^([A-Za-z]+)([\d!@#$%^&*._-]{1,5})$/);
  if (m && m[1].length <= 12) { bits = Math.min(bits, m[1].length * 4.5 + m[2].length * 3.3); reasons.push('A word followed by a few digits or symbols'); }
  if (pw.length < 10) reasons.push('Short (under 10 characters)');
  const score = bits < 35 ? 0 : bits < 50 ? 1 : bits < 65 ? 2 : bits < 85 ? 3 : 4;
  return { score, bits: Math.round(bits), weak: score <= 1, reasons };
}

export const daysOld = d => (d ? (Date.now() - new Date(d).getTime()) / 864e5 : 0);
export const isHttp = uris => uris.some(u => /^http:\/\//i.test(u));
export function domainOf(uris) {
  for (const u of uris) { try { const x = new URL(u); if (/^https?:$/.test(x.protocol)) return x; } catch {} }
  return null;
}

const CRITICAL = /(mail|google|gmail|outlook|apple|icloud|microsoft|bank|paypal|amazon|github|aws|azure|binance|coinbase)/i;
export function priority(f) {
  let s = 0;
  if (f.pwned > 0) s += 50;
  if (f.breachSite) s += 40;
  if (f.reuse) s += 25;
  if (f.weak) s += 20;
  if (f.similar) s += 10;
  if (f.http) s += 10;
  if (f.old) s += 5;
  if (f.noTotp) s += 3;
  if (s && CRITICAL.test(f.host)) s = Math.round(s * 1.5);
  return s;
}