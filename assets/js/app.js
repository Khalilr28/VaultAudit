import { parseVault, sha1Hex } from './vault.js';
import { checkAll } from './pwned.js';
import { findReuse, findSimilar } from './reuse.js';
import { estimate, daysOld, isHttp, domainOf, priority } from './Health.js';
import { loadBreaches, breachFor } from './Breaches.js';
import { countUp, reduced } from './Motion.js';

const $ = id => document.getElementById(id);
const status = msg => { $('status').textContent = msg; };
const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text) e.textContent = text; return e; };
const badge = (text, cls) => el('span', 'badge ' + cls, text);
const PAGE = 20, NS = 'http://www.w3.org/2000/svg', KEY = 'vaultAudit.ignored';
let rows = [], busy = false, breachesOk = true;
const st = { filter: 'all', q: '', email: '', safe: false, ign: false, limit: PAGE };
const ignored = (() => { try { return new Set(JSON.parse(localStorage.getItem(KEY) || '[]')); } catch { return new Set(); } })();
const saveIgnored = () => { try { localStorage.setItem(KEY, JSON.stringify([...ignored])); } catch {} };

async function run() {
  if (busy) return;
  const file = $('vaultFile').files[0];
  if (!file) return status('Choose a Bitwarden .json export first.');
  busy = true; $('runBtn').disabled = true; reset(); $('prog').hidden = false; $('prog').value = 0;
  try {
    const items = parseVault(await file.text());
    if (!items.length) throw new Error('No login items with passwords were found.');
    status('Hashing passwords locally…');
    for (const it of items) it.hash = await sha1Hex(it.password);
    const counts = await checkAll(items.map(i => i.hash), (d, t) => { status(`Checking breach database… ${d}/${t}`); $('prog').value = 85 * d / t; });
    status('Checking breached sites…');
    const breaches = await loadBreaches(); breachesOk = !!breaches; $('prog').value = 100;
    const reuse = findReuse(items), similar = findSimilar(items);
    rows = items.map(it => {
      const url = domainOf(it.uris), est = estimate(it.password), pwDate = it.passwordDate || it.revisionDate;
      const f = { it, url, host: url ? url.hostname : it.name, pwned: counts.get(it.hash), reuse: reuse.get(it.id),
        similar: !reuse.get(it.id) && similar.get(it.id), weak: est.weak, why: est.reasons, http: isHttp(it.uris),
        age: daysOld(pwDate), noTotp: !it.totp, breachSite: breachFor(breaches, url && url.hostname, pwDate) };
      f.old = f.age > 730; f.score = priority(f);
      f.raw = (f.pwned > 0 || f.reuse || f.breachSite) ? 'high' : (f.weak || f.similar || f.http) ? 'med' : 'ok';
      f.ignored = ignored.has(it.id); f.sev = f.ignored ? 'ok' : f.raw;
      return f;
    });
    for (const it of items) it.password = '';
    sortRows(); status(`Done. ${rows.length} items checked.`);
    $('report').hidden = false; $('report').classList.remove('reveal'); void $('report').offsetWidth; $('report').classList.add('reveal');
    summarize(); draw();
  } catch (e) { status(e.message || 'Something went wrong.'); }
  finally { busy = false; $('runBtn').disabled = false; setTimeout(() => { $('prog').hidden = true; }, 600); }
}

const sortRows = () => rows.sort((a, b) => (b.ignored ? -1 : b.score) - (a.ignored ? -1 : a.score));

function ring(score) {
  const svg = $('ring'); svg.replaceChildren();
  const C = 2 * Math.PI * 50, mk = cls => { const c = document.createElementNS(NS, 'circle'); c.setAttribute('class', cls); ['cx', 'cy'].forEach(k => c.setAttribute(k, 60)); c.setAttribute('r', 50); return c; };
  const fg = mk('ring-fg ' + (score >= 80 ? 'good' : score >= 50 ? 'mid' : 'low')); fg.setAttribute('transform', 'rotate(-90 60 60)');
  fg.style.strokeDasharray = `${reduced ? C * score / 100 : 0} ${C}`;
  const t = document.createElementNS(NS, 'text'); [['x', 60], ['y', 68], ['text-anchor', 'middle'], ['class', 'ring-num']].forEach(([k, v]) => t.setAttribute(k, v));
  svg.append(mk('ring-bg'), fg, t); countUp(t, score, 1100);
  if (!reduced) requestAnimationFrame(() => requestAnimationFrame(() => { fg.style.strokeDasharray = `${C * score / 100} ${C}`; }));
}

function summarize() {
  const live = rows.filter(f => !f.ignored), n = live.length || 1, need = live.filter(f => f.sev !== 'ok').length;
  ring(Math.round(100 * (n - need) / n));
  $('headline').textContent = need === 0 ? 'Your vault looks healthy.' : `${need} of ${live.length} items need attention.`;
  const unchecked = live.filter(f => f.pwned === null).length;
  $('subline').textContent = 'Score is the share of items with no breach, reuse, weakness or insecure URL.'
    + (unchecked ? ` ${unchecked} could not be checked against the breach database.` : '')
    + (breachesOk ? '' : ' The breached-sites list could not be loaded, so that check was skipped.');
  const bars = [
    ['Breached password', live.filter(f => f.pwned > 0).length, 'found', 'bad'],
    ['Site breached after you set it', live.filter(f => f.breachSite).length, 'site', 'bad'],
    ['Reused', live.filter(f => f.reuse).length, 'reused', 'bad'],
    ['Similar to another', live.filter(f => f.similar).length, 'similar', 'warn'],
    ['Weak', live.filter(f => f.weak).length, 'weak', 'warn'],
    ['Saved as http://', live.filter(f => f.http).length, 'http', 'warn'],
    ['Unchanged 2+ years', live.filter(f => f.old).length, 'old', 'minor'],
    ['No TOTP saved', live.filter(f => f.noTotp).length, 'totp', 'minor'],
  ];
  const box = $('bars'); box.replaceChildren();
  bars.forEach(([label, count, key, cls], i) => {
    const b = el('button', 'bar'); b.type = 'button'; b.disabled = count === 0;
    const track = el('span', 'track'), fill = el('span', 'fill ' + cls), cnt = el('span', 'cnt');
    fill.style.transitionDelay = (i * 70) + 'ms'; fill.style.width = reduced ? (100 * count / n) + '%' : '0%';
    track.append(fill); b.append(el('span', 'lbl', label), track, cnt); countUp(cnt, count, 700);
    if (!reduced) requestAnimationFrame(() => requestAnimationFrame(() => { fill.style.width = (100 * count / n) + '%'; }));
    b.addEventListener('click', () => { st.filter = key; st.limit = PAGE; $('allItems').open = true; draw(); $('allItems').scrollIntoView({ behavior: 'smooth' }); });
    box.append(b);
  });
  emails(); fixes(live);
}

const norm = f => f.it.username.trim().toLowerCase();
function pickEmail(e) {
  st.email = e; st.filter = 'all'; st.limit = PAGE;
  if (e) { $('allItems').open = true; draw(); $('allItems').scrollIntoView({ behavior: 'smooth' }); } else draw();
}

function emails() {
  const m = new Map();
  for (const f of rows) { const e = norm(f); if (e.includes('@')) m.set(e, (m.get(e) || 0) + 1); }
  const list = [...m].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])), box = $('emails'); box.replaceChildren();
  if (!list.length) { box.append(el('p', 'sub', 'No email-style usernames found.')); return; }
  const max = list[0][1];
  list.slice(0, 5).forEach(([e, c]) => {
    const r = el('button', 'mail'); r.type = 'button'; r.title = 'Show accounts using ' + e; r.append(el('span', 'lbl', e));
    const t = el('span', 'track'), fl = el('span', 'fill minor'); fl.style.width = (100 * c / max) + '%'; t.append(fl);
    r.append(t, el('span', 'cnt', String(c))); r.addEventListener('click', () => pickEmail(e)); box.append(r);
  });
  const sel = el('select', 'pick'); sel.id = 'emailPick'; sel.setAttribute('aria-label', 'Choose an email address');
  sel.append(new Option(`All ${list.length} addresses…`, ''));
  list.forEach(([e, c]) => sel.append(new Option(`${e} (${c})`, e)));
  sel.addEventListener('change', () => pickEmail(sel.value)); box.append(sel);
  const heavy = list.filter(([, c]) => c >= 5);
  if (heavy.length) box.append(el('p', 'tip', `${heavy.length === 1 ? 'One address is' : heavy.length + ' addresses are'} used on 5 or more accounts. For new sign-ups, consider a unique email alias (for example SimpleLogin or addy.io, or Bitwarden’s alias integration) so one leak does not expose every account.`));
}

function fixes(live) {
  const top = live.filter(f => f.sev !== 'ok').slice(0, 5), fx = $('fixes'); fx.replaceChildren(); $('fixTitle').hidden = !top.length;
  top.forEach((f, i) => {
    const c = el('div', 'fix sev-' + f.sev), h = el('div', 'fix-head'); h.append(el('strong', '', f.it.name));
    if (f.it.username) h.append(el('span', 'sub', f.it.username));
    c.style.setProperty('--i', i); c.append(h, el('p', '', details(f)[0].join('. ')));
    if (f.url) { const a = el('a', '', 'Change password'); a.href = f.url.origin + '/.well-known/change-password'; a.target = '_blank'; a.rel = 'noopener noreferrer'; c.append(a); }
    fx.append(c);
  });
}

function filtered() {
  const q = st.q.toLowerCase();
  return rows.filter(f => {
    if (f.ignored && !st.ign) return false;
    if (st.email && norm(f) !== st.email) return false;
    if (q && !(f.it.name + ' ' + f.it.username).toLowerCase().includes(q)) return false;
    switch (st.filter) {
      case 'found': return f.pwned > 0; case 'site': return !!f.breachSite; case 'reused': return !!f.reuse;
      case 'similar': return !!f.similar; case 'weak': return f.weak; case 'http': return f.http;
      case 'old': return f.old; case 'totp': return f.noTotp;
      default: return st.email || st.safe || f.sev !== 'ok';
    }
  });
}

function details(f) {
  const d = [];
  if (f.pwned > 0) d.push(['Found in breaches', `This password appears ${f.pwned.toLocaleString()} times in the HIBP dataset. Change it on this service.`]);
  if (f.breachSite) d.push(['Site breached after you set this password', `${f.breachSite.name} was breached on ${f.breachSite.date}, after this password was last changed. It may have been exposed even though it is not in the Pwned Passwords dataset. This is a possible match based on the site’s domain.`]);
  if (f.pwned === null) d.push(['Could not check', 'The breach lookup failed for this item, so it is not marked safe.']);
  if (f.reuse) d.push(['Reused', `The same password is used by ${f.reuse} items. Give each account its own password.`]);
  if (f.similar) d.push(['Similar passwords', `${f.similar - 1} other item(s) use nearly the same password with a different ending.`]);
  if (f.weak) d.push(['Weak', (f.why.join('. ') || 'Low estimated strength') + '.']);
  if (f.http) d.push(['Saved with http://', 'The saved address is not HTTPS. Update it to the secure address.']);
  if (f.old) d.push([`Password is ${Math.floor(f.age / 365)} years old`, 'Consider rotating it.']);
  if (f.noTotp) d.push(['No TOTP saved', 'No authenticator code is stored in Bitwarden. 2FA may still be on elsewhere.']);
  return d;
}

function draw() {
  const list = filtered(), shown = list.slice(0, st.limit), ol = $('results'); ol.replaceChildren();
  if (!list.length) ol.append(el('li', 'empty', st.filter === 'all' && !st.q ? 'No issues found.' : 'No items match.'));
  for (const f of shown) {
    const li = el('li', 'item sev-' + f.sev + (f.ignored ? ' ign' : '')), det = el('details'), sum = el('summary');
    const title = el('span', 'title'); title.append(el('strong', '', f.it.name));
    if (f.it.username) title.append(el('span', 'sub', st.email ? f.host : f.it.username));
    const tags = el('span', 'tags');
    if (f.ignored) tags.append(badge('Ignored', 'unchecked'));
    if (f.pwned > 0) tags.append(badge('Breached', 'found'));
    if (f.breachSite) tags.append(badge('Site breach', 'found'));
    if (f.reuse) tags.append(badge('Reused', 'reused'));
    if (f.similar) tags.append(badge('Similar', 'reused'));
    if (f.weak) tags.append(badge('Weak', 'reused'));
    if (f.http) tags.append(badge('HTTP', 'reused'));
    if (f.raw === 'ok' && !f.ignored) tags.append(badge('OK', 'ok'));
    sum.append(title, tags); det.append(sum);
    const body = el('div', 'body'), ul = el('ul');
    for (const [h, t] of details(f)) { const x = el('li'); x.append(el('strong', '', h + '. '), document.createTextNode(t)); ul.append(x); }
    body.append(ul);
    if (f.sev !== 'ok' && f.url) { const a = el('a', '', 'Open change-password page'); a.href = f.url.origin + '/.well-known/change-password'; a.target = '_blank'; a.rel = 'noopener noreferrer'; body.append(a, ' '); }
    const ig = el('button', 'btn ghost small', f.ignored ? 'Stop ignoring' : 'Ignore this item'); ig.type = 'button';
    ig.addEventListener('click', () => { f.ignored = !f.ignored; f.ignored ? ignored.add(f.it.id) : ignored.delete(f.it.id); f.sev = f.ignored ? 'ok' : f.raw; saveIgnored(); sortRows(); summarize(); draw(); });
    body.append(ig); det.append(body); li.append(det); ol.append(li);
  }
  $('resetFilter').hidden = st.filter === 'all' && !st.email;
  const bn = $('emailBanner'); bn.hidden = !st.email;
  if (st.email) { const n = rows.filter(f => norm(f) === st.email).length; bn.textContent = `${n} account${n === 1 ? '' : 's'} use ${st.email}. The site is shown under each name.`; }
  if ($('emailPick')) $('emailPick').value = st.email;
  const more = list.length - shown.length;
  $('moreBtn').hidden = more <= 0; $('moreBtn').textContent = `Show ${Math.min(PAGE, more)} more (${more} left)`;
}

function exportCsv() {
  const safe = v => { v = String(v ?? ''); return '"' + (/^[=+\-@\t\r]/.test(v) ? "'" + v : v).replace(/"/g, '""') + '"'; };
  const head = ['Name', 'Username', 'Site', 'Breached (count)', 'Site breached after password set', 'Reused', 'Similar', 'Weak', 'Http', 'Password age (years)', 'Ignored', 'Priority'];
  const lines = [head.map(safe).join(',')];
  for (const f of rows) lines.push([f.it.name, f.it.username, f.host, f.pwned ?? 'unchecked', f.breachSite ? f.breachSite.name : '', f.reuse || '', f.similar || '', f.weak ? 'yes' : '', f.http ? 'yes' : '', (f.age / 365).toFixed(1), f.ignored ? 'yes' : '', f.score].map(safe).join(','));
  const a = el('a'); a.href = URL.createObjectURL(new Blob([lines.join('\n')], { type: 'text/csv' })); a.download = 'vault-audit-report.csv'; a.click(); URL.revokeObjectURL(a.href);
}

function reset() {
  rows = []; Object.assign(st, { filter: 'all', q: '', email: '', safe: false, ign: false, limit: PAGE });
  $('report').hidden = true; $('results').replaceChildren(); $('bars').replaceChildren(); $('fixes').replaceChildren(); $('emails').replaceChildren();
  $('search').value = ''; $('showSafe').checked = false; $('showIgn').checked = false; $('allItems').open = false;
}

$('resetFilter').addEventListener('click', () => { st.filter = 'all'; st.email = ''; st.limit = PAGE; draw(); });
$('search').addEventListener('input', e => { st.q = e.target.value; st.limit = PAGE; draw(); });
$('showSafe').addEventListener('change', e => { st.safe = e.target.checked; st.limit = PAGE; draw(); });
$('showIgn').addEventListener('change', e => { st.ign = e.target.checked; st.limit = PAGE; draw(); });
$('moreBtn').addEventListener('click', () => { st.limit += PAGE; draw(); });
$('exportBtn').addEventListener('click', exportCsv);
$('runBtn').addEventListener('click', run);
$('clearBtn').addEventListener('click', () => { reset(); $('vaultFile').value = ''; $('prog').hidden = true; status('Results cleared.'); });