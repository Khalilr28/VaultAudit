// Reads a Bitwarden JSON export and hashes passwords locally.
export function parseVault(text) {
  let data;
  try { data = JSON.parse(text); } catch { throw new Error('This file is not valid JSON.'); }
  if (data.encrypted) throw new Error('This export is encrypted. Export an unencrypted .json file instead.');
  if (!Array.isArray(data.items)) throw new Error('No items found. Use a Bitwarden JSON export.');
  return data.items
    .filter(i => i.type === 1 && i.login && i.login.password)
    .map((i, n) => ({
      id: i.id || String(n),
      name: i.name || '(no name)',
      username: i.login.username || '',
      password: i.login.password,
      uris: (i.login.uris || []).map(u => u.uri).filter(Boolean),
      totp: i.login.totp || '',
      revisionDate: i.revisionDate || null,
      passwordDate: i.login.passwordRevisionDate || null,
    }));
}

export async function sha1Hex(text) {
  const buf = await crypto.subtle.digest('SHA-1', new TextEncoder().encode(text));
  return [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('').toUpperCase();
}