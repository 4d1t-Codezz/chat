// Chatter login server.
// Accounts live in the USERS secret: {"name": {"salt": b64, "hash": b64}} (PBKDF2-SHA256, 100k rounds).
// One Durable Object ("global") holds every active session, so the
// "one device per account" check is strongly consistent.

const SESSION_TTL_MS = 90_000;     // a session with no heartbeat for 90s is free again
const MAX_FAILS = 5;               // failed passwords before a short lockout
const LOCKOUT_MS = 5 * 60_000;

export default {
  async fetch(req, env) {
    const origin = req.headers.get('Origin') || '';
    const allowed = env.ALLOWED_ORIGINS.split(',').map(s => s.trim());
    const cors = {
      'Access-Control-Allow-Origin': allowed.includes(origin) ? origin : allowed[0],
      'Access-Control-Allow-Methods': 'POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type',
      'Vary': 'Origin',
    };
    if (req.method === 'OPTIONS') return new Response(null, { headers: cors });
    if (req.method !== 'POST') return json({ error: 'Not found' }, 404, cors);

    const stub = env.GATE.get(env.GATE.idFromName('global'));
    const res = await stub.fetch(req);
    const out = new Response(res.body, res);
    for (const [k, v] of Object.entries(cors)) out.headers.set(k, v);
    return out;
  },
};

export class Gate {
  constructor(state, env) {
    this.storage = state.storage;
    this.env = env;
  }

  users() {
    try { return JSON.parse(this.env.USERS || '{}'); } catch { return {}; }
  }

  async fetch(req) {
    const path = new URL(req.url).pathname;
    let body = {};
    try { body = await req.json(); } catch {}
    if (path === '/login') return this.login(body);
    if (path === '/ping') return this.ping(body);
    if (path === '/logout') return this.logout(body);
    return json({ error: 'Not found' }, 404);
  }

  async login({ username, password }) {
    const name = String(username || '').trim().toLowerCase();
    const pass = String(password || '');
    const now = Date.now();
    if (!name || !pass) return json({ error: 'Enter a username and password.' }, 400);

    const failKey = 'fail:' + name;
    const fails = (await this.storage.get(failKey)) || { n: 0, until: 0 };
    if (fails.until > now) {
      return json({ error: 'Too many wrong passwords. Try again in a few minutes.' }, 429);
    }

    const user = this.users()[name];
    let ok = false;
    if (user) ok = await checkPassword(pass, user);
    else await checkPassword(pass, DUMMY); // same timing for unknown names
    if (!ok) {
      fails.n += 1;
      if (fails.n >= MAX_FAILS) { fails.n = 0; fails.until = now + LOCKOUT_MS; }
      await this.storage.put(failKey, fails);
      return json({ error: 'Wrong username or password.' }, 401);
    }
    await this.storage.delete(failKey);

    const sess = await this.storage.get('sess:' + name);
    if (sess && now - sess.lastSeen < SESSION_TTL_MS) {
      return json({ error: 'This account is already in use on another device. Sign out there first, or wait a minute after it closes.' }, 409);
    }

    const token = name + '.' + randomToken();
    await this.storage.put('sess:' + name, { token, lastSeen: now });
    return json({ token, username: name });
  }

  async ping({ token }) {
    const name = String(token || '').split('.')[0];
    if (!this.users()[name]) return json({ error: 'Signed out.' }, 401);
    const sess = await this.storage.get('sess:' + name);
    const now = Date.now();
    if (!sess || sess.token !== token || now - sess.lastSeen >= SESSION_TTL_MS) {
      return json({ error: 'Your session ended. Please sign in again.' }, 401);
    }
    sess.lastSeen = now;
    await this.storage.put('sess:' + name, sess);
    return json({ ok: true, username: name });
  }

  async logout({ token }) {
    const name = String(token || '').split('.')[0];
    const sess = await this.storage.get('sess:' + name);
    if (sess && sess.token === token) await this.storage.delete('sess:' + name);
    return json({ ok: true });
  }
}

const DUMMY = { salt: 'AAAAAAAAAAAAAAAAAAAAAA==', hash: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=' };

async function checkPassword(password, { salt, hash }) {
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', hash: 'SHA-256', salt: b64(salt), iterations: 100_000 }, key, 256);
  const a = new Uint8Array(bits), b = b64(hash);
  return a.length === b.length && crypto.subtle.timingSafeEqual(a, b);
}

function b64(s) { return Uint8Array.from(atob(s), c => c.charCodeAt(0)); }
function randomToken() {
  const a = crypto.getRandomValues(new Uint8Array(24));
  return btoa(String.fromCharCode(...a)).replace(/[+/=]/g, c => ({ '+': '-', '/': '_', '=': '' }[c]));
}
function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), { status, headers: { 'Content-Type': 'application/json', ...headers } });
}
