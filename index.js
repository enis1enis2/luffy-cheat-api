// Cloudflare Worker stub for cheat code API.
// Deploy with: wrangler deploy
// KV binding: CHEATS (namespace)
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method === 'OPTIONS') {
      return new Response(null, { headers: corsHeaders() });
    }
    if (url.pathname === '/auth/login' && request.method === 'POST') {
      const { username, password } = await request.json();
      const rec = await env.CHEATS.get(`user:${username}`, 'json');
      if (!rec) return json({ ok: false, message: 'NO SUCH USER' }, 401);
      const hash = await sha256(password + rec.salt);
      if (hash !== rec.passwordHash) return json({ ok: false, message: 'BAD PASSWORD' }, 401);
      const token = btoa(`${username}:${Date.now()}`);
      await env.CHEATS.put(`session:${token}`, JSON.stringify({ username }), { expirationTtl: 86400 });
      return json({ ok: true, token });
    }
    if (url.pathname === '/auth/register' && request.method === 'POST') {
      const { username, password } = await request.json();
      if (!username || !password) return json({ ok: false, message: 'MISSING FIELDS' }, 400);
      const existing = await env.CHEATS.get(`user:${username}`);
      if (existing) return json({ ok: false, message: 'USER EXISTS' }, 409);
      const salt = crypto.randomUUID();
      const passwordHash = await sha256(password + salt);
      await env.CHEATS.put(`user:${username}`, JSON.stringify({ passwordHash, salt }));
      return json({ ok: true, message: 'REGISTERED' });
    }
    if (url.pathname === '/issue' && request.method === 'POST') {
      const { code, cheats, deviceId, token } = await request.json();
      const session = token ? await env.CHEATS.get(`session:${token}`, 'json') : null;
      if (!session) return json({ ok: false, message: 'UNAUTHORIZED' }, 401);
      await env.CHEATS.put(`code:${code}`, JSON.stringify({ cheats, createdBy: session.username, createdAt: Date.now(), reusable: true }));
      await appendLog(env, 'issues', { code, cheats, user: session.username, deviceId, at: Date.now() });
      return json({ ok: true, code });
    }
    if (url.pathname === '/redeem' && request.method === 'POST') {
      const { code, deviceId } = await request.json();
      const rec = await env.CHEATS.get(`code:${code}`, 'json');
      if (!rec) return json({ ok: false, message: 'INVALID CODE' }, 400);
      const grantKey = `grant:${deviceId}`;
      const existing = (await env.CHEATS.get(grantKey, 'json')) || { cheats: [] };
      const merged = Array.from(new Set([...existing.cheats, ...rec.cheats]));
      await env.CHEATS.put(grantKey, JSON.stringify({ cheats: merged }));
      await appendLog(env, 'redeems', { code, deviceId, cheats: rec.cheats, at: Date.now() });
      return json({ ok: true, message: 'CODE ACCEPTED', cheats: rec.cheats });
    }
    if (url.pathname === '/grant' && request.method === 'GET') {
      const deviceId = url.searchParams.get('deviceId');
      const grant = (await env.CHEATS.get(`grant:${deviceId}`, 'json')) || { cheats: [] };
      return json({ ok: true, cheats: grant.cheats });
    }
    if (url.pathname === '/logs' && request.method === 'GET') {
      const token = url.searchParams.get('token');
      const session = token ? await env.CHEATS.get(`session:${token}`, 'json') : null;
      if (!session) return json({ ok: false, message: 'UNAUTHORIZED' }, 401);
      const issues = (await env.CHEATS.get('log:issues', 'json')) || [];
      const redeems = (await env.CHEATS.get('log:redeems', 'json')) || [];
      return json({ ok: true, issues, redeems });
    }
    return new Response('Not found', { status: 404 });
  },
};

function sha256(s) {
  const enc = new TextEncoder().encode(s);
  return crypto.subtle.digest('SHA-256', enc).then((b) =>
    Array.from(new Uint8Array(b)).map((x) => x.toString(16).padStart(2, '0')).join(''),
  );
}
async function appendLog(env, kind, entry) {
  const key = `log:${kind}`;
  const list = (await env.CHEATS.get(key, 'json')) || [];
  list.unshift(entry);
  if (list.length > 200) list.length = 200;
  await env.CHEATS.put(key, JSON.stringify(list));
}

function corsHeaders() {
  return {
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET,POST,OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type',
  };
}
function json(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { 'Content-Type': 'application/json', ...corsHeaders() },
  });
}
