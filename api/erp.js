const crypto = require('node:crypto');

const COLS = ['items', 'moves', 'passes', 'staff', 'att', 'users', 'sales', 'purchases', 'slips', 'settings'];
const COOKIE = 'erp_session';
const MAX_BODY = 3 * 1024 * 1024;
const DATA_PATH = 'erp/data.json';

function send(res, status, body, headers = {}) {
  res.statusCode = status;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store, private');
  for (const [key, value] of Object.entries(headers)) res.setHeader(key, value);
  res.end(JSON.stringify(body));
}

function jsonError(res, status, error) {
  return send(res, status, { ok: false, error });
}

function blobSdk() {
  return import('@vercel/blob');
}

async function readStore() {
  const { get } = await blobSdk();
  const result = await get(DATA_PATH, { access: 'private', useCache: false });
  if (!result || result.statusCode === 404) return { store: { branches: [] }, etag: null };
  const raw = await new Response(result.stream).text();
  const store = JSON.parse(raw);
  if (!store || !Array.isArray(store.branches)) throw new Error('invalid_store_file');
  return { store, etag: result.blob.etag };
}

async function writeStore(store, etag) {
  const { put } = await blobSdk();
  const result = await put(DATA_PATH, JSON.stringify(store), {
    access: 'private',
    contentType: 'application/json; charset=utf-8',
    allowOverwrite: Boolean(etag),
    ...(etag ? { ifMatch: etag } : {})
  });
  return result.etag;
}

function b64url(value) {
  return Buffer.from(value).toString('base64url');
}

function signToken(payload) {
  const secret = process.env.AUTH_SECRET;
  if (!secret || secret.length < 32) throw new Error('auth_secret_not_configured');
  const body = b64url(JSON.stringify({ ...payload, exp: Math.floor(Date.now() / 1000) + 7 * 86400 }));
  const signature = crypto.createHmac('sha256', secret).update(body).digest('base64url');
  return `${body}.${signature}`;
}

function verifyToken(token) {
  const secret = process.env.AUTH_SECRET;
  if (!token || !secret || secret.length < 32) return null;
  const [body, signature] = token.split('.');
  if (!body || !signature) return null;
  const expected = crypto.createHmac('sha256', secret).update(body).digest();
  let supplied;
  try { supplied = Buffer.from(signature, 'base64url'); } catch { return null; }
  if (expected.length !== supplied.length || !crypto.timingSafeEqual(expected, supplied)) return null;
  try {
    const value = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
    return value.exp > Math.floor(Date.now() / 1000) ? value : null;
  } catch { return null; }
}

function cookieValue(req, name) {
  for (const item of String(req.headers.cookie || '').split(';')) {
    const part = item.trim();
    if (part.startsWith(`${name}=`)) return decodeURIComponent(part.slice(name.length + 1));
  }
  return '';
}

function sessionCookie(req, payload) {
  const secure = req.headers['x-forwarded-proto'] === 'https' || !String(req.headers.host || '').includes('localhost');
  return `${COOKIE}=${encodeURIComponent(signToken(payload))}; Path=/; HttpOnly; SameSite=Lax; Max-Age=604800${secure ? '; Secure' : ''}`;
}

function validateData(value) {
  return Boolean(value && typeof value === 'object' && !Array.isArray(value) && COLS.every((key) => Array.isArray(value[key])) && value.users.length <= 2000);
}

function cleanData(data) {
  const out = {};
  for (const key of COLS) out[key] = data[key];
  out.seq = Math.max(1, Number(data.seq) || 1);
  return out;
}

function findUser(data, userId) {
  return (data?.users || []).find((user) => user.id === userId) || null;
}

function hasAnyUsers(store) {
  return store.branches.some((row) => Array.isArray(row.data?.users) && row.data.users.length > 0);
}

function visibleBranches(store, userId) {
  const current = store.branches.find((row) => findUser(row.data, userId));
  const user = current && findUser(current.data, userId);
  const rows = user?.scope === 'global' ? store.branches : store.branches.filter((row) => findUser(row.data, userId));
  return rows.map(({ branch_id, branch_name }) => ({ id: branch_id, name: branch_name }));
}

function viewFor(row, userId, store) {
  return {
    ok: true,
    userId,
    branchId: row?.branch_id || '',
    branchName: row?.branch_name || '',
    branches: visibleBranches(store, userId),
    rev: Number(row?.revision || 0),
    data: row?.data || null,
    hasUsers: hasAnyUsers(store)
  };
}

function publicView(store) {
  return { ok: true, userId: '', branchId: '', branchName: '', branches: [], rev: 0, data: null, hasUsers: hasAnyUsers(store) };
}

function sessionFrom(req) {
  return verifyToken(cookieValue(req, COOKIE));
}

function passwordMatches(password, user) {
  const rounds = Math.min(Math.max(Number(user.rounds) || 100000, 100000), 1000000);
  const candidate = crypto.pbkdf2Sync(String(password), String(user.salt), rounds, 32, 'sha256').toString('hex');
  const stored = String(user.hash || '');
  if (candidate.length !== stored.length) return false;
  return crypto.timingSafeEqual(Buffer.from(candidate), Buffer.from(stored));
}

async function parseBody(req, res) {
  let body = req.body;
  if (typeof body === 'string') {
    if (Buffer.byteLength(body, 'utf8') > MAX_BODY) { jsonError(res, 413, 'body_too_large'); return null; }
    try { body = JSON.parse(body || '{}'); } catch { jsonError(res, 400, 'invalid_json'); return null; }
  } else if (!body || typeof body !== 'object' || Array.isArray(body)) {
    try {
      const raw = await new Promise((resolve, reject) => {
        let text = '';
        req.on('data', (chunk) => {
          text += chunk;
          if (Buffer.byteLength(text, 'utf8') > MAX_BODY) reject(new Error('body_too_large'));
        });
        req.on('end', () => resolve(text));
        req.on('error', reject);
      });
      body = JSON.parse(raw || '{}');
    } catch (error) {
      jsonError(res, error.message === 'body_too_large' ? 413 : 400, error.message === 'body_too_large' ? 'body_too_large' : 'invalid_json');
      return null;
    }
  }
  if (!body || typeof body !== 'object' || Array.isArray(body)) { jsonError(res, 400, 'invalid_json'); return null; }
  return body;
}

async function handle(req, res) {
  if (req.method !== 'POST') return jsonError(res, 405, 'method_not_allowed');
  const origin = req.headers.origin;
  if (origin) {
    let originHost = '';
    try { originHost = new URL(origin).host.toLowerCase(); } catch { return jsonError(res, 403, 'invalid_origin'); }
    if (originHost !== String(req.headers.host || '').toLowerCase()) return jsonError(res, 403, 'origin_not_allowed');
  }
  const body = await parseBody(req, res);
  if (!body) return;
  const action = String(body.action || '');
  if (action === 'logout') return send(res, 200, { ok: true }, { 'Set-Cookie': `${COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0` });
  if (!process.env.AUTH_SECRET || process.env.AUTH_SECRET.length < 32) throw new Error('auth_secret_not_configured');

  const { store, etag } = await readStore();
  if (action === 'status') {
    const token = sessionFrom(req);
    if (!token) return send(res, 200, publicView(store));
    const row = store.branches.find((item) => item.branch_id === token.branchId && findUser(item.data, token.uid));
    if (!row) return send(res, 200, publicView(store), { 'Set-Cookie': `${COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0` });
    return send(res, 200, viewFor(row, token.uid, store));
  }

  if (action === 'setup') {
    if (hasAnyUsers(store)) return jsonError(res, 409, 'setup_exists');
    if (!validateData(body.data)) return jsonError(res, 400, 'invalid_data');
    const name = String(body.name || '').trim().slice(0, 120);
    const uname = String(body.uname || '').trim().toLowerCase().slice(0, 80);
    const branchName = String(body.branchName || '').trim().slice(0, 120);
    const password = String(body.pw || '');
    if (!name || !uname || password.length < 8 || !branchName) return jsonError(res, 400, 'invalid_setup');
    const salt = crypto.randomBytes(24).toString('hex');
    const rounds = 310000;
    const user = { id: crypto.randomBytes(16).toString('hex'), uname, name, role: 'admin', scope: 'global', salt, rounds, hash: crypto.pbkdf2Sync(password, salt, rounds, 32, 'sha256').toString('hex') };
    const row = { branch_id: crypto.randomBytes(16).toString('hex'), branch_name: branchName, revision: 1, data: { ...cleanData(body.data), users: [user] } };
    const next = { branches: [row] };
    const nextEtag = await writeStore(next, etag);
    return send(res, 200, viewFor(row, user.id, next), { 'Set-Cookie': sessionCookie(req, { uid: user.id, branchId: row.branch_id }), ETag: nextEtag });
  }

  if (action === 'signup') {
    const name = String(body.name || '').trim().slice(0, 120);
    const uname = String(body.uname || '').trim().toLowerCase().slice(0, 80);
    const password = String(body.pw || '');
    if (!name || !uname || password.length < 8) return jsonError(res, 400, 'invalid_signup');
    if (store.branches.some((row) => row.data.users.some((user) => String(user.uname).toLowerCase() === uname))) return jsonError(res, 409, 'username_exists');
    const row = store.branches[0];
    if (!row) return jsonError(res, 409, 'setup_required');
    const salt = crypto.randomBytes(24).toString('hex');
    const rounds = 310000;
    const user = { id: crypto.randomBytes(16).toString('hex'), uname, name, role: 'staff', scope: 'branch', salt, rounds, hash: crypto.pbkdf2Sync(password, salt, rounds, 32, 'sha256').toString('hex') };
    const updated = { ...row, revision: Number(row.revision) + 1, data: { ...row.data, users: [...row.data.users, user] } };
    const next = { branches: store.branches.map((item) => item.branch_id === row.branch_id ? updated : item) };
    const nextEtag = await writeStore(next, etag);
    return send(res, 200, viewFor(updated, user.id, next), { 'Set-Cookie': sessionCookie(req, { uid: user.id, branchId: row.branch_id }), ETag: nextEtag });
  }

  if (action === 'login') {
    const uname = String(body.uname || '').trim().toLowerCase();
    const password = String(body.pw || '');
    let match = null;
    for (const row of store.branches) {
      const user = (row.data.users || []).find((item) => String(item.uname).toLowerCase() === uname);
      if (user && passwordMatches(password, user)) { match = { row, user }; break; }
    }
    if (!match) return jsonError(res, 401, 'bad_login');
    const rowsForUser = store.branches.filter((row) => findUser(row.data, match.user.id));
    const previous = sessionFrom(req)?.branchId;
    const chosen = match.user.scope === 'global' ? (rowsForUser.find((row) => row.branch_id === previous) || rowsForUser[0]) : match.row;
    if (!chosen) return jsonError(res, 401, 'bad_login');
    return send(res, 200, viewFor(chosen, match.user.id, store), { 'Set-Cookie': sessionCookie(req, { uid: match.user.id, branchId: chosen.branch_id }) });
  }

  const token = sessionFrom(req);
  if (!token) return jsonError(res, 401, 'unauthorized');
  const current = store.branches.find((row) => row.branch_id === token.branchId && findUser(row.data, token.uid));
  if (!current) return jsonError(res, 401, 'unauthorized');
  const actor = findUser(current.data, token.uid);

  if (action === 'save' || action === 'restore') {
    if (!validateData(body.data)) return jsonError(res, 400, 'invalid_data');
    if (action === 'restore' && actor.role !== 'admin') return jsonError(res, 403, 'forbidden');
    if (!findUser(body.data, token.uid)) return jsonError(res, 403, 'cannot_remove_current_user');
    if (Number(current.revision) !== Number(body.rev)) return jsonError(res, 409, 'conflict');
    if (action === 'save' && actor.role !== 'admin' && JSON.stringify(current.data.users) !== JSON.stringify(body.data.users)) return jsonError(res, 403, 'forbidden');
    const next = { branches: store.branches.map((row) => row.branch_id === current.branch_id ? { ...row, data: cleanData(body.data), revision: Number(row.revision) + 1 } : row) };
    const nextEtag = await writeStore(next, etag);
    const updated = next.branches.find((row) => row.branch_id === current.branch_id);
    return action === 'save' ? send(res, 200, { ok: true, rev: updated.revision }, { ETag: nextEtag }) : send(res, 200, viewFor(updated, token.uid, next), { ETag: nextEtag });
  }

  if (action === 'branch_create') {
    if (actor.role !== 'admin' || actor.scope !== 'global') return jsonError(res, 403, 'forbidden');
    const branchName = String(body.name || '').trim().slice(0, 120) || 'Branch';
    const data = Object.fromEntries(COLS.map((key) => [key, []]));
    data.seq = 1;
    data.users = current.data.users.filter((user) => user.scope === 'global');
    const row = { branch_id: crypto.randomBytes(16).toString('hex'), branch_name: branchName, revision: 1, data };
    const next = { branches: [...store.branches, row] };
    const nextEtag = await writeStore(next, etag);
    return send(res, 200, viewFor(row, token.uid, next), { 'Set-Cookie': sessionCookie(req, { uid: token.uid, branchId: row.branch_id }), ETag: nextEtag });
  }

  if (action === 'branch_select') {
    if (actor.role !== 'admin' || actor.scope !== 'global') return jsonError(res, 403, 'forbidden');
    const target = store.branches.find((row) => row.branch_id === String(body.branchId) && findUser(row.data, token.uid)?.scope === 'global');
    if (!target) return jsonError(res, 404, 'no_branch');
    return send(res, 200, viewFor(target, token.uid, store), { 'Set-Cookie': sessionCookie(req, { uid: token.uid, branchId: target.branch_id }) });
  }
  return jsonError(res, 400, 'unknown_action');
}

module.exports = async function erpApi(req, res) {
  try { await handle(req, res); }
  catch (error) {
    console.error('ERP API error:', error?.code || error?.message || 'unknown');
    const missing = error?.message === 'auth_secret_not_configured' || error?.message === 'BLOB_READ_WRITE_TOKEN';
    const conflict = error?.name === 'BlobPreconditionFailedError' || error?.statusCode === 412;
    jsonError(res, conflict ? 409 : (missing ? 503 : 500), conflict ? 'conflict' : (missing ? 'storage_not_configured' : 'server_error'));
  }
};
