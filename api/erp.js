Warning: fs was declared with const; use let for reassignable variables.
const crypto = require('node:crypto');
const mysql = require('mysql2/promise');

const COLS = ['items', 'moves', 'passes', 'staff', 'att', 'users', 'sales', 'purchases', 'slips', 'settings'];
const COOKIE = 'erp_session';
const MAX_BODY = 3 * 1024 * 1024;
let pool;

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

function getPool() {
  if (pool) return pool;
  const { DB_HOST, DB_USER, DB_PASSWORD, DB_NAME } = process.env;
  if (!DB_HOST || !DB_USER || !DB_PASSWORD || !DB_NAME) throw new Error('database_not_configured');\n  if (!process.env.AUTH_SECRET || process.env.AUTH_SECRET.length < 32) throw new Error('auth_secret_not_configured');
  const ssl = process.env.DB_SSL === 'false' ? undefined : (process.env.DB_SSL_CA ? { ca: process.env.DB_SSL_CA, rejectUnauthorized: true } : { rejectUnauthorized: true });
  pool = mysql.createPool({
    host: DB_HOST,
    port: Number(process.env.DB_PORT || 3306),
    user: DB_USER,
    password: DB_PASSWORD,
    database: DB_NAME,
    ssl,
    waitForConnections: true,
    connectionLimit: 2,
    maxIdle: 2,
    idleTimeout: 30000,
    enableKeepAlive: true,
    charset: 'utf8mb4'
  });
  return pool;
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
  if (!token || !process.env.AUTH_SECRET) return null;
  const [body, signature] = token.split('.');
  if (!body || !signature) return null;
  const expected = crypto.createHmac('sha256', process.env.AUTH_SECRET).update(body).digest();
  let supplied;
  try { supplied = Buffer.from(signature, 'base64url'); } catch { return null; }
  if (expected.length !== supplied.length || !crypto.timingSafeEqual(expected, supplied)) return null;
  try {
    const value = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
    return value.exp > Math.floor(Date.now() / 1000) ? value : null;
  } catch { return null; }
}

function cookieValue(req, name) {
  const cookies = String(req.headers.cookie || '').split(';');
  const prefix = `${name}=`;
  for (const item of cookies) {
    const part = item.trim();
    if (part.startsWith(prefix)) return decodeURIComponent(part.slice(prefix.length));
  }
  return '';
}

function sessionCookie(req, payload) {
  const secure = req.headers['x-forwarded-proto'] === 'https' || req.headers.host?.includes('localhost') === false;
  return `${COOKIE}=${encodeURIComponent(signToken(payload))}; Path=/; HttpOnly; SameSite=Lax; Max-Age=604800${secure ? '; Secure' : ''}`;
}

function parseData(value) {
  const data = typeof value === 'string' ? JSON.parse(value) : value;
  return data && typeof data === 'object' ? data : {};
}

function validateData(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  if (!COLS.every((key) => Array.isArray(value[key]))) return false;
  return value.users.length <= 2000;
}

function findUser(data, userId) {
  return (data.users || []).find((user) => user.id === userId) || null;
}

async function allBranches(db) {
  const [rows] = await db.execute('SELECT branch_id, branch_name, revision, data_json FROM erp_branches ORDER BY created_at, branch_name');
  return rows.map((row) => ({ ...row, data: parseData(row.data_json) }));
}

function hasAnyUsers(rows) {
  return rows.some((row) => Array.isArray(row.data.users) && row.data.users.length > 0);
}

function visibleBranches(rows, userId) {
  const current = rows.find((row) => findUser(row.data, userId));
  const user = current && findUser(current.data, userId);
  if (user?.scope === 'global') return rows.map(({ branch_id, branch_name }) => ({ id: branch_id, name: branch_name }));
  return rows.filter((row) => findUser(row.data, userId)).map(({ branch_id, branch_name }) => ({ id: branch_id, name: branch_name }));
}

function viewFor(row, userId, rows) {
  const user = row && findUser(row.data, userId);
  return {
    ok: true,
    userId,
    branchId: row?.branch_id || '',
    branchName: row?.branch_name || '',
    branches: visibleBranches(rows, userId),
    rev: Number(row?.revision || 0),
    data: row?.data || null,
    hasUsers: hasAnyUsers(rows)
  };
}

function publicView(rows) {
  return { ok: true, userId: '', branchId: '', branchName: '', branches: [], rev: 0, data: null, hasUsers: hasAnyUsers(rows) };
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

function cleanData(data) {
  const out = {};
  for (const key of COLS) out[key] = data[key];
  out.seq = Math.max(1, Number(data.seq) || 1);
  return out;
}

async function setup(db, body, req, res) {
  const conn = await db.getConnection();
  try {
    await conn.beginTransaction();
    const [guardRows] = await conn.execute("SELECT value_text FROM erp_meta WHERE key_name = 'setup_complete' FOR UPDATE");
    const [branchRows] = await conn.execute('SELECT branch_id, branch_name, revision, data_json FROM erp_branches');
    if (guardRows[0]?.value_text === '1' || hasAnyUsers(branchRows.map((row) => ({ ...row, data: parseData(row.data_json) })))) {
      await conn.rollback();
      return jsonError(res, 409, 'setup_exists');
    }
    if (!validateData(body.data)) { await conn.rollback(); return jsonError(res, 400, 'invalid_data'); }
    const name = String(body.name || '').trim().slice(0, 120);
    const uname = String(body.uname || '').trim().toLowerCase().slice(0, 80);
    const branchName = String(body.branchName || '').trim().slice(0, 120);
    const password = String(body.pw || '');
    if (!name || !uname || password.length < 8 || !branchName) { await conn.rollback(); return jsonError(res, 400, 'invalid_setup'); }
    const salt = crypto.randomBytes(24).toString('hex');
    const rounds = 310000;
    const user = { id: crypto.randomBytes(16).toString('hex'), uname, name, role: 'admin', scope: 'global', salt, rounds, hash: crypto.pbkdf2Sync(password, salt, rounds, 32, 'sha256').toString('hex') };
    const data = cleanData(body.data);
    data.users = [user];
    const branchId = crypto.randomBytes(16).toString('hex');
    await conn.execute('INSERT INTO erp_branches (branch_id, branch_name, revision, data_json) VALUES (?, ?, 1, ?)', [branchId, branchName, JSON.stringify(data)]);
    await conn.execute("UPDATE erp_meta SET value_text = '1' WHERE key_name = 'setup_complete'");
    await conn.commit();
    const resultRows = await allBranches(db);
    return send(res, 200, viewFor(resultRows[0], user.id, resultRows), { 'Set-Cookie': sessionCookie(req, { uid: user.id, branchId }) });
  } catch (error) {
    await conn.rollback();
    throw error;
  } finally { conn.release(); }
}

async function handle(req, res) {
  if (req.method !== 'POST') return jsonError(res, 405, 'method_not_allowed');
  const origin = req.headers.origin;
  if (origin) {
    let originHost = '';
    try { originHost = new URL(origin).host.toLowerCase(); } catch { return jsonError(res, 403, 'invalid_origin'); }
    if (originHost !== String(req.headers.host || '').toLowerCase()) return jsonError(res, 403, 'origin_not_allowed');
  }
  let body = req.body;
  if (typeof body === 'string') {
    if (Buffer.byteLength(body, 'utf8') > MAX_BODY) return jsonError(res, 413, 'body_too_large');
    try { body = JSON.parse(body || '{}'); } catch { return jsonError(res, 400, 'invalid_json'); }
  } else if (!body || typeof body !== 'object' || Array.isArray(body)) {
    const raw = await new Promise((resolve, reject) => {
      let text = '';
      req.on('data', (chunk) => { text += chunk; if (Buffer.byteLength(text, 'utf8') > MAX_BODY) reject(new Error('body_too_large')); });
      req.on('end', () => resolve(text));
      req.on('error', reject);
    });
    try { body = JSON.parse(raw || '{}'); } catch { return jsonError(res, 400, 'invalid_json'); }
  }
  const db = getPool();
  const action = String(body.action || '');
  if (action === 'status') {
    const rows = await allBranches(db);
    const token = sessionFrom(req);
    if (!token) return send(res, 200, publicView(rows));
    const row = rows.find((item) => item.branch_id === token.branchId && findUser(item.data, token.uid));
    if (!row) return send(res, 200, publicView(rows), { 'Set-Cookie': `${COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0` });
    return send(res, 200, viewFor(row, token.uid, rows));
  }
  if (action === 'setup') return setup(db, body, req, res);
  if (action === 'login') {
    const uname = String(body.uname || '').trim().toLowerCase();
    const password = String(body.pw || '');
    const rows = await allBranches(db);
    let match = null;
    for (const row of rows) {
      const user = (row.data.users || []).find((item) => String(item.uname).toLowerCase() === uname);
      if (user && passwordMatches(password, user)) { match = { row, user }; break; }
    }
    if (!match) return jsonError(res, 401, 'bad_login');
    const rowsForUser = rows.filter((row) => findUser(row.data, match.user.id));
    const chosen = match.user.scope === 'global' ? (rowsForUser.find((row) => row.branch_id === sessionFrom(req)?.branchId) || rowsForUser[0]) : match.row;
    if (!chosen) return jsonError(res, 401, 'bad_login');
    const resultRows = await allBranches(db);
    return send(res, 200, viewFor(chosen, match.user.id, resultRows), { 'Set-Cookie': sessionCookie(req, { uid: match.user.id, branchId: chosen.branch_id }) });
  }
  const token = sessionFrom(req);
  if (action === 'logout') return send(res, 200, { ok: true }, { 'Set-Cookie': `${COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0` });
  if (!token) return jsonError(res, 401, 'unauthorized');
  const rows = await allBranches(db);
  let current = rows.find((row) => row.branch_id === token.branchId && findUser(row.data, token.uid));
  if (!current) return jsonError(res, 401, 'unauthorized');
  const actor = findUser(current.data, token.uid);
  if (action === 'save' || action === 'restore') {
    if (!validateData(body.data)) return jsonError(res, 400, 'invalid_data');
    if (action === 'restore' && actor.role !== 'admin') return jsonError(res, 403, 'forbidden');
    if (!findUser(body.data, token.uid)) return jsonError(res, 403, 'cannot_remove_current_user');
    const conn = await db.getConnection();
    try {
      await conn.beginTransaction();
      const [locked] = await conn.execute('SELECT revision, data_json FROM erp_branches WHERE branch_id = ? FOR UPDATE', [current.branch_id]);
      if (!locked.length) { await conn.rollback(); return jsonError(res, 404, 'no_branch'); }
      if (Number(locked[0].revision) !== Number(body.rev)) { await conn.rollback(); return jsonError(res, 409, 'conflict'); }
      const oldData = parseData(locked[0].data_json);
      const oldActor = findUser(oldData, token.uid);
      if (!oldActor) { await conn.rollback(); return jsonError(res, 401, 'unauthorized'); }
      if (action === 'save' && oldActor.role !== 'admin' && JSON.stringify(oldData.users) !== JSON.stringify(body.data.users)) { await conn.rollback(); return jsonError(res, 403, 'forbidden'); }
      const data = cleanData(body.data);
      await conn.execute('UPDATE erp_branches SET data_json = ?, revision = revision + 1, updated_at = CURRENT_TIMESTAMP WHERE branch_id = ?', [JSON.stringify(data), current.branch_id]);
      await conn.commit();
      const [fresh] = await db.execute('SELECT branch_id, branch_name, revision, data_json FROM erp_branches WHERE branch_id = ?', [current.branch_id]);
      return action === 'save' ? send(res, 200, { ok: true, rev: Number(fresh[0].revision) }) : send(res, 200, viewFor({ ...fresh[0], data: parseData(fresh[0].data_json) }, token.uid, await allBranches(db)));
    } catch (error) {
      await conn.rollback();
      throw error;
    } finally { conn.release(); }
  }
  if (action === 'branch_create') {
    if (actor.role !== 'admin' || actor.scope !== 'global') return jsonError(res, 403, 'forbidden');
    const branchName = String(body.name || '').trim().slice(0, 120) || 'Branch';
    const data = Object.fromEntries(COLS.map((key) => [key, []]));
    data.seq = 1;
    data.users = current.data.users.filter((user) => user.scope === 'global');
    const branchId = crypto.randomBytes(16).toString('hex');
    await db.execute('INSERT INTO erp_branches (branch_id, branch_name, revision, data_json) VALUES (?, ?, 1, ?)', [branchId, branchName, JSON.stringify(data)]);
    const [created] = await db.execute('SELECT branch_id, branch_name, revision, data_json FROM erp_branches WHERE branch_id = ?', [branchId]);
    const nextToken = sessionCookie(req, { uid: token.uid, branchId });
    return send(res, 200, viewFor({ ...created[0], data: parseData(created[0].data_json) }, token.uid, await allBranches(db)), { 'Set-Cookie': nextToken });
  }
  if (action === 'branch_select') {
    if (actor.role !== 'admin' || actor.scope !== 'global') return jsonError(res, 403, 'forbidden');
    const target = rows.find((row) => row.branch_id === String(body.branchId) && findUser(row.data, token.uid)?.scope === 'global');
    if (!target) return jsonError(res, 404, 'no_branch');
    return send(res, 200, viewFor(target, token.uid, rows), { 'Set-Cookie': sessionCookie(req, { uid: token.uid, branchId: target.branch_id }) });
  }
  return jsonError(res, 400, 'unknown_action');
}

module.exports = async function erpApi(req, res) {
  try { await handle(req, res); }
  catch (error) {
    console.error('ERP API error:', error?.code || error?.message || 'unknown');
    const missing = ['database_not_configured', 'auth_secret_not_configured'].includes(error?.message);
    jsonError(res, missing ? 503 : 500, missing ? error.message : 'server_error');
  }
};


