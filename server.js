'use strict';
require('dotenv').config();
const express = require('express'), cors = require('cors'), axios = require('axios');
const helmet = require('helmet'), rateLimit = require('express-rate-limit');
const legal = require('./legal');
const fs = require('fs'), path = require('path'), crypto = require('crypto');

const PORT = +process.env.PORT || 3000;
const PI_API_KEY = process.env.PI_API_KEY || '';
const HMAC_SECRET = process.env.HMAC_SECRET || '';
const DB = process.env.DATA_FILE ? path.resolve(process.env.DATA_FILE) : process.env.VERCEL ? '/tmp/pishield.json' : path.join(__dirname, 'data.json');
const PROTOCOL_VERSION = 'PiShield/1.0';
const SESSION_TTL_MS = 12 * 3600 * 1000;
const TRUST_PROXY = process.env.TRUST_PROXY === undefined ? 1 : +process.env.TRUST_PROXY;

const STATIC = {
  '/': ['index.html', 'text/html; charset=utf-8'],
  '/index.html': ['index.html', 'text/html; charset=utf-8'],
  '/logo.svg': ['logo.svg', 'image/svg+xml'],
  '/favicon.ico': ['logo.svg', 'image/svg+xml']
};

const CSP_DIRECTIVES = {
  defaultSrc: ["'self'"],
  scriptSrc: ["'self'", "'unsafe-inline'", 'https://minepi.com', 'https://minepi.com'],
  styleSrc: ["'self'", "'unsafe-inline'"],
  imgSrc: ["'self'", 'data:', 'blob:'],
  connectSrc: ["'self'", 'https://*.minepi.com', 'https://minepi.com'],
  frameSrc: ['https://*.minepi.com', 'https://minepi.com'],
  frameAncestors: ["'self'", 'https://*.minepi.com', 'https://minepi.com'],
  objectSrc: ["'none'"], baseUri: ["'none'"], formAction: ["'none'"]
};

const HEX64 = /^[a-f0-9]{64}$/, NONCE = /^[a-f0-9]{16,64}$/, UID = /^[A-Za-z0-9_-]{1,64}$/;
const CATS = ['PASSPHRASE_TRAP', 'HOMOGRAPH_DOMAIN', 'FAKE_AIRDROP', 'WALLET_DRAINER', 'IMPERSONATION'];
const fail = (code, msg) => Object.assign(new Error(msg), { code });
const r2 = x => Math.round(x * 100) / 100;
const str = (s, n) => typeof s === 'string' && s.length <= n;

let db = { threats: [], payments: {}, nonces: [], received: 0 };
try {
  db = Object.assign(db, JSON.parse(fs.readFileSync(DB, 'utf8')));
} catch (e) {
  if (e.code !== 'ENOENT') { try { fs.renameSync(DB, DB + '.corrupt-' + Date.now()); } catch (x) {} }
}
function persist() {
  try {
    const t = DB + '.tmp', fd = fs.openSync(t, 'w');
    try { fs.writeSync(fd, JSON.stringify(db)); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
    fs.renameSync(t, DB);
  } catch (e) {}
}

function useNonce(n) {
  if (typeof n !== 'string' || !NONCE.test(n)) throw fail(400, 'Invalid nonce');
  if (db.nonces.includes(n)) throw fail(409, 'Replayed nonce');
  db.nonces.push(n); if (db.nonces.length > 5000) db.nonces.shift();
}
function receipt(...parts) {
  if (!HMAC_SECRET) throw fail(503, 'HMAC_SECRET is not configured');
  return crypto.createHmac('sha256', HMAC_SECRET).update(parts.join('|')).digest('hex');
}
function receiptValid(parts, given) {
  if (typeof given !== 'string' || !HEX64.test(given)) return false;
  return crypto.timingSafeEqual(Buffer.from(receipt(...parts), 'hex'), Buffer.from(given, 'hex'));
}
const sha = s => crypto.createHash('sha256').update(s).digest('hex');

async function piApi(method, p, body, auth) {
  if (!auth && !PI_API_KEY) throw fail(503, 'PI_API_KEY is not configured');
  try {
    const r = await axios({ method, url: 'https://minepi.com' + p, data: body, headers: { Authorization: auth || ('Key ' + PI_API_KEY) }, timeout: 10000 });
    return r.data;
  } catch (e) { throw fail(e.response && e.response.status === 401 ? 401 : 502, 'Pi API ' + (e.response ? e.response.status : 'unreachable')); }
}

const b64u = b => Buffer.from(b).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
function mintSession(u) {
  const p = b64u(JSON.stringify({ uid: u.uid, un: u.username, exp: Date.now() + SESSION_TTL_MS }));
  return p + '.' + receipt('SESSION', p);
}
function readSession(tok) {
  if (typeof tok !== 'string' || tok.length > 1200) return null;
  const [p, g] = tok.split('.');
  if (!p || !g || !receiptValid(['SESSION', p], g)) return null;
  try { const o = JSON.parse(Buffer.from(p.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8')); return o && o.exp > Date.now() ? o : null; } catch (e) { return null; }
}
const pid = s => typeof s === 'string' && /^[A-Za-z0-9_-]{4,100}$/.test(s);

function checkEntry(e) {
  if (!e || !Number.isInteger(e.i) || ![e.prev, e.hash, e.sd].every(x => HEX64.test(x || '')) || !str(e.ev, 160) || !str(e.t, 40) || !NONCE.test(e.n || '') || typeof e.g !== 'string' || !e.k) throw fail(400, 'Malformed ledger entry');
  if (Number.isNaN(Date.parse(e.t))) throw fail(400, 'Bad timestamp');
  if (sha([e.prev, e.n, e.t, e.ev, e.sd].join('|')) !== e.hash) throw fail(400, 'Hash mismatch');
  let ok = false;
  try { ok = crypto.verify('sha256', Buffer.from(e.hash), { key: crypto.createPublicKey({ key: { kty: 'EC', crv: 'P-256', x: e.k.x, y: e.k.y }, format: 'jwk' }), dsaEncoding: 'ieee-p1363' }, Buffer.from(e.g, 'hex')); } catch (x) {}
  if (!ok) throw fail(400, 'Bad ECDSA signature');
}

const routes = {
  'GET /api/health': async () => ({
    ok: true, status: 'ok', timestamp: new Date().toISOString(), protocolVersion: PROTOCOL_VERSION,
    piKeyConfigured: !!PI_API_KEY, hmacConfigured: !!HMAC_SECRET, certifiedThreats: db.threats.length
  }),
  'GET /api/threats': async () => ({ threats: db.threats.slice(0, 50), total: db.threats.length }),
  'POST /api/auth/verify': async b => {
    if (typeof b.accessToken !== 'string' || b.accessToken.length < 8 || b.accessToken.length > 2000 || /[\s]/.test(b.accessToken)) throw fail(400, 'Bad access token');
    if (!HMAC_SECRET) throw fail(503, 'HMAC_SECRET is not configured');
    const me = await piApi('GET', '/me', undefined, 'Bearer ' + b.accessToken);
    if (!me || !UID.test(String(me.uid || '')) || !/^[A-Za-z0-9_.-]{1,40}$/.test(String(me.username || ''))) throw fail(502, 'Unexpected Pi response');
    const token = mintSession({ uid: me.uid, username: me.username });
    return { ok: true, user: { uid: me.uid, username: me.username }, token, expiresIn: SESSION_TTL_MS, receipt: receipt('AUTH', me.uid, me.username) };
  },
  'POST /api/threats/certify': async b => {
    if (!HMAC_SECRET) throw fail(503, 'HMAC_SECRET is not configured');
    if (!HEX64.test(b.threatHash || '') || !CATS.includes(b.category) || !Number.isInteger(b.score) || b.score < 40 || b.score > 100) throw fail(400, 'Invalid threat signature');
    useNonce(b.nonce);
    const sess = readSession(b.token);
    const reporter = sess ? sess.un : (str(b.user, 40) && b.user ? b.user : 'Pioneer');
    const paymentId = pid(b.paymentId) ? b.paymentId : 'demo';
    const existing = db.threats.find(t => t.hash === b.threatHash);
    const ts = new Date().toISOString();
    const cert = receipt('THREAT', b.threatHash, b.category, b.score, paymentId);
    if (existing) {
      existing.confirmations += 1; existing.lastSeen = ts;
    } else {
      db.threats.unshift({ hash: b.threatHash, category: b.category, score: b.score, reporter, confirmations: 1, ts, lastSeen: ts, cert });
      db.threats = db.threats.slice(0, 500);
    }
    persist();
    return { ok: true, hash: b.threatHash, category: b.category, score: b.score, cert, confirmations: existing ? existing.confirmations : 1 };
  },
  'POST /api/ledger/attest': async b => {
    const l = b.entries;
    if (!Array.isArray(l) || !l.length || l.length > 100) throw fail(400, 'Provide 1-100 entries');
    return { ok: true, receipts: l.map(e => { checkEntry(e); return receipt('LEDGER', e.i, e.hash); }) };
  },
  'POST /api/receipts/verify': async b => {
    const one = (parts, rc) => Array.isArray(parts) && parts.length <= 8 && receiptValid(parts.map(String), rc);
    if (Array.isArray(b.items)) { if (b.items.length > 100) throw fail(400, 'Max 100 items'); const r = b.items.map(x => !!x && one(x.parts, x.receipt)); return { valid: r.every(Boolean), results: r }; }
    return { valid: one(b.parts, b.receipt) };
  },
  'POST /api/payments/approve': async b => {
    if (!pid(b.paymentId)) throw fail(400, 'Bad paymentId');
    if (db.payments[b.paymentId]) return { ok: true, idempotent: true };
    const dto = await piApi('GET', '/payments/' + b.paymentId);
    const a = Number(dto && dto.amount);
    if (!Number.isFinite(a) || a <= 0 || a > 100) throw fail(409, 'Payment amount out of range');
    if (dto.metadata && dto.metadata.app && dto.metadata.app !== 'pishield') throw fail(409, 'Payment not for pishield');
    await piApi('POST', '/payments/' + b.paymentId + '/approve');
    db.payments[b.paymentId] = { st: 'approved' }; persist();
    return { ok: true };
  },
  'POST /api/payments/complete': async b => {
    if (!pid(b.paymentId) || !pid(b.txid)) throw fail(400, 'Bad payment fields');
    const prev = db.payments[b.paymentId];
    if (prev && prev.st === 'completed') return { ok: true, idempotent: true, receipt: receipt('PAYMENT', b.paymentId, prev.txid) };
    const dto = await piApi('POST', '/payments/' + b.paymentId + '/complete', { txid: b.txid });
    const a = Number(dto && dto.amount);
    if (Number.isFinite(a) && a > 0) db.received = r2(db.received + a);
    db.payments[b.paymentId] = { st: 'completed', txid: b.txid }; persist();
    return { ok: true, receipt: receipt('PAYMENT', b.paymentId, b.txid) };
  },
  'POST /api/payments/incomplete': async b => {
    const p = b.payment || {}; if (!pid(p.identifier)) throw fail(400, 'Bad payment');
    const tx = p.transaction && p.transaction.txid;
    if (tx && pid(tx)) {
      const prev = db.payments[p.identifier];
      if (!prev || prev.st !== 'completed') { await piApi('POST', '/payments/' + p.identifier + '/complete', { txid: tx }); db.payments[p.identifier] = { st: 'completed', txid: tx }; persist(); }
    } else { try { await piApi('POST', '/payments/' + p.identifier + '/cancel'); } catch (e) {} }
    return { ok: true };
  }
};

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', TRUST_PROXY);

// Pi Developer Portal domain verification handler (runs before Helmet/CORS/rate-limit)
let VALIDATION_STR = '05e39545d01f16af6403010e91899d91bb5f26c8612fe051efea9ae8ceff12423942d7ede0ce8d8434da8b593a83d10fe27dc7de2e4c8599a1281ab8cb7988be';
try { const f = fs.readFileSync(path.join(__dirname, 'validation-key.txt'), 'utf8').trim(); if (f && !f.startsWith('REPLACE_')) VALIDATION_STR = f; } catch (e) {}
const VALIDATION_BODY = Buffer.from(VALIDATION_STR, 'utf8');
app.all('/validation-key.txt', (req, res) => {
  res.set({ 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store', 'Content-Length': String(VALIDATION_BODY.length), 'Access-Control-Allow-Origin': '*' });
  if (req.method === 'GET') return res.status(200).end(VALIDATION_BODY);
  if (req.method === 'HEAD') return res.status(200).end();
  res.removeHeader('Content-Length'); res.set('Allow', 'GET, HEAD'); return res.status(405).end();
});

app.use(cors({ origin: false }));
app.use(helmet({
  contentSecurityPolicy: { useDefaults: false, directives: CSP_DIRECTIVES },
  frameguard: false, crossOriginEmbedderPolicy: false,
  referrerPolicy: { policy: 'no-referrer' },
  hsts: { maxAge: 15552000, includeSubDomains: true }
}));
const limiter = rateLimit({ windowMs: 60000, limit: 120, standardHeaders: true, legacyHeaders: false, handler: (req, res) => res.status(429).json({ error: 'Rate limit' }) });
const strict = rateLimit({ windowMs: 60000, limit: 30, standardHeaders: true, legacyHeaders: false, handler: (req, res) => res.status(429).json({ error: 'Rate limit' }) });
app.use(limiter);
app.use('/api/auth', strict); app.use('/api/threats/certify', strict); app.use('/api/payments', strict);
app.use(express.json({ limit: '256kb' }));

const BAD_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
function scrub(v, d) {
  if (d > 8) return undefined;
  if (typeof v === 'string') return v.replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f<>]/g, ' ');
  if (Array.isArray(v)) return v.slice(0, 500).map(x => scrub(x, d + 1));
  if (v && typeof v === 'object') { const o = {}; Object.keys(v).forEach(k => { if (!BAD_KEYS.has(k)) o[k] = scrub(v[k], d + 1); }); return o; }
  return v;
}
app.use((req, res, next) => { if (req.body && typeof req.body === 'object') req.body = scrub(req.body, 0) || {}; next(); });

Object.keys(STATIC).forEach(u => app.get(u, (req, res) => {
  try { res.set('Cache-Control', 'no-cache').type(STATIC[u][1]).send(fs.readFileSync(path.join(__dirname, STATIC[u][0]))); } catch (e) { res.status(404).send('Not found'); }
}));
['privacy', 'terms', 'trademark'].forEach(k => app.get('/' + k, (req, res) => res.set('Cache-Control', 'public, max-age=300').type('text/html; charset=utf-8').send(legal.page(k))));

Object.keys(routes).forEach(k => {
  const [m, p] = k.split(' ');
  app[m.toLowerCase()](p, async (req, res) => {
    res.set('Cache-Control', 'no-store');
    try { res.json(await routes[k](req.body || {})); }
    catch (e) {
      const st = Number.isInteger(e && e.code) && e.code >= 400 && e.code < 600 ? e.code : 400;
      res.status(st).json({ error: Number.isInteger(e && e.code) ? e.message : 'Bad request' });
    }
  });
});
app.use('/api', (req, res) => res.status(404).json({ error: 'Not found' }));
app.use((req, res) => res.status(404).type('text/plain').send('Not found'));
app.use((err, req, res, next) => res.status(err && err.type === 'entity.too.large' ? 413 : 400).json({ error: err && err.type === 'entity.too.large' ? 'Payload too large' : 'Bad request' }));

if (require.main === module) app.listen(PORT, () => console.log('PiShield listening on :' + PORT));
module.exports = Object.assign(app, { app, routes });
