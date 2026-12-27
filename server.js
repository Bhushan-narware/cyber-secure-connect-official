'use strict';
const express = require('express');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

/* ---------- load .env file if present (zero dependencies) ---------- */
(function loadEnv() {
  const envPath = path.join(__dirname, '.env');
  if (!fs.existsSync(envPath)) return;
  try {
    const lines = fs.readFileSync(envPath, 'utf8').split(/\r?\n/);
    for (const raw of lines) {
      const line = raw.trim();
      if (!line || line.startsWith('#')) continue;
      const eq = line.indexOf('=');
      if (eq === -1) continue;
      const key = line.slice(0, eq).trim();
      let val = line.slice(eq + 1).trim();
      // Strip inline comments for unquoted values
      if (!val.startsWith('"') && !val.startsWith("'")) {
        const hashIdx = val.indexOf(' #');
        if (hashIdx !== -1) val = val.slice(0, hashIdx).trim();
      }
      if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
        val = val.slice(1, -1);
      }
      if (key && !(key in process.env)) {
        process.env[key] = val;
      }
    }
  } catch (e) {
    console.error('Could not read .env file:', e.message);
  }
})();

/* ===================================================================
   ENVIRONMENT-DRIVEN CONFIGURATION (No hardcoded credentials/paths)
   =================================================================== */
const PORT = parseInt(process.env.PORT || '3000', 10);
const ADMIN_PATH = (process.env.ADMIN_PATH || '/admin-portal').trim();
const ENV_ADMIN_USER = (process.env.ADMIN_USER || 'admin').trim();
const ENV_ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || '';

// Storage paths
const defaultData = process.env.VERCEL ? '/tmp/data' : path.join(__dirname, 'data');
const DATA = path.resolve(process.env.DATA_DIR || defaultData);
try { fs.mkdirSync(DATA, { recursive: true }); } catch (e) {}

const file = n => path.join(DATA, n);
const load = (n, d) => {
  try {
    if (fs.existsSync(file(n))) return JSON.parse(fs.readFileSync(file(n), 'utf8'));
    const bundled = path.join(__dirname, 'data', n);
    if (fs.existsSync(bundled)) return JSON.parse(fs.readFileSync(bundled, 'utf8'));
    return d;
  } catch {
    return d;
  }
};
const save = (n, v) => {
  const payload = JSON.stringify(v, null, 1);
  try {
    const t = file(n) + '.tmp';
    fs.writeFileSync(t, payload, 'utf8');
    try { fs.renameSync(t, file(n)); } catch (reErr) { fs.writeFileSync(file(n), payload, 'utf8'); }
  } catch (e) {
    // Fail-safe for read-only serverless filesystems
  }
  try {
    const localDir = path.join(__dirname, 'data');
    if (localDir !== DATA && fs.existsSync(localDir)) {
      fs.writeFileSync(path.join(localDir, n), payload, 'utf8');
    }
  } catch (e) {}
};

/* ---------- public page template + site content (from data/site.json) ---------- */
const getIndexHtml = () => {
  try { return fs.readFileSync(path.join(__dirname, 'public', 'index.html'), 'utf8'); } catch (e) { return ''; }
};
const getAdminHtml = () => {
  try { return fs.readFileSync(path.join(__dirname, 'public', 'admin.html'), 'utf8'); } catch (e) { return ''; }
};

const re = /(<script type="application\/json" id="site-data">)([\s\S]*?)(<\/script>)/;

const emptySite = {
  brand: '',
  tagline: '',
  phone: '',
  whatsapp: '',
  email: '',
  address: '',
  hours: '',
  banner: '',
  wallpapers: {},
  wallpaperOpacity: {},
  ads: { enabled: false, items: [] },
  feedbacks: [],
  reel: {},
  hero: { eyebrow: '', title: '', text: '', deliverables: [] },
  about: { eyebrow: '', title: '', text: '', facts: [] },
  approach: { eyebrow: '', title: '', steps: [] },
  cta: { title: '', text: '', btn: '' },
  tags: [],
  faqs: [],
  services: {}
};

let site = load('site.json', emptySite);
if (!site || typeof site !== 'object') site = emptySite;

// Ensure minimal structural containers exist without injecting hardcoded sample data
site.wallpapers = site.wallpapers || {};
site.wallpaperOpacity = site.wallpaperOpacity || {};
site.ads = site.ads || { enabled: false, items: [] };
site.feedbacks = Array.isArray(site.feedbacks) ? site.feedbacks : [];
site.reel = site.reel || {};

const persistSiteData = (newSite) => {
  site = newSite;
  save('site.json', site);
};

let enquiries = load('enquiries.json', []);
if (!Array.isArray(enquiries)) enquiries = [];

/* ---------- admin credentials (scrypt hash in data/admin.json only) ---------- */
const hash = (pw, salt) => crypto.scryptSync(String(pw), salt, 64).toString('hex');
const isValidHexHash = (h) => typeof h === 'string' && /^[0-9a-f]{128}$/i.test(h);

let admin = load('admin.json', null);
if (!admin || !admin.user || !admin.salt || !isValidHexHash(admin.hash)) {
  const initialPw = ENV_ADMIN_PASSWORD || crypto.randomBytes(12).toString('base64url');
  const salt = crypto.randomBytes(16).toString('hex');
  admin = {
    user: (admin && admin.user) ? admin.user : ENV_ADMIN_USER,
    salt,
    hash: hash(initialPw, salt)
  };
  save('admin.json', admin);
  if (!ENV_ADMIN_PASSWORD) {
    console.warn(`[WARN] ADMIN_PASSWORD not set in .env. Generated temporary admin password: ${initialPw}`);
  }
}

const checkPw = (pw) => {
  if (!admin || !admin.salt || !isValidHexHash(admin.hash)) return false;
  try {
    const a = Buffer.from(hash(String(pw), admin.salt), 'hex');
    const b = Buffer.from(admin.hash, 'hex');
    return a.length === b.length && crypto.timingSafeEqual(a, b);
  } catch (e) {
    return false;
  }
};

/* ---------- sessions, rate limits, live stream ---------- */
const sessions = new Map();           // token -> expiry
const hits = new Map();               // key -> [timestamps]
const streams = new Set();

function limited(key, max, ms) {
  const now = Date.now(), arr = (hits.get(key) || []).filter(t => now - t < ms);
  arr.push(now); hits.set(key, arr); return arr.length > max;
}

setInterval(() => {
  const n = Date.now();
  for (const [k, e] of sessions) if (e < n) sessions.delete(k);
  for (const [k, a] of hits) if (!a.some(t => n - t < 3600e3)) hits.delete(k);
}, 600e3).unref();

const cookie = req => Object.fromEntries((req.headers.cookie || '').split(';').map(c => c.trim().split('=')).filter(p => p[0]).map(p => [p[0], p.slice(1).join('=')]));
const isAdmin = req => { const t = cookie(req).sc_sid; return !!t && (sessions.get(t) || 0) > Date.now(); };

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', process.env.TRUST_PROXY === '1' ? 1 : false);

app.use((req, res, next) => {
  res.set({ 'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY', 'Referrer-Policy': 'same-origin' });
  next();
});
app.use(express.json({ limit: '50mb' }));
app.use(express.urlencoded({ limit: '50mb', extended: true }));

// CSRF guard
app.use((req, res, next) => {
  if (req.method !== 'GET' && req.headers.origin) {
    try {
      if (new URL(req.headers.origin).host !== req.headers.host) {
        return res.status(403).json({ error: 'forbidden' });
      }
    } catch (e) {}
  }
  next();
});

const noCache = {
  'Cache-Control': 'no-store, no-cache, must-revalidate, proxy-revalidate',
  'Pragma': 'no-cache',
  'Expires': '0'
};
const need = (req, res, next) => isAdmin(req) ? next() : res.status(401).json({ error: 'login required' });
const str = (v, n) => String(v == null ? '' : v).trim().slice(0, n);

/* ---------- pages ---------- */
app.get('/', (req, res) => {
  res.set(noCache);
  const currentHtml = getIndexHtml();
  const safeJson = JSON.stringify(site).replace(/</g, '\\u003c');
  res.type('html').send(currentHtml.replace(re, (_, a, __, c) => a + safeJson + c).replace(/__ADMIN_PATH__/g, ADMIN_PATH));
});

// Dedicated API endpoints for site content (Always fresh & uncached)
app.get('/api/site', (req, res) => {
  res.set(noCache);
  res.json(site);
});

app.get('/api/admin/site', need, (req, res) => {
  res.set(noCache);
  res.json(site);
});

// Block default /admin route when ADMIN_PATH is customized
if (ADMIN_PATH !== '/admin') {
  app.get('/admin', (req, res) => {
    res.status(404).type('text/plain').send('Cannot GET /admin');
  });
}

// Admin Panel route (configured via ADMIN_PATH in .env)
app.get(ADMIN_PATH, (req, res) => {
  res.set({ ...noCache, 'X-Robots-Tag': 'noindex, nofollow' });
  res.type('html').send(getAdminHtml());
});

/* ---------- public API ---------- */
app.post('/api/enquiry', (req, res) => {
  if (limited('enq:' + req.ip, 30, 3600e3)) return res.status(429).json({ error: 'too many requests' });
  const b = req.body || {};
  const names = Object.values(site.services || {}).flat().map(s => s.name);
  let service = str(b.service, 100);
  if (!service || (!names.includes(service) && service.toLowerCase() !== 'general enquiry')) {
    service = 'General enquiry';
  }
  const name = str(b.name, 120);
  if (!name) return res.status(400).json({ error: 'Name is required' });
  const phone = str(b.phone, 40) || (b.pref === 'WhatsApp' ? 'Via WhatsApp' : (str(b.email, 160) || 'Not specified'));

  const item = {
    id: Date.now().toString(36) + crypto.randomBytes(3).toString('hex'),
    ts: Date.now(),
    status: 'new',
    service,
    name,
    phone,
    email: str(b.email, 160),
    org: str(b.org, 160),
    pref: str(b.pref, 40) || 'Website Form',
    fields: (Array.isArray(b.fields) ? b.fields : []).slice(0, 30).map(f => ({ l: str(f && f.l, 200), v: str(f && f.v, 2000) }))
  };

  enquiries.unshift(item);
  enquiries = enquiries.slice(0, 5000);
  save('enquiries.json', enquiries);

  for (const r of streams) {
    try { r.write('event: enquiry\ndata: ' + JSON.stringify(item) + '\n\n'); } catch (e) {}
  }
  res.json({ ok: true, item });
});

app.post('/api/feedback', (req, res) => {
  if (limited('fb:' + req.ip, 12, 3600e3)) return res.status(429).json({ error: 'Too many requests. Please try later.' });
  const b = req.body || {};
  const name = str(b.name, 120);
  const text = str(b.text, 2000);
  if (!name || !text) return res.status(400).json({ error: 'Name and review text are required.' });

  const rating = Math.max(1, Math.min(5, parseInt(b.rating, 10) || 5));
  const role = str(b.role, 140) || 'Verified Client';

  const item = {
    id: Date.now().toString(36) + crypto.randomBytes(3).toString('hex'),
    name,
    role,
    rating,
    text,
    avatar: str(b.avatar, 300) || '',
    ts: Date.now()
  };

  site.feedbacks = Array.isArray(site.feedbacks) ? site.feedbacks : [];
  site.feedbacks.unshift(item);
  save('site.json', site);

  for (const r of streams) {
    try { r.write('event: feedback\ndata: ' + JSON.stringify(item) + '\n\n'); } catch (e) {}
  }

  res.json({ ok: true, item });
});

/* ---------- admin API (Strict Rate Limit: 5 attempts per 15 min) ---------- */
app.post('/api/login', (req, res) => {
  if (limited('login:' + req.ip, 5, 15 * 60e3)) {
    return res.status(429).json({ error: 'Too many attempts. Access locked for 15 minutes.' });
  }
  const { username, password } = req.body || {};
  const okUser = String(username || '').trim().toLowerCase() === String(admin.user).toLowerCase();

  if (!(okUser && checkPw(password || ''))) {
    return res.status(401).json({ error: 'Wrong username or password.' });
  }

  const t = crypto.randomBytes(32).toString('hex');
  sessions.set(t, Date.now() + 12 * 3600e3);

  const isSecure = (process.env.COOKIE_SECURE === '1') || (process.env.VERCEL === '1') || (req.headers['x-forwarded-proto'] === 'https');
  res.set('Set-Cookie', `sc_sid=${t}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${12 * 3600}${isSecure ? '; Secure' : ''}`);
  res.json({ ok: true });
});

app.post('/api/logout', (req, res) => {
  sessions.delete(cookie(req).sc_sid);
  res.set('Set-Cookie', 'sc_sid=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0');
  res.json({ ok: true });
});

app.get('/api/admin/me', need, (req, res) => {
  res.json({ ok: true, user: admin.user });
});

app.get('/api/admin/enquiries', need, (req, res) => {
  res.json(enquiries);
});

app.post('/api/admin/status', need, (req, res) => {
  const { id, status } = req.body || {};
  const it = enquiries.find(e => e.id === id);
  if (!it || !['new', 'read', 'progress', 'done', 'archived'].includes(status)) return res.status(400).json({ error: 'invalid' });
  it.status = status;
  save('enquiries.json', enquiries);
  res.json({ ok: true });
});

app.put('/api/admin/site', need, (req, res) => {
  const b = req.body || {};
  if (!b.hero || !Array.isArray(b.faqs) || !Array.isArray(b.tags) || !b.services || typeof b.services !== 'object') {
    return res.status(400).json({ error: 'invalid site data' });
  }
  persistSiteData(b);
  res.json({ ok: true, message: 'Saved to data/site.json' });
});

app.post('/api/admin/password', need, (req, res) => {
  const { current, next } = req.body || {};
  if (!checkPw(current || '')) return res.status(401).json({ error: 'Current password is wrong.' });
  if (String(next || '').length < 8) return res.status(400).json({ error: 'New password must be at least 8 characters.' });

  const salt = crypto.randomBytes(16).toString('hex');
  admin = { user: admin.user, salt, hash: hash(String(next), salt) };
  save('admin.json', admin);
  sessions.clear();
  res.json({ ok: true });
});

app.get('/api/admin/stream', need, (req, res) => {
  res.set({ 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache', Connection: 'keep-alive' });
  res.write('retry: 4000\n\n');
  streams.add(res);
  const hb = setInterval(() => {
    try { res.write(': ping\n\n'); } catch (e) {}
  }, 25000);
  req.on('close', () => { clearInterval(hb); streams.delete(res); });
});

/* ---------- start server ---------- */
if (!process.env.VERCEL) {
  app.listen(PORT, () => {
    console.log(`\n==============================================`);
    console.log(`Secure-Connect running at http://localhost:${PORT}`);
    console.log(`Admin Panel:   http://localhost:${PORT}${ADMIN_PATH}`);
    console.log(`Credentials:   Loaded from .env / data/admin.json`);
    console.log(`Site Data:     ${file('site.json')}`);
    console.log(`==============================================\n`);
  });
}

module.exports = app;
