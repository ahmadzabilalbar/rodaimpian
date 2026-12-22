'use strict';
// Vercel version of api.php: same actions and rules, with state in Upstash Redis
// and admin login as a signed cookie. The page calls /api.php, which vercel.json rewrites here.
//
// Environment variables (Vercel > Project > Settings > Environment Variables):
//   KV_REST_API_URL / KV_REST_API_TOKEN   set automatically by the Upstash Redis integration
//                                          (UPSTASH_REDIS_REST_URL / _TOKEN also accepted)
//   ADMIN_PASSWORD                        the admin password
//   SESSION_SECRET                        long random string used to sign the admin cookie

const crypto = require('crypto');

const MAX_NAMES = 200; // the number wheel goes up to 200
const MAX_NAME_LEN = 60;
const MAX_SHUFFLES = 3;
const MAX_LOG = 1000;
const SESSION_TTL = 43200; // 12 hours
const MAX_FAILS = 5;
const LOCK_SECS = 600;
const STATE_KEY = 'rodaimpian:state';
const LOCK_KEY = 'rodaimpian:lock';
const COOKIE = 'rodaimpian_admin';

class HttpError extends Error {
  constructor(code, message) { super(message); this.code = code; }
}

const sleep = ms => new Promise(r => setTimeout(r, ms));

/* ---------- Redis (Upstash REST) ---------- */
async function redis(...cmd) {
  const url = process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL;
  const token = process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN;
  if (!url || !token) throw new HttpError(500, 'Pangkalan data (Redis) belum disambungkan.');
  const r = await fetch(url, {
    method: 'POST',
    headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
    body: JSON.stringify(cmd.map(String)),
  });
  const j = await r.json().catch(() => ({}));
  if (!r.ok || j.error) throw new HttpError(500, 'Ralat pangkalan data.');
  return j.result;
}

// One writer at a time, like flock() in the PHP version.
async function withLock(fn) {
  const token = crypto.randomUUID();
  for (let i = 0; ; i++) {
    if (await redis('SET', LOCK_KEY, token, 'NX', 'PX', 5000) === 'OK') break;
    if (i >= 50) throw new HttpError(503, 'Pelayan sibuk. Cuba lagi.');
    await sleep(100);
  }
  try {
    return await fn();
  } finally {
    if (await redis('GET', LOCK_KEY) === token) await redis('DEL', LOCK_KEY);
  }
}

/* ---------- State ---------- */
function withDefaults(s) {
  return {
    names: Array(MAX_NAMES).fill(''),
    records: [],
    unique: true,
    log: [],
    colourCount: 24,
    wheelType: 'colour', // 'colour', 'month', 'number' or 'name'
    lockedMonths: [],    // month wheel: months left out of the spin
    eventMode: false,
    shuffles: 0,
    adminVer: 1,
    ...(s && typeof s === 'object' ? s : {}),
  };
}

async function loadState() {
  const raw = await redis('GET', STATE_KEY);
  let s = null;
  try { s = raw ? JSON.parse(raw) : null; } catch (e) { s = null; }
  return withDefaults(s);
}

async function saveState(s) {
  if (s.log.length > MAX_LOG) s.log = s.log.slice(-MAX_LOG);
  await redis('SET', STATE_KEY, JSON.stringify(s));
}

// The browser never gets the activity log or the cookie version.
function publicState(s, isAdmin) {
  const { log, adminVer, ...rest } = s;
  return { ...rest, isAdmin };
}

// Malaysia time with offset, e.g. 2026-12-02T17:02:26+08:00 (same as PHP date('c')).
const nowMY = () => new Date(Date.now() + 8 * 3600e3).toISOString().replace(/\.\d{3}Z$/, '+08:00');

function logEvent(s, event, detail) {
  s.log.push({ at: nowMY(), event, detail });
}

/* ---------- Admin cookie ---------- */
function secret() {
  const v = process.env.SESSION_SECRET;
  if (!v || v.length < 16) throw new HttpError(500, 'SESSION_SECRET belum ditetapkan.');
  return v;
}

const sign = payload => crypto.createHmac('sha256', secret()).update(payload).digest('hex');

function readCookie(req, name) {
  const header = req.headers.cookie || '';
  for (const part of header.split(';')) {
    const [k, ...v] = part.trim().split('=');
    if (k === name) return decodeURIComponent(v.join('='));
  }
  return '';
}

function isAdmin(req, s) {
  const token = readCookie(req, COOKIE);
  const [exp, ver, mac] = token.split('.');
  if (!exp || !ver || !mac) return false;
  const expected = sign(`${exp}.${ver}`);
  if (mac.length !== expected.length ||
      !crypto.timingSafeEqual(Buffer.from(mac), Buffer.from(expected))) return false;
  return Number(exp) > Date.now() / 1000 && Number(ver) === s.adminVer;
}

function adminCookie(s) {
  const exp = Math.floor(Date.now() / 1000) + SESSION_TTL;
  const payload = `${exp}.${s.adminVer}`;
  return `${COOKIE}=${payload}.${sign(payload)}; Path=/; Max-Age=${SESSION_TTL}; HttpOnly; Secure; SameSite=Strict`;
}

const clearCookie = `${COOKIE}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Strict`;

function clientIp(req) {
  return String(req.headers['x-real-ip'] || req.headers['x-forwarded-for'] || 'unknown').split(',')[0].trim();
}

async function login(req, input) {
  const password = process.env.ADMIN_PASSWORD;
  if (!password) throw new HttpError(500, 'ADMIN_PASSWORD belum ditetapkan.');
  secret();

  // Lock an IP out for 10 minutes after 5 wrong passwords.
  const failKey = `rodaimpian:fails:${clientIp(req)}`;
  const fails = Number(await redis('GET', failKey) || 0);
  if (fails >= MAX_FAILS) {
    const ttl = Number(await redis('TTL', failKey));
    const mins = Math.max(1, Math.ceil((ttl > 0 ? ttl : LOCK_SECS) / 60));
    throw new HttpError(429, `Terlalu banyak cubaan salah. Cuba lagi dalam ${mins} minit.`);
  }

  const hash = v => crypto.createHash('sha256').update(String(v)).digest();
  const ok = crypto.timingSafeEqual(hash(input.password ?? ''), hash(password));
  if (!ok) {
    const n = Number(await redis('INCR', failKey));
    await redis('EXPIRE', failKey, LOCK_SECS);
    await sleep(1000); // perlahankan cubaan meneka
    const left = MAX_FAILS - n;
    throw new HttpError(401, left > 0
      ? `Kata laluan salah. Baki cubaan: ${left}.`
      : 'Kata laluan salah. Log masuk dikunci selama 10 minit.');
  }
  await redis('DEL', failKey);
  return adminCookie(await loadState());
}

/* ---------- Actions (same rules as api.php) ---------- */
const cleanName = n => String(n ?? '').slice(0, MAX_NAME_LEN).replace(/\s+/g, ' ').trim();

const TYPES = { colour: 'Warna', month: 'Bulan', number: 'Nombor', name: 'Nama' };
// Number and name wheels are draws: slice N belongs to the N-th name in the list.
const isDraw = s => s.wheelType === 'number' || s.wheelType === 'name';
const noun = s => TYPES[s.wheelType in TYPES ? s.wheelType : 'colour'].toLowerCase();
const LIMITS = { colour: 24, month: 12, number: 200, name: 200 };
const maxCount = s => LIMITS[s.wheelType] || 24;
const MONTH_NAMES = ['Januari', 'Februari', 'Mac', 'April', 'Mei', 'Jun', 'Julai', 'Ogos', 'September', 'Oktober', 'November', 'Disember'];
// Month wheel: names must equal the months that are not locked.
const limitFor = (s, type) => (type === 'month' ? 12 - s.lockedMonths.length : LIMITS[type]);

function applyAction(s, input, admin) {
  switch (input.action) {
    case 'set_type': {
      const type = input.type in TYPES ? input.type : 'colour';
      if (type === s.wheelType) break;
      if (s.records.length) throw new HttpError(409, 'Padam semua rekod dahulu sebelum menukar jenis roda.');
      const filled = s.names.filter(Boolean).length;
      const limit = limitFor(s, type);
      if (filled > limit) {
        const w = TYPES[type].toLowerCase();
        throw new HttpError(422, `Roda ${w} hanya ada ${limit} ${w}, tetapi ada ${filled} nama. Kurangkan nama kepada ${limit} atau kurang dahulu.`);
      }
      s.wheelType = type;
      s.colourCount = Math.min(s.colourCount, maxCount(s));
      logEvent(s, 'Tetapan diubah', `Jenis roda: ${TYPES[type]}`);
      break;
    }

    case 'set_locked': {
      const want = new Set(Array.isArray(input.months) ? input.months : []);
      const locked = MONTH_NAMES.filter(m => want.has(m));
      if (12 - locked.length < 2) throw new HttpError(422, 'Sekurang-kurangnya 2 bulan mesti dibuka.');
      const won = s.records.find(r => locked.includes(r.colour));
      if (won) throw new HttpError(409, `${won.colour} sudah diambil oleh ${won.name}: tidak boleh dikunci.`);
      const filled = s.names.filter(Boolean).length;
      if (filled > 12 - locked.length) {
        throw new HttpError(422, `Ada ${filled} nama, tetapi hanya ${12 - locked.length} bulan dibuka. Kurangkan nama dahulu.`);
      }
      s.lockedMonths = locked;
      logEvent(s, 'Tetapan diubah', `Bulan dikunci: ${locked.join(', ') || 'tiada'}`);
      break;
    }

    case 'set_event_mode': {
      const on = !!input.on;
      s.eventMode = on;
      let detail = on ? 'Mod acara HIDUP' : 'Mod acara MATI (mod ujian)';
      if (on && input.clearRecords && s.records.length) {
        detail += `, ${s.records.length} rekod ujian dipadam`;
        s.records = [];
        s.shuffles = 0;
      }
      logEvent(s, 'Mod diubah', detail);
      break;
    }

    case 'save_names': {
      const names = Array.isArray(input.names) ? input.names.slice(0, MAX_NAMES) : [];
      const clean = [];
      const seen = new Set();
      for (const raw of names) {
        const n = cleanName(raw);
        if (n) {
          const key = n.toLowerCase();
          if (seen.has(key)) throw new HttpError(422, `Nama "${n}" dimasukkan lebih daripada sekali.`);
          seen.add(key);
        }
        clean.push(n);
      }
      while (clean.length < MAX_NAMES) clean.push('');
      s.names = clean;
      logEvent(s, 'Nama disimpan', `${seen.size} nama`);
      break;
    }

    case 'shuffle': {
      if (isDraw(s) && s.records.length) {
        throw new HttpError(409, 'Cabutan sudah bermula: padam rekod dahulu sebelum merawak nama.');
      }
      if (s.shuffles >= MAX_SHUFFLES) {
        throw new HttpError(409, `Susunan nama sudah dirawak ${MAX_SHUFFLES} kali (had maksimum).`);
      }
      const filled = s.names.filter(Boolean);
      if (filled.length < 2) throw new HttpError(422, 'Sekurang-kurangnya 2 nama diperlukan.');
      for (let i = filled.length - 1; i > 0; i--) {
        const j = crypto.randomInt(i + 1);
        [filled[i], filled[j]] = [filled[j], filled[i]];
      }
      s.names = [...filled, ...Array(MAX_NAMES - filled.length).fill('')];
      s.shuffles += 1;
      logEvent(s, 'Rawak nama', `Kali ke-${s.shuffles}: ${filled.join(', ')}`);
      break;
    }

    case 'set_unique':
      s.unique = input.unique === undefined ? true : !!input.unique;
      logEvent(s, 'Tetapan diubah', `Setiap ${noun(s)} sekali sahaja: ${s.unique ? 'HIDUP' : 'MATI'}`);
      break;

    case 'set_count': {
      const count = parseInt(input.count ?? 24, 10);
      const max = maxCount(s);
      if (!(count >= 2 && count <= max)) throw new HttpError(422, `Bilangan ${noun(s)} mesti antara 2 dan ${max}.`);
      s.colourCount = count;
      logEvent(s, 'Tetapan diubah', `Bilangan ${noun(s)}: ${count}`);
      break;
    }

    case 'add_record': {
      const name = String(input.name ?? '').trim();
      const colour = String(input.colour ?? '').trim();
      const hex = String(input.hex ?? '').trim().toUpperCase();
      if (!name || !s.names.includes(name)) throw new HttpError(422, 'Nama itu tiada dalam senarai.');
      if (!colour || colour.length > 30 || !/^#[0-9A-F]{6}$/.test(hex)) throw new HttpError(422, `Pilihan ${noun(s)} tidak sah.`);
      if (s.wheelType === 'month' && s.lockedMonths.includes(colour)) {
        throw new HttpError(409, `${colour} dikunci dan tidak termasuk dalam putaran.`);
      }
      // Number/name wheel: slice N belongs to the N-th name in the list.
      if (isDraw(s) && colour !== String(s.names.indexOf(name) + 1)) {
        throw new HttpError(422, `Petak ${colour} bukan milik ${name}.`);
      }
      for (const r of s.records) {
        if (r.name === name) throw new HttpError(409, `${name} sudah mendapat ${noun(s)} (${r.colour}).`);
        if (s.unique && r.hex === hex) throw new HttpError(409, `${colour} sudah diambil oleh ${r.name}.`);
      }
      s.records.push({ id: crypto.randomBytes(6).toString('hex'), name, colour, hex, at: nowMY() });
      logEvent(s, 'Putaran', `${name} mendapat ${colour} (${hex})${admin ? ' [admin]' : ''}`);
      break;
    }

    case 'delete_record': {
      const id = String(input.id ?? '');
      const r = s.records.find(x => x.id === id);
      if (r) logEvent(s, 'Batal', `${r.colour} milik ${r.name} dibuang`);
      s.records = s.records.filter(x => x.id !== id);
      break;
    }

    case 'reset':
      logEvent(s, 'Padam semua', `${s.records.length} rekod dipadam`);
      s.records = [];
      s.shuffles = 0;
      break;

    default:
      throw new HttpError(400, 'Tindakan tidak dikenali.');
  }
}

/* ---------- HTTP ---------- */
async function readBody(req) {
  if (req.body && typeof req.body === 'object') return req.body;
  let text = typeof req.body === 'string' ? req.body : '';
  if (!text && req.readable !== false && typeof req.on === 'function') {
    text = await new Promise((resolve, reject) => {
      let data = '';
      req.on('data', c => { data += c; if (data.length > 100000) reject(new HttpError(413, 'Permintaan terlalu besar.')); });
      req.on('end', () => resolve(data));
      req.on('error', reject);
    });
  }
  try { return JSON.parse(text); } catch (e) { return null; }
}

function reply(res, code, body, cookie) {
  res.statusCode = code;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  if (cookie) res.setHeader('Set-Cookie', cookie);
  res.end(JSON.stringify(body));
}

module.exports = async function handler(req, res) {
  try {
    if (req.method === 'GET') {
      const s = await loadState();
      return reply(res, 200, publicState(s, isAdmin(req, s)));
    }
    if (req.method !== 'POST') throw new HttpError(405, 'Kaedah tidak dibenarkan.');

    const input = await readBody(req);
    if (!input || typeof input !== 'object' || !input.action) throw new HttpError(400, 'Permintaan tidak sah.');

    if (input.action === 'login') {
      return reply(res, 200, { ok: true }, await login(req, input));
    }

    if (input.action === 'logout') {
      // Bumping the version invalidates every admin cookie issued so far.
      await withLock(async () => {
        const s = await loadState();
        if (isAdmin(req, s)) { s.adminVer += 1; await saveState(s); }
      });
      return reply(res, 200, { ok: true }, clearCookie);
    }

    const result = await withLock(async () => {
      const s = await loadState();
      const admin = isAdmin(req, s);
      // Mod acara: hanya admin boleh menetapkan dan memutar. Menukar mod sentiasa untuk admin sahaja.
      if (!admin && (s.eventMode || input.action === 'set_event_mode')) {
        throw new HttpError(403, 'Hanya admin dibenarkan membuat perubahan semasa mod acara.');
      }
      applyAction(s, input, admin);
      await saveState(s);
      return publicState(s, admin);
    });
    return reply(res, 200, result);
  } catch (e) {
    if (e instanceof HttpError) return reply(res, e.code, { error: e.message });
    console.error(e);
    return reply(res, 500, { error: 'Ralat pelayan.' });
  }
};
