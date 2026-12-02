const express = require('express'), cors = require('cors'), bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken'), { Pool } = require('pg');
const { DATABASE_URL, JWT_SECRET, ALLOWED_ORIGIN, PORT = 3000 } = process.env;
if (!DATABASE_URL || !JWT_SECRET || JWT_SECRET.length < 24) {
  console.error('Set DATABASE_URL and JWT_SECRET (at least 24 characters)'); process.exit(1);
}
const pool = new Pool({ connectionString: DATABASE_URL, ssl: process.env.PGSSL === '1' ? { rejectUnauthorized: false } : false });
const app = express();
app.set('trust proxy', 1);
app.use(cors({ origin: ALLOWED_ORIGIN || false }));
app.use(express.json({ limit: '5mb' }));

const hits = new Map();
const limit = max => (req, res, next) => {
  const k = req.ip + req.path, now = Date.now(), h = (hits.get(k) || []).filter(t => now - t < 60000);
  if (h.length >= max) return res.status(429).json({ error: 'محاولات كثيرة، جرّب بعد دقيقة' });
  h.push(now); hits.set(k, h); next();
};
const sign = id => jwt.sign({ uid: id }, JWT_SECRET, { expiresIn: '30d' });
const okEmail = e => typeof e === 'string' && e.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e);
const okPass = p => typeof p === 'string' && p.length >= 8 && p.length <= 200;

app.get('/', (_, res) => res.send('ok'));

app.post('/api/register', limit(10), async (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase(), password = req.body.password;
  if (!okEmail(email)) return res.status(400).json({ error: 'الإيميل مش صحيح' });
  if (!okPass(password)) return res.status(400).json({ error: 'كلمة السر لازم تكون 8 أحرف على الأقل' });
  try {
    const hash = await bcrypt.hash(password, 10);
    const r = await pool.query('INSERT INTO users(email, pass_hash) VALUES($1,$2) RETURNING id', [email, hash]);
    res.json({ token: sign(r.rows[0].id) });
  } catch (e) {
    if (e.code === '23505') return res.status(409).json({ error: 'الإيميل مسجّل من قبل' });
    console.error(e); res.status(500).json({ error: 'خطأ بالسيرفر' });
  }
});

app.post('/api/login', limit(10), async (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase(), password = req.body.password;
  try {
    const r = await pool.query('SELECT id, pass_hash FROM users WHERE email=$1', [email]);
    const u = r.rows[0];
    if (!u || typeof password !== 'string' || !(await bcrypt.compare(password, u.pass_hash)))
      return res.status(401).json({ error: 'الإيميل أو كلمة السر غلط' });
    res.json({ token: sign(u.id) });
  } catch (e) { console.error(e); res.status(500).json({ error: 'خطأ بالسيرفر' }); }
});

const auth = (req, res, next) => {
  try { req.uid = jwt.verify((req.headers.authorization || '').replace('Bearer ', ''), JWT_SECRET).uid; next(); }
  catch { res.status(401).json({ error: 'سجّل دخولك من جديد' }); }
};

app.get('/api/data', auth, async (req, res) => {
  try {
    const r = await pool.query('SELECT data, ts FROM ledgers WHERE user_id=$1', [req.uid]);
    res.json(r.rows[0] ? { data: r.rows[0].data, ts: Number(r.rows[0].ts) } : { data: null, ts: 0 });
  } catch (e) { console.error(e); res.status(500).json({ error: 'خطأ بالسيرفر' }); }
});

app.put('/api/data', auth, async (req, res) => {
  const { data, ts } = req.body || {};
  if (!data || ![data.tx, data.cat, data.fx].every(Array.isArray) || !Number.isFinite(ts))
    return res.status(400).json({ error: 'بيانات غير صالحة' });
  try {
    const r = await pool.query(
      `INSERT INTO ledgers(user_id, data, ts) VALUES($1,$2,$3)
       ON CONFLICT (user_id) DO UPDATE SET data=EXCLUDED.data, ts=EXCLUDED.ts, updated_at=now()
       WHERE ledgers.ts <= EXCLUDED.ts RETURNING ts`,
      [req.uid, JSON.stringify({ tx: data.tx, cat: data.cat, fx: data.fx }), Math.floor(ts)]);
    if (!r.rowCount) return res.status(409).json({ error: 'في بيانات أحدث على السيرفر' });
    res.json({ ok: true });
  } catch (e) { console.error(e); res.status(500).json({ error: 'خطأ بالسيرفر' }); }
});

(async () => {
  await pool.query(`CREATE TABLE IF NOT EXISTS users(id SERIAL PRIMARY KEY, email TEXT UNIQUE NOT NULL, pass_hash TEXT NOT NULL, created_at TIMESTAMPTZ DEFAULT now());
    CREATE TABLE IF NOT EXISTS ledgers(user_id INT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE, data JSONB NOT NULL, ts BIGINT NOT NULL, updated_at TIMESTAMPTZ DEFAULT now())`);
  app.listen(PORT, () => console.log('API running on ' + PORT));
})().catch(e => { console.error(e); process.exit(1); });
