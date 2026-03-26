const express = require('express');
const session = require('express-session');
const bcrypt = require('bcryptjs');
const crypto = require('crypto');
const path = require('path');
const fs = require('fs');

const app = express();
const PORT = process.env.PORT || 3000;

const DB_FILE = path.join(__dirname, 'data', 'db.json');

function loadDB() {
  if (!fs.existsSync(path.join(__dirname, 'data'))) fs.mkdirSync(path.join(__dirname, 'data'));
  if (!fs.existsSync(DB_FILE)) {
    const initial = {
      users: [],
      keys: [],
      settings: { keyPrefix: 'KEY', keySegments: 2, segmentLength: 8 },
      plans: [
        { id: 1, name: 'Diario',    duration: 1,  keyType: 'daily',    maxKeys: 1, price: 'R$ 5,00',  active: true },
        { id: 2, name: 'Semanal',   duration: 7,  keyType: 'weekly',   maxKeys: 2, price: 'R$ 15,00', active: true },
        { id: 3, name: 'Mensal',    duration: 30, keyType: 'monthly',  maxKeys: 3, price: 'R$ 30,00', active: true },
        { id: 4, name: 'Vitalicio', duration: 0,  keyType: 'lifetime', maxKeys: 5, price: 'R$ 80,00', active: true }
      ]
    };
    fs.writeFileSync(DB_FILE, JSON.stringify(initial, null, 2));
    return initial;
  }
  const db = JSON.parse(fs.readFileSync(DB_FILE, 'utf8'));
  if (!db.settings) { db.settings = { keyPrefix: 'KEY', keySegments: 2, segmentLength: 8 }; saveDB(db); }
  return db;
}

function saveDB(data) { fs.writeFileSync(DB_FILE, JSON.stringify(data, null, 2)); }

app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(express.static(__dirname));
app.use(session({ secret: process.env.SESSION_SECRET || 'hwid_secret_2025', resave: false, saveUninitialized: false, cookie: { maxAge: 86400000 } }));

const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || 'admin123';

function generateKey(settings) {
  const prefix = (settings.keyPrefix || 'KEY').toUpperCase().replace(/[^A-Z0-9]/g, '');
  const segments = settings.keySegments || 2;
  const segLen = settings.segmentLength || 8;
  const parts = [];
  for (let i = 0; i < segments; i++) {
    parts.push(crypto.randomBytes(Math.ceil(segLen / 2)).toString('hex').toUpperCase().slice(0, segLen));
  }
  return prefix + '-' + parts.join('-');
}

function getKeyExpiry(plan) {
  if (plan.keyType === 'lifetime' || plan.duration === 0) return null;
  const d = new Date();
  d.setDate(d.getDate() + plan.duration);
  return d.toISOString();
}

app.get('/', (req, res) => res.sendFile(path.join(__dirname, 'index.html')));
app.get('/paineladmDOtheGERAS', (req, res) => res.sendFile(path.join(__dirname, 'admin.html')));

app.post('/api/register', async (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) return res.json({ ok: false, msg: 'Preencha todos os campos.' });
  if (username.length < 3) return res.json({ ok: false, msg: 'Nome muito curto.' });
  if (password.length < 6) return res.json({ ok: false, msg: 'Senha muito curta (min 6).' });
  const db = loadDB();
  if (db.users.find(u => u.username.toLowerCase() === username.toLowerCase()))
    return res.json({ ok: false, msg: 'Usuario ja existe.' });
  const hash = await bcrypt.hash(password, 10);
  db.users.push({ id: Date.now(), username, password: hash, plan: null, planExpiry: null, maxKeys: 0, createdAt: new Date().toISOString() });
  saveDB(db);
  res.json({ ok: true, msg: 'Conta criada!' });
});

app.post('/api/login', async (req, res) => {
  const { username, password } = req.body;
  const db = loadDB();
  const user = db.users.find(u => u.username.toLowerCase() === username.toLowerCase());
  if (!user) return res.json({ ok: false, msg: 'Usuario nao encontrado.' });
  if (!await bcrypt.compare(password, user.password)) return res.json({ ok: false, msg: 'Senha incorreta.' });
  req.session.userId = user.id;
  res.json({ ok: true, username: user.username });
});

app.post('/api/logout', (req, res) => { req.session.destroy(); res.json({ ok: true }); });

app.get('/api/me', (req, res) => {
  if (!req.session.userId) return res.json({ ok: false });
  const db = loadDB();
  const user = db.users.find(u => u.id === req.session.userId);
  if (!user) return res.json({ ok: false });
  const now = new Date();
  const expired = user.planExpiry && new Date(user.planExpiry) < now;
  const userKeys = db.keys.filter(k => k.userId === user.id);
  res.json({
    ok: true, username: user.username,
    plan: expired ? null : user.plan,
    planExpiry: user.planExpiry,
    planIsLifetime: !user.planExpiry && !!user.plan,
    expired, maxKeys: expired ? 0 : user.maxKeys,
    keysGenerated: userKeys.length, keys: userKeys
  });
});

app.get('/api/plans', (req, res) => {
  const db = loadDB();
  res.json({ plans: db.plans.filter(p => p.active) });
});

app.post('/api/generate', (req, res) => {
  if (!req.session.userId) return res.json({ ok: false, msg: 'Nao autenticado.' });
  const db = loadDB();
  const user = db.users.find(u => u.id === req.session.userId);
  if (!user) return res.json({ ok: false, msg: 'Usuario nao encontrado.' });
  const now = new Date();
  const planExpired = user.planExpiry && new Date(user.planExpiry) < now;
  if (!user.plan || planExpired) return res.json({ ok: false, msg: 'NOPLAN' });
  const userKeys = db.keys.filter(k => k.userId === user.id);
  if (userKeys.length >= user.maxKeys) return res.json({ ok: false, msg: 'Limite de ' + user.maxKeys + ' key(s) atingido.' });
  const plan = db.plans.find(p => p.name === user.plan);
  const keyExpiry = plan ? getKeyExpiry(plan) : null;
  const isLifetime = plan ? (plan.keyType === 'lifetime' || plan.duration === 0) : false;
  const key = generateKey(db.settings);
  const hwid = req.headers['x-hwid'] ||
    crypto.createHash('md5').update((req.headers['user-agent'] || '') + req.ip).digest('hex').toUpperCase().slice(0, 16);
  db.keys.push({ id: Date.now(), userId: user.id, username: user.username, key, hwid, keyExpiry, isLifetime, createdAt: new Date().toISOString() });
  saveDB(db);
  res.json({ ok: true, key, hwid, keyExpiry, isLifetime });
});

app.post('/api/admin/login', (req, res) => {
  if (req.body.password === ADMIN_PASSWORD) { req.session.isAdmin = true; return res.json({ ok: true }); }
  res.json({ ok: false, msg: 'Senha incorreta.' });
});

app.post('/api/admin/logout', (req, res) => { req.session.isAdmin = false; res.json({ ok: true }); });

function adminAuth(req, res, next) {
  if (!req.session.isAdmin) return res.json({ ok: false, msg: 'Nao autorizado.' });
  next();
}

app.get('/api/admin/data', adminAuth, (req, res) => {
  const db = loadDB();
  res.json({ ok: true, users: db.users.map(u => ({ ...u, password: undefined })), keys: db.keys, plans: db.plans, settings: db.settings });
});

app.post('/api/admin/settings', adminAuth, (req, res) => {
  const { keyPrefix, keySegments, segmentLength } = req.body;
  const db = loadDB();
  db.settings.keyPrefix = (keyPrefix || 'KEY').toUpperCase().replace(/[^A-Z0-9]/g, '').slice(0, 10);
  db.settings.keySegments = Math.min(Math.max(Number(keySegments) || 2, 1), 6);
  db.settings.segmentLength = Math.min(Math.max(Number(segmentLength) || 8, 4), 16);
  saveDB(db);
  res.json({ ok: true, msg: 'Configuracoes salvas!', settings: db.settings, preview: generateKey(db.settings) });
});

app.post('/api/admin/user/plan', adminAuth, (req, res) => {
  const { userId, planId } = req.body;
  const db = loadDB();
  const user = db.users.find(u => u.id === Number(userId));
  if (!user) return res.json({ ok: false, msg: 'Usuario nao encontrado.' });
  if (planId === 'remove') {
    user.plan = null; user.planExpiry = null; user.maxKeys = 0;
    saveDB(db); return res.json({ ok: true, msg: 'Plano removido.' });
  }
  const plan = db.plans.find(p => p.id === Number(planId));
  if (!plan) return res.json({ ok: false, msg: 'Plano nao encontrado.' });
  let expiry = null;
  if (plan.keyType !== 'lifetime' && plan.duration > 0) {
    expiry = new Date(); expiry.setDate(expiry.getDate() + plan.duration); expiry = expiry.toISOString();
  }
  user.plan = plan.name; user.planExpiry = expiry; user.maxKeys = plan.maxKeys;
  saveDB(db);
  res.json({ ok: true, msg: 'Plano ' + plan.name + ' atribuido a ' + user.username + '.' });
});

app.post('/api/admin/plan/save', adminAuth, (req, res) => {
  const { id, name, duration, keyType, maxKeys, price, active } = req.body;
  const db = loadDB();
  if (id) {
    const plan = db.plans.find(p => p.id === Number(id));
    if (!plan) return res.json({ ok: false, msg: 'Plano nao encontrado.' });
    plan.name = name; plan.duration = Number(duration); plan.keyType = keyType || 'monthly';
    plan.maxKeys = Number(maxKeys); plan.price = price; plan.active = active !== false;
  } else {
    db.plans.push({ id: Date.now(), name, duration: Number(duration), keyType: keyType || 'monthly', maxKeys: Number(maxKeys), price, active: true });
  }
  saveDB(db);
  res.json({ ok: true, msg: 'Plano salvo.' });
});

app.post('/api/admin/plan/delete', adminAuth, (req, res) => {
  const db = loadDB(); db.plans = db.plans.filter(p => p.id !== Number(req.body.id));
  saveDB(db); res.json({ ok: true, msg: 'Plano deletado.' });
});

app.post('/api/admin/key/delete', adminAuth, (req, res) => {
  const db = loadDB(); db.keys = db.keys.filter(k => k.id !== Number(req.body.id));
  saveDB(db); res.json({ ok: true, msg: 'Key deletada.' });
});

app.use((req, res) => res.sendFile(path.join(__dirname, 'index.html')));

app.listen(PORT, '0.0.0.0', () => console.log('Servidor na porta ' + PORT));
