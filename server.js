const express = require('express');
const session = require('express-session');
const bcrypt = require('bcryptjs');
const fs = require('fs');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 8080;
const DATA_DIR = process.env.DATA_DIR || '/data/storage';
const USERS_FILE = path.join(DATA_DIR, 'users.json');
fs.mkdirSync(DATA_DIR, { recursive: true });

app.set('trust proxy', 1);
app.use(express.json({ limit: '20kb' }));
app.use(session({
  name: 'qundylyq.sid',
  secret: process.env.SESSION_SECRET || 'change-this-session-secret-before-production-please',
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: 'lax', secure: 'auto', maxAge: 7 * 24 * 60 * 60 * 1000 }
}));
app.use(express.static(path.join(__dirname, 'public')));

function readUsers() {
  try { return JSON.parse(fs.readFileSync(USERS_FILE, 'utf8')); }
  catch (e) { if (e.code === 'ENOENT') return []; throw e; }
}
function writeUsers(users) {
  const tmp = USERS_FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(users, null, 2), { mode: 0o600 });
  fs.renameSync(tmp, USERS_FILE);
}
function publicUser(user) {
  return { name: user.name, email: user.email, lastResult: user.lastResult || null };
}
function requireLogin(req, res, next) {
  if (!req.session.userEmail) return res.status(401).json({ message: 'Алдымен аккаунтыңызға кіріңіз.' });
  next();
}

app.post('/api/register', async (req, res) => {
  try {
    const name = String(req.body.name || '').trim();
    const email = String(req.body.email || '').trim().toLowerCase();
    const password = String(req.body.password || '');
    if (name.length < 2 || name.length > 80) return res.status(400).json({ message: 'Аты-жөніңізді дұрыс енгізіңіз.' });
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return res.status(400).json({ message: 'Электрондық пошта дұрыс емес.' });
    if (password.length < 8) return res.status(400).json({ message: 'Құпиясөз кемінде 8 таңбадан тұруы керек.' });
    const users = readUsers();
    if (users.some(u => u.email === email)) return res.status(409).json({ message: 'Бұл электрондық пошта бұрын тіркелген.' });
    const user = { name, email, passwordHash: await bcrypt.hash(password, 12), createdAt: new Date().toISOString(), lastResult: null };
    users.push(user); writeUsers(users);
    req.session.userEmail = email;
    res.status(201).json(publicUser(user));
  } catch (err) { console.error(err); res.status(500).json({ message: 'Сервер қатесі. Кейінірек қайталап көріңіз.' }); }
});

app.post('/api/login', async (req, res) => {
  try {
    const email = String(req.body.email || '').trim().toLowerCase();
    const password = String(req.body.password || '');
    const user = readUsers().find(u => u.email === email);
    if (!user || !(await bcrypt.compare(password, user.passwordHash))) return res.status(401).json({ message: 'Пошта немесе құпиясөз қате.' });
    req.session.userEmail = email;
    res.json(publicUser(user));
  } catch (err) { console.error(err); res.status(500).json({ message: 'Сервер қатесі.' }); }
});

app.post('/api/logout', (req, res) => req.session.destroy(err => {
  if (err) return res.status(500).json({ message: 'Аккаунттан шығу мүмкін болмады.' });
  res.clearCookie('qundylyq.sid'); res.json({ ok: true });
}));

app.get('/api/me', (req, res) => {
  if (!req.session.userEmail) return res.json(null);
  const user = readUsers().find(u => u.email === req.session.userEmail);
  if (!user) { req.session.destroy(() => {}); return res.json(null); }
  res.json(publicUser(user));
});

app.post('/api/quiz-result', requireLogin, (req, res) => {
  const score = Number(req.body.score), total = Number(req.body.total);
  if (!Number.isInteger(score) || !Number.isInteger(total) || total < 1 || total > 50 || score < 0 || score > total)
    return res.status(400).json({ message: 'Тест нәтижесі дұрыс емес.' });
  const users = readUsers();
  const user = users.find(u => u.email === req.session.userEmail);
  if (!user) return res.status(404).json({ message: 'Қолданушы табылмады.' });
  user.lastResult = { score, total, savedAt: new Date().toISOString() };
  writeUsers(users);
  res.json({ saved: true });
});

app.get('*', (req, res) => res.sendFile(path.join(__dirname, 'public', 'index.html')));
app.listen(PORT, '0.0.0.0', () => console.log(`Құндылықтар лабораториясы портта іске қосылды: ${PORT}`));
