require('dotenv').config();
const express = require('express');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const nodemailer = require('nodemailer');
const twilio = require('twilio');
const jwt = require('jsonwebtoken');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const cookieParser = require('cookie-parser');

const app = express();
const PORT = Number(process.env.PORT || 3000);
const SECRET = process.env.JWT_SECRET || '';
const TEST_MODE = process.env.NODE_ENV === 'test';
const OTP_TTL = 10 * 60 * 1000;
const REAUTH_TTL = 10 * 60;
const MAX_ATTEMPTS = 5;
const RESEND_MS = 30 * 1000;
const dbFile = process.env.ACCOUNTS_FILE || path.join(__dirname, 'accounts.json');
const testCodes = new Map();

if (!TEST_MODE && SECRET.length < 32) {
  throw new Error('JWT_SECRET must be set to a random value of at least 32 characters before starting the account API.');
}
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: '20kb' }));
app.use(cookieParser());
// Serve only the intended public app assets; never expose .env or the account data file.
app.get('/', (_req, res) => res.sendFile(path.join(__dirname, 'index.html')));
for (const asset of ['app.js', 'styles.css', 'manifest.webmanifest', 'sw.js']) {
  app.get(`/${asset}`, (_req, res) => res.sendFile(path.join(__dirname, asset)));
}
app.use('/icons', express.static(path.join(__dirname, 'icons'), { dotfiles: 'deny', index: false }));

function emptyDb() { return { accounts: [], challenges: [], sends: [] }; }
function readDb() {
  try {
    const parsed = JSON.parse(fs.readFileSync(dbFile, 'utf8'));
    if (Array.isArray(parsed)) return { accounts: parsed.map(migrateLegacy), challenges: [], sends: [] };
    return { ...emptyDb(), ...parsed, accounts: (parsed.accounts || []).map(migrateLegacy) };
  } catch (e) { if (e.code === 'ENOENT') return emptyDb(); throw e; }
}
function migrateLegacy(a) {
  if (a.email !== undefined || a.phone !== undefined) return a;
  return { id: a.id, name: a.name || '', email: a.channel === 'email' ? a.destination : null, phone: a.channel === 'sms' ? a.destination : null,
    emailVerifiedAt: a.channel === 'email' ? (a.verifiedAt || new Date().toISOString()) : null,
    phoneVerifiedAt: a.channel === 'sms' ? (a.verifiedAt || new Date().toISOString()) : null,
    createdAt: a.createdAt || new Date().toISOString() };
}
function writeDb(db) {
  fs.mkdirSync(path.dirname(dbFile), { recursive: true });
  const tmp = `${dbFile}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(db, null, 2), { mode: 0o600 });
  fs.renameSync(tmp, dbFile);
}
const emailer = process.env.SMTP_HOST ? nodemailer.createTransport({ host: process.env.SMTP_HOST, port: Number(process.env.SMTP_PORT || 587), secure: process.env.SMTP_SECURE === 'true', auth: process.env.SMTP_USER ? { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS } : undefined }) : null;
const smsClient = process.env.TWILIO_ACCOUNT_SID && process.env.TWILIO_AUTH_TOKEN ? twilio(process.env.TWILIO_ACCOUNT_SID, process.env.TWILIO_AUTH_TOKEN) : null;
const limiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: TEST_MODE ? 500 : 20, standardHeaders: true, legacyHeaders: false, message: { error: 'Too many attempts. Please try again later.' } });
const hashCode = (code, salt) => crypto.createHmac('sha256', SECRET).update(`${salt}:${code}`).digest('hex');
const safeEqual = (a, b) => { const x = Buffer.from(a, 'hex'), y = Buffer.from(b, 'hex'); return x.length === y.length && crypto.timingSafeEqual(x, y); };
function normalize(channel, input) {
  if (typeof input !== 'string') throw new Error('Enter a valid contact.');
  let value = input.trim();
  if (channel === 'email') { value = value.toLowerCase(); if (value.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value)) throw new Error('Enter a valid email address.'); }
  else if (channel === 'sms') { value = value.replace(/[\s().-]/g, ''); if (!/^\+[1-9]\d{7,14}$/.test(value)) throw new Error('Use an international phone format, e.g. +5511999999999.'); }
  else throw new Error('Choose email or SMS.');
  return value;
}
function contactField(channel) { return channel === 'email' ? 'email' : 'phone'; }
function verifiedField(channel) { return channel === 'email' ? 'emailVerifiedAt' : 'phoneVerifiedAt'; }
function findContactOwner(db, channel, destination) { const field = contactField(channel); return db.accounts.find(a => a[field] === destination); }
function publicUser(user) { return { id: user.id, name: user.name || '', email: user.email || null, phone: user.phone || null,
  emailVerified: Boolean(user.email && user.emailVerifiedAt), phoneVerified: Boolean(user.phone && user.phoneVerifiedAt) }; }
function signSession(res, user) {
  const token = jwt.sign({ sub: user.id }, SECRET, { expiresIn: '30d', issuer: 'daylo-api', audience: 'daylo-app' });
  res.cookie('daylo_session', token, { httpOnly: true, secure: process.env.NODE_ENV === 'production', sameSite: 'strict', maxAge: 30 * 86400000, path: '/' });
}
function auth(req, res, next) {
  try {
    if (SECRET.length < 32) return res.status(503).json({ error: 'Account authentication is not configured. Set JWT_SECRET on the server.' });
    const token = req.cookies.daylo_session;
    if (!token) return res.status(401).json({ error: 'Sign in to continue.' });
    const payload = jwt.verify(token, SECRET, { issuer: 'daylo-api', audience: 'daylo-app' });
    const db = readDb(); const user = db.accounts.find(a => a.id === payload.sub);
    if (!user) return res.status(401).json({ error: 'Account not found. Please sign in again.' });
    req.user = user; req.db = db; next();
  } catch { return res.status(401).json({ error: 'Your session has expired. Please sign in again.' }); }
}
function requireReauth(req, res, next) {
  try {
    const token = req.cookies.daylo_reauth;
    const payload = jwt.verify(token || '', SECRET, { issuer: 'daylo-reauth', audience: 'daylo-app' });
    if (payload.sub !== req.user.id) throw new Error('wrong account');
    next();
  } catch { res.status(403).json({ error: 'Verify one of your existing contacts before changing account details.' }); }
}
async function deliver(channel, destination, code) {
  if (TEST_MODE) { testCodes.set(`${channel}:${destination}`, code); return; }
  if (channel === 'email') {
    if (!emailer || !process.env.MAIL_FROM) throw new Error('Email delivery is not configured. Set SMTP settings and MAIL_FROM on the server.');
    await emailer.sendMail({ from: process.env.MAIL_FROM, to: destination, subject: 'Your DAYLO verification code', text: `Your DAYLO verification code is ${code}. It expires in 10 minutes.`, html: `<div style="font-family:Arial;background:#0b0910;color:#fff;padding:32px;border-radius:16px"><p style="color:#c77bff;letter-spacing:3px">DAYLO</p><h1>Your verification code</h1><p style="font-size:32px;letter-spacing:8px;font-weight:bold">${code}</p><p style="color:#aaa">This code expires in 10 minutes.</p></div>` });
  } else {
    if (!smsClient || !process.env.TWILIO_PHONE_NUMBER) throw new Error('SMS delivery is not configured. Set Twilio credentials and TWILIO_PHONE_NUMBER on the server.');
    await smsClient.messages.create({ body: `Your DAYLO verification code is ${code}. It expires in 10 minutes.`, from: process.env.TWILIO_PHONE_NUMBER, to: destination });
  }
}
function challengeKey(purpose, userId, channel, destination) { return [purpose, userId || 'anonymous', channel, destination].join('|'); }
async function issueCode({ purpose, userId = null, channel, destination, ip, name = '' }) {
  const db = readDb(); const now = Date.now();
  const sendKey = `${purpose}|${ip}|${channel}|${destination}`;
  const prior = db.sends.find(x => x.key === sendKey);
  if (prior && now - prior.at < RESEND_MS) { const e = new Error('Please wait 30 seconds before requesting another code.'); e.status = 429; throw e; }
  const recent = db.sends.filter(x => x.ip === ip && now - x.at < 60 * 60 * 1000);
  if (recent.length >= 8) { const e = new Error('Too many codes requested. Try again in an hour.'); e.status = 429; throw e; }
  const owner = findContactOwner(db, channel, destination);
  if (purpose === 'link' && owner && owner.id !== userId) { const e = new Error('That contact is already linked to another DAYLO account.'); e.status = 409; throw e; }
  const code = String(crypto.randomInt(0, 1000000)).padStart(6, '0');
  await deliver(channel, destination, code);
  const salt = crypto.randomBytes(16).toString('hex'); const key = challengeKey(purpose, userId, channel, destination);
  db.challenges = db.challenges.filter(c => c.key !== key);
  db.challenges.push({ key, purpose, userId, channel, destination, name: String(name).trim().slice(0, 40), salt, hash: hashCode(code, salt), expiresAt: now + OTP_TTL, attempts: 0, createdAt: now });
  db.sends = db.sends.filter(x => x.key !== sendKey); db.sends.push({ key: sendKey, ip, at: now });
  writeDb(db);
}
function verifyChallenge({ purpose, userId = null, channel, destination, code }) {
  const db = readDb(); const key = challengeKey(purpose, userId, channel, destination); const item = db.challenges.find(c => c.key === key);
  if (!item) { const e = new Error('Request a new verification code.'); e.status = 400; throw e; }
  if (Date.now() > item.expiresAt) { db.challenges = db.challenges.filter(c => c.key !== key); writeDb(db); const e = new Error('That code has expired. Request a new one.'); e.status = 400; throw e; }
  if (item.attempts >= MAX_ATTEMPTS) { db.challenges = db.challenges.filter(c => c.key !== key); writeDb(db); const e = new Error('Too many incorrect attempts. Request a new code.'); e.status = 429; throw e; }
  if (!/^\d{6}$/.test(String(code || '')) || !safeEqual(hashCode(String(code), item.salt), item.hash)) {
    item.attempts += 1; writeDb(db); const e = new Error(`Incorrect code. ${MAX_ATTEMPTS - item.attempts} attempts remaining.`); e.status = item.attempts >= MAX_ATTEMPTS ? 429 : 400; throw e;
  }
  db.challenges = db.challenges.filter(c => c.key !== key); writeDb(db); return { item, db };
}
app.post('/api/auth/request-code', limiter, async (req, res) => {
  try { const channel = req.body.channel, destination = normalize(channel, req.body.destination);
    await issueCode({ purpose: 'signup', channel, destination, ip: req.ip, name: req.body.name || '' });
    res.json({ ok: true, message: 'Verification code sent.' });
  } catch (e) { res.status(e.status || 400).json({ error: e.message || 'Could not send verification code.' }); }
});
app.post('/api/auth/verify-code', limiter, (req, res) => {
  try {
    const channel = req.body.channel, destination = normalize(channel, req.body.destination);
    const { item, db } = verifyChallenge({ purpose: 'signup', channel, destination, code: req.body.code });
    let user = findContactOwner(db, channel, destination);
    if (!user) { user = { id: crypto.randomUUID(), name: item.name || '', email: null, phone: null, emailVerifiedAt: null, phoneVerifiedAt: null, createdAt: new Date().toISOString() }; db.accounts.push(user); }
    user[contactField(channel)] = destination; user[verifiedField(channel)] = new Date().toISOString(); writeDb(db);
    if (SECRET.length < 32) return res.status(503).json({ error: 'Server authentication is not configured safely. Set JWT_SECRET.' });
    signSession(res, user); res.json({ ok: true, user: publicUser(user) });
  } catch (e) { res.status(e.status || 400).json({ error: e.message || 'Verification failed.' }); }
});
app.post('/api/account/reauth/request', limiter, auth, async (req, res) => {
  try { const channel = req.body.channel, destination = normalize(channel, req.body.destination);
    if (req.user[contactField(channel)] !== destination || !req.user[verifiedField(channel)]) return res.status(400).json({ error: 'Choose one of the verified contacts already on your account.' });
    await issueCode({ purpose: 'reauth', userId: req.user.id, channel, destination, ip: req.ip }); res.json({ ok: true });
  } catch (e) { res.status(e.status || 400).json({ error: e.message }); }
});
app.post('/api/account/reauth/verify', limiter, auth, (req, res) => {
  try { const channel = req.body.channel, destination = normalize(channel, req.body.destination);
    if (req.user[contactField(channel)] !== destination || !req.user[verifiedField(channel)]) return res.status(400).json({ error: 'This is not a verified contact on your account.' });
    verifyChallenge({ purpose: 'reauth', userId: req.user.id, channel, destination, code: req.body.code });
    const token = jwt.sign({ sub: req.user.id }, SECRET, { expiresIn: REAUTH_TTL, issuer: 'daylo-reauth', audience: 'daylo-app' });
    res.cookie('daylo_reauth', token, { httpOnly: true, secure: process.env.NODE_ENV === 'production', sameSite: 'strict', maxAge: REAUTH_TTL * 1000, path: '/' }); res.json({ ok: true });
  } catch (e) { res.status(e.status || 400).json({ error: e.message }); }
});
app.post('/api/account/contact/request', limiter, auth, requireReauth, async (req, res) => {
  try { const channel = req.body.channel, destination = normalize(channel, req.body.destination);
    const field = contactField(channel);
    if (req.user[field] === destination && req.user[verifiedField(channel)]) return res.status(409).json({ error: 'That contact is already verified on your account.' });
    await issueCode({ purpose: 'link', userId: req.user.id, channel, destination, ip: req.ip }); res.json({ ok: true, message: 'Verification code sent.' });
  } catch (e) { res.status(e.status || 400).json({ error: e.message || 'Could not send verification code.' }); }
});
app.post('/api/account/contact/verify', limiter, auth, requireReauth, (req, res) => {
  try { const channel = req.body.channel, destination = normalize(channel, req.body.destination);
    const { db } = verifyChallenge({ purpose: 'link', userId: req.user.id, channel, destination, code: req.body.code });
    const owner = findContactOwner(db, channel, destination);
    if (owner && owner.id !== req.user.id) return res.status(409).json({ error: 'That contact is already linked to another account.' });
    const account = db.accounts.find(a => a.id === req.user.id); account[contactField(channel)] = destination; account[verifiedField(channel)] = new Date().toISOString();
    writeDb(db); res.clearCookie('daylo_reauth', { httpOnly: true, secure: process.env.NODE_ENV === 'production', sameSite: 'strict', path: '/' }); res.json({ ok: true, user: publicUser(account) });
  } catch (e) { res.status(e.status || 400).json({ error: e.message || 'Could not link contact.' }); }
});
app.get('/api/auth/me', auth, (req, res) => res.json({ user: publicUser(req.user) }));
app.post('/api/auth/signout', (req, res) => { res.clearCookie('daylo_session', { httpOnly: true, secure: process.env.NODE_ENV === 'production', sameSite: 'strict', path: '/' }); res.clearCookie('daylo_reauth', { httpOnly: true, secure: process.env.NODE_ENV === 'production', sameSite: 'strict', path: '/' }); res.json({ ok: true }); });
app.get('/health', (_, res) => res.json({ ok: true, service: 'daylo-auth' }));
if (require.main === module) app.listen(PORT, () => console.log(`DAYLO account API listening on ${PORT}`));
app.locals.testCodes = testCodes;
app.locals.readDb = readDb;
module.exports = app;
