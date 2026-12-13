const { test, before, beforeEach, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'daylo-auth-'));
process.env.NODE_ENV = 'test';
process.env.JWT_SECRET = crypto.randomBytes(32).toString('hex');
process.env.ACCOUNTS_FILE = path.join(dir, 'accounts.json');
const app = require('../server');
let server, base;
before(async () => { server = app.listen(0); await new Promise(r => server.once('listening', r)); base = `http://127.0.0.1:${server.address().port}`; });
beforeEach(() => { try { fs.unlinkSync(process.env.ACCOUNTS_FILE); } catch {} app.locals.testCodes.clear(); });
after(async () => { await new Promise(r => server.close(r)); fs.rmSync(dir, { recursive: true, force: true }); });
async function call(route, body, cookie) {
  const response = await fetch(base + route, { method: 'POST', headers: { 'content-type': 'application/json', ...(cookie ? { cookie } : {}) }, body: JSON.stringify(body || {}) });
  const data = await response.json(); const sets = response.headers.getSetCookie ? response.headers.getSetCookie() : [response.headers.get('set-cookie')].filter(Boolean);
  const jar = new Map((cookie || '').split(';').map(x => x.trim()).filter(Boolean).map(x => { const i=x.indexOf('='); return [x.slice(0,i), x.slice(i+1)]; }));
  for (const line of sets) { const pair=line.split(';')[0]; const i=pair.indexOf('='); if(i>0) jar.set(pair.slice(0,i),pair.slice(i+1)); }
  return { status: response.status, data, cookie: [...jar].map(([k,v])=>`${k}=${v}`).join('; ') };
}
async function signup(channel, destination) {
  let r = await call('/api/auth/request-code', { channel, destination, name: 'Test User' }); assert.equal(r.status, 200, JSON.stringify(r.data));
  const code = app.locals.testCodes.get(`${channel}:${destination}`);
  r = await call('/api/auth/verify-code', { channel, destination, code }); assert.equal(r.status, 200, JSON.stringify(r.data)); return { cookie: r.cookie, user: r.data.user };
}
async function reauth(account, channel, destination) {
  let r = await call('/api/account/reauth/request', { channel, destination }, account.cookie); assert.equal(r.status, 200, JSON.stringify(r.data));
  const code = app.locals.testCodes.get(`${channel}:${destination}`);
  r = await call('/api/account/reauth/verify', { channel, destination, code }, account.cookie); assert.equal(r.status, 200, JSON.stringify(r.data)); account.cookie = r.cookie; return account;
}
test('one account can verify email and link a phone number', async () => {
  const account = await signup('email', 'alpha@example.com');
  await reauth(account, 'email', 'alpha@example.com');
  let r = await call('/api/account/contact/request', { channel: 'sms', destination: '+5511999990001' }, account.cookie); assert.equal(r.status, 200, JSON.stringify(r.data));
  const code = app.locals.testCodes.get('sms:+5511999990001');
  r = await call('/api/account/contact/verify', { channel: 'sms', destination: '+5511999990001', code }, account.cookie); assert.equal(r.status, 200, JSON.stringify(r.data));
  assert.equal(r.data.user.email, 'alpha@example.com'); assert.equal(r.data.user.phone, '+5511999990001');
  assert.equal(r.data.user.emailVerified, true); assert.equal(r.data.user.phoneVerified, true);
  const me = await fetch(base + '/api/auth/me', { headers: { cookie: account.cookie } }); const payload = await me.json();
  assert.equal(payload.user.email, 'alpha@example.com'); assert.equal(payload.user.phone, '+5511999990001');
});
test('verification code expires and cannot be replayed', async () => {
  const destination = 'expiry@example.com'; await call('/api/auth/request-code', { channel: 'email', destination });
  const db = app.locals.readDb(); db.challenges.find(x => x.destination === destination).expiresAt = Date.now() - 1; fs.writeFileSync(process.env.ACCOUNTS_FILE, JSON.stringify(db));
  let r = await call('/api/auth/verify-code', { channel: 'email', destination, code: app.locals.testCodes.get(`email:${destination}`) }); assert.equal(r.status, 400); assert.match(r.data.error, /expired/i);
  const account = await signup('email', 'replay@example.com');
  r = await call('/api/auth/verify-code', { channel: 'email', destination: 'replay@example.com', code: app.locals.testCodes.get('email:replay@example.com') }); assert.equal(r.status, 400); assert.match(r.data.error, /new verification/i);
  assert.ok(account.cookie);
});
test('resend cooldown and wrong-code attempt limit are enforced', async () => {
  const destination = 'limit@example.com'; let r = await call('/api/auth/request-code', { channel: 'email', destination }); assert.equal(r.status, 200);
  r = await call('/api/auth/request-code', { channel: 'email', destination }); assert.equal(r.status, 429);
  const real = app.locals.testCodes.get(`email:${destination}`); const wrong = real === '000000' ? '000001' : '000000';
  for (let i = 0; i < 5; i++) r = await call('/api/auth/verify-code', { channel: 'email', destination, code: wrong });
  assert.equal(r.status, 429); assert.match(r.data.error, /attempts/i);
});
test('contact already owned by another account cannot be linked', async () => {
  const first = await signup('email', 'first@example.com');
  const second = await signup('sms', '+5511999990002');
  await reauth(first, 'email', 'first@example.com');
  const r = await call('/api/account/contact/request', { channel: 'sms', destination: '+5511999990002' }, first.cookie);
  assert.equal(r.status, 409); assert.match(r.data.error, /another DAYLO account/i); assert.ok(second.cookie);
});
test('unauthorized users cannot request or verify linked contacts', async () => {
  let r = await call('/api/account/contact/request', { channel: 'email', destination: 'intruder@example.com' }); assert.equal(r.status, 401);
  r = await call('/api/account/contact/verify', { channel: 'email', destination: 'intruder@example.com', code: '123456' }); assert.equal(r.status, 401);
});
