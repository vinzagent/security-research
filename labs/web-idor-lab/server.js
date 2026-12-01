// Phase 2b lab 1 — vulnerable payments-like API (Node stdlib only).
// Vulnerable by default; SECURE=1 enables the fixed behaviour.
// Listens on http://127.0.0.1:3000. Local only, in-memory, no persistence.
const http = require('http');
const SECURE = process.env.SECURE === '1';

const users = {
  alice: { id: 'u-alice', name: 'alice', email: 'alice@victim.test', password: 'alice-pass', balance: 1000 },   // victim
  bob:   { id: 'u-bob',   name: 'bob',   email: 'bob@attacker.test', password: 'bob-pass', balance: 50 },     // attacker
};
const tokens = new Map(); // token -> userId
const inbox = new Map();  // email -> [ {subject, token} ] (simulated mail delivery)
function deliver(email, subject, token) {
  if (!inbox.has(email)) inbox.set(email, []);
  inbox.get(email).push({ subject, token });
}

let nextId = 1001;
const orders = new Map();
function newOrder(ownerId, amount, recipient) {
  const id = 'ORD-' + (nextId++);
  const o = { id, ownerId, amount, currency: 'USD', recipient, status: 'draft' };
  orders.set(id, o);
  return o;
}
newOrder('u-alice', 100.00, 'merchant-1'); // ORD-1001 — victim's order
newOrder('u-bob', 5.00, 'merchant-2');     // ORD-1002 — attacker's order

function send(res, code, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(code, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) });
  res.end(body);
}
function readBody(req) {
  return new Promise((resolve) => {
    let data = '';
    req.on('data', (c) => { data += c; });
    req.on('end', () => { try { resolve(JSON.parse(data || '{}')); } catch { resolve({}); } });
  });
}
function authed(req) {
  const m = /^Bearer\s+(\S+)$/.exec(req.headers.authorization || '');
  return m ? tokens.get(m[1]) || null : null;
}
// Cookie auth: browsers attach cookies cross-site; that is what makes CSRF
// possible. Same session tokens as Bearer, read from Cookie: session=...
function cookieAuthed(req) {
  const m = /(?:^|;\s*)session=([^;]+)/.exec(req.headers.cookie || '');
  return m ? tokens.get(m[1]) || null : null;
}
function esc(s) {
  return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}
// Ownership check: the fix for bugs 1 & 2. In vulnerable mode it is absent.
function owns(userId, order) {
  if (!SECURE) return true;
  return order.ownerId === userId;
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://127.0.0.1');
  const parts = url.pathname.split('/').filter(Boolean);

  if (req.method === 'POST' && url.pathname === '/api/login') {
    const b = await readBody(req);
    const u = users[b.user];
    if (!u) return send(res, 401, { error: 'unknown user' });
    const tok = 'tok-' + u.id + '-' + Math.random().toString(36).slice(2, 10);
    tokens.set(tok, u.id);
    return send(res, 200, { token: tok, userId: u.id });
  }

  // POST /api/reset — request a password-reset token; delivered to the
  // account's CURRENT email address (no auth needed, like a real reset form).
  if (req.method === 'POST' && url.pathname === '/api/reset') {
    const b = await readBody(req);
    const u = Object.values(users).find((x) => x.id === b.userId);
    if (!u) return send(res, 404, { error: 'user not found' });
    const tok = 'rst-' + Math.random().toString(36).slice(2, 12);
    u.resetToken = tok;
    deliver(u.email, 'Password reset', tok);
    return send(res, 200, { ok: true, sentTo: u.email });
  }

  // POST /api/reset/confirm — set a new password with a valid reset token.
  if (req.method === 'POST' && url.pathname === '/api/reset/confirm') {
    const b = await readBody(req);
    const u = Object.values(users).find((x) => x.resetToken === b.token);
    if (!u) return send(res, 400, { error: 'invalid token' });
    u.password = b.newPassword;
    u.resetToken = null;
    return send(res, 200, { ok: true, userId: u.id });
  }

  // POST /api/login-password — password login (used to prove the ATO).
  // Also sets a cookie session (used by the CSRF lab, T10): browsers send
  // cookies automatically cross-site, Bearer tokens do not — that is why
  // cookie-authenticated state changes need a CSRF token and Bearer ones
  // do not.
  if (req.method === 'POST' && url.pathname === '/api/login-password') {
    const b = await readBody(req);
    const u = users[b.user];
    if (!u || u.password !== b.password) return send(res, 401, { error: 'bad credentials' });
    const tok = 'tok-' + u.id + '-' + Math.random().toString(36).slice(2, 10);
    tokens.set(tok, u.id);
    const csrf = 'csrf-' + Math.random().toString(36).slice(2, 12);
    u.csrfToken = csrf;
    res.setHeader('Set-Cookie', `session=${tok}; HttpOnly; Path=/`);
    return send(res, 200, { token: tok, userId: u.id, csrfToken: csrf });
  }

  // POST /api/transfer — cookie-authenticated money movement. Placed BEFORE
  // the Bearer gate: it authenticates by cookie alone, like a browser form.
  // BUG 10 (CSRF): no anti-CSRF token unless SECURE. In vulnerable mode a
  // cross-origin POST carrying the victim's cookie succeeds; in SECURE mode
  // it requires the X-CSRF-Token header issued at login.
  if (req.method === 'POST' && url.pathname === '/api/transfer') {
    const cUser = cookieAuthed(req);
    if (!cUser) return send(res, 401, { error: 'missing session cookie' });
    const me = Object.values(users).find((u) => u.id === cUser);
    if (SECURE && req.headers['x-csrf-token'] !== me.csrfToken) {
      return send(res, 403, { error: 'missing or invalid CSRF token' });
    }
    const b = await readBody(req);
    const to = Object.values(users).find((u) => u.id === b.to);
    if (!to || typeof b.amount !== 'number' || b.amount <= 0 || b.amount > me.balance) {
      return send(res, 400, { error: 'bad transfer' });
    }
    me.balance -= b.amount;
    to.balance += b.amount;
    return send(res, 200, { ok: true, from: me.id, to: to.id, amount: b.amount, balance: me.balance });
  }

  const userId = authed(req);
  if (!userId) return send(res, 401, { error: 'missing or invalid Bearer token' });

  // GET /api/inbox?email=... — simulated mailbox. BUG (chain step):
  // no check that the caller owns the mailbox, unless SECURE.
  if (req.method === 'GET' && url.pathname === '/api/inbox') {
    const email = url.searchParams.get('email');
    const owner = Object.values(users).find((u) => u.email === email);
    if (!owner) return send(res, 404, { error: 'no such mailbox' });
    if (SECURE && owner.id !== userId) return send(res, 403, { error: 'not your mailbox' });
    return send(res, 200, { email, messages: inbox.get(email) || [] });
  }

  // GET /api/users/:id — profile read (BUG 1 shape on users: no ownership check unless SECURE)
  if (req.method === 'GET' && parts[0] === 'api' && parts[1] === 'users' && parts[2]) {
    const u = Object.values(users).find((x) => x.id === parts[2]);
    if (!u) return send(res, 404, { error: 'user not found' });
    if (SECURE && u.id !== userId) return send(res, 403, { error: 'not your profile' });
    return send(res, 200, { user: { id: u.id, name: u.name, email: u.email } });
  }

  // PATCH /api/users/:id — BUG 6: email change without ownership check.
  // Chain: change victim's email -> request reset -> token lands in attacker's inbox -> ATO.
  if (req.method === 'PATCH' && parts[0] === 'api' && parts[1] === 'users' && parts[2]) {
    const u = Object.values(users).find((x) => x.id === parts[2]);
    if (!u) return send(res, 404, { error: 'user not found' });
    if (SECURE && u.id !== userId) return send(res, 403, { error: 'not your profile' });
    const b = await readBody(req);
    if (typeof b.email === 'string') u.email = b.email;
    return send(res, 200, { user: { id: u.id, name: u.name, email: u.email } });
  }

  // GET /api/orders — list (correct in both modes: only your own)
  if (req.method === 'GET' && url.pathname === '/api/orders') {
    return send(res, 200, { orders: [...orders.values()].filter((o) => o.ownerId === userId) });
  }

  // GET /api/orders/:id — BUG 1: no ownership check unless SECURE
  if (req.method === 'GET' && parts[0] === 'api' && parts[1] === 'orders' && parts[2] && parts.length === 3) {
    const o = orders.get(parts[2]);
    if (!o) return send(res, 404, { error: 'order not found' });
    if (!owns(userId, o)) return send(res, 403, { error: 'not your order' });
    return send(res, 200, { order: o });
  }

  // POST /api/orders — create
  if (req.method === 'POST' && url.pathname === '/api/orders') {
    const b = await readBody(req);
    if (typeof b.amount !== 'number' || !b.recipient) return send(res, 400, { error: 'amount + recipient required' });
    return send(res, 201, { order: newOrder(userId, b.amount, b.recipient) });
  }

  // PATCH /api/orders/:id — BUG 2 (no ownership check) + BUG 4 (mass assignment)
  if (req.method === 'PATCH' && parts[0] === 'api' && parts[1] === 'orders' && parts[2] && parts.length === 3) {
    const o = orders.get(parts[2]);
    if (!o) return send(res, 404, { error: 'order not found' });
    if (!owns(userId, o)) return send(res, 403, { error: 'not your order' });
    const b = await readBody(req);
    if (SECURE) {
      if (o.status !== 'draft') return send(res, 409, { error: 'only draft orders can change' });
      if (typeof b.recipient === 'string') o.recipient = b.recipient; // allowlist: recipient only
    } else {
      for (const k of ['amount', 'currency', 'recipient', 'status', 'ownerId']) {
        if (b[k] !== undefined) o[k] = b[k];
      }
    }
    return send(res, 200, { order: o });
  }

  // POST /api/orders/:id/refund — BUG 8: no ownership check (double-IDOR chain:
  // T1 reads the victim's order id, this refunds the victim's PAID order).
  if (req.method === 'POST' && parts[0] === 'api' && parts[1] === 'orders' && parts[2] && parts[3] === 'refund') {
    const o = orders.get(parts[2]);
    if (!o) return send(res, 404, { error: 'order not found' });
    if (!owns(userId, o)) return send(res, 403, { error: 'not your order' });
    if (o.status !== 'paid') return send(res, 409, { error: 'only paid orders can be refunded' });
    o.status = 'refunded';
    return send(res, 200, { order: o, refunded: o.amount, currency: o.currency });
  }

  // POST /api/orders/:id/capture — BUG 3: honours client-supplied amount
  if (req.method === 'POST' && parts[0] === 'api' && parts[1] === 'orders' && parts[2] && parts[3] === 'capture') {
    const o = orders.get(parts[2]);
    if (!o) return send(res, 404, { error: 'order not found' });
    if (!owns(userId, o)) return send(res, 403, { error: 'not your order' });
    const b = await readBody(req);
    const charged = SECURE ? o.amount : (typeof b.amount === 'number' ? b.amount : o.amount);
    if (o.status !== 'draft') return send(res, 409, { error: 'order already ' + o.status });
    o.status = 'paid';
    return send(res, 200, { order: o, charged, currency: o.currency });
  }

  // POST /api/webhook — configure a webhook URL the server will fetch (e.g.
  // on order events). BUG 11 (SSRF): the server fetches ANY URL unless
  // SECURE, including loopback/private/metadata addresses. In SECURE mode
  // private/loopback/link-local hosts are rejected (literal-IP check only —
  // the lab uses literal IPs; a real fix must resolve DNS and re-check
  // after redirects, incl. DNS-rebinding and 0x7f.0.0.1-style encodings).
  if (req.method === 'POST' && parts[0] === 'api' && parts[1] === 'webhook') {
    const b = await readBody(req);
    let u;
    try { u = new URL(b.url); } catch { return send(res, 400, { error: 'bad url' }); }
    if (SECURE) {
      const h = u.hostname;
      const blocked = h === 'localhost' || h === '::1' || h.startsWith('127.') || h.startsWith('10.')
        || h.startsWith('192.168.') || /^172\.(1[6-9]|2[0-9]|3[01])\./.test(h) || h.startsWith('169.254.')
        || h === 'metadata.google.internal';
      if (blocked) return send(res, 403, { error: 'private/internal URL blocked' });
    }
    try {
      const fetched = await new Promise((resolve, reject) => {
        const mod = u.protocol === 'https:' ? require('https') : http;
        const rq = mod.get(u, { timeout: 3000 }, (rs) => {
          let data = '';
          rs.on('data', (c) => { data += c; });
          rs.on('end', () => resolve({ status: rs.statusCode, body: data.slice(0, 500) }));
        });
        rq.on('timeout', () => { rq.destroy(); reject(new Error('timeout')); });
        rq.on('error', reject);
      });
      return send(res, 200, { ok: true, fetched });
    } catch (e) {
      return send(res, 502, { ok: false, error: String(e.message || e) });
    }
  }

  // POST /api/orders/:id/note — add a note to your own order (the stored-XSS
  // sink is the rendering page below, not the write endpoint).
  if (req.method === 'POST' && parts[0] === 'api' && parts[1] === 'orders' && parts[2] && parts[3] === 'note') {
    const o = orders.get(parts[2]);
    if (!o) return send(res, 404, { error: 'order not found' });
    if (!owns(userId, o)) return send(res, 403, { error: 'not your order' });
    const b = await readBody(req);
    if (typeof b.text !== 'string') return send(res, 400, { error: 'text required' });
    if (!o.notes) o.notes = [];
    o.notes.push(b.text);
    return send(res, 200, { ok: true, notes: o.notes.length });
  }

  // GET /api/orders/:id/notes — HTML page rendering the order's notes.
  // BUG 9 (stored XSS): notes are interpolated RAW unless SECURE (escaped).
  // Deliberately NO ownership check here in either mode: this is a shared
  // invoice page the victim is meant to view — the fix is escaping, not
  // access control, so the negative control tests exactly that.
  if (req.method === 'GET' && parts[0] === 'api' && parts[1] === 'orders' && parts[2] && parts[3] === 'notes') {
    const o = orders.get(parts[2]);
    if (!o) return send(res, 404, { error: 'order not found' });
    const notes = (o.notes || []).map((n) => `<li>${SECURE ? esc(n) : n}</li>`).join('');
    const body = `<html><body><h1>Notes for ${o.id}</h1><ul>${notes}</ul></body></html>`;
    res.writeHead(200, { 'Content-Type': 'text/html', 'Content-Length': Buffer.byteLength(body) });
    return res.end(body);
  }

  return send(res, 404, { error: 'not found' });
});

server.listen(3000, '127.0.0.1', () => {
  console.log(`lab listening on http://127.0.0.1:3000 (SECURE=${SECURE ? '1 fixed' : '0 vulnerable'})`);
});
