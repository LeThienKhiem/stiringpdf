require('dotenv').config();

const express = require('express');
const crypto = require('crypto');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const { Pool } = require('pg');
const axios = require('axios');
const { createProxyMiddleware } = require('http-proxy-middleware');

const REQUIRED_ENV = [
  'PADDLE_API_KEY',
  'PADDLE_PRICE_STARTER',
  'PADDLE_PRICE_PRO',
  'PADDLE_PRICE_TEAM',
  'PADDLE_WEBHOOK_SECRET',
  'JWT_SECRET',
  'POSTGRES_URL',
  'STIRLING_PDF_URL',
];

for (const key of REQUIRED_ENV) {
  if (!process.env[key] || String(process.env[key]).trim() === '') {
    console.error(`[auth] Missing required environment variable: ${key}`);
    process.exit(1);
  }
}

const VALID_PLANS = ['starter', 'pro', 'team'];

const PADDLE_API_BASE = 'https://api.paddle.com';
const BCRYPT_ROUNDS = 12;
const JWT_EXPIRES = '7d';

const pool = new Pool({ connectionString: process.env.POSTGRES_URL });

const paddleClient = axios.create({
  baseURL: PADDLE_API_BASE,
  headers: {
    Authorization: `Bearer ${process.env.PADDLE_API_KEY}`,
    'Content-Type': 'application/json',
  },
  validateStatus: () => true,
});

function logError(context, err, extra = {}) {
  const msg = err?.response?.data
    ? `${err.message} paddle_response=${JSON.stringify(err.response.data)}`
    : err?.message || String(err);
  console.error(`[auth] ${context}: ${msg}`, extra);
}

function priceIdForPlan(plan) {
  const p = plan === 'pro' ? 'PRO' : plan === 'team' ? 'TEAM' : 'STARTER';
  const key = `PADDLE_PRICE_${p}`;
  return process.env[key];
}

function planFromPriceId(priceId) {
  if (!priceId || typeof priceId !== 'string') return null;
  if (priceId === process.env.PADDLE_PRICE_STARTER) return 'starter';
  if (priceId === process.env.PADDLE_PRICE_PRO) return 'pro';
  if (priceId === process.env.PADDLE_PRICE_TEAM) return 'team';
  return null;
}

/** First price_id from Paddle subscription / transaction webhook payloads */
function extractWebhookPriceId(payload) {
  const data = payload?.data;
  if (!data) return null;
  const items = data.items;
  if (Array.isArray(items) && items.length > 0) {
    const first = items[0];
    const id = first?.price_id || first?.price?.id;
    if (id) return id;
  }
  const lineItems = data.details?.line_items || data.line_items;
  if (Array.isArray(lineItems) && lineItems.length > 0) {
    const id = lineItems[0]?.price_id || lineItems[0]?.price?.id;
    if (id) return id;
  }
  return null;
}

function normalizePlanInput(plan) {
  if (plan == null || plan === '') return 'starter';
  if (typeof plan !== 'string') return null;
  const x = plan.trim().toLowerCase();
  return VALID_PLANS.includes(x) ? x : null;
}

/** Checkout: explicit ?plan= from URL wins; otherwise user's stored plan. */
function tierForCheckout(queryPlan, userPlan) {
  if (queryPlan != null && queryPlan !== '' && typeof queryPlan === 'string') {
    const x = queryPlan.trim().toLowerCase();
    if (VALID_PLANS.includes(x)) return x;
  }
  return userPlan && VALID_PLANS.includes(userPlan) ? userPlan : 'starter';
}

async function ensureUsersTable() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
      email TEXT NOT NULL UNIQUE,
      password_hash TEXT NOT NULL,
      paddle_customer_id TEXT UNIQUE,
      subscription_status TEXT NOT NULL DEFAULT 'inactive',
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);
  await pool.query(
    `ALTER TABLE users ADD COLUMN IF NOT EXISTS plan VARCHAR(32) NOT NULL DEFAULT 'starter'`,
  );
  await pool.query(
    `ALTER TABLE users ADD COLUMN IF NOT EXISTS pdf_count INTEGER NOT NULL DEFAULT 0`,
  );
  await pool.query(`ALTER TABLE users ADD COLUMN IF NOT EXISTS pdf_reset_date TIMESTAMPTZ`);
  await pool.query(`ALTER TABLE users ADD COLUMN IF NOT EXISTS api_key TEXT`);
  await pool.query(
    `CREATE UNIQUE INDEX IF NOT EXISTS users_api_key_unique ON users (api_key) WHERE api_key IS NOT NULL`,
  );
}

function getCookie(req, name) {
  const raw = req.headers.cookie;
  if (!raw) return null;
  for (const part of raw.split(';')) {
    const trimmed = part.trim();
    const i = trimmed.indexOf('=');
    if (i === -1) continue;
    const k = trimmed.slice(0, i);
    if (k === name) {
      return decodeURIComponent(trimmed.slice(i + 1));
    }
  }
  return null;
}

function extractToken(req) {
  const auth = req.headers.authorization;
  if (auth && auth.startsWith('Bearer ')) {
    return auth.slice(7).trim();
  }
  return getCookie(req, 'token');
}

function parsePaddleSignature(headerValue) {
  if (!headerValue || typeof headerValue !== 'string') return null;
  const parts = headerValue.split(';').map((p) => p.trim());
  const out = { ts: null, h1: [] };
  for (const part of parts) {
    const eq = part.indexOf('=');
    if (eq === -1) continue;
    const key = part.slice(0, eq);
    const val = part.slice(eq + 1);
    if (key === 'ts') out.ts = val;
    if (key === 'h1') out.h1.push(val);
  }
  return out.ts && out.h1.length ? out : null;
}

function verifyPaddleWebhookSignature(rawBody, paddleSignatureHeader, secret) {
  const parsed = parsePaddleSignature(paddleSignatureHeader);
  if (!parsed) return false;
  const ts = parsed.ts;
  const signedPayload = `${ts}:${rawBody.toString('utf8')}`;
  const expected = crypto.createHmac('sha256', secret).update(signedPayload).digest('hex');
  const tsNum = Number(ts);
  if (!Number.isFinite(tsNum)) return false;
  const nowSec = Math.floor(Date.now() / 1000);
  if (Math.abs(nowSec - tsNum) > 30) {
    console.error('[auth] webhook: timestamp outside tolerance', { ts: tsNum, nowSec });
    return false;
  }
  try {
    const expectedBuf = Buffer.from(expected, 'hex');
    return parsed.h1.some((sig) => {
      try {
        const sigBuf = Buffer.from(sig, 'hex');
        return (
          sigBuf.length === expectedBuf.length && crypto.timingSafeEqual(sigBuf, expectedBuf)
        );
      } catch {
        return false;
      }
    });
  } catch {
    return false;
  }
}

async function paddleCreateCustomer(email) {
  const res = await paddleClient.post('/customers', { email });
  if (res.status < 200 || res.status >= 300) {
    const err = new Error(`Paddle customers HTTP ${res.status}`);
    err.response = { data: res.data };
    throw err;
  }
  const id = res.data?.data?.id;
  if (!id) {
    throw new Error('Paddle create customer: missing data.id');
  }
  return id;
}

async function paddleCreateCheckoutTransaction(customerId, priceId) {
  const res = await paddleClient.post('/transactions', {
    customer_id: customerId,
    items: [{ price_id: priceId, quantity: 1 }],
  });
  if (res.status < 200 || res.status >= 300) {
    const err = new Error(`Paddle transactions HTTP ${res.status}`);
    err.response = { data: res.data };
    throw err;
  }
  const checkoutUrl = res.data?.data?.checkout?.url;
  if (!checkoutUrl) {
    throw new Error('Paddle transaction missing data.checkout.url');
  }
  return checkoutUrl;
}

async function ensurePaddleCustomerForUser(user) {
  if (user.paddle_customer_id) return user.paddle_customer_id;
  const customerId = await paddleCreateCustomer(user.email);
  await pool.query('UPDATE users SET paddle_customer_id = $1 WHERE id = $2', [
    customerId,
    user.id,
  ]);
  return customerId;
}

const app = express();

app.post(
  '/webhook',
  express.raw({ type: 'application/json' }),
  async (req, res) => {
    try {
      if (!Buffer.isBuffer(req.body)) {
        console.error('[auth] webhook: body is not raw buffer');
        return res.status(500).json({ error: 'server_misconfigured' });
      }
      const sigHeader = req.headers['paddle-signature'];
      if (
        !verifyPaddleWebhookSignature(
          req.body,
          Array.isArray(sigHeader) ? sigHeader[0] : sigHeader,
          process.env.PADDLE_WEBHOOK_SECRET,
        )
      ) {
        return res.status(400).json({ error: 'invalid_signature' });
      }
      let payload;
      try {
        payload = JSON.parse(req.body.toString('utf8'));
      } catch (e) {
        logError('webhook: JSON parse', e);
        return res.status(400).json({ error: 'invalid_json' });
      }
      const eventType = payload?.event_type;
      const customerId = payload?.data?.customer_id;
      if (!customerId) {
        console.error('[auth] webhook: missing data.customer_id', { eventType });
        return res.status(200).json({ received: true });
      }

      if (eventType === 'subscription.activated') {
        const priceId = extractWebhookPriceId(payload);
        let plan = planFromPriceId(priceId);
        if (!plan) {
          console.error('[auth] webhook: unknown or missing price_id', { priceId, eventType });
          plan = 'starter';
        }
        const newTeamApiKey = plan === 'team' ? crypto.randomUUID() : null;
        const r = await pool.query(
          `UPDATE users SET
             subscription_status = 'active',
             plan = $1,
             pdf_count = 0,
             pdf_reset_date = NOW() + INTERVAL '30 days',
             api_key = CASE
               WHEN $1 = 'team' THEN COALESCE(api_key, $2::text)
               ELSE NULL
             END
           WHERE paddle_customer_id = $3`,
          [plan, newTeamApiKey, customerId],
        );
        if (r.rowCount === 0) {
          console.error('[auth] webhook: no user for paddle_customer_id', { customerId, eventType });
        }
        return res.status(200).json({ received: true });
      }

      let newStatus = null;
      if (eventType === 'transaction.completed') {
        newStatus = 'active';
      } else if (
        eventType === 'subscription.canceled' ||
        eventType === 'subscription.cancelled' ||
        eventType === 'subscription.past_due'
      ) {
        newStatus = 'inactive';
      }
      if (newStatus) {
        const r = await pool.query(
          'UPDATE users SET subscription_status = $1 WHERE paddle_customer_id = $2',
          [newStatus, customerId],
        );
        if (r.rowCount === 0) {
          console.error('[auth] webhook: no user for paddle_customer_id', { customerId, eventType });
        }
      }
      return res.status(200).json({ received: true });
    } catch (err) {
      logError('webhook', err);
      return res.status(500).json({ error: 'internal_error' });
    }
  },
);

app.use(express.json());
app.use(express.urlencoded({ extended: true }));

app.post('/signup', async (req, res) => {
  try {
    const { email, password, plan: planRaw } = req.body || {};
    if (!email || !password || typeof email !== 'string' || typeof password !== 'string') {
      return res.status(400).json({ error: 'email_and_password_required' });
    }
    const plan = normalizePlanInput(planRaw);
    if (plan === null) {
      return res.status(400).json({ error: 'invalid_plan' });
    }
    const priceId = priceIdForPlan(plan);
    const passwordHash = await bcrypt.hash(password, BCRYPT_ROUNDS);
    let userId;
    try {
      const ins = await pool.query(
        `INSERT INTO users (email, password_hash, subscription_status, plan, pdf_count, pdf_reset_date)
         VALUES ($1, $2, 'inactive', $3, 0, NOW() + INTERVAL '30 days')
         RETURNING id, email`,
        [email.trim().toLowerCase(), passwordHash, plan],
      );
      userId = ins.rows[0].id;
    } catch (e) {
      if (e.code === '23505') {
        return res.status(409).json({ error: 'email_already_registered' });
      }
      throw e;
    }
    let customerId;
    try {
      customerId = await paddleCreateCustomer(email.trim().toLowerCase());
      await pool.query('UPDATE users SET paddle_customer_id = $1 WHERE id = $2', [
        customerId,
        userId,
      ]);
    } catch (err) {
      logError('signup paddle customer', err, { userId });
      return res.status(502).json({ error: 'billing_provider_error' });
    }
    let checkoutUrl;
    try {
      checkoutUrl = await paddleCreateCheckoutTransaction(customerId, priceId);
    } catch (err) {
      logError('signup paddle transaction', err, { userId, customerId });
      return res.status(502).json({ error: 'billing_provider_error' });
    }
    return res.status(201).json({ checkoutUrl });
  } catch (err) {
    logError('signup', err);
    return res.status(500).json({ error: 'internal_error' });
  }
});

app.post('/login', async (req, res) => {
  try {
    const { email, password } = req.body || {};
    if (!email || !password || typeof email !== 'string' || typeof password !== 'string') {
      return res.status(400).json({ error: 'email_and_password_required' });
    }
    const q = await pool.query(
      'SELECT id, email, password_hash, subscription_status, paddle_customer_id, plan FROM users WHERE email = $1',
      [email.trim().toLowerCase()],
    );
    const user = q.rows[0];
    if (!user) {
      return res.status(401).json({ error: 'invalid_credentials' });
    }
    const ok = await bcrypt.compare(password, user.password_hash);
    if (!ok) {
      return res.status(401).json({ error: 'invalid_credentials' });
    }
    if (user.subscription_status === 'active') {
      const token = jwt.sign({ sub: user.id, email: user.email }, process.env.JWT_SECRET, {
        expiresIn: JWT_EXPIRES,
      });
      return res.json({ token });
    }
    let checkoutUrl;
    try {
      const customerId = await ensurePaddleCustomerForUser(user);
      const tier = user.plan && VALID_PLANS.includes(user.plan) ? user.plan : 'starter';
      checkoutUrl = await paddleCreateCheckoutTransaction(customerId, priceIdForPlan(tier));
    } catch (err) {
      logError('login checkout', err, { userId: user.id });
      return res.status(502).json({ error: 'billing_provider_error' });
    }
    return res.status(402).json({ error: 'subscription_required', checkoutUrl });
  } catch (err) {
    logError('login', err);
    return res.status(500).json({ error: 'internal_error' });
  }
});

app.get('/pricing', (req, res) => {
  try {
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    return res.status(200).send(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Pricing — PDF Tools</title>
  <style>
    *, *::before, *::after { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
      background: #0f0f0f;
      color: #fff;
      line-height: 1.55;
      min-height: 100vh;
    }
    .wrap {
      max-width: 1120px;
      margin: 0 auto;
      padding: 2.5rem 1.25rem 4rem;
    }
    .hero {
      text-align: center;
      margin-bottom: 2.75rem;
      max-width: 36rem;
      margin-left: auto;
      margin-right: auto;
    }
    .hero h1 {
      font-size: clamp(1.5rem, 4vw, 2rem);
      font-weight: 700;
      letter-spacing: -0.03em;
      margin: 0 0 0.75rem;
      line-height: 1.2;
    }
    .hero p {
      margin: 0;
      color: rgba(255,255,255,0.72);
      font-size: 1.05rem;
    }
    .cards {
      display: grid;
      grid-template-columns: repeat(3, 1fr);
      gap: 1.25rem;
      align-items: stretch;
      margin-bottom: 3rem;
    }
    @media (max-width: 900px) {
      .cards { grid-template-columns: 1fr; max-width: 420px; margin-left: auto; margin-right: auto; }
    }
    .card {
      background: #161616;
      border: 1px solid #2a2a2a;
      border-radius: 14px;
      padding: 1.5rem 1.35rem 1.4rem;
      display: flex;
      flex-direction: column;
      position: relative;
    }
    .card--pro {
      border: 2px solid #fff;
      box-shadow: 0 0 0 1px rgba(255,255,255,0.06);
    }
    .badge {
      position: absolute;
      top: -11px;
      left: 50%;
      transform: translateX(-50%);
      background: #fff;
      color: #0f0f0f;
      font-size: 0.65rem;
      font-weight: 700;
      letter-spacing: 0.08em;
      padding: 0.35rem 0.65rem;
      border-radius: 999px;
      text-transform: uppercase;
    }
    .card h2 {
      font-size: 1.15rem;
      font-weight: 650;
      margin: 0.35rem 0 0.25rem;
    }
    .card .amount {
      font-size: 1.65rem;
      font-weight: 700;
      margin: 0 0 1rem;
      letter-spacing: -0.02em;
    }
    .card .amount span { font-size: 0.95rem; font-weight: 500; opacity: 0.75; }
    .features {
      list-style: none;
      margin: 0 0 1.25rem;
      padding: 0;
      flex: 1;
      color: rgba(255,255,255,0.88);
      font-size: 0.92rem;
    }
    .features li {
      padding: 0.4rem 0 0.4rem 1.35rem;
      position: relative;
      border-bottom: 1px solid #252525;
    }
    .features li:last-child { border-bottom: none; }
    .features li::before {
      content: "✓";
      position: absolute;
      left: 0;
      color: rgba(255,255,255,0.55);
      font-weight: 700;
    }
    .card form { margin-top: auto; }
    .card label {
      display: block;
      font-size: 0.75rem;
      font-weight: 600;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      color: rgba(255,255,255,0.5);
      margin-bottom: 0.35rem;
    }
    .card input[type="email"] {
      width: 100%;
      padding: 0.55rem 0.65rem;
      border-radius: 8px;
      border: 1px solid #333;
      background: #0f0f0f;
      color: #fff;
      font-size: 0.95rem;
      margin-bottom: 0.75rem;
    }
    .card input::placeholder { color: #666; }
    .card button {
      width: 100%;
      padding: 0.7rem 1rem;
      border: none;
      border-radius: 9px;
      background: #fff;
      color: #0f0f0f;
      font-weight: 650;
      font-size: 0.95rem;
      cursor: pointer;
      font-family: inherit;
    }
    .card button:hover { filter: brightness(0.94); }
    .card--pro button {
      background: #fff;
      color: #0f0f0f;
    }
    .trust {
      text-align: center;
      padding: 1.35rem 1rem;
      border: 1px solid #2a2a2a;
      border-radius: 12px;
      background: #141414;
      margin-bottom: 2.5rem;
      font-size: 1rem;
      color: rgba(255,255,255,0.9);
    }
    .faq {
      max-width: 40rem;
      margin: 0 auto;
    }
    .faq h3 {
      font-size: 1.1rem;
      font-weight: 650;
      margin: 0 0 1rem;
      text-align: center;
    }
    details {
      border: 1px solid #2a2a2a;
      border-radius: 10px;
      padding: 0.85rem 1rem;
      margin-bottom: 0.65rem;
      background: #141414;
    }
    details summary {
      cursor: pointer;
      font-weight: 600;
      list-style: none;
    }
    details summary::-webkit-details-marker { display: none; }
    details p {
      margin: 0.75rem 0 0;
      color: rgba(255,255,255,0.72);
      font-size: 0.92rem;
    }
  </style>
</head>
<body>
  <div class="wrap">
    <header class="hero">
      <h1>PDF Tools — Private PDF Processing</h1>
      <p>Your files never leave our server.<br />No Google. No Adobe. Just results.</p>
    </header>

    <div class="cards">
      <article class="card">
        <h2>Starter</h2>
        <p class="amount">$5 <span>/ mo</span></p>
        <ul class="features">
          <li>100 PDFs per month</li>
          <li>All 50+ PDF tools</li>
          <li>Privacy guaranteed</li>
          <li>No file storage</li>
        </ul>
        <form method="post" action="/create-checkout?plan=starter" autocomplete="on">
          <label for="em-starter">Email</label>
          <input id="em-starter" name="email" type="email" required autocomplete="email" placeholder="you@company.com" />
          <button type="submit">Start Free Trial</button>
        </form>
      </article>

      <article class="card card--pro">
        <span class="badge">Most Popular</span>
        <h2>Pro</h2>
        <p class="amount">$10 <span>/ mo</span></p>
        <ul class="features">
          <li>Unlimited PDFs</li>
          <li>All 50+ PDF tools</li>
          <li>Priority processing</li>
          <li>Privacy guaranteed</li>
        </ul>
        <form method="post" action="/create-checkout?plan=pro" autocomplete="on">
          <label for="em-pro">Email</label>
          <input id="em-pro" name="email" type="email" required autocomplete="email" placeholder="you@company.com" />
          <button type="submit">Get Pro</button>
        </form>
      </article>

      <article class="card">
        <h2>Team</h2>
        <p class="amount">$25 <span>/ mo</span></p>
        <ul class="features">
          <li>Unlimited PDFs</li>
          <li>5 team members</li>
          <li>REST API access + API key</li>
          <li>Priority processing</li>
        </ul>
        <form method="post" action="/create-checkout?plan=team" autocomplete="on">
          <label for="em-team">Email</label>
          <input id="em-team" name="email" type="email" required autocomplete="email" placeholder="you@company.com" />
          <button type="submit">Get Team</button>
        </form>
      </article>
    </div>

    <section class="trust" aria-label="Privacy">
      🔒 Files deleted immediately after processing
    </section>

    <section class="faq" aria-labelledby="faq-heading">
      <h3 id="faq-heading">FAQ</h3>
      <details>
        <summary>What tools are included?</summary>
        <p>Every tier includes the full library of 50+ PDF tools—merge, split, compress, OCR, convert, sign, redact, and more—running on our infrastructure only.</p>
      </details>
      <details>
        <summary>Is it private?</summary>
        <p>Yes. Processing happens on our servers; we do not send your files to Google, Adobe, or third-party clouds. Files are removed right after processing.</p>
      </details>
      <details>
        <summary>Can I cancel anytime?</summary>
        <p>Yes. You can cancel your subscription whenever you like; you keep access until the end of the billing period.</p>
      </details>
    </section>
  </div>
</body>
</html>`);
  } catch (err) {
    logError('pricing', err);
    return res.status(500).send('Internal error');
  }
});

app.get('/create-checkout', (req, res) => {
  try {
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    return res.status(200).send(`<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8" /><title>Checkout</title>
<style>
  body { font-family: system-ui, sans-serif; max-width: 24rem; margin: 2rem auto; padding: 0 1rem; }
  label { display: block; margin-bottom: 0.35rem; font-weight: 600; }
  input { width: 100%; padding: 0.5rem; margin-bottom: 1rem; box-sizing: border-box; }
  button { background: #3d8bfd; color: #fff; border: none; padding: 0.65rem 1.25rem; border-radius: 8px; font-weight: 600; cursor: pointer; }
</style>
</head>
<body>
  <h1>Subscribe</h1>
  <form method="post" action="/create-checkout">
    <label for="email">Email</label>
    <input id="email" name="email" type="email" required autocomplete="email" />
    <button type="submit">Continue to checkout</button>
  </form>
</body>
</html>`);
  } catch (err) {
    logError('create-checkout get', err);
    return res.status(500).send('Internal error');
  }
});

app.post('/create-checkout', async (req, res) => {
  try {
    const email = req.body?.email;
    if (!email || typeof email !== 'string') {
      return res.status(400).json({ error: 'email_required' });
    }
    const q = await pool.query(
      'SELECT id, email, paddle_customer_id, plan FROM users WHERE email = $1',
      [email.trim().toLowerCase()],
    );
    const user = q.rows[0];
    if (!user) {
      return res.status(404).json({ error: 'user_not_found' });
    }
    let checkoutUrl;
    try {
      const customerId = await ensurePaddleCustomerForUser(user);
      const tier = tierForCheckout(req.query.plan, user.plan);
      checkoutUrl = await paddleCreateCheckoutTransaction(customerId, priceIdForPlan(tier));
    } catch (err) {
      logError('create-checkout paddle', err, { userId: user.id });
      return res.status(502).json({ error: 'billing_provider_error' });
    }
    return res.redirect(302, checkoutUrl);
  } catch (err) {
    logError('create-checkout', err);
    return res.status(500).json({ error: 'internal_error' });
  }
});

async function requireActiveSubscriptionAndPdfGate(req, res, next) {
  const token = extractToken(req);
  if (!token) {
    return res.redirect(302, '/pricing');
  }
  let decoded;
  try {
    decoded = jwt.verify(token, process.env.JWT_SECRET);
  } catch (e) {
    logError('jwt verify', e);
    return res.redirect(302, '/pricing');
  }
  const userId = decoded.sub;
  if (!userId) {
    return res.redirect(302, '/pricing');
  }

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const { rows } = await client.query(
      `SELECT id, subscription_status, plan, pdf_count, pdf_reset_date
       FROM users WHERE id = $1 FOR UPDATE`,
      [userId],
    );
    const user = rows[0];
    if (!user || user.subscription_status !== 'active') {
      await client.query('ROLLBACK');
      return res.redirect(302, '/pricing');
    }

    const resetDue =
      user.pdf_reset_date == null || new Date(user.pdf_reset_date).getTime() <= Date.now();
    if (resetDue) {
      await client.query(
        `UPDATE users SET pdf_count = 0, pdf_reset_date = NOW() + INTERVAL '30 days' WHERE id = $1`,
        [userId],
      );
      user.pdf_count = 0;
    }

    const plan = user.plan && VALID_PLANS.includes(user.plan) ? user.plan : 'starter';

    if (plan === 'starter' && user.pdf_count >= 100) {
      await client.query('ROLLBACK');
      return res.status(402).json({ error: 'limit_reached', upgradeUrl: '/pricing' });
    }

    if (plan === 'starter') {
      await client.query(`UPDATE users SET pdf_count = pdf_count + 1 WHERE id = $1`, [userId]);
    }

    await client.query('COMMIT');
    req.authUser = { id: user.id, plan };
    return next();
  } catch (err) {
    try {
      await client.query('ROLLBACK');
    } catch {
      /* ignore */
    }
    logError('auth proxy gate', err);
    return res.redirect(302, '/pricing');
  } finally {
    client.release();
  }
}

async function requireTeamApiKey(req, res, next) {
  try {
    const auth = req.headers.authorization;
    if (!auth || !auth.startsWith('Bearer ')) {
      return res.status(401).json({ error: 'unauthorized' });
    }
    const apiKey = auth.slice(7).trim();
    const q = await pool.query(
      `SELECT id, plan, subscription_status FROM users WHERE api_key = $1`,
      [apiKey],
    );
    const u = q.rows[0];
    if (!u || u.plan !== 'team' || u.subscription_status !== 'active') {
      return res.status(403).json({ error: 'forbidden' });
    }
    req.teamApiUser = u;
    return next();
  } catch (err) {
    logError('team api process', err);
    return res.status(500).json({ error: 'internal_error' });
  }
}

const stirlingTarget = process.env.STIRLING_PDF_URL.replace(/\/$/, '');
const stirlingProxy = createProxyMiddleware({
  target: stirlingTarget,
  changeOrigin: true,
  secure: false,
});

app.get('/api/process', requireTeamApiKey, stirlingProxy);

app.use('/app', requireActiveSubscriptionAndPdfGate, stirlingProxy);

const PORT = Number(process.env.PORT) || 3000;

if (require.main === module) {
  ensureUsersTable()
    .then(() => {
      app.listen(PORT, () => {
        console.log(`[auth] listening on port ${PORT}`);
      });
    })
    .catch((err) => {
      logError('startup', err);
      process.exit(1);
    });
}

module.exports = app;
