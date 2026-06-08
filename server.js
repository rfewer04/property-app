require('dotenv').config();
const express      = require('express');
const session      = require('express-session');
const SQLiteStore  = require('connect-sqlite3')(session);
const { google }   = require('googleapis');
const Anthropic    = require('@anthropic-ai/sdk');
const Database     = require('better-sqlite3');
const cron         = require('node-cron');
const path         = require('path');

const app      = express();
const db       = new Database('property-manager.db');
const claude   = new Anthropic({ apiKey: process.env.ANTHROPIC_API_KEY });
const ALLOWED  = (process.env.ALLOWED_EMAILS || '').split(',').map(e => e.trim().toLowerCase());

const PROPERTIES = ['Muskoka Cottage', 'London Apartment', 'Abu Dhabi House'];
const CATEGORIES = ['Utilities', 'Insurance & Tax', 'Maintenance', 'Cleaners & Caretakers', 'Boat & Marine', 'Other'];

// ── Database setup ───────────────────────────────────────────────────────────
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    email TEXT UNIQUE,
    name TEXT,
    tokens TEXT
  );

  CREATE TABLE IF NOT EXISTS emails (
    id INTEGER PRIMARY KEY,
    user_id INTEGER,
    gmail_id TEXT,
    sender TEXT,
    subject TEXT,
    date TEXT,
    snippet TEXT,
    property TEXT,
    category TEXT,
    is_bill INTEGER DEFAULT 0,
    amount REAL,
    currency TEXT,
    due_date TEXT,
    summary TEXT,
    created_at TEXT DEFAULT (datetime('now')),
    UNIQUE(user_id, gmail_id)
  );

  CREATE TABLE IF NOT EXISTS bills (
    id INTEGER PRIMARY KEY,
    user_id INTEGER,
    email_id INTEGER,
    property TEXT,
    description TEXT,
    category TEXT,
    amount REAL,
    currency TEXT,
    due_date TEXT,
    status TEXT DEFAULT 'Unpaid',
    notes TEXT,
    created_at TEXT DEFAULT (datetime('now'))
  );
`);

// ── Session ──────────────────────────────────────────────────────────────────
app.use(session({
  store: new SQLiteStore({ db: 'sessions.db' }),
  secret: process.env.SESSION_SECRET || 'dev-secret-change-me',
  resave: false,
  saveUninitialized: false,
  cookie: { maxAge: 30 * 24 * 60 * 60 * 1000 }
}));

app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// ── Google OAuth2 ────────────────────────────────────────────────────────────
function getOAuthClient() {
  return new google.auth.OAuth2(
    process.env.GOOGLE_CLIENT_ID,
    process.env.GOOGLE_CLIENT_SECRET,
    process.env.GOOGLE_REDIRECT_URI
  );
}

app.get('/auth/google', (req, res) => {
  const auth = getOAuthClient();
  const url  = auth.generateAuthUrl({
    access_type: 'offline',
    prompt: 'consent',
    scope: [
      'https://www.googleapis.com/auth/userinfo.email',
      'https://www.googleapis.com/auth/userinfo.profile',
      'https://www.googleapis.com/auth/gmail.readonly',
    ]
  });
  res.redirect(url);
});

app.get('/auth/callback', async (req, res) => {
  const { code } = req.query;
  try {
    const auth = getOAuthClient();
    const { tokens } = await auth.getToken(code);
    auth.setCredentials(tokens);

    const oauth2 = google.oauth2({ version: 'v2', auth });
    const { data: profile } = await oauth2.userinfo.get();

    if (!ALLOWED.includes(profile.email.toLowerCase())) {
      return res.redirect('/?error=unauthorized');
    }

    const stmt = db.prepare('INSERT OR REPLACE INTO users (email, name, tokens) VALUES (?, ?, ?)');
    stmt.run(profile.email, profile.name, JSON.stringify(tokens));

    const user = db.prepare('SELECT id FROM users WHERE email = ?').get(profile.email);
    req.session.userId = user.id;
    req.session.email  = profile.email;
    req.session.name   = profile.name;

    // Trigger initial sync in background
    syncUserEmails(user.id).catch(console.error);

    res.redirect('/');
  } catch (err) {
    console.error('Auth error:', err);
    res.redirect('/?error=auth_failed');
  }
});

app.get('/auth/logout', (req, res) => {
  req.session.destroy();
  res.redirect('/');
});

// ── Auth middleware ───────────────────────────────────────────────────────────
function requireAuth(req, res, next) {
  if (req.session.userId) return next();
  res.status(401).json({ error: 'Not authenticated' });
}

// ── Gmail sync ───────────────────────────────────────────────────────────────
async function syncUserEmails(userId) {
  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(userId);
  if (!user) return;

  const auth = getOAuthClient();
  auth.setCredentials(JSON.parse(user.tokens));

  // Refresh token if needed
  auth.on('tokens', (newTokens) => {
    const existing = JSON.parse(user.tokens);
    const merged   = { ...existing, ...newTokens };
    db.prepare('UPDATE users SET tokens = ? WHERE id = ?').run(JSON.stringify(merged), userId);
  });

  const gmail = google.gmail({ version: 'v1', auth });

  // Fetch last 50 emails not already processed
  const processed = db.prepare('SELECT gmail_id FROM emails WHERE user_id = ?').all(userId).map(r => r.gmail_id);
  const { data } = await gmail.users.messages.list({ userId: 'me', maxResults: 50, q: 'newer_than:90d' });

  if (!data.messages) return;

  const newMessages = data.messages.filter(m => !processed.includes(m.id));
  console.log(`[sync] User ${userId}: ${newMessages.length} new emails to process`);

  for (const msg of newMessages.slice(0, 20)) {  // process max 20 at a time
    try {
      const { data: full } = await gmail.users.messages.get({ userId: 'me', id: msg.id, format: 'metadata',
        metadataHeaders: ['From', 'Subject', 'Date'] });

      const headers = Object.fromEntries(full.payload.headers.map(h => [h.name, h.value]));
      const snippet = full.snippet || '';

      const classified = await classifyEmail(headers['Subject'] || '', headers['From'] || '', snippet);

      const insertEmail = db.prepare(`
        INSERT OR IGNORE INTO emails (user_id, gmail_id, sender, subject, date, snippet, property, category, is_bill, amount, currency, due_date, summary)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `);
      const result = insertEmail.run(
        userId, msg.id,
        headers['From'] || '',
        headers['Subject'] || '',
        headers['Date'] || '',
        snippet,
        classified.property,
        classified.category,
        classified.is_bill ? 1 : 0,
        classified.amount || null,
        classified.currency || null,
        classified.due_date || null,
        classified.summary
      );

      // If it's a bill, add to bills table
      if (classified.is_bill && result.changes > 0) {
        const emailRow = db.prepare('SELECT id FROM emails WHERE user_id = ? AND gmail_id = ?').get(userId, msg.id);
        if (emailRow) {
          db.prepare(`
            INSERT INTO bills (user_id, email_id, property, description, category, amount, currency, due_date, status)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'Unpaid')
          `).run(userId, emailRow.id, classified.property, headers['Subject'] || classified.summary,
              classified.category, classified.amount, classified.currency, classified.due_date);
        }
      }
    } catch (err) {
      console.error(`Error processing email ${msg.id}:`, err.message);
    }
  }
}

// ── Claude email classification ──────────────────────────────────────────────
async function classifyEmail(subject, from, snippet) {
  const prompt = `You are a property management assistant for a family that owns:
1. Muskoka Cottage (Ontario, Canada) — currency CAD
2. London Apartment (UK) — currency GBP
3. Abu Dhabi House (UAE) — currency AED

Classify this email:
From: ${from}
Subject: ${subject}
Snippet: ${snippet}

Return ONLY valid JSON (no markdown), with these exact fields:
{
  "property": "Muskoka Cottage" | "London Apartment" | "Abu Dhabi House" | "General" | "Unknown",
  "category": "Utilities" | "Insurance & Tax" | "Maintenance" | "Cleaners & Caretakers" | "Boat & Marine" | "Other",
  "is_bill": true | false,
  "amount": number | null,
  "currency": "CAD" | "GBP" | "AED" | null,
  "due_date": "YYYY-MM-DD" | null,
  "summary": "one sentence plain English summary"
}`;

  try {
    const response = await claude.messages.create({
      model: 'claude-haiku-4-5-20251001',
      max_tokens: 256,
      messages: [{ role: 'user', content: prompt }]
    });
    return JSON.parse(response.content[0].text);
  } catch {
    return { property: 'Unknown', category: 'Other', is_bill: false, amount: null, currency: null, due_date: null, summary: subject };
  }
}

// ── API routes ────────────────────────────────────────────────────────────────
app.get('/api/me', requireAuth, (req, res) => {
  res.json({ email: req.session.email, name: req.session.name });
});

app.get('/api/dashboard', requireAuth, (req, res) => {
  const uid = req.session.userId;

  const emailsByProperty = db.prepare(`
    SELECT property, category, COUNT(*) as count
    FROM emails WHERE user_id = ? AND property != 'Unknown' AND property != 'General'
    GROUP BY property, category ORDER BY property, count DESC
  `).all(uid);

  const bills = db.prepare(`
    SELECT * FROM bills WHERE user_id = ?
    ORDER BY CASE status WHEN 'Overdue' THEN 1 WHEN 'Unpaid' THEN 2 WHEN 'Upcoming' THEN 3 ELSE 4 END,
    due_date ASC NULLS LAST LIMIT 20
  `).all(uid);

  const recentEmails = db.prepare(`
    SELECT * FROM emails WHERE user_id = ? AND property NOT IN ('Unknown','General')
    ORDER BY created_at DESC LIMIT 30
  `).all(uid);

  const stats = {
    totalEmails:    db.prepare('SELECT COUNT(*) as n FROM emails WHERE user_id = ?').get(uid).n,
    unpaidBills:    db.prepare("SELECT COUNT(*) as n FROM bills WHERE user_id = ? AND status IN ('Unpaid','Overdue')").get(uid).n,
    propertyCounts: PROPERTIES.map(p => ({
      property: p,
      count: db.prepare('SELECT COUNT(*) as n FROM emails WHERE user_id = ? AND property = ?').get(uid, p).n
    }))
  };

  res.json({ stats, emailsByProperty, bills, recentEmails });
});

app.get('/api/emails', requireAuth, (req, res) => {
  const uid      = req.session.userId;
  const property = req.query.property;
  const category = req.query.category;

  let query  = 'SELECT * FROM emails WHERE user_id = ?';
  const args = [uid];
  if (property) { query += ' AND property = ?'; args.push(property); }
  if (category) { query += ' AND category = ?'; args.push(category); }
  query += ' ORDER BY created_at DESC LIMIT 100';

  res.json(db.prepare(query).all(...args));
});

app.get('/api/bills', requireAuth, (req, res) => {
  const uid = req.session.userId;
  res.json(db.prepare('SELECT * FROM bills WHERE user_id = ? ORDER BY due_date ASC NULLS LAST').all(uid));
});

app.patch('/api/bills/:id', requireAuth, (req, res) => {
  const { status, notes } = req.body;
  db.prepare('UPDATE bills SET status = ?, notes = ? WHERE id = ? AND user_id = ?')
    .run(status, notes, req.params.id, req.session.userId);
  res.json({ ok: true });
});

app.post('/api/sync', requireAuth, async (req, res) => {
  res.json({ ok: true, message: 'Sync started' });
  syncUserEmails(req.session.userId).catch(console.error);
});

// ── Scheduled sync every 15 minutes for all users ────────────────────────────
cron.schedule('*/15 * * * *', () => {
  const users = db.prepare('SELECT id FROM users').all();
  console.log(`[cron] Syncing ${users.length} users`);
  users.forEach(u => syncUserEmails(u.id).catch(console.error));
});

// ── Start ─────────────────────────────────────────────────────────────────────
const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Property Manager running on http://localhost:${PORT}`));
