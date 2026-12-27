'use strict';

require('dotenv').config();
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const express = require('express');
const cors = require('cors');
const admin = require('firebase-admin');

const app = express();
const PORT = Number(process.env.PORT) || 5000;

/* ----------------------------- Firebase Init ----------------------------- */

let db = null;
let firebaseInitError = null;

function normalizeServiceAccount(raw) {
  if (!raw || typeof raw !== 'object') return null;
  const copy = { ...raw };
  if (typeof copy.private_key === 'string') {
    copy.private_key = copy.private_key.replace(/\\n/g, '\n');
  }
  return copy;
}

function loadServiceAccount() {
  const candidates = [
    { source: 'FIREBASE_SERVICE_ACCOUNT_JSON', value: process.env.FIREBASE_SERVICE_ACCOUNT_JSON },
    { source: 'FIREBASE_SERVICE_ACCOUNT', value: process.env.FIREBASE_SERVICE_ACCOUNT },
  ];

  for (const item of candidates) {
    if (!item.value || !String(item.value).trim()) continue;
    try {
      const parsed = JSON.parse(item.value);
      return { credential: normalizeServiceAccount(parsed), source: item.source };
    } catch (err) {
      throw new Error(`${item.source} এর JSON সঠিক নয়: ${err.message}`);
    }
  }

  const keyPath = path.resolve(__dirname, 'serviceAccountKey.json');
  if (fs.existsSync(keyPath)) {
    try {
      const raw = fs.readFileSync(keyPath, 'utf8');
      return { credential: normalizeServiceAccount(JSON.parse(raw)), source: 'serviceAccountKey.json' };
    } catch (err) {
      throw new Error(`serviceAccountKey.json পড়া যায়নি: ${err.message}`);
    }
  }

  return null;
}

try {
  const loaded = loadServiceAccount();
  if (loaded && loaded.credential) {
    if (!admin.apps.length) {
      admin.initializeApp({
        credential: admin.credential.cert(loaded.credential),
      });
    }
    db = admin.firestore();
    console.log(`[TG Shop Bd] Firebase Admin চালু হয়েছে (${loaded.source}).`);
  } else {
    firebaseInitError =
      'Firebase Admin credential পাওয়া যায়নি। FIREBASE_SERVICE_ACCOUNT_JSON সেট করুন।';
    console.warn(`[TG Shop Bd] সতর্কতা: ${firebaseInitError}`);
  }
} catch (err) {
  firebaseInitError = err.message;
  console.error('[TG Shop Bd] Firebase Admin init error:', err.message);
}

/* ------------------------------ Middleware ------------------------------- */

app.set('trust proxy', 1);
app.use(express.json({ limit: '2mb' }));
app.use(express.text({ type: 'text/*', limit: '256kb' }));
app.use(express.urlencoded({ extended: true, limit: '256kb' }));

const allowedOriginsRaw = (process.env.ALLOWED_ORIGINS || '').trim();
const allowedOrigins = allowedOriginsRaw
  ? allowedOriginsRaw
      .split(',')
      .map((s) => s.trim().replace(/\/+$/, ''))
      .filter(Boolean)
  : [];

if (!allowedOrigins.length) {
  console.warn(
    '[TG Shop Bd] সতর্কতা: ALLOWED_ORIGINS সেট করা নেই। নিরাপদ প্রোডাকশনের জন্য Render-এ আপনার ওয়েবসাইটের ডোমেইন যোগ করুন।'
  );
}

const corsOptions = {
  origin(origin, callback) {
    // Allow non-browser clients (MacroDroid, curl, server-to-server)
    if (!origin) return callback(null, true);
    if (!allowedOrigins.length) return callback(null, origin);
    const normalized = origin.replace(/\/+$/, '');
    if (allowedOrigins.includes(normalized)) {
      return callback(null, origin);
    }
    return callback(new Error('এই ডোমেইন থেকে অনুরোধের অনুমতি নেই।'));
  },
  methods: ['GET', 'POST', 'PATCH', 'DELETE', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'x-admin-key', 'x-webhook-secret'],
  maxAge: 86400,
};

app.use(cors(corsOptions));

app.use((err, _req, res, next) => {
  if (err && err.message === 'এই ডোমেইন থেকে অনুরোধের অনুমতি নেই।') {
    return res.status(403).json({ ok: false, message: err.message });
  }
  if (err instanceof SyntaxError && err.status === 400 && 'body' in err) {
    return res.status(400).json({ ok: false, message: 'পাঠানো JSON তথ্য সঠিক নয়।' });
  }
  return next(err);
});

/* ------------------------------ Utilities -------------------------------- */

function ensureDb(_req, res, next) {
  if (!db) {
    return res.status(503).json({
      ok: false,
      message: firebaseInitError || 'ডাটাবেস সংযোগ প্রস্তুত নয়।',
    });
  }
  return next();
}

function safeEqual(provided, expected) {
  const a = crypto.createHash('sha256').update(String(provided || ''), 'utf8').digest();
  const b = crypto.createHash('sha256').update(String(expected || ''), 'utf8').digest();
  return crypto.timingSafeEqual(a, b);
}

function requireWebhookSecret(req, res, next) {
  const secret = process.env.WEBHOOK_SECRET;
  if (!secret || !secret.trim()) {
    return res.status(500).json({
      ok: false,
      message: 'সার্ভারে WEBHOOK_SECRET সেট করা নেই।',
    });
  }
  const provided = req.get('x-webhook-secret');
  if (!provided || !safeEqual(provided.trim(), secret.trim())) {
    return res.status(401).json({
      ok: false,
      message: 'অবৈধ Webhook Secret। অনুরোধ বাতিল করা হয়েছে।',
    });
  }
  return next();
}

function requireAdminKey(req, res, next) {
  const adminSecret = process.env.ADMIN_SECRET;
  if (!adminSecret || !adminSecret.trim()) {
    return res.status(500).json({
      ok: false,
      message: 'সার্ভারে ADMIN_SECRET সেট করা নেই।',
    });
  }
  const provided = req.get('x-admin-key');
  if (!provided || !safeEqual(provided.trim(), adminSecret.trim())) {
    return res.status(401).json({
      ok: false,
      message: 'অবৈধ Admin Key। অনুগ্রহ করে সঠিক Admin Key দিন।',
    });
  }
  return next();
}

function nowIso() {
  return new Date().toISOString();
}

function roundMoney(value) {
  const n = Number(value);
  if (!Number.isFinite(n)) return NaN;
  return Math.round(n * 100) / 100;
}

function sanitizeTxnId(value) {
  if (typeof value !== 'string' && typeof value !== 'number') return '';
  return String(value)
    .trim()
    .toUpperCase()
    .replace(/[^A-Z0-9_-]/g, '');
}

function sanitizeDocId(value, fallbackPrefix = 'id') {
  const cleaned = String(value || '')
    .trim()
    .replace(/[^a-zA-Z0-9_-]/g, '_')
    .slice(0, 80);
  if (cleaned) return cleaned;
  return `${fallbackPrefix}_${Date.now()}_${crypto.randomBytes(3).toString('hex')}`;
}

function normalizeProvider(value, fallbackText = '') {
  const hint = String(value || '').toLowerCase();
  const body = String(fallbackText || '').toLowerCase();
  const combined = `${hint} ${body}`;

  if (hint.includes('nagad') || hint.includes('নগদ')) return 'nagad';
  if (hint.includes('bkash') || hint.includes('বিকাশ')) return 'bkash';
  if (hint.includes('rocket') || hint.includes('16216') || hint.includes('রকেট') || hint.includes('dbbl')) {
    return 'rocket';
  }

  if (body.includes('nagad') || body.includes('নগদ')) return 'nagad';
  if (body.includes('bkash') || body.includes('বিকাশ')) return 'bkash';
  if (body.includes('rocket') || body.includes('16216') || body.includes('রকেট') || body.includes('dbbl')) {
    return 'rocket';
  }

  if (combined.includes('money received') || (combined.includes('txnid:') && combined.includes('sender:'))) {
    return 'nagad';
  }
  if (combined.includes('trxid') || combined.includes('trx id') || combined.includes('you have received')) {
    return 'bkash';
  }

  const raw = hint.trim();
  if (['bkash', 'nagad', 'rocket'].includes(raw)) return raw;
  return 'unknown';
}

function extractBdPhone(text) {
  if (!text) return '';
  const str = String(text).replace(/[\s-]/g, '');
  const match = str.match(/(?:\+?88)?(01[3-9]\d{8})/);
  return match ? match[1] : '';
}

function normalizeSafeUrl(value) {
  const s = String(value || '').trim();
  if (!s) return '';
  if (/^data:image\/(png|jpeg|jpg|webp|gif);base64,[A-Za-z0-9+/=]+$/i.test(s)) {
    return s;
  }
  try {
    const parsed = new URL(s);
    if (parsed.protocol === 'https:' || parsed.protocol === 'http:') {
      return parsed.toString();
    }
  } catch {
    return '';
  }
  return '';
}

function providerLabelBn(provider) {
  if (provider === 'nagad') return 'নগদ';
  if (provider === 'bkash') return 'বিকাশ';
  if (provider === 'rocket') return 'রকেট';
  return provider || 'পেমেন্ট';
}

/* ------------------------------ SMS Parser ------------------------------- */

function parseAmount(text) {
  const patterns = [
    /(?:amount|received|amt)\s*[:=-]?\s*(?:tk\.?|bdt|৳)?\s*([\d,]+(?:\.\d{1,2})?)/i,
    /(?:tk\.?|bdt|৳)\s*([\d,]+(?:\.\d{1,2})?)/i,
    /([\d,]+(?:\.\d{1,2})?)\s*(?:tk\.?|bdt|৳)/i,
  ];
  for (const regex of patterns) {
    const m = text.match(regex);
    if (m && m[1]) {
      const amt = roundMoney(m[1].replace(/,/g, ''));
      if (Number.isFinite(amt) && amt > 0) return amt;
    }
  }
  return NaN;
}

function parsePaymentSms(rawInput, hintProvider = '') {
  const text = String(rawInput || '').replace(/\r?\n/g, ' ').replace(/\s+/g, ' ').trim();
  if (!text) {
    return { ok: false, message: 'SMS টেক্সট খালি।' };
  }

  // Detect provider
  const provider = normalizeProvider(hintProvider, text);

  // Extract Txn ID / TrxID
  let txnId = '';
  const txnPatterns = [
    /(?:trx\s*id|txn\s*id|txnid|trxid|trans(?:action)?\s*id)\s*[:#-]?\s*([A-Za-z0-9]{6,24})/i,
    /\b(?:id)\s*[:#]\s*([A-Za-z0-9]{6,24})/i,
  ];
  for (const regex of txnPatterns) {
    const m = text.match(regex);
    if (m && m[1]) {
      txnId = sanitizeTxnId(m[1]);
      if (txnId.length >= 6) break;
    }
  }

  // Extract amount
  const amount = parseAmount(text);

  // Extract optional 11-digit BD sender phone (013-019)
  let sender = '';
  const senderPatterns = [
    /(?:from|sender|a\/c|acc|mobile|number)\s*[:#-]?\s*(?:\+?88)?(01[3-9]\d{8})/i,
    /(?:\+?88)?(01[3-9]\d{8})/,
  ];
  for (const regex of senderPatterns) {
    const m = text.match(regex);
    if (m && m[1]) {
      sender = m[1];
      break;
    }
  }

  if (!txnId || txnId.length < 6) {
    return { ok: false, message: 'SMS থেকে সঠিক Txn ID / TrxID পাওয়া যায়নি।' };
  }
  if (!Number.isFinite(amount) || amount <= 0) {
    return { ok: false, message: 'SMS থেকে সঠিক টাকার পরিমাণ পাওয়া যায়নি।' };
  }

  return {
    ok: true,
    provider: provider === 'unknown' ? 'bkash' : provider,
    txnId,
    amount,
    sender,
    rawSms: text.slice(0, 1000),
  };
}

function serializeDoc(doc) {
  return { id: doc.id, ...doc.data() };
}

async function sendTelegramAlert(text) {
  const token = (process.env.TELEGRAM_BOT_TOKEN || '').trim();
  const chatId = (process.env.TELEGRAM_CHAT_ID || '').trim();
  if (!token || !chatId || typeof fetch !== 'function') return;
  try {
    const res = await fetch(`https://api.telegram.org/bot${encodeURIComponent(token)}/sendMessage`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ chat_id: chatId, text: String(text || '').slice(0, 3500) }),
    });
    if (!res.ok) {
      console.warn('[TG Shop Bd] Telegram alert failed:', res.status);
    }
  } catch (err) {
    console.warn('[TG Shop Bd] Telegram alert error:', err.message);
  }
}

/* ----------------------------- Public Routes ----------------------------- */

app.get('/', (_req, res) => {
  res.json({
    ok: true,
    service: 'TG Shop Bd API',
    status: 'online',
    databaseReady: Boolean(db),
    timestamp: nowIso(),
  });
});

app.get('/api/settings', ensureDb, async (_req, res) => {
  try {
    const snap = await db.collection('settings').doc('site').get();
    res.json({ ok: true, settings: snap.exists ? snap.data() || {} : {} });
  } catch (err) {
    console.error('settings get error:', err);
    res.status(500).json({ ok: false, message: 'সেটিংস লোড করা যায়নি।' });
  }
});

app.get('/api/payment-numbers', ensureDb, async (_req, res) => {
  try {
    const snap = await db.collection('paymentNumbers').get();
    const items = snap.docs
      .map(serializeDoc)
      .filter((item) => item.active !== false)
      .sort((a, b) => String(a.provider || '').localeCompare(String(b.provider || '')));
    res.json({ ok: true, paymentNumbers: items });
  } catch (err) {
    console.error('payment-numbers error:', err);
    res.status(500).json({ ok: false, message: 'পেমেন্ট নাম্বার লোড করা যায়নি।' });
  }
});

app.get('/api/categories', ensureDb, async (_req, res) => {
  try {
    const snap = await db.collection('categories').get();
    const items = snap.docs
      .map(serializeDoc)
      .sort((a, b) => String(a.createdAt || '').localeCompare(String(b.createdAt || '')));
    res.json({ ok: true, categories: items });
  } catch (err) {
    console.error('categories error:', err);
    res.status(500).json({ ok: false, message: 'ক্যাটাগরি লোড করা যায়নি।' });
  }
});

app.get('/api/packages', ensureDb, async (req, res) => {
  try {
    const categoryId = typeof req.query.categoryId === 'string' ? req.query.categoryId.trim() : '';
    let query = db.collection('packages');
    if (categoryId) {
      query = query.where('categoryId', '==', categoryId);
    }
    const snap = await query.get();
    const items = snap.docs
      .map(serializeDoc)
      .sort((a, b) => Number(a.price || 0) - Number(b.price || 0));
    res.json({ ok: true, packages: items });
  } catch (err) {
    console.error('packages error:', err);
    res.status(500).json({ ok: false, message: 'প্যাকেজ লোড করা যায়নি।' });
  }
});

app.get('/api/users/:userId/wallet', ensureDb, async (req, res) => {
  try {
    const userId = sanitizeDocId(req.params.userId, '');
    if (!userId || userId.length < 2) {
      return res.status(400).json({ ok: false, message: 'সঠিক ইউজার আইডি দিন।' });
    }
    const userRef = db.collection('users').doc(userId);
    const snap = await userRef.get();
    if (!snap.exists) {
      return res.json({
        ok: true,
        wallet: {
          userId,
          balance: 0,
          spent: 0,
          orders: 0,
        },
      });
    }
    const data = snap.data() || {};
    return res.json({
      ok: true,
      wallet: {
        userId,
        balance: roundMoney(data.balance || 0) || 0,
        spent: roundMoney(data.spent || 0) || 0,
        orders: Number(data.orders || 0) || 0,
        name: data.name || '',
        email: data.email || '',
        updatedAt: data.updatedAt || null,
      },
    });
  } catch (err) {
    console.error('wallet get error:', err);
    return res.status(500).json({ ok: false, message: 'ওয়ালেট ব্যালেন্স লোড করা যায়নি।' });
  }
});

app.get('/api/users/:userId/orders', ensureDb, async (req, res) => {
  try {
    const userId = sanitizeDocId(req.params.userId, '');
    if (!userId || userId.length < 2) {
      return res.status(400).json({ ok: false, message: 'সঠিক ইউজার আইডি দিন।' });
    }
    const snap = await db.collection('orders').where('userId', '==', userId).get();
    const items = snap.docs
      .map(serializeDoc)
      .sort((a, b) => String(b.createdAt || '').localeCompare(String(a.createdAt || '')));
    return res.json({ ok: true, orders: items });
  } catch (err) {
    console.error('user orders error:', err);
    return res.status(500).json({ ok: false, message: 'অর্ডার হিস্ট্রি লোড করা যায়নি।' });
  }
});

/* ----------------------- Verify Txn ID (Atomic) -------------------------- */

app.post('/api/wallet/verify-txn', ensureDb, async (req, res) => {
  try {
    const userId = sanitizeDocId(req.body?.userId, '');
    const txnId = sanitizeTxnId(req.body?.txnId || req.body?.trxId);
    const providerHint = req.body?.provider ? normalizeProvider(req.body.provider) : '';
    const senderInput = req.body?.sender ? extractBdPhone(req.body.sender) : '';
    const expectedAmount =
      req.body?.amount !== undefined && req.body?.amount !== null && req.body?.amount !== ''
        ? roundMoney(req.body.amount)
        : null;
    const userName = String(req.body?.userName || '').trim().slice(0, 80);
    const userEmail = String(req.body?.userEmail || '').trim().slice(0, 120);

    if (!userId || userId.length < 2) {
      return res.status(400).json({ ok: false, message: 'প্রথমে লগইন করুন। ইউজার আইডি পাওয়া যায়নি।' });
    }
    if (!txnId || txnId.length < 6) {
      return res.status(400).json({ ok: false, message: 'সঠিক Txn ID / TrxID লিখুন (কমপক্ষে ৬ অক্ষর)।' });
    }
    if (expectedAmount !== null && (!Number.isFinite(expectedAmount) || expectedAmount <= 0)) {
      return res.status(400).json({ ok: false, message: 'সঠিক টাকার পরিমাণ লিখুন।' });
    }

    const txnRef = db.collection('transactions').doc(txnId);
    const userRef = db.collection('users').doc(userId);
    const logRef = db.collection('walletLogs').doc();

    const result = await db.runTransaction(async (t) => {
      const txnSnap = await t.get(txnRef);
      if (!txnSnap.exists) {
        return {
          status: 404,
          payload: {
            ok: false,
            message: 'এই Txn ID এখনো পাওয়া যায়নি। কিছুক্ষণ পর আবার চেষ্টা করুন অথবা সঠিক Txn ID দিন।',
          },
        };
      }

      const txn = txnSnap.data() || {};
      if (txn.used === true) {
        return {
          status: 409,
          payload: {
            ok: false,
            message: 'এই Txn ID আগেই ব্যবহার করা হয়েছে। একটি Txn ID শুধুমাত্র একবার ব্যবহার করা যাবে।',
          },
        };
      }

      if (
        providerHint &&
        providerHint !== 'unknown' &&
        txn.provider &&
        txn.provider !== 'unknown' &&
        txn.provider !== providerHint
      ) {
        return {
          status: 400,
          payload: {
            ok: false,
            message: `এই Txn ID টি ${providerLabelBn(txn.provider)}-এর, ${providerLabelBn(providerHint)}-এর নয়।`,
          },
        };
      }

      const creditAmount = roundMoney(txn.amount);
      if (!Number.isFinite(creditAmount) || creditAmount <= 0) {
        return {
          status: 400,
          payload: {
            ok: false,
            message: 'এই Txn ID-এর টাকার পরিমাণ সঠিক নয়। এডমিনের সাথে যোগাযোগ করুন।',
          },
        };
      }

      if (expectedAmount !== null && Math.abs(creditAmount - expectedAmount) > 0.01) {
        return {
          status: 400,
          payload: {
            ok: false,
            message: `টাকার পরিমাণ মিলেনি। এই Txn ID-তে ৳${creditAmount} পাওয়া গেছে, কিন্তু আপনি ৳${expectedAmount} লিখেছেন।`,
          },
        };
      }

      const userSnap = await t.get(userRef);
      const userData = userSnap.exists ? userSnap.data() || {} : {};
      const previousBalance = roundMoney(userData.balance || 0) || 0;
      const newBalance = roundMoney(previousBalance + creditAmount);
      const ts = nowIso();

      t.update(txnRef, {
        used: true,
        usedBy: userId,
        usedByName: userName || userData.name || '',
        usedAt: ts,
        verifiedSender: senderInput || txn.sender || '',
      });

      const userUpdate = {
        id: userId,
        balance: newBalance,
        spent: roundMoney(userData.spent || 0) || 0,
        orders: Number(userData.orders || 0) || 0,
        updatedAt: ts,
      };
      if (userName) userUpdate.name = userName;
      if (userEmail) userUpdate.email = userEmail;
      t.set(userRef, userUpdate, { merge: true });

      t.set(logRef, {
        id: logRef.id,
        userId,
        type: 'deposit',
        amount: creditAmount,
        previousBalance,
        newBalance,
        provider: txn.provider || 'unknown',
        txnId,
        reason: `${providerLabelBn(txn.provider)} Auto Txn ID (${txnId})`,
        by: 'auto-verify',
        createdAt: ts,
      });

      return {
        status: 200,
        payload: {
          ok: true,
          message: `সফল হয়েছে! ৳${creditAmount} আপনার ওয়ালেটে যোগ হয়েছে।`,
          amount: creditAmount,
          txnId,
          provider: txn.provider || 'unknown',
          balance: newBalance,
        },
      };
    });

    if (result.status === 200 && result.payload.ok) {
      sendTelegramAlert(
        `✅ নতুন পেমেন্ট ভেরিফাই হয়েছে!\n` +
        `প্রোভাইডার: ${providerLabelBn(result.payload.provider)}\n` +
        `টাকা: ৳${result.payload.amount}\n` +
        `Txn ID: ${result.payload.txnId}\n` +
        `ইউজার: ${userName || userId}\n` +
        `নতুন ব্যালেন্স: ৳${result.payload.balance}`
      );
    }

    return res.status(result.status).json(result.payload);
  } catch (err) {
    console.error('verify-txn error:', err);
    return res.status(500).json({ ok: false, message: 'Txn ID যাচাই করতে সমস্যা হয়েছে। আবার চেষ্টা করুন।' });
  }
});

/* ------------------------ Create Order (Atomic) -------------------------- */

app.post('/api/orders', ensureDb, async (req, res) => {
  try {
    const userId = sanitizeDocId(req.body?.userId, '');
    const uid = String(req.body?.uid || '').trim().slice(0, 40);
    const playerName = String(req.body?.playerName || '').trim().slice(0, 80);
    const packageId = req.body?.packageId ? sanitizeDocId(req.body.packageId, '') : '';
    const userName = String(req.body?.userName || '').trim().slice(0, 80);
    const userEmail = String(req.body?.userEmail || '').trim().slice(0, 120);

    if (!userId || userId.length < 2) {
      return res.status(400).json({ ok: false, message: 'প্রথমে লগইন করুন। ইউজার আইডি পাওয়া যায়নি।' });
    }
    if (!uid || uid.length < 3) {
      return res.status(400).json({ ok: false, message: 'সঠিক Free Fire UID / তথ্য লিখুন।' });
    }

    const userRef = db.collection('users').doc(userId);
    const orderRef = db.collection('orders').doc();
    const logRef = db.collection('walletLogs').doc();
    const pkgRef = packageId ? db.collection('packages').doc(packageId) : null;

    const result = await db.runTransaction(async (t) => {
      let packageName = String(req.body?.packageName || '').trim().slice(0, 100);
      let categoryId = String(req.body?.categoryId || '').trim().slice(0, 80);
      let categoryName = String(req.body?.categoryName || '').trim().slice(0, 100);
      let price = roundMoney(req.body?.price);

      if (pkgRef) {
        const pkgSnap = await t.get(pkgRef);
        if (!pkgSnap.exists) {
          return {
            status: 404,
            payload: { ok: false, message: 'নির্বাচিত প্যাকেজটি পাওয়া যায়নি।' },
          };
        }
        const pkg = pkgSnap.data() || {};
        if (pkg.stock === false || pkg.active === false) {
          return {
            status: 400,
            payload: { ok: false, message: 'এই প্যাকেজটি বর্তমানে স্টকে নেই।' },
          };
        }
        // Always trust authoritative server price when package exists
        price = roundMoney(pkg.price);
        packageName = String(pkg.name || packageName).slice(0, 100);
        categoryId = String(pkg.categoryId || categoryId).slice(0, 80);
        categoryName = String(pkg.categoryName || categoryName).slice(0, 100);
      } else {
        return {
          status: 400,
          payload: { ok: false, message: 'সঠিক প্যাকেজ নির্বাচন করুন।' },
        };
      }

      if (!Number.isFinite(price) || price <= 0) {
        return {
          status: 400,
          payload: { ok: false, message: 'প্যাকেজের মূল্য সঠিক নয়।' },
        };
      }

      const userSnap = await t.get(userRef);
      const userData = userSnap.exists ? userSnap.data() || {} : {};
      const previousBalance = roundMoney(userData.balance || 0) || 0;

      if (previousBalance < price) {
        return {
          status: 400,
          payload: {
            ok: false,
            message: `পর্যাপ্ত ব্যালেন্স নেই। আপনার ব্যালেন্স ৳${previousBalance}, প্রয়োজন ৳${price}।`,
          },
        };
      }

      const newBalance = roundMoney(previousBalance - price);
      const newSpent = roundMoney((Number(userData.spent) || 0) + price);
      const newOrdersCount = (Number(userData.orders) || 0) + 1;
      const ts = nowIso();

      const orderDoc = {
        id: orderRef.id,
        userId,
        userName: userName || userData.name || '',
        userEmail: userEmail || userData.email || '',
        uid,
        playerName,
        packageId,
        packageName,
        categoryId,
        categoryName,
        price,
        status: 'pending',
        refunded: false,
        createdAt: ts,
        updatedAt: ts,
      };

      t.set(orderRef, orderDoc);

      const userUpdate = {
        id: userId,
        balance: newBalance,
        spent: newSpent,
        orders: newOrdersCount,
        updatedAt: ts,
      };
      if (userName) userUpdate.name = userName;
      if (userEmail) userUpdate.email = userEmail;
      t.set(userRef, userUpdate, { merge: true });

      t.set(logRef, {
        id: logRef.id,
        userId,
        type: 'order',
        amount: -price,
        previousBalance,
        newBalance,
        orderId: orderRef.id,
        reason: `অর্ডার: ${packageName} (UID: ${uid})`,
        by: 'order',
        createdAt: ts,
      });

      return {
        status: 201,
        payload: {
          ok: true,
          message: 'আপনার অর্ডারটি সফলভাবে জমা হয়েছে!',
          order: orderDoc,
          balance: newBalance,
        },
      };
    });

    if (result.status === 201 && result.payload.ok && result.payload.order) {
      const o = result.payload.order;
      sendTelegramAlert(
        `🛒 নতুন অর্ডার এসেছে!\n` +
        `Order ID: ${o.id}\n` +
        `প্যাকেজ: ${o.packageName}\n` +
        `মূল্য: ৳${o.price}\n` +
        `UID: ${o.uid}${o.playerName ? ` (${o.playerName})` : ''}\n` +
        `ইউজার: ${o.userName || o.userId}`
      );
    }

    return res.status(result.status).json(result.payload);
  } catch (err) {
    console.error('order create error:', err);
    return res.status(500).json({ ok: false, message: 'অর্ডার জমা দিতে সমস্যা হয়েছে। আবার চেষ্টা করুন।' });
  }
});

/* ------------------------- Webhook: Payment SMS -------------------------- */

app.post('/api/webhooks/payment-sms', requireWebhookSecret, ensureDb, async (req, res) => {
  try {
    let parsed = null;

    if (typeof req.body === 'string') {
      parsed = parsePaymentSms(req.body);
    } else if (req.body && typeof req.body === 'object') {
      const rawSms = req.body.sms || req.body.text || req.body.message || req.body.body || '';
      const structuredTxn = sanitizeTxnId(req.body.txnId || req.body.trxId || req.body.txnid || '');
      const structuredAmount =
        req.body.amount !== undefined && req.body.amount !== null && req.body.amount !== ''
          ? roundMoney(req.body.amount)
          : NaN;

      if (structuredTxn && Number.isFinite(structuredAmount) && structuredAmount > 0) {
        parsed = {
          ok: true,
          provider: normalizeProvider(req.body.provider || req.body.from, rawSms),
          txnId: structuredTxn,
          amount: structuredAmount,
          sender: extractBdPhone(req.body.sender || req.body.phone || req.body.from || rawSms),
          rawSms: String(rawSms || '').slice(0, 1000),
        };
      } else if (rawSms) {
        parsed = parsePaymentSms(rawSms, req.body.provider || req.body.from || '');
      } else {
        return res.status(400).json({
          ok: false,
          message: 'সঠিক SMS বা পেমেন্ট তথ্য পাঠানো হয়নি।',
        });
      }
    } else {
      return res.status(400).json({
        ok: false,
        message: 'অবৈধ Webhook ডেটা।',
      });
    }

    if (!parsed || !parsed.ok) {
      return res.status(400).json({
        ok: false,
        message: (parsed && parsed.message) || 'SMS পার্স করা যায়নি।',
      });
    }

    const txnRef = db.collection('transactions').doc(parsed.txnId);
    const result = await db.runTransaction(async (t) => {
      const existing = await t.get(txnRef);
      if (existing.exists) {
        return {
          duplicate: true,
          transaction: { id: existing.id, ...existing.data() },
        };
      }

      const doc = {
        id: parsed.txnId,
        txnId: parsed.txnId,
        provider: parsed.provider === 'unknown' ? 'bkash' : parsed.provider,
        amount: parsed.amount,
        sender: parsed.sender || '',
        rawSms: parsed.rawSms || '',
        source: 'webhook',
        used: false,
        usedBy: null,
        usedAt: null,
        createdAt: nowIso(),
      };
      t.set(txnRef, doc);
      return { duplicate: false, transaction: doc };
    });

    if (result.duplicate) {
      return res.status(200).json({
        ok: true,
        duplicate: true,
        message: 'এই Txn ID আগেই সংরক্ষিত আছে। ডুপ্লিকেট উপেক্ষা করা হয়েছে।',
        transaction: result.transaction,
      });
    }

    return res.status(201).json({
      ok: true,
      duplicate: false,
      message: `${providerLabelBn(result.transaction.provider)} পেমেন্ট Txn ID সংরক্ষিত হয়েছে।`,
      transaction: result.transaction,
    });
  } catch (err) {
    console.error('webhook payment-sms error:', err);
    return res.status(500).json({ ok: false, message: 'SMS সংরক্ষণ করতে সমস্যা হয়েছে।' });
  }
});

/* ----------------------------- Admin Routes ------------------------------ */

app.get('/api/admin/transactions', requireAdminKey, ensureDb, async (req, res) => {
  try {
    const limitNum = Math.min(Math.max(Number(req.query.limit) || 200, 1), 500);
    const snap = await db.collection('transactions').get();
    const items = snap.docs
      .map(serializeDoc)
      .sort((a, b) => String(b.createdAt || '').localeCompare(String(a.createdAt || '')))
      .slice(0, limitNum);
    return res.json({ ok: true, transactions: items });
  } catch (err) {
    console.error('admin transactions get error:', err);
    return res.status(500).json({ ok: false, message: 'Txn ID তালিকা লোড করা যায়নি।' });
  }
});

app.post('/api/admin/transactions', requireAdminKey, ensureDb, async (req, res) => {
  try {
    const txnId = sanitizeTxnId(req.body?.txnId || req.body?.trxId);
    const amount = roundMoney(req.body?.amount);
    const provider = normalizeProvider(req.body?.provider || 'bkash');
    const sender = req.body?.sender ? extractBdPhone(req.body.sender) : '';
    const note = String(req.body?.note || '').trim().slice(0, 200);

    if (!txnId || txnId.length < 4) {
      return res.status(400).json({ ok: false, message: 'সঠিক Txn ID দিন।' });
    }
    if (!Number.isFinite(amount) || amount <= 0) {
      return res.status(400).json({ ok: false, message: 'সঠিক টাকার পরিমাণ দিন।' });
    }

    const txnRef = db.collection('transactions').doc(txnId);
    const existing = await txnRef.get();
    if (existing.exists) {
      return res.status(409).json({ ok: false, message: 'এই Txn ID আগেই ডাটাবেসে আছে।' });
    }

    const doc = {
      id: txnId,
      txnId,
      provider: provider === 'unknown' ? 'bkash' : provider,
      amount,
      sender,
      rawSms: note || `Admin added Txn ID (${amount} Tk)`,
      source: 'admin',
      used: false,
      usedBy: null,
      usedAt: null,
      createdAt: nowIso(),
    };
    await txnRef.set(doc);
    return res.status(201).json({
      ok: true,
      message: `Txn ID (${txnId}) সফলভাবে যোগ হয়েছে।`,
      transaction: doc,
    });
  } catch (err) {
    console.error('admin transactions post error:', err);
    return res.status(500).json({ ok: false, message: 'Txn ID যোগ করা যায়নি।' });
  }
});

app.post('/api/admin/payment-numbers', requireAdminKey, ensureDb, async (req, res) => {
  try {
    const provider = normalizeProvider(req.body?.provider);
    if (!['bkash', 'nagad', 'rocket'].includes(provider)) {
      return res.status(400).json({
        ok: false,
        message: 'সঠিক প্রোভাইডার দিন (bkash, nagad বা rocket)।',
      });
    }
    const rawNumber = String(req.body?.number || '').trim().replace(/[\s-]/g, '');
    const digitsOnly = rawNumber.replace(/\D/g, '');
    if (digitsOnly.length < 10 || digitsOnly.length > 14) {
      return res.status(400).json({ ok: false, message: 'সঠিক পেমেন্ট নাম্বার দিন।' });
    }

    const id = req.body?.id ? sanitizeDocId(req.body.id, provider) : provider;
    const type = String(req.body?.type || 'Personal').trim().slice(0, 40);
    const active = req.body?.active !== false;

    const doc = {
      id,
      provider,
      number: digitsOnly,
      type,
      active,
      updatedAt: nowIso(),
    };
    await db.collection('paymentNumbers').doc(id).set(doc, { merge: true });
    return res.status(200).json({
      ok: true,
      message: `${providerLabelBn(provider)} নাম্বার সংরক্ষিত হয়েছে।`,
      paymentNumber: doc,
    });
  } catch (err) {
    console.error('admin payment-numbers post error:', err);
    return res.status(500).json({ ok: false, message: 'পেমেন্ট নাম্বার সেভ করা যায়নি।' });
  }
});

app.delete('/api/admin/payment-numbers/:id', requireAdminKey, ensureDb, async (req, res) => {
  try {
    const id = sanitizeDocId(req.params.id, '');
    if (!id) {
      return res.status(400).json({ ok: false, message: 'সঠিক আইডি দিন।' });
    }
    await db.collection('paymentNumbers').doc(id).delete();
    return res.json({ ok: true, message: 'পেমেন্ট নাম্বার মুছে ফেলা হয়েছে।' });
  } catch (err) {
    console.error('admin payment-numbers delete error:', err);
    return res.status(500).json({ ok: false, message: 'পেমেন্ট নাম্বার মুছা যায়নি।' });
  }
});

app.get('/api/admin/users', requireAdminKey, ensureDb, async (_req, res) => {
  try {
    const snap = await db.collection('users').get();
    const items = snap.docs
      .map(serializeDoc)
      .sort((a, b) => Number(b.balance || 0) - Number(a.balance || 0));
    return res.json({ ok: true, users: items });
  } catch (err) {
    console.error('admin users get error:', err);
    return res.status(500).json({ ok: false, message: 'ইউজার তালিকা লোড করা যায়নি।' });
  }
});

app.post('/api/admin/users/:userId/wallet', requireAdminKey, ensureDb, async (req, res) => {
  try {
    const userId = sanitizeDocId(req.params.userId, '');
    const amount = roundMoney(req.body?.amount);
    const mode = String(req.body?.mode || 'adjust').toLowerCase(); // 'add', 'deduct', 'set', 'adjust'
    const reason = String(req.body?.reason || 'Admin wallet adjustment').trim().slice(0, 200);

    if (!userId || userId.length < 2) {
      return res.status(400).json({ ok: false, message: 'সঠিক ইউজার আইডি দিন।' });
    }
    if (!Number.isFinite(amount)) {
      return res.status(400).json({ ok: false, message: 'সঠিক টাকার পরিমাণ দিন।' });
    }

    const userRef = db.collection('users').doc(userId);
    const logRef = db.collection('walletLogs').doc();

    const result = await db.runTransaction(async (t) => {
      const snap = await t.get(userRef);
      const data = snap.exists ? snap.data() || {} : {};
      const previousBalance = roundMoney(data.balance || 0) || 0;
      let delta = amount;

      if (mode === 'add') delta = Math.abs(amount);
      else if (mode === 'deduct') delta = -Math.abs(amount);
      else if (mode === 'set') delta = roundMoney(amount - previousBalance);

      const newBalance = roundMoney(previousBalance + delta);
      if (newBalance < 0) {
        return {
          status: 400,
          payload: { ok: false, message: 'ইউজারের ব্যালেন্স শূন্যের নিচে যেতে পারবে না।' },
        };
      }

      const ts = nowIso();
      t.set(
        userRef,
        {
          id: userId,
          balance: newBalance,
          spent: roundMoney(data.spent || 0) || 0,
          orders: Number(data.orders || 0) || 0,
          updatedAt: ts,
        },
        { merge: true }
      );

      const logDoc = {
        id: logRef.id,
        userId,
        type: delta >= 0 ? 'admin-credit' : 'admin-debit',
        amount: delta,
        previousBalance,
        newBalance,
        reason,
        by: 'admin',
        createdAt: ts,
      };
      t.set(logRef, logDoc);

      return {
        status: 200,
        payload: {
          ok: true,
          message: `ওয়ালেট আপডেট হয়েছে। নতুন ব্যালেন্স: ৳${newBalance}`,
          balance: newBalance,
          previousBalance,
          delta,
          log: logDoc,
        },
      };
    });

    return res.status(result.status).json(result.payload);
  } catch (err) {
    console.error('admin wallet adjust error:', err);
    return res.status(500).json({ ok: false, message: 'ওয়ালেট আপডেট করা যায়নি।' });
  }
});

app.post('/api/admin/categories', requireAdminKey, ensureDb, async (req, res) => {
  try {
    const name = String(req.body?.name || '').trim().slice(0, 100);
    if (!name) {
      return res.status(400).json({ ok: false, message: 'ক্যাটাগরির নাম লিখুন।' });
    }
    const id = req.body?.id ? sanitizeDocId(req.body.id, 'cat') : sanitizeDocId(name, 'cat');
    const image = normalizeSafeUrl(req.body?.image || '');
    const theme = String(req.body?.theme || 'uid').trim().slice(0, 30);
    const rules = String(req.body?.rules || '').trim().slice(0, 1000);
    const ts = nowIso();

    const ref = db.collection('categories').doc(id);
    const existing = await ref.get();
    const doc = {
      id,
      name,
      image,
      theme,
      rules,
      createdAt: existing.exists ? existing.data().createdAt || ts : ts,
      updatedAt: ts,
    };
    await ref.set(doc, { merge: true });
    return res.status(existing.exists ? 200 : 201).json({
      ok: true,
      message: 'ক্যাটাগরি সংরক্ষিত হয়েছে।',
      category: doc,
    });
  } catch (err) {
    console.error('admin categories post error:', err);
    return res.status(500).json({ ok: false, message: 'ক্যাটাগরি সেভ করা যায়নি।' });
  }
});

app.delete('/api/admin/categories/:id', requireAdminKey, ensureDb, async (req, res) => {
  try {
    const id = sanitizeDocId(req.params.id, '');
    if (!id) {
      return res.status(400).json({ ok: false, message: 'সঠিক ক্যাটাগরি আইডি দিন।' });
    }
    await db.collection('categories').doc(id).delete();
    return res.json({ ok: true, message: 'ক্যাটাগরি মুছে ফেলা হয়েছে।' });
  } catch (err) {
    console.error('admin categories delete error:', err);
    return res.status(500).json({ ok: false, message: 'ক্যাটাগরি মুছা যায়নি।' });
  }
});

app.post('/api/admin/packages', requireAdminKey, ensureDb, async (req, res) => {
  try {
    const name = String(req.body?.name || '').trim().slice(0, 100);
    const categoryId = sanitizeDocId(req.body?.categoryId, '');
    const price = roundMoney(req.body?.price);
    const oldPriceRaw =
      req.body?.oldPrice !== undefined && req.body?.oldPrice !== null && req.body?.oldPrice !== ''
        ? roundMoney(req.body.oldPrice)
        : 0;
    const coinPriceRaw =
      req.body?.coinPrice !== undefined && req.body?.coinPrice !== null && req.body?.coinPrice !== ''
        ? roundMoney(req.body.coinPrice)
        : 0;

    if (!name) {
      return res.status(400).json({ ok: false, message: 'প্যাকেজের নাম লিখুন।' });
    }
    if (!categoryId) {
      return res.status(400).json({ ok: false, message: 'ক্যাটাগরি নির্বাচন করুন।' });
    }
    if (!Number.isFinite(price) || price <= 0) {
      return res.status(400).json({ ok: false, message: 'প্যাকেজের সঠিক মূল্য দিন।' });
    }

    const id = req.body?.id
      ? sanitizeDocId(req.body.id, 'pkg')
      : sanitizeDocId(`${categoryId}_${name}`, 'pkg');
    const ts = nowIso();
    const ref = db.collection('packages').doc(id);
    const existing = await ref.get();

    const doc = {
      id,
      categoryId,
      categoryName: String(req.body?.categoryName || '').trim().slice(0, 100),
      name,
      price,
      oldPrice: Number.isFinite(oldPriceRaw) && oldPriceRaw > 0 ? oldPriceRaw : 0,
      coinPrice: Number.isFinite(coinPriceRaw) && coinPriceRaw > 0 ? coinPriceRaw : 0,
      stock: req.body?.stock !== false,
      active: req.body?.active !== false,
      createdAt: existing.exists ? existing.data().createdAt || ts : ts,
      updatedAt: ts,
    };

    await ref.set(doc, { merge: true });
    return res.status(existing.exists ? 200 : 201).json({
      ok: true,
      message: 'প্যাকেজ সংরক্ষিত হয়েছে।',
      package: doc,
    });
  } catch (err) {
    console.error('admin packages post error:', err);
    return res.status(500).json({ ok: false, message: 'প্যাকেজ সেভ করা যায়নি।' });
  }
});

app.delete('/api/admin/packages/:id', requireAdminKey, ensureDb, async (req, res) => {
  try {
    const id = sanitizeDocId(req.params.id, '');
    if (!id) {
      return res.status(400).json({ ok: false, message: 'সঠিক প্যাকেজ আইডি দিন।' });
    }
    await db.collection('packages').doc(id).delete();
    return res.json({ ok: true, message: 'প্যাকেজ মুছে ফেলা হয়েছে।' });
  } catch (err) {
    console.error('admin packages delete error:', err);
    return res.status(500).json({ ok: false, message: 'প্যাকেজ মুছা যায়নি।' });
  }
});

app.get('/api/admin/orders', requireAdminKey, ensureDb, async (_req, res) => {
  try {
    const snap = await db.collection('orders').get();
    const items = snap.docs
      .map(serializeDoc)
      .sort((a, b) => String(b.createdAt || '').localeCompare(String(a.createdAt || '')));
    return res.json({ ok: true, orders: items });
  } catch (err) {
    console.error('admin orders get error:', err);
    return res.status(500).json({ ok: false, message: 'অর্ডার তালিকা লোড করা যায়নি।' });
  }
});

app.patch('/api/admin/orders/:orderId', requireAdminKey, ensureDb, async (req, res) => {
  try {
    const orderId = sanitizeDocId(req.params.orderId, '');
    const nextStatus = String(req.body?.status || '').trim().toLowerCase();
    const note = String(req.body?.note || '').trim().slice(0, 200);
    const allowedStatuses = ['pending', 'processing', 'completed', 'cancelled', 'rejected'];

    if (!orderId) {
      return res.status(400).json({ ok: false, message: 'সঠিক অর্ডার আইডি দিন।' });
    }
    if (!allowedStatuses.includes(nextStatus)) {
      return res.status(400).json({
        ok: false,
        message: 'অবৈধ অর্ডার স্ট্যাটাস। (pending, processing, completed, cancelled, rejected)',
      });
    }

    const orderRef = db.collection('orders').doc(orderId);
    const result = await db.runTransaction(async (t) => {
      const orderSnap = await t.get(orderRef);
      if (!orderSnap.exists) {
        return {
          status: 404,
          payload: { ok: false, message: 'অর্ডারটি পাওয়া যায়নি।' },
        };
      }

      const order = orderSnap.data() || {};
      const shouldRefund =
        (nextStatus === 'cancelled' || nextStatus === 'rejected') && order.refunded !== true;
      const refundAmount = roundMoney(order.price || 0);
      const ts = nowIso();
      let refunded = order.refunded === true;

      if (shouldRefund && order.userId && Number.isFinite(refundAmount) && refundAmount > 0) {
        const userRef = db.collection('users').doc(String(order.userId));
        const userSnap = await t.get(userRef);
        const userData = userSnap.exists ? userSnap.data() || {} : {};
        const previousBalance = roundMoney(userData.balance || 0) || 0;
        const newBalance = roundMoney(previousBalance + refundAmount);
        const newSpent = Math.max(0, roundMoney((Number(userData.spent) || 0) - refundAmount));

        t.set(
          userRef,
          {
            id: String(order.userId),
            balance: newBalance,
            spent: newSpent,
            orders: Number(userData.orders || 0) || 0,
            updatedAt: ts,
          },
          { merge: true }
        );

        const logRef = db.collection('walletLogs').doc();
        t.set(logRef, {
          id: logRef.id,
          userId: String(order.userId),
          type: 'refund',
          amount: refundAmount,
          previousBalance,
          newBalance,
          orderId,
          reason: `অর্ডার বাতিল/রিফান্ড: ${order.packageName || orderId}`,
          by: 'admin',
          createdAt: ts,
        });

        refunded = true;
      }

      const updatedOrder = {
        ...order,
        id: orderId,
        status: nextStatus,
        refunded,
        adminNote: note || order.adminNote || '',
        updatedAt: ts,
      };
      t.set(orderRef, updatedOrder, { merge: true });

      return {
        status: 200,
        payload: {
          ok: true,
          message: shouldRefund
            ? `অর্ডার বাতিল হয়েছে এবং ৳${refundAmount} রিফান্ড করা হয়েছে।`
            : 'অর্ডার স্ট্যাটাস আপডেট হয়েছে।',
          order: updatedOrder,
          refundedNow: shouldRefund,
        },
      };
    });

    return res.status(result.status).json(result.payload);
  } catch (err) {
    console.error('admin order patch error:', err);
    return res.status(500).json({ ok: false, message: 'অর্ডার স্ট্যাটাস আপডেট করা যায়নি।' });
  }
});

app.post('/api/admin/settings', requireAdminKey, ensureDb, async (req, res) => {
  try {
    const body = req.body && typeof req.body === 'object' ? req.body : {};
    const minAddRaw = Number(body.minAddMoney);
    const otherSites = Array.isArray(body.otherSites)
      ? body.otherSites
          .slice(0, 20)
          .map((s) => ({
            name: String(s?.name || '').trim().slice(0, 60),
            url: normalizeSafeUrl(s?.url || ''),
          }))
          .filter((s) => s.name && s.url)
      : [];
    const sliders = Array.isArray(body.sliders)
      ? body.sliders
          .slice(0, 10)
          .map((s) => ({
            image: normalizeSafeUrl(s?.image || ''),
            link: normalizeSafeUrl(s?.link || '') || '#',
          }))
          .filter((s) => s.image)
      : undefined;

    const doc = {
      logo1: normalizeSafeUrl(body.logo1 || ''),
      logo2: normalizeSafeUrl(body.logo2 || ''),
      notice: {
        text: String(body.notice?.text || '').trim().slice(0, 500),
        color: /^#[0-9a-fA-F]{3,8}$/.test(String(body.notice?.color || ''))
          ? String(body.notice.color)
          : '#E11D48',
      },
      popup: {
        enabled: body.popup?.enabled !== false,
        image: normalizeSafeUrl(body.popup?.image || ''),
        text: String(body.popup?.text || '').trim().slice(0, 500),
      },
      support: {
        whatsapp: normalizeSafeUrl(body.support?.whatsapp || ''),
        telegram: normalizeSafeUrl(body.support?.telegram || ''),
      },
      telegramChannel: normalizeSafeUrl(body.telegramChannel || ''),
      minAddMoney: Number.isFinite(minAddRaw) && minAddRaw >= 1 ? Math.round(minAddRaw) : 10,
      tutorial: normalizeSafeUrl(body.tutorial || ''),
      nameCheckApi: normalizeSafeUrl(body.nameCheckApi || ''),
      appLink: normalizeSafeUrl(body.appLink || ''),
      otherSites,
      updatedAt: nowIso(),
    };
    if (sliders) doc.sliders = sliders;

    await db.collection('settings').doc('site').set(doc, { merge: true });
    return res.json({
      ok: true,
      message: 'সব সেটিংস লাইভ সার্ভারে সেভ হয়েছে।',
      settings: doc,
    });
  } catch (err) {
    console.error('admin settings post error:', err);
    return res.status(500).json({ ok: false, message: 'সেটিংস সেভ করা যায়নি।' });
  }
});

/* ------------------------------ 404 & Start ------------------------------ */

app.use((_req, res) => {
  res.status(404).json({ ok: false, message: 'অনুরোধকৃত API পাওয়া যায়নি।' });
});

app.use((err, _req, res, _next) => {
  console.error('Unhandled error:', err);
  res.status(500).json({ ok: false, message: 'সার্ভারে অপ্রত্যাশিত সমস্যা হয়েছে।' });
});

app.listen(PORT, () => {
  console.log(`[TG Shop Bd] Backend server listening on port ${PORT}`);
});
