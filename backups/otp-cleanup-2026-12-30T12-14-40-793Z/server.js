require('dotenv').config();

const express = require('express');
const cors = require('cors');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const webpush = require('web-push');
const nodemailer = require('nodemailer');

const app = express();
const PORT = Number(process.env.PORT) || 3000;
const COORDINATOR_PIN = String(process.env.ADMIN_PIN || '25170').trim();
const VAPID_PUBLIC_KEY = String(process.env.VAPID_PUBLIC_KEY || '').trim();
const VAPID_PRIVATE_KEY = String(process.env.VAPID_PRIVATE_KEY || '').trim();
const VAPID_SUBJECT = String(process.env.VAPID_SUBJECT || 'mailto:admin@localhost').trim();
const PUSH_ENABLED = Boolean(VAPID_PUBLIC_KEY && VAPID_PRIVATE_KEY);
const SMTP_HOST = String(process.env.SMTP_HOST || '').trim();
const SMTP_PORT = Number(process.env.SMTP_PORT) || 587;
const SMTP_USER = String(process.env.SMTP_USER || '').trim();
const SMTP_PASS = String(process.env.SMTP_PASS || '');
const SMTP_FROM = String(process.env.SMTP_FROM || SMTP_USER).trim();
const SMTP_SECURE = String(process.env.SMTP_SECURE || '').toLowerCase() === 'true' || SMTP_PORT === 465;
const SMTP_CONFIGURED = Boolean(SMTP_HOST && SMTP_USER && SMTP_PASS && SMTP_FROM);
const HAS_PARTIAL_SMTP_CONFIG = Boolean(SMTP_HOST || SMTP_USER || SMTP_PASS || process.env.SMTP_FROM);
const emailTransporter = SMTP_CONFIGURED
  ? nodemailer.createTransport({
      host: SMTP_HOST,
      port: SMTP_PORT,
      secure: SMTP_SECURE,
      auth: { user: SMTP_USER, pass: SMTP_PASS }
    })
  : null;
const DB_FILE = path.join(__dirname, 'database.json');
const BACKUP_DIR = path.join(__dirname, 'backups');
const OTP_LIFETIME_MS = 10 * 60 * 1000;
const OTP_RESEND_DELAY_MS = 60 * 1000;
const OTP_IP_WINDOW_MS = 15 * 60 * 1000;
const DAY_MS = 24 * 60 * 60 * 1000;
const MIN_DONATION_INTERVAL_DAYS = 112;
const READINESS_REMINDER_SWEEP_MS = DAY_MS;
const REQUEST_EXPIRY_SWEEP_MS = 15 * 60 * 1000;
const ACTIVE_REQUEST_STATUSES = new Set(['PendingApproval', 'Pending', 'DonorResponded']);
const BLOOD_GROUPS = new Set(['A+', 'A-', 'B+', 'B-', 'O+', 'O-', 'AB+', 'AB-']);
const otpChallenges = new Map();
const registrationEmailTokens = new Map();
const otpRequestTimes = new Map();
const otpIpRequestTimes = new Map();
const OTP_HMAC_KEY = process.env.OTP_SECRET
  ? Buffer.from(String(process.env.OTP_SECRET))
  : crypto.randomBytes(32);

if (Boolean(VAPID_PUBLIC_KEY) !== Boolean(VAPID_PRIVATE_KEY)) {
  throw new Error('Both VAPID_PUBLIC_KEY and VAPID_PRIVATE_KEY must be configured');
}
if (HAS_PARTIAL_SMTP_CONFIG && !SMTP_CONFIGURED) {
  throw new Error('SMTP_HOST, SMTP_USER, SMTP_PASS and SMTP_FROM must all be configured for email OTP');
}
if (PUSH_ENABLED) {
  webpush.setVapidDetails(VAPID_SUBJECT, VAPID_PUBLIC_KEY, VAPID_PRIVATE_KEY);
}

const sessions = new Map();

app.use(cors());
app.use(express.json({ limit: '1mb' }));
app.use((req, res, next) => {
  let pathname;
  try {
    pathname = decodeURIComponent(new URL(req.url, 'http://localhost').pathname).toLowerCase();
  } catch {
    return res.sendStatus(400);
  }
  if (pathname === '/database.json' || pathname === '/.env' || /^\/backups(?:\/|$)/.test(pathname)) {
    return res.sendStatus(404);
  }
  next();
});
app.use(express.static(__dirname));

function writeAtomic(targetPath, content) {
  const dir = path.dirname(targetPath);
  fs.mkdirSync(dir, { recursive: true });
  const tempPath = path.join(dir, `.tmp-${process.pid}-${Date.now()}-${path.basename(targetPath)}`);
  fs.writeFileSync(tempPath, content, 'utf8');
  fs.renameSync(tempPath, targetPath);
}

function normalizeDB(parsed) {
  if (!parsed || typeof parsed !== 'object') {
    return { donors: [], requests: [], auditLogs: [], pushSubscriptions: [], donationContributions: [] };
  }
  return {
    donors: Array.isArray(parsed.donors) ? parsed.donors : [],
    requests: Array.isArray(parsed.requests) ? parsed.requests : [],
    auditLogs: Array.isArray(parsed.auditLogs) ? parsed.auditLogs : [],
    pushSubscriptions: Array.isArray(parsed.pushSubscriptions) ? parsed.pushSubscriptions : [],
    donationContributions: Array.isArray(parsed.donationContributions) ? parsed.donationContributions : []
  };
}

function ensureStorage() {
  fs.mkdirSync(BACKUP_DIR, { recursive: true });
  if (!fs.existsSync(DB_FILE)) {
    const initial = { donors: [], requests: [], auditLogs: [], pushSubscriptions: [] };
    writeAtomic(DB_FILE, JSON.stringify(initial, null, 2));
    return initial;
  }
  try {
    const raw = fs.readFileSync(DB_FILE, 'utf8').replace(/^\uFEFF/, '').trim();
    if (!raw) {
      const initial = { donors: [], requests: [], auditLogs: [], pushSubscriptions: [] };
      writeAtomic(DB_FILE, JSON.stringify(initial, null, 2));
      return initial;
    }
    return normalizeDB(JSON.parse(raw));
  } catch {
    const corruptBackup = path.join(BACKUP_DIR, `corrupt-${Date.now()}.json`);
    try {
      fs.copyFileSync(DB_FILE, corruptBackup);
    } catch {}
    const initial = { donors: [], requests: [], auditLogs: [], pushSubscriptions: [] };
    writeAtomic(DB_FILE, JSON.stringify(initial, null, 2));
    return initial;
  }
}

function readDB() {
  return ensureStorage();
}

function saveDB(data) {
  const normalized = normalizeDB(data);
  const payload = JSON.stringify(normalized, null, 2);
  writeAtomic(DB_FILE, payload);
  try {
    const stamp = new Date().toISOString().slice(0, 10);
    const backupFile = path.join(BACKUP_DIR, `database-${stamp}.json`);
    if (!fs.existsSync(backupFile)) {
      writeAtomic(backupFile, payload);
    }
  } catch {}
}

function addAudit(db, actor, action, details) {
  db.auditLogs.unshift({
    id: 'LOG-' + Date.now().toString().slice(-6) + '-' + crypto.randomBytes(2).toString('hex'),
    actor: String(actor || 'System'),
    action: String(action || 'EVENT'),
    details: String(details || ''),
    at: new Date().toISOString()
  });
  db.auditLogs = db.auditLogs.slice(0, 200);
}

function isValidPhone(phone) {
  return /^01[3-9]\d{8}$/.test(String(phone || '').trim());
}

function isValidISODate(value) {
  const date = String(value || '');
  if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) return false;
  const parsed = Date.parse(`${date}T00:00:00Z`);
  return Number.isFinite(parsed) && new Date(parsed).toISOString().slice(0, 10) === date;
}

function requestDeadline(request) {
  const date = String(request.neededDate || '');
  if (!isValidISODate(date)) return null;
  return Date.parse(`${date}T23:59:59+06:00`);
}

function normalizeRequestValue(value) {
  return String(value == null ? '' : value).trim().replace(/\s+/g, ' ').toLowerCase();
}

function isDuplicateRequest(existing, submitted) {
  const fields = [
    'patientName', 'bloodGroup', 'district', 'area', 'hospital', 'contact', 'patientProblem',
    'referenceName', 'referencePhone', 'bags', 'urgency', 'neededDate', 'hemoglobin'
  ];
  return fields.every(field =>
    normalizeRequestValue(existing[field]) === normalizeRequestValue(submitted[field])
  );
}

function normalizeEmail(value) {
  return String(value || '').trim().toLowerCase();
}

function pruneOtpState(now) {
  for (const [key, challenge] of otpChallenges) {
    if (challenge.expiresAt <= now) otpChallenges.delete(key);
  }
  for (const [token, proof] of registrationEmailTokens) {
    if (proof.expiresAt <= now) registrationEmailTokens.delete(token);
  }
  for (const [key, createdAt] of otpRequestTimes) {
    if (createdAt < now - OTP_IP_WINDOW_MS) otpRequestTimes.delete(key);
  }
  for (const [ip, timestamps] of otpIpRequestTimes) {
    const recent = timestamps.filter(timestamp => timestamp > now - OTP_IP_WINDOW_MS);
    if (recent.length) otpIpRequestTimes.set(ip, recent);
    else otpIpRequestTimes.delete(ip);
  }
}

function isValidEmail(value) {
  const email = normalizeEmail(value);
  return email.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

function otpHash(email, purpose, code) {
  return crypto.createHmac('sha256', OTP_HMAC_KEY)
    .update(`${email}:${purpose}:${code}`)
    .digest();
}

async function sendEmailOtp(email, code) {
  if (!emailTransporter) {
    const error = new Error('Email OTP চালু করতে SMTP settings প্রয়োজন');
    error.statusCode = 503;
    throw error;
  }
  await emailTransporter.sendMail({
    from: SMTP_FROM,
    to: email,
    subject: 'যুবশক্তি ব্লাড ডোনেশন — যাচাইকরণ কোড',
    text: `আপনার যাচাইকরণ কোড: ${code}\nকোডটি ১০ মিনিটের মধ্যে ব্যবহার করুন। আপনি অনুরোধ না করলে এই বার্তাটি উপেক্ষা করুন।`
  });
}

function isValidPushSubscription(subscription) {
  if (!subscription || typeof subscription !== 'object') return false;
  const endpoint = String(subscription.endpoint || '');
  const keys = subscription.keys && typeof subscription.keys === 'object' ? subscription.keys : {};
  const p256dh = String(keys.p256dh || '');
  const auth = String(keys.auth || '');
  if (endpoint.length > 2048 || !p256dh || !auth || p256dh.length > 256 || auth.length > 256) return false;

  let host;
  try {
    const url = new URL(endpoint);
    if (url.protocol !== 'https:') return false;
    host = url.hostname.toLowerCase();
  } catch {
    return false;
  }

  const trustedDomains = [
    'fcm.googleapis.com',
    'push.services.mozilla.com',
    'web.push.apple.com',
    'notify.windows.com'
  ];
  return trustedDomains.some(domain => host === domain || host.endsWith('.' + domain));
}

async function notifyMatchingDonors(request, db) {
  if (request.status !== 'Pending' || (!PUSH_ENABLED && !emailTransporter)) return;
  const matchingDonors = db.donors.filter(d => donorMatchesRequest(d, request));
  const matchingDonorIds = new Set(matchingDonors.map(d => d.id));
  if (!matchingDonorIds.size) return;

  const subscriptions = PUSH_ENABLED ? db.pushSubscriptions.filter(item =>
    item && matchingDonorIds.has(item.donorId) && item.subscription
  ) : [];
  const expiredEndpoints = [];

  if (subscriptions.length) {
    const payload = JSON.stringify({
      title: 'জরুরি রক্তের আবেদন',
      body: `${request.bloodGroup} রক্ত প্রয়োজন • ${[request.district, request.area].filter(Boolean).join(', ')}`,
      url: '/'
    });
    await Promise.all(subscriptions.map(async item => {
      try {
        await webpush.sendNotification(item.subscription, payload, { TTL: 3600 });
      } catch (error) {
        if (error.statusCode === 404 || error.statusCode === 410) {
          expiredEndpoints.push(item.subscription.endpoint);
        } else {
          console.error('Push notification delivery failed:', error.statusCode || 'unknown status', error.message || error);
        }
      }
    }));
  }

  if (emailTransporter) {
    const recipients = matchingDonors.filter(d => d.emailVerified === true && d.emailAlerts && isValidEmail(d.email));
    await Promise.all(recipients.map(async donor => {
      try {
        await emailTransporter.sendMail({
          from: SMTP_FROM,
          to: donor.email,
          subject: `${request.bloodGroup} রক্ত প্রয়োজন${request.district ? ` — ${request.district}` : ''}`,
          text: [
            'আপনার রক্তের গ্রুপ ও এলাকার সঙ্গে মিলে একটি নতুন আবেদন এসেছে।',
            `রক্তের গ্রুপ: ${request.bloodGroup}`,
            `এলাকা: ${[request.district, request.area].filter(Boolean).join(', ') || 'উল্লেখ নেই'}`,
            `প্রয়োজন: ${request.bags} ব্যাগ`,
            `রক্ত প্রয়োজনের তারিখ: ${request.neededDate || 'জরুরি'}`,
            'সাড়া দিতে ডোনার অ্যাকাউন্টে লগইন করে প্রোফাইল পাতা খুলুন।'
          ].join('\n')
        });
      } catch (error) {
        console.error('Email request alert failed:', error.code || error.statusCode || 'unknown');
      }
    }));
  }

  if (expiredEndpoints.length) {
    const expired = new Set(expiredEndpoints);
    const currentDB = readDB();
    currentDB.pushSubscriptions = currentDB.pushSubscriptions.filter(item =>
      !item || !item.subscription || !expired.has(item.subscription.endpoint)
    );
    saveDB(currentDB);
  }
}

async function sendDonationReadinessReminders() {
  if (!PUSH_ENABLED && !emailTransporter) return;

  const db = readDB();
  const today = new Date().toISOString().slice(0, 10);
  const expiredEndpoints = new Set();
  const deliveredReminders = new Map();

  for (const donor of db.donors) {
    if (donor.readinessReminders !== true || !donor.lastDonation) continue;
    const lastDonation = parseISODateOnly(String(donor.lastDonation).slice(0, 10));
    if (lastDonation === null) continue;
    const readyDate = new Date(lastDonation + MIN_DONATION_INTERVAL_DAYS * DAY_MS).toISOString().slice(0, 10);
    if (readyDate > today || donor.readinessReminderSentFor === readyDate) continue;

    let delivered = false;
    if (PUSH_ENABLED) {
      const subscriptions = db.pushSubscriptions.filter(item =>
        item && item.donorId === donor.id && item.subscription
      );
      const results = await Promise.all(subscriptions.map(async item => {
        try {
          await webpush.sendNotification(item.subscription, JSON.stringify({
            title: 'রক্তদানের বিরতি সম্পন্ন',
            body: 'আপনার দানের বিরতির সময় শেষ হয়েছে। দানের আগে স্থানীয় রক্তকেন্দ্রের স্বাস্থ্য যাচাই অনুসরণ করুন।',
            url: '/'
          }), { TTL: 86400 });
          return true;
        } catch (error) {
          if (error.statusCode === 404 || error.statusCode === 410) {
            expiredEndpoints.add(item.subscription.endpoint);
          } else {
            console.error('Donation readiness push failed:', error.statusCode || 'unknown status', error.message || error);
          }
          return false;
        }
      }));
      delivered = results.some(Boolean);
    }

    if (emailTransporter && donor.emailVerified === true && isValidEmail(donor.email)) {
      try {
        await emailTransporter.sendMail({
          from: SMTP_FROM,
          to: donor.email,
          subject: 'রক্তদানের বিরতির সময় শেষ হয়েছে',
          text: 'আপনার নথিভুক্ত রক্তদানের পর ১৬ সপ্তাহের বিরতির সময় শেষ হয়েছে। এটি কেবল একটি অনুস্মারক—রক্তদানের আগে স্থানীয় রক্তকেন্দ্রের স্বাস্থ্য যাচাই ও পরামর্শ অনুসরণ করুন।'
        });
        delivered = true;
      } catch (error) {
        console.error('Donation readiness email failed:', error.code || error.statusCode || 'unknown');
      }
    }

    if (delivered) {
      deliveredReminders.set(donor.id, readyDate);
    }
  }

  if (deliveredReminders.size || expiredEndpoints.size) {
    const currentDB = readDB();
    for (const donor of currentDB.donors) {
      const sentFor = deliveredReminders.get(donor.id);
      if (!sentFor || donor.readinessReminders !== true) continue;
      const lastDonation = parseISODateOnly(String(donor.lastDonation || '').slice(0, 10));
      if (lastDonation === null) continue;
      const readyDate = new Date(lastDonation + MIN_DONATION_INTERVAL_DAYS * DAY_MS).toISOString().slice(0, 10);
      if (readyDate === sentFor) donor.readinessReminderSentFor = sentFor;
    }
    currentDB.pushSubscriptions = currentDB.pushSubscriptions.filter(item =>
      !item || !item.subscription || !expiredEndpoints.has(item.subscription.endpoint)
    );
    saveDB(currentDB);
  }
}

function validatePassword(password) {
  if (password.length < 8 || password.length > 128) {
    return 'পাসওয়ার্ড কমপক্ষে ৮ অক্ষরের হতে হবে';
  }
  return '';
}

function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const passwordHash = crypto.scryptSync(password, salt, 64);
  return { passwordSalt: salt.toString('hex'), passwordHash: passwordHash.toString('hex') };
}

function verifyPassword(password, donor) {
  if (password.length > 128) return false;
  if (!donor.passwordSalt || !donor.passwordHash) return false;
  const salt = Buffer.from(donor.passwordSalt, 'hex');
  const expected = Buffer.from(donor.passwordHash, 'hex');
  if (salt.length !== 16 || expected.length !== 64) return false;
  const actual = crypto.scryptSync(password, salt, expected.length);
  return crypto.timingSafeEqual(actual, expected);
}

function publicDonor(donor, includePrivate = false) {
  const safeDonor = { ...donor };
  delete safeDonor.passwordSalt;
  delete safeDonor.passwordHash;
  if (!includePrivate) delete safeDonor.staffRole;
  if (!includePrivate) {
    delete safeDonor.email;
    delete safeDonor.emailVerified;
    delete safeDonor.readinessReminders;
    delete safeDonor.readinessReminderSentFor;
    if (donor.showPhone === false) {
      delete safeDonor.phone;
      delete safeDonor.altPhone;
    }
    if (donor.showWhatsApp !== true) delete safeDonor.whatsappPhone;
  }
  return safeDonor;
}

function publicRequest(request) {
  const {
    patientName, contact, assignedDonorId, assignedDonorName, donorResponses,
    trackingCodeHash, approvedBy, ...safeRequest
  } = request;
  safeRequest.acceptedDonorCount = Array.isArray(donorResponses)
    ? donorResponses.filter(item => item.response === 'accepted').length
    : 0;
  return safeRequest;
}

function adminRequest(request) {
  const { trackingCodeHash, ...safeRequest } = request;
  return safeRequest;
}

function makeSerialDonorId(donors) {
  let maxNum = 202100;
  for (const d of donors) {
    const match = /^JB-(\d+)$/.exec(String(d.id || ''));
    if (match) {
      const n = Number(match[1]);
      if (n >= 202101 && n > maxNum) {
        maxNum = n;
      }
    }
  }
  return 'JB-' + (maxNum + 1);
}

function makeRequestId(requests) {
  const year = new Date().getFullYear();
  const prefix = `REQ-${year}-`;
  let maxNumber = 0;
  for (const request of requests) {
    const match = new RegExp(`^${prefix}(\\d{3,})$`).exec(String(request.id || ''));
    if (match) maxNumber = Math.max(maxNumber, Number(match[1]));
  }
  return prefix + String(maxNumber + 1).padStart(3, '0');
}

function parseISODateOnly(value) {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(String(value || ''))) return null;
  const timestamp = Date.parse(`${value}T00:00:00Z`);
  if (!Number.isFinite(timestamp) || new Date(timestamp).toISOString().slice(0, 10) !== value) return null;
  return timestamp;
}

function daysUntilReadyOn(lastDonation, targetDate) {
  if (!lastDonation) return 0;
  const lastDate = parseISODateOnly(String(lastDonation).slice(0, 10));
  const target = parseISODateOnly(String(targetDate || '').slice(0, 10));
  if (lastDate === null || target === null) return Number.POSITIVE_INFINITY;
  return Math.max(0, Math.ceil((lastDate + MIN_DONATION_INTERVAL_DAYS * DAY_MS - target) / DAY_MS));
}

function donorMatchScore(donor, request) {
  if (donor.availableForRequests === false ||
      donor.bloodGroup !== request.bloodGroup ||
      daysUntilReadyOn(donor.lastDonation, request.neededDate) > 0) {
    return 0;
  }

  const district = String(request.district || '').trim().toLowerCase();
  const area = String(request.area || '').trim().toLowerCase();
  const donorDistrict = String(donor.district || '').trim().toLowerCase();
  const donorArea = String(donor.area || '').trim().toLowerCase();
  let score = 40;

  if (district && donorDistrict === district) score += 25;
  else if (district && donorArea.includes(district)) score += 10;

  if (area && donorArea === area) score += 25;
  else if (area && (donorArea.includes(area) || area.includes(donorArea))) score += 15;

  if (donor.verified) score += 10;
  if (daysUntilReadyOn(donor.lastDonation, request.neededDate) === 0) score += 10;
  score += Math.min(Number(donor.totalDonations) || 0, 10);
  return score;
}

function donorMatchesRequest(donor, request, allowUnavailable = false) {
  if ((!allowUnavailable && donor.availableForRequests === false) ||
      donor.bloodGroup !== request.bloodGroup ||
      daysUntilReadyOn(donor.lastDonation, request.neededDate) > 0) {
    return false;
  }
  const district = String(request.district || '').trim().toLowerCase();
  const donorDistrict = String(donor.district || '').trim().toLowerCase();
  if (district && donorDistrict) return district === donorDistrict;
  const area = String(request.area || '').trim().toLowerCase();
  const donorArea = String(donor.area || '').trim().toLowerCase();
  return donorArea.includes(area) || Boolean(district && donorArea.includes(district));
}

function appendRequestStatus(request, status, at = new Date().toISOString()) {
  if (!Array.isArray(request.statusHistory) || request.statusHistory.length === 0) {
    request.statusHistory = [{ status: request.status, at: request.createdAt || at }];
  }
  const latest = request.statusHistory[request.statusHistory.length - 1];
  if (!latest || latest.status !== status) {
    request.statusHistory.push({ status, at });
  }
  request.status = status;
  request.updatedAt = at;
}

function expireOverdueRequests(db, now = Date.now()) {
  let changed = false;
  const at = new Date(now).toISOString();
  for (const request of db.requests) {
    if (!ACTIVE_REQUEST_STATUSES.has(request.status)) continue;
    const deadline = requestDeadline(request);
    if (deadline === null || deadline > now) continue;
    appendRequestStatus(request, 'Expired', at);
    addAudit(db, 'System', 'REQUEST_EXPIRE', `${request.id} expired`);
    changed = true;
  }
  return changed;
}

function requireCoordinator(req, res, next) {
  const token = String(req.headers['x-auth-token'] || '').trim();
  const session = token ? sessions.get(token) : null;
  if (!session || !['Coordinator', 'Admin', 'Moderator'].includes(session.role)) {
    return res.status(401).json({ error: 'Admin/Moderator login required' });
  }
  req.session = session;
  next();
}

function requireAdmin(req, res, next) {
  const token = String(req.headers['x-auth-token'] || '').trim();
  const session = token ? sessions.get(token) : null;
  if (!session || !['Coordinator', 'Admin'].includes(session.role)) {
    return res.status(403).json({ error: 'শুধু অ্যাডমিন এই পরিবর্তন করতে পারবেন' });
  }
  req.session = session;
  next();
}

function requireDonorSession(req, res, next) {
  const token = String(req.headers['x-auth-token'] || '').trim();
  const session = token ? sessions.get(token) : null;
  if (!session || (session.role !== 'Donor' && !session.donorId)) {
    return res.status(401).json({ error: 'ডোনার লগইন প্রয়োজন' });
  }
  req.session = session;
  next();
}

function requireDonorAccess(req, res, next) {
  const token = String(req.headers['x-auth-token'] || '').trim();
  const session = token ? sessions.get(token) : null;
  if (!session || (!['Coordinator', 'Admin', 'Moderator'].includes(session.role) && session.donorId !== req.params.id)) {
    return res.status(401).json({ error: 'ডোনার লগইন প্রয়োজন' });
  }
  req.session = session;
  next();
}

app.post('/api/auth/login', (req, res) => {
  try {
    const body = req.body && typeof req.body === 'object' ? req.body : {};
    const role = body.role === 'Coordinator' ? 'Coordinator' : 'Donor';
    const user = String(body.user || '').trim();
    const secret = String(body.password || '');

    if (!user) {
      return res.status(400).json({ error: 'মোবাইল নম্বর বা ইমেইল দিন' });
    }

    if (role === 'Coordinator') {
      if (secret === COORDINATOR_PIN) {
        const token = crypto.randomBytes(24).toString('hex');
        const db = readDB();
        const staff = db.donors.find(d => d.phone === user || d.id === user);
        sessions.set(token, { role: 'Coordinator', user, donorId: staff ? staff.id : null, createdAt: Date.now() });
        try {
          addAudit(db, user, 'LOGIN', 'Coordinator logged in');
          saveDB(db);
        } catch {}
        return res.json({
          role: 'Coordinator',
          user,
          token,
          donor: staff ? publicDonor(staff, true) : null
        });
      }
      const db = readDB();
      const staff = db.donors.find(d => d.phone === user || d.id === user);
      if (!staff || !['Admin', 'Moderator'].includes(staff.staffRole)) {
        return res.status(401).json({ error: 'Admin/Moderator ID or password is incorrect' });
      }
      if (!staff.passwordHash || !staff.passwordSalt) {
        return res.status(403).json({ error: 'Password is not set for this staff account' });
      }
      if (staff.loginLocked) {
        return res.status(423).json({ error: 'Account locked after 3 failed attempts. Contact an Admin to reset password.' });
      }
      if (!verifyPassword(secret, staff)) {
        staff.loginAttempts = (Number(staff.loginAttempts) || 0) + 1;
        if (staff.loginAttempts >= 3) {
          staff.loginLocked = true;
          addAudit(db, staff.name, 'ACCOUNT_LOCKED', `${staff.id} locked after 3 failed staff password attempts`);
        }
        saveDB(db);
        return staff.loginLocked
          ? res.status(423).json({ error: 'Account locked after 3 failed attempts. Contact an Admin to reset password.' })
          : res.status(401).json({ error: `Incorrect staff ID or password (${staff.loginAttempts}/3)` });
      }
      staff.loginAttempts = 0;
      staff.loginLocked = false;
      saveDB(db);
      const token = crypto.randomBytes(24).toString('hex');
      sessions.set(token, { role: staff.staffRole, user: staff.phone, donorId: staff.id, createdAt: Date.now() });
      return res.json({ role: staff.staffRole, user: staff.phone, token, donor: publicDonor(staff, true) });
    }

    const db = readDB();
    const donor = db.donors.find(d => d.phone === user || d.id === user);
    if (!donor) {
      return res.status(401).json({ error: 'ডোনার আইডি/মোবাইল নম্বর অথবা পাসওয়ার্ড সঠিক নয়' });
    }
    if (!donor.passwordHash || !donor.passwordSalt) {
      return res.status(403).json({ error: 'এই পুরোনো ডোনার অ্যাকাউন্টে পাসওয়ার্ড সেট করা নেই। সমন্বয়কারীর সঙ্গে যোগাযোগ করুন।' });
    }
    if (donor.loginLocked === true) {
      return res.status(423).json({
        error: 'একাধিকবার ভুল পাসওয়ার্ড দেওয়া হয়েছে। অ্যাডমিন/মডারেটরের সঙ্গে যোগাযোগ করে পাসওয়ার্ড রিসেট করুন।'
      });
    }
    if (!verifyPassword(secret, donor)) {
      donor.loginAttempts = (Number(donor.loginAttempts) || 0) + 1;
      if (donor.loginAttempts >= 3) {
        donor.loginLocked = true;
        addAudit(db, donor.name, 'ACCOUNT_LOCKED', `${donor.id} locked after 3 failed password attempts`);
      }
      saveDB(db);
      return donor.loginLocked
        ? res.status(423).json({ error: '৩বার ভুল পাসওয়ার্ড। অ্যাডমিন/মডারেটরের সঙ্গে যোগাযোগ করে পাসওয়ার্ড রিসেট করুন।' })
        : res.status(401).json({ error: `ডোনার আইডি/মোবাইল নম্বর অথবা পাসওয়ার্ড সঠিক নয় (${donor.loginAttempts}/3)` });
    }
    donor.loginAttempts = 0;
    donor.loginLocked = false;
    saveDB(db);
    const token = crypto.randomBytes(24).toString('hex');
    const staffRole = ['Admin', 'Moderator'].includes(donor.staffRole) ? donor.staffRole : null;
    const sessionRole = staffRole || 'Donor';
    sessions.set(token, { role: sessionRole, user: donor.phone, donorId: donor.id, createdAt: Date.now() });
    return res.json({ role: sessionRole, user, token, donor: publicDonor(donor, true) });
  } catch (err) {
    return res.status(500).json({ error: err.message || 'Authentication error' });
  }
});

app.post('/api/auth/email-otp/request', async (req, res) => {
  return res.status(503).json({ error: 'ইমেইল OTP বন্ধ আছে। মোবাইল ও পাসওয়ার্ড দিয়ে লগইন করুন।' });
  const body = req.body && typeof req.body === 'object' ? req.body : {};
  const email = normalizeEmail(body.email);
  const purpose = ['register', 'login', 'link'].includes(body.purpose) ? body.purpose : '';
  if (!purpose || !isValidEmail(email)) {
    return res.status(400).json({ error: 'সঠিক ইমেইল ঠিকানা দিন' });
  }
  if (!emailTransporter) {
    return res.status(503).json({ error: 'ইমেইল OTP চালু নেই; সার্ভারের SMTP settings যোগ করতে হবে' });
  }

  const now = Date.now();
  pruneOtpState(now);
  const ip = String(req.ip || req.socket.remoteAddress || 'unknown');
  const recentIpRequests = otpIpRequestTimes.get(ip) || [];
  if (recentIpRequests.length >= 10) {
    return res.status(429).json({ error: 'অনেকবার কোড চাওয়া হয়েছে; কিছুক্ষণ পরে আবার চেষ্টা করুন' });
  }
  recentIpRequests.push(now);
  otpIpRequestTimes.set(ip, recentIpRequests);
  let linkSession = null;
  if (purpose === 'link') {
    const token = String(req.headers['x-auth-token'] || '').trim();
    linkSession = token ? sessions.get(token) : null;
    if (!linkSession || linkSession.role !== 'Donor') {
      return res.status(401).json({ error: 'ইমেইল যোগ করতে ডোনার হিসেবে লগইন করুন' });
    }
  }
  const requestKey = `${purpose}:${linkSession ? linkSession.donorId : ''}:${email}`;
  const lastRequest = otpRequestTimes.get(requestKey) || 0;
  if (now - lastRequest < OTP_RESEND_DELAY_MS) {
    return res.status(429).json({ error: 'আবার কোড পাঠানোর আগে এক মিনিট অপেক্ষা করুন' });
  }
  otpRequestTimes.set(requestKey, now);

  const db = readDB();
  const donor = db.donors.find(item => normalizeEmail(item.email) === email);
  if (purpose === 'register' && donor) {
    return res.status(409).json({ error: 'এই ইমেইলে অ্যাকাউন্ট আছে; লগইন করুন' });
  }
  if (purpose === 'link' && donor && donor.id !== linkSession.donorId) {
    return res.status(409).json({ error: 'এই ইমেইল অন্য ডোনার অ্যাকাউন্টে ব্যবহার হচ্ছে' });
  }
  if (purpose === 'login' && (!donor || donor.emailVerified !== true)) {
    return res.json({ ok: true });
  }

  const code = String(crypto.randomInt(0, 1000000)).padStart(6, '0');
  otpChallenges.set(requestKey, {
    hash: otpHash(email, purpose, code),
    expiresAt: now + OTP_LIFETIME_MS,
    attempts: 0
  });
  try {
    await sendEmailOtp(email, code);
    res.json({ ok: true });
  } catch (error) {
    otpChallenges.delete(requestKey);
    console.error('Email OTP delivery failed:', error.code || error.statusCode || 'unknown');
    res.status(error.statusCode || 502).json({ error: error.statusCode === 503 ? error.message : 'ইমেইল পাঠানো যায়নি; SMTP settings যাচাই করুন' });
  }
});

app.post('/api/auth/email-otp/verify', (req, res) => {
  const body = req.body && typeof req.body === 'object' ? req.body : {};
  const email = normalizeEmail(body.email);
  const purpose = ['register', 'login', 'link'].includes(body.purpose) ? body.purpose : '';
  const code = String(body.code || '').trim();
  if (!purpose || !isValidEmail(email) || !/^\d{6}$/.test(code)) {
    return res.status(400).json({ error: 'ইমেইল এবং ৬ সংখ্যার কোড দিন' });
  }

  let linkSession = null;
  if (purpose === 'link') {
    const token = String(req.headers['x-auth-token'] || '').trim();
    linkSession = token ? sessions.get(token) : null;
    if (!linkSession || linkSession.role !== 'Donor') {
      return res.status(401).json({ error: 'ইমেইল যোগ করতে ডোনার হিসেবে লগইন করুন' });
    }
  }
  const requestKey = `${purpose}:${linkSession ? linkSession.donorId : ''}:${email}`;
  const challenge = otpChallenges.get(requestKey);
  if (!challenge || challenge.expiresAt <= Date.now()) {
    otpChallenges.delete(requestKey);
    return res.status(400).json({ error: 'কোডের মেয়াদ শেষ বা কোড পাঠানো হয়নি' });
  }
  challenge.attempts += 1;
  const suppliedHash = otpHash(email, purpose, code);
  if (challenge.attempts > 5 || !crypto.timingSafeEqual(challenge.hash, suppliedHash)) {
    if (challenge.attempts >= 5) otpChallenges.delete(requestKey);
    return res.status(400).json({ error: 'যাচাইকরণ কোড সঠিক নয়' });
  }
  otpChallenges.delete(requestKey);

  if (purpose === 'register') {
    const verificationToken = crypto.randomBytes(32).toString('hex');
    registrationEmailTokens.set(verificationToken, { email, expiresAt: Date.now() + OTP_LIFETIME_MS });
    return res.json({ verified: true, verificationToken });
  }

  const db = readDB();
  if (purpose === 'link') {
    const donor = db.donors.find(item => item.id === linkSession.donorId);
    if (!donor) return res.status(404).json({ error: 'ডোনার অ্যাকাউন্ট পাওয়া যায়নি' });
    if (db.donors.some(item => item.id !== donor.id && normalizeEmail(item.email) === email)) {
      return res.status(409).json({ error: 'এই ইমেইল অন্য ডোনার অ্যাকাউন্টে ব্যবহার হচ্ছে' });
    }
    donor.email = email;
    donor.emailVerified = true;
    addAudit(db, donor.name, 'DONOR_EMAIL_VERIFY', `${donor.id} email verified`);
    saveDB(db);
    return res.json({ verified: true, donor: publicDonor(donor, true) });
  }

  const donor = db.donors.find(item =>
    normalizeEmail(item.email) === email && item.emailVerified === true
  );
  if (!donor) return res.status(401).json({ error: 'এই ইমেইলে যাচাইকৃত ডোনার অ্যাকাউন্ট পাওয়া যায়নি' });

  const token = crypto.randomBytes(24).toString('hex');
  const staffRole = ['Admin', 'Moderator'].includes(donor.staffRole) ? donor.staffRole : 'Donor';
  sessions.set(token, { role: staffRole, user: donor.phone, donorId: donor.id, createdAt: Date.now() });
  res.json({ role: staffRole, user: donor.phone, token, donor: publicDonor(donor, true) });
});

app.post('/api/auth/logout', (req, res) => {
  const token = String(req.headers['x-auth-token'] || '').trim();
  if (token) sessions.delete(token);
  res.json({ ok: true });
});

app.patch('/api/staff/:id/role', requireAdmin, (req, res) => {
  try {
    const role = String(req.body && req.body.role || '').trim();
    if (!['Admin', 'Moderator', ''].includes(role)) {
      return res.status(400).json({ error: 'সঠিক পদবি নির্বাচন করুন' });
    }
    const db = readDB();
    const donor = db.donors.find(item => item.id === req.params.id);
    if (!donor) return res.status(404).json({ error: 'ব্যবহারকারী পাওয়া যায়নি' });
    if (role) donor.staffRole = role;
    else delete donor.staffRole;
    addAudit(db, req.session.user, 'STAFF_ROLE_CHANGE', `${donor.name} (${donor.id}) -> ${role || 'Donor'}`);
    saveDB(db);
    res.json({ ok: true, id: donor.id, role: role || 'Donor' });
  } catch (err) {
    res.status(500).json({ error: err.message || 'পদবি পরিবর্তন হয়নি' });
  }
});

app.get('/api/staff', requireCoordinator, (req, res) => {
  try {
    const db = readDB();
    const staff = db.donors
      .filter(donor => ['Admin', 'Moderator'].includes(donor.staffRole))
      .map(donor => ({ id: donor.id, name: donor.name, phone: donor.phone, role: donor.staffRole }));
    res.json(staff);
  } catch (err) {
    res.status(500).json({ error: err.message || 'Staff list failed' });
  }
});

app.post('/api/contributions', requireCoordinator, (req, res) => {
  try {
    const body = req.body && typeof req.body === 'object' ? req.body : {};
    const month = String(body.month || '').trim();
    const staffId = String(body.staffId || '').trim();
    const staffName = String(body.staffName || '').trim();
    const bags = Number(body.bags);
    if (!/^\d{4}-\d{2}$/.test(month) || (!staffId && !staffName) || !Number.isInteger(bags) || bags < 1) {
      return res.status(400).json({ error: 'নাম, মাস ও সঠিক ব্যাগসংখ্যা দিন' });
    }
    const db = readDB();
    let resolvedName = staffName;
    let resolvedRole = 'Moderator';
    if (staffId) {
      const staff = db.donors.find(donor => donor.id === staffId);
      if (!staff) return res.status(404).json({ error: 'Staff member not found' });
      resolvedName = staff.name;
      resolvedRole = ['Admin', 'Moderator'].includes(staff.staffRole) ? staff.staffRole : 'Moderator';
    }
    const entry = {
      id: 'DON-' + crypto.randomBytes(4).toString('hex').toUpperCase(),
      month,
      staffId: staffId || '',
      staffName: resolvedName,
      role: resolvedRole,
      bags,
      createdBy: req.session.user,
      createdAt: new Date().toISOString()
    };
    db.donationContributions.unshift(entry);
    addAudit(db, req.session.user, 'DONATION_CONTRIBUTION', `${resolvedName}: ${bags} bags for ${month}`);
    saveDB(db);
    res.status(201).json(entry);
  } catch (err) {
    res.status(500).json({ error: err.message || 'Donation contribution failed' });
  }
});

app.get('/api/contributions', requireCoordinator, (req, res) => {
  try {
    const db = readDB();
    const month = String(req.query.month || '').trim();
    const list = db.donationContributions.filter(item => !month || item.month === month);
    res.json(list);
  } catch (err) {
    res.status(500).json({ error: err.message || 'Failed to load contributions' });
  }
});

app.get('/api/push/vapid-public-key', (req, res) => {
  if (!PUSH_ENABLED) {
    return res.status(503).json({ error: 'Push notification is not configured' });
  }
  res.json({ publicKey: VAPID_PUBLIC_KEY });
});

app.post('/api/push/subscription/status', requireDonorSession, (req, res) => {
  const endpoint = String(req.body && req.body.endpoint || '');
  if (!endpoint) return res.status(400).json({ error: 'Push endpoint required' });

  const db = readDB();
  const subscribed = db.pushSubscriptions.some(item =>
    item && item.donorId === req.session.donorId &&
    item.subscription && item.subscription.endpoint === endpoint
  );
  res.json({ subscribed });
});

app.post('/api/push/subscription', requireDonorSession, (req, res) => {
  if (!PUSH_ENABLED) {
    return res.status(503).json({ error: 'Push notification is not configured' });
  }
  const subscription = req.body && req.body.subscription;
  if (!isValidPushSubscription(subscription)) {
    return res.status(400).json({ error: 'Invalid push subscription' });
  }

  const db = readDB();
  db.pushSubscriptions = db.pushSubscriptions.filter(item =>
    item && item.subscription && item.subscription.endpoint !== subscription.endpoint
  );
  db.pushSubscriptions.unshift({
    donorId: req.session.donorId,
    subscription,
    createdAt: new Date().toISOString()
  });
  db.pushSubscriptions = db.pushSubscriptions.slice(0, 1000);
  saveDB(db);
  res.status(201).json({ ok: true });
});

app.delete('/api/push/subscription', requireDonorSession, (req, res) => {
  const endpoint = String(req.body && req.body.endpoint || '');
  if (!endpoint) return res.status(400).json({ error: 'Push endpoint required' });

  const db = readDB();
  const existingCount = db.pushSubscriptions.length;
  db.pushSubscriptions = db.pushSubscriptions.filter(item =>
    !item || item.donorId !== req.session.donorId ||
    !item.subscription || item.subscription.endpoint !== endpoint
  );
  if (db.pushSubscriptions.length !== existingCount) saveDB(db);
  res.json({ ok: true });
});

app.get('/api/overview', (req, res) => {
  try {
    const db = readDB();
    const token = String(req.headers['x-auth-token'] || '').trim();
    const session = token ? sessions.get(token) : null;
    if (expireOverdueRequests(db)) saveDB(db);
    res.json({
      donorsCount: db.donors.length,
      requestsCount: db.requests.length,
      pendingRequestsCount: db.requests.filter(r => ['Pending', 'DonorResponded'].includes(r.status)).length,
      pendingReviewCount: session && ['Coordinator', 'Admin', 'Moderator'].includes(session.role)
        ? db.requests.filter(r => r.status === 'PendingApproval').length
        : 0,
      fulfilledRequestsCount: db.requests.filter(r => r.status === 'Fulfilled').length,
      auditLogs: session && ['Coordinator', 'Admin', 'Moderator'].includes(session.role) ? db.auditLogs.slice(0, 30) : []
    });
  } catch (err) {
    res.status(500).json({ error: err.message || 'Failed to load overview' });
  }
});

app.get('/api/donors', (req, res) => {
  try {
    const { bloodGroup, area, district, q, verifiedOnly, neededDate } = req.query;
    let { donors } = readDB();
    if (bloodGroup && bloodGroup !== 'ALL') {
      donors = donors.filter(d => d.bloodGroup === bloodGroup);
    }
    if (district) {
      const districtTerm = String(district).toLowerCase();
      donors = donors.filter(d =>
        String(d.district || '').toLowerCase() === districtTerm ||
        (!d.district && String(d.area || '').toLowerCase().includes(districtTerm))
      );
    }
    if (area) {
      const areaTerm = String(area).toLowerCase();
      donors = donors.filter(d => String(d.area || '').toLowerCase().includes(areaTerm));
    }
    if (q) {
      const term = String(q).toLowerCase();
      donors = donors.filter(d =>
        String(d.name || '').toLowerCase().includes(term) ||
        (d.showPhone !== false && String(d.phone || '').includes(term)) ||
        String(d.id || '').toLowerCase().includes(term) ||
        String(d.area || '').toLowerCase().includes(term)
      );
    }
    if (verifiedOnly === 'true') {
      donors = donors.filter(d => Boolean(d.verified));
    }
    if (area || district || bloodGroup && bloodGroup !== 'ALL') {
      const matchRequest = {
        bloodGroup: bloodGroup && bloodGroup !== 'ALL' ? bloodGroup : '',
        district: String(district || ''),
        area: String(area || ''),
        neededDate: isValidISODate(neededDate) ? neededDate : new Date().toISOString().slice(0, 10)
      };
      donors.sort((a, b) => {
        const scoreA = donorMatchScore(a, matchRequest);
        const scoreB = donorMatchScore(b, matchRequest);
        return scoreB - scoreA;
      });
    }
    const token = String(req.headers['x-auth-token'] || '').trim();
    const session = token ? sessions.get(token) : null;
    if (!session || !['Coordinator', 'Admin', 'Moderator'].includes(session.role)) {
      donors = donors.filter(donor => donor.availableForRequests !== false);
    }
    const matchContext = Boolean(bloodGroup && bloodGroup !== 'ALL');
    res.json(donors.map(donor => {
      const result = publicDonor(donor, Boolean(session && ['Coordinator', 'Admin', 'Moderator'].includes(session.role)));
      if (matchContext) {
        const matchRequest = {
          bloodGroup,
          district: String(district || ''),
          area: String(area || ''),
          neededDate: isValidISODate(neededDate) ? neededDate : new Date().toISOString().slice(0, 10)
        };
        const score = donorMatchScore(donor, matchRequest);
        result.matchScore = score;
        result.matchLabel = score >= 90 ? 'উচ্চ মিল' : score >= 70 ? 'ভালো মিল' : score > 0 ? 'মিল আছে' : 'নিয়ম মেলেনি';
      }
      return result;
    }));
  } catch (err) {
    res.status(500).json({ error: err.message || 'Failed to load donors' });
  }
});

app.get('/api/donors/export.csv', requireCoordinator, (req, res) => {
  try {
    const { donors } = readDB();
    const headers = ['ID', 'Name', 'BloodGroup', 'Phone', 'AltPhone', 'Area', 'Age', 'Weight', 'TotalDonations', 'LastDonation', 'Verified'];
    const rows = donors.map(d => [
      d.id, d.name, d.bloodGroup, d.phone, d.altPhone || '', d.area,
      d.age || '', d.weight || '', d.totalDonations || 0, d.lastDonation || '', d.verified ? 'Yes' : 'No'
    ]);
    const csv = [headers, ...rows]
      .map(r => r.map(v => `"${String(v ?? '').replace(/"/g, '""')}"`).join(','))
      .join('\n');
    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="juboshokti-donors.csv"');
    res.send('\uFEFF' + csv);
  } catch (err) {
    res.status(500).json({ error: err.message || 'Failed to export CSV' });
  }
});

app.get('/api/donors/:id', (req, res) => {
  try {
    const { donors } = readDB();
    const donor = donors.find(d => d.id === req.params.id);
    if (!donor) return res.status(404).json({ error: 'Donor not found' });
    const token = String(req.headers['x-auth-token'] || '').trim();
    const session = token ? sessions.get(token) : null;
    const includePrivate = Boolean(session &&
      (['Coordinator', 'Admin', 'Moderator'].includes(session.role) || session.donorId === donor.id));
    res.json(publicDonor(donor, includePrivate));
  } catch (err) {
    res.status(500).json({ error: err.message || 'Failed to load donor' });
  }
});

app.patch('/api/donors/:id/password', requireAdmin, (req, res) => {
  try {
    const password = String(req.body && req.body.password || '');
    const passwordError = validatePassword(password);
    if (passwordError) return res.status(400).json({ error: passwordError });

    const db = readDB();
    const donor = db.donors.find(d => d.id === req.params.id);
    if (!donor) return res.status(404).json({ error: 'Donor not found' });

    Object.assign(donor, hashPassword(password));
    donor.loginAttempts = 0;
    donor.loginLocked = false;
    for (const [token, session] of sessions) {
      if (session.role === 'Donor' && session.donorId === donor.id) sessions.delete(token);
    }
    addAudit(db, req.session.user, 'DONOR_PASSWORD_RESET', `${donor.id} password set/reset`);
    saveDB(db);
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: err.message || 'Failed to reset donor password' });
  }
});

app.post('/api/donors', (req, res) => {
  try {
    const body = req.body && typeof req.body === 'object' ? req.body : {};
    const name = String(body.name || '').trim();
    const bloodGroup = String(body.bloodGroup || '').trim();
    const phone = String(body.phone || '').trim();
    const email = normalizeEmail(body.email);
    const emailVerificationToken = String(body.emailVerificationToken || '').trim();
    const division = String(body.division || '').trim();
    const district = String(body.district || '').trim();
    const area = String(body.area || '').trim();
    const password = String(body.password || '');
    const age = Number(body.age) || null;
    const weight = Number(body.weight) || null;
    const altPhone = String(body.altPhone || '').trim();
    const whatsappPhone = String(body.whatsappPhone || '').trim();
    const lastDonation = body.lastDonation ? String(body.lastDonation).trim() : null;
    const lastHospital = String(body.lastHospital || '').trim();

    if (!name || !BLOOD_GROUPS.has(bloodGroup) || !phone || !division || !district || !area ||
        (email && !isValidEmail(email))) {
      return res.status(400).json({ error: 'সব প্রয়োজনীয় তথ্য দিন' });
    }
    const passwordError = password ? validatePassword(password) : '';
    if (passwordError) {
      return res.status(400).json({ error: passwordError });
    }
    if (!isValidPhone(phone)) {
      return res.status(400).json({ error: 'সঠিক বাংলাদেশি মোবাইল নম্বর দিন' });
    }
    if (whatsappPhone && !isValidPhone(whatsappPhone)) {
      return res.status(400).json({ error: 'সঠিক WhatsApp নম্বর দিন' });
    }
    if (body.showWhatsApp && !whatsappPhone) {
      return res.status(400).json({ error: 'WhatsApp চালু করতে নম্বর দিন' });
    }
    let emailVerified = false;
    if (email) {
      const emailProof = registrationEmailTokens.get(emailVerificationToken);
      if (emailProof && emailProof.expiresAt > Date.now() && emailProof.email === email) {
        emailVerified = true;
        registrationEmailTokens.delete(emailVerificationToken);
      }
    }

    const db = readDB();
    const duplicate = db.donors.find(d => d.phone === phone);
    if (duplicate) {
      return res.status(409).json({ error: 'এই নম্বর দিয়ে আগেই নিবন্ধন করা আছে', existingId: duplicate.id });
    }
    if (email && db.donors.some(d => normalizeEmail(d.email) === email)) {
      return res.status(409).json({ error: 'এই ইমেইলে অ্যাকাউন্ট আছে; লগইন করুন' });
    }

    const history = lastDonation
      ? [{ date: lastDonation, hospital: lastHospital || 'উল্লেখ নেই', note: 'প্রাথমিক রেকর্ড' }]
      : [];

    const newDonor = {
      id: makeSerialDonorId(db.donors),
      name,
      bloodGroup,
      phone,
      email,
      emailVerified,
      altPhone,
      whatsappPhone,
      showPhone: Boolean(body.showPhone),
      showWhatsApp: Boolean(body.showWhatsApp && whatsappPhone),
      emailAlerts: Boolean(body.emailAlerts),
      readinessReminders: Boolean(body.readinessReminders),
      availableForRequests: Boolean(body.availableForRequests),
      division,
      district,
      area,
      age,
      weight,
      verified: false,
      totalDonations: history.length,
      lastDonation,
      lastHospital,
      donationHistory: history,
      createdAt: new Date().toISOString()
    };
    if (password) Object.assign(newDonor, hashPassword(password));

    registrationEmailTokens.delete(emailVerificationToken);
    db.donors.unshift(newDonor);
    addAudit(db, name, 'DONOR_REGISTER', `${newDonor.id} (${bloodGroup}) registered`);
    saveDB(db);
    const token = crypto.randomBytes(24).toString('hex');
    sessions.set(token, { role: 'Donor', user: newDonor.phone, donorId: newDonor.id, createdAt: Date.now() });
    res.status(201).json({ ...publicDonor(newDonor, true), token });
  } catch (err) {
    res.status(500).json({ error: err.message || 'Failed to register donor' });
  }
});

app.patch('/api/donors/:id', requireDonorAccess, (req, res) => {
  try {
    const body = req.body && typeof req.body === 'object' ? req.body : {};

    const db = readDB();
    const donor = db.donors.find(d => d.id === req.params.id);
    if (!donor) return res.status(404).json({ error: 'Donor not found' });

    if (body.name) donor.name = String(body.name).trim();
    if (body.area) donor.area = String(body.area).trim();
    if (body.email !== undefined) {
      const email = normalizeEmail(body.email);
      if (email && !isValidEmail(email)) {
        return res.status(400).json({ error: 'সঠিক ইমেইল ঠিকানা দিন' });
      }
      if (email && db.donors.some(item =>
        item.id !== donor.id && normalizeEmail(item.email) === email
      )) {
        return res.status(409).json({ error: 'এই ইমেইল অন্য ডোনার অ্যাকাউন্টে ব্যবহার হচ্ছে' });
      }
      donor.email = email;
      donor.emailVerified = false;
      if (!email) donor.emailVerified = false;
    }
    if (body.division !== undefined) donor.division = String(body.division).trim();
    if (body.district !== undefined) donor.district = String(body.district).trim();
    if (body.altPhone !== undefined) donor.altPhone = String(body.altPhone).trim();
    if (body.whatsappPhone !== undefined) {
      const whatsappPhone = String(body.whatsappPhone).trim();
      if (whatsappPhone && !isValidPhone(whatsappPhone)) {
        return res.status(400).json({ error: 'সঠিক WhatsApp নম্বর দিন' });
      }
      if (body.showWhatsApp && !whatsappPhone) {
        return res.status(400).json({ error: 'WhatsApp চালু করতে নম্বর দিন' });
      }
      donor.whatsappPhone = whatsappPhone;
    }
    if (body.showWhatsApp && !donor.whatsappPhone && body.whatsappPhone === undefined) {
      return res.status(400).json({ error: 'WhatsApp চালু করতে নম্বর দিন' });
    }
    if (body.showPhone !== undefined) donor.showPhone = Boolean(body.showPhone);
    if (body.showWhatsApp !== undefined) donor.showWhatsApp = Boolean(body.showWhatsApp && donor.whatsappPhone);
    if (body.emailAlerts !== undefined) donor.emailAlerts = Boolean(body.emailAlerts);
    if (body.readinessReminders !== undefined) donor.readinessReminders = Boolean(body.readinessReminders);
    if (body.availableForRequests !== undefined) donor.availableForRequests = Boolean(body.availableForRequests);
    if (body.age !== undefined) donor.age = Number(body.age) || null;
    if (body.weight !== undefined) donor.weight = Number(body.weight) || null;
    if (body.lastHospital !== undefined) donor.lastHospital = String(body.lastHospital).trim();
    if (body.currentPassword !== undefined || body.newPassword !== undefined) {
      const currentPassword = String(body.currentPassword || '');
      const newPassword = String(body.newPassword || '');
      if (!verifyPassword(currentPassword, donor)) {
        return res.status(401).json({ error: 'বর্তমান পাসওয়ার্ড সঠিক নয়' });
      }
      const passwordError = validatePassword(newPassword);
      if (passwordError) return res.status(400).json({ error: passwordError });
      Object.assign(donor, hashPassword(newPassword));
      donor.loginAttempts = 0;
      donor.loginLocked = false;
      addAudit(db, donor.name, 'PASSWORD_CHANGE', `${donor.id} changed password`);
    }

    addAudit(db, req.session.user, 'DONOR_UPDATE', `${donor.id} profile updated`);
    saveDB(db);
    res.json(publicDonor(donor, true));
  } catch (err) {
    res.status(500).json({ error: err.message || 'Failed to update donor' });
  }
});

app.post('/api/donors/:id/donations', requireDonorAccess, (req, res) => {
  try {
    const body = req.body && typeof req.body === 'object' ? req.body : {};
    const date = String(body.date || '').trim();
    const hospital = String(body.hospital || '').trim();
    const note = String(body.note || '').trim();
    if (!date) return res.status(400).json({ error: 'তারিখ দিন' });

    const db = readDB();
    const donor = db.donors.find(d => d.id === req.params.id);
    if (!donor) return res.status(404).json({ error: 'Donor not found' });

    donor.donationHistory = Array.isArray(donor.donationHistory) ? donor.donationHistory : [];
    donor.donationHistory.unshift({ date, hospital: hospital || 'উল্লেখ নেই', note });
    donor.lastDonation = date;
    donor.lastHospital = hospital || donor.lastHospital;
    donor.totalDonations = donor.donationHistory.length;

    addAudit(db, donor.name, 'DONATION_LOG', `${donor.id} logged donation on ${date}`);
    saveDB(db);
    res.json(publicDonor(donor, true));
  } catch (err) {
    res.status(500).json({ error: err.message || 'Failed to log donation' });
  }
});

app.patch('/api/donors/:id/verify', requireCoordinator, (req, res) => {
  try {
    const db = readDB();
    const donor = db.donors.find(d => d.id === req.params.id);
    if (!donor) return res.status(404).json({ error: 'Donor not found' });

    donor.verified = Boolean(req.body && req.body.verified);
    addAudit(db, req.session.user, 'DONOR_VERIFY', `${donor.id} verified=${donor.verified}`);
    saveDB(db);
    res.json(publicDonor(donor, true));
  } catch (err) {
    res.status(500).json({ error: err.message || 'Failed to verify donor' });
  }
});

app.delete('/api/donors/:id', requireCoordinator, (req, res) => {
  try {
    const db = readDB();
    const idx = db.donors.findIndex(d => d.id === req.params.id);
    if (idx === -1) return res.status(404).json({ error: 'Not found' });
    const [removed] = db.donors.splice(idx, 1);
    db.pushSubscriptions = db.pushSubscriptions.filter(item => !item || item.donorId !== removed.id);
    addAudit(db, req.session.user, 'DONOR_DELETE', `Deleted ${removed.id}`);
    saveDB(db);
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: err.message || 'Failed to delete donor' });
  }
});

app.get('/api/donor-requests', requireDonorSession, (req, res) => {
  try {
    const db = readDB();
    if (expireOverdueRequests(db)) saveDB(db);
    const donor = db.donors.find(item => item.id === req.session.donorId);
    if (!donor) return res.status(404).json({ error: 'ডোনার অ্যাকাউন্ট পাওয়া যায়নি' });

    const matches = db.requests
      .filter(request => ['Pending', 'DonorResponded'].includes(request.status))
      .map(request => {
        const responses = Array.isArray(request.donorResponses) ? request.donorResponses : [];
        const ownResponse = responses.find(item => item.donorId === donor.id);
        const acceptedDonorCount = responses.filter(item => item.response === 'accepted').length;
        if ((!ownResponse && !donorMatchesRequest(donor, request)) ||
            (acceptedDonorCount >= request.bags && (!ownResponse || ownResponse.response !== 'accepted'))) {
          return null;
        }
        return {
          id: request.id,
          bloodGroup: request.bloodGroup,
          district: request.district,
          area: request.area,
          patientProblem: request.patientProblem || '',
          patientProblem: request.patientProblem || '',
          hospital: request.hospital,
          bags: request.bags,
          urgency: request.urgency,
          neededDate: request.neededDate,
          neededTime: request.neededTime,
          status: request.status,
          acceptedDonorCount,
          response: ownResponse ? ownResponse.response : null
        };
      })
      .filter(Boolean);
    res.json(matches);
  } catch (err) {
    res.status(500).json({ error: err.message || 'Failed to load matching requests' });
  }
});

app.post('/api/requests/:id/respond', requireDonorSession, (req, res) => {
  try {
    const body = req.body && typeof req.body === 'object' ? req.body : {};
    const response = String(body.response || '');
    if (!['accepted', 'declined'].includes(response)) {
      return res.status(400).json({ error: 'সাড়া দেওয়ার ধরন সঠিক নয়' });
    }

    const db = readDB();
    if (expireOverdueRequests(db)) saveDB(db);
    const request = db.requests.find(item => item.id === req.params.id);
    if (!request) return res.status(404).json({ error: 'আবেদন পাওয়া যায়নি' });
    if (!['Pending', 'DonorResponded'].includes(request.status)) {
      return res.status(409).json({ error: 'এই আবেদনে এখন আর সাড়া দেওয়া যাবে না' });
    }

    const donor = db.donors.find(item => item.id === req.session.donorId);
    if (!donor) return res.status(404).json({ error: 'ডোনার অ্যাকাউন্ট পাওয়া যায়নি' });
    request.donorResponses = Array.isArray(request.donorResponses) ? request.donorResponses : [];
    const existing = request.donorResponses.find(item => item.donorId === donor.id);
    if (existing && existing.response === response) {
      return res.json({ ok: true, response, status: request.status });
    }
    if (response === 'accepted' && !donorMatchesRequest(donor, request)) {
      return res.status(403).json({ error: 'এই আবেদনটি আপনার রক্তের গ্রুপ, এলাকা বা প্রস্তুতির সঙ্গে মেলে না' });
    }
    if (response === 'declined' && !existing && !donorMatchesRequest(donor, request, true)) {
      return res.status(403).json({ error: 'এই আবেদনটি আপনার জন্য মেলেনি' });
    }

    const acceptedDonorCount = request.donorResponses.filter(item =>
      item.response === 'accepted' && item.donorId !== donor.id
    ).length;
    if (response === 'accepted' && acceptedDonorCount >= request.bags) {
      return res.status(409).json({ error: 'এই আবেদনের জন্য প্রয়োজনীয় ডোনাররা ইতিমধ্যে সাড়া দিয়েছেন' });
    }

    const at = new Date().toISOString();
    if (existing) {
      existing.response = response;
      existing.respondedAt = at;
    } else {
      request.donorResponses.push({
        donorId: donor.id,
        donorName: donor.name,
        response,
        respondedAt: at
      });
    }

    const currentAcceptedCount = request.donorResponses.filter(item => item.response === 'accepted').length;
    const nextStatus = currentAcceptedCount > 0 ? 'DonorResponded' : 'Pending';
    if (request.status !== nextStatus) appendRequestStatus(request, nextStatus, at);
    addAudit(db, donor.name, response === 'accepted' ? 'REQUEST_ACCEPT' : 'REQUEST_DECLINE', `${request.id} by ${donor.id}`);
    saveDB(db);
    res.json({ ok: true, response, status: request.status });
  } catch (err) {
    res.status(500).json({ error: err.message || 'Failed to respond to request' });
  }
});

app.get('/api/requests', (req, res) => {
  try {
    const db = readDB();
    if (expireOverdueRequests(db)) saveDB(db);
    const status = req.query.status;
    const token = String(req.headers['x-auth-token'] || '').trim();
    const session = token ? sessions.get(token) : null;
    const isCoordinator = Boolean(session && ['Coordinator', 'Admin', 'Moderator'].includes(session.role));
    let list = isCoordinator
      ? db.requests
      : db.requests.filter(request => request.status !== 'PendingApproval');
    if (status && status !== 'ALL') {
      list = list.filter(r => r.status === status);
    }
    res.json(list.map(isCoordinator ? adminRequest : publicRequest));
  } catch (err) {
    res.status(500).json({ error: err.message || 'Failed to load requests' });
  }
});

app.post('/api/requests/track', (req, res) => {
  try {
    const body = req.body && typeof req.body === 'object' ? req.body : {};
    const id = String(body.id || '').trim();
    if (!id) {
      return res.status(404).json({ error: 'আবেদনের তথ্য মেলেনি' });
    }

    const db = readDB();
    if (expireOverdueRequests(db)) saveDB(db);
    const request = db.requests.find(item => item.id === id);
    if (!request) {
      return res.status(404).json({ error: 'আবেদনের তথ্য মেলেনি' });
    }

    res.json({
      id: request.id,
      bloodGroup: request.bloodGroup,
      district: request.district,
      area: request.area,
      status: request.status,
      statusHistory: Array.isArray(request.statusHistory) && request.statusHistory.length
        ? request.statusHistory
          .filter(entry => entry && typeof entry === 'object')
          .map(entry => ({ status: entry.status, at: entry.at }))
        : [{ status: request.status, at: request.createdAt || new Date().toISOString() }],
      neededDate: request.neededDate,
      neededTime: request.neededTime,
      createdAt: request.createdAt
    });
  } catch (err) {
    res.status(500).json({ error: err.message || 'Failed to track request' });
  }
});

app.post('/api/requests', (req, res) => {
  try {
    const body = req.body && typeof req.body === 'object' ? req.body : {};
    const patientName = String(body.patientName || '').trim();
    const bloodGroup = String(body.bloodGroup || '').trim();
    const division = String(body.division || '').trim();
    const district = String(body.district || '').trim();
    const area = String(body.area || '').trim();
    const hospital = String(body.hospital || '').trim();
    const patientProblem = String(body.patientProblem || '').trim();
    const contact = String(body.contact || '').trim();
    const referenceName = String(body.referenceName || '').trim();
    const referencePhone = String(body.referencePhone || '').trim();
    const bags = Number(body.bags);
    const urgency = String(body.urgency || 'জরুরি').trim();
    const neededDate = String(body.neededDate || '').trim();
    const neededTime = String(body.neededTime || '').trim();
    const rawHemoglobin = body.hemoglobin;
    const hemoglobin = rawHemoglobin === undefined || rawHemoglobin === null || String(rawHemoglobin).trim() === ''
      ? null
      : Number(rawHemoglobin);

    if (!patientName || !BLOOD_GROUPS.has(bloodGroup) || !division || !district || !hospital || !isValidPhone(contact) || !referenceName || !isValidPhone(referencePhone) || !patientProblem) {
      return res.status(400).json({ error: 'সঠিক তথ্য ও মোবাইল নম্বর দিন' });
    }
    if (!Number.isInteger(bags) || bags < 1 || bags > 20) {
      return res.status(400).json({ error: '১ থেকে ২০ ব্যাগের মধ্যে সঠিক সংখ্যা দিন' });
    }
    if (!isValidISODate(neededDate)) {
      return res.status(400).json({ error: 'রক্ত প্রয়োজনের সঠিক দিন, মাস ও বছর দিন' });
    }
    if (requestDeadline({ neededDate, neededTime }) <= Date.now()) {
      return res.status(400).json({ error: 'রক্ত প্রয়োজনের তারিখ ভবিষ্যতের হতে হবে' });
    }
    if (hemoglobin !== null && (!Number.isFinite(hemoglobin) || hemoglobin <= 0)) {
      return res.status(400).json({ error: 'হিমোগ্লোবিনের মান g/dL-এ সঠিকভাবে দিন' });
    }

    const db = readDB();
    if (expireOverdueRequests(db)) saveDB(db);
    const submitted = {
      patientName, bloodGroup, district, area, hospital, contact, bags,
      referenceName, referencePhone, patientProblem, urgency, neededDate, hemoglobin
    };
    const duplicate = db.requests.some(request =>
      ACTIVE_REQUEST_STATUSES.has(request.status) && isDuplicateRequest(request, submitted)
    );
    if (duplicate) {
      return res.status(409).json({
        error: 'একই তথ্যের একটি আবেদন এখনও চালু আছে। নতুন আবেদন না করে আগের ট্র্যাকিং কোড ব্যবহার করুন বা সমন্বয়কারীর সঙ্গে যোগাযোগ করুন।'
      });
    }

    const createdAt = new Date().toISOString();
    const newReq = {
      id: makeRequestId(db.requests),
      patientName,
      bloodGroup,
      division,
      district,
      area,
      hospital,
      patientProblem,
      bags,
      contact,
      referenceName,
      referencePhone,
      hemoglobin,
      urgency,
      neededDate,
      neededTime: '',
      assignedDonorId: null,
      assignedDonorName: null,
      status: 'PendingApproval',
      statusHistory: [{ status: 'PendingApproval', at: createdAt }],
      donorResponses: [],
      createdAt
    };
    db.requests.unshift(newReq);
    addAudit(db, patientName, 'REQUEST_CREATE', `${newReq.id} (${bloodGroup}, ${bags} bags)`);
    saveDB(db);
    res.status(201).json({ id: newReq.id, status: newReq.status });
  } catch (err) {
    res.status(500).json({ error: err.message || 'Failed to create request' });
  }
});

app.patch('/api/requests/:id', requireCoordinator, (req, res) => {
  try {
    const body = req.body && typeof req.body === 'object' ? req.body : {};
    const db = readDB();
    if (expireOverdueRequests(db)) saveDB(db);
    const item = db.requests.find(r => r.id === req.params.id);
    if (!item) return res.status(404).json({ error: 'Not found' });

    let notifyDonors = false;
    if (body.status !== undefined) {
      const nextStatus = String(body.status);
      if (item.status === 'PendingApproval' && nextStatus === 'Pending') {
        appendRequestStatus(item, 'Pending');
        item.approvedAt = new Date().toISOString();
        item.approvedBy = req.session.user;
        notifyDonors = true;
      } else if (['Pending', 'DonorResponded'].includes(item.status) && nextStatus === 'Fulfilled') {
        appendRequestStatus(item, 'Fulfilled');
      } else if (item.status !== nextStatus || !['Pending', 'Fulfilled'].includes(nextStatus)) {
        return res.status(400).json({ error: 'রিকোয়েস্টের এই অবস্থা পরিবর্তন করা যাবে না' });
      }
    }
    if (body.assignedDonorId !== undefined) {
      const donor = db.donors.find(d => d.id === body.assignedDonorId);
      item.assignedDonorId = donor ? donor.id : null;
      item.assignedDonorName = donor ? donor.name : null;
    }

    addAudit(db, req.session.user, notifyDonors ? 'REQUEST_APPROVE' : 'REQUEST_UPDATE', `${item.id} -> ${item.status}`);
    saveDB(db);
    if (notifyDonors) {
      void notifyMatchingDonors(item, db).catch(err => {
        console.error('Push notification batch failed:', err.message || err);
      });
    }
    res.json(adminRequest(item));
  } catch (err) {
    res.status(500).json({ error: err.message || 'Failed to update request' });
  }
});

app.delete('/api/requests/:id', requireCoordinator, (req, res) => {
  try {
    const db = readDB();
    const idx = db.requests.findIndex(r => r.id === req.params.id);
    if (idx === -1) return res.status(404).json({ error: 'Not found' });
    const [removed] = db.requests.splice(idx, 1);
    addAudit(db, req.session.user, 'REQUEST_DELETE', `Deleted ${removed.id}`);
    saveDB(db);
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: err.message || 'Failed to delete request' });
  }
});

app.listen(PORT, () => {
  ensureStorage();
  console.log(`Server running at http://localhost:${PORT}`);
  const runRequestExpirySweep = () => {
    try {
      const db = readDB();
      if (expireOverdueRequests(db)) saveDB(db);
    } catch (error) {
      console.error('Request expiry sweep failed:', error.message || error);
    }
  };
  runRequestExpirySweep();
  setInterval(runRequestExpirySweep, REQUEST_EXPIRY_SWEEP_MS);

  let reminderSweepRunning = false;
  const runReadinessReminderSweep = () => {
    if (reminderSweepRunning) return;
    reminderSweepRunning = true;
    void sendDonationReadinessReminders()
      .catch(error => {
        console.error('Donation readiness reminder sweep failed:', error.message || error);
      })
      .finally(() => {
        reminderSweepRunning = false;
      });
  };
  runReadinessReminderSweep();
  setInterval(runReadinessReminderSweep, READINESS_REMINDER_SWEEP_MS);
});